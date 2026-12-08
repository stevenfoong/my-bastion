//! Single sign-on settings that can change while the server runs.
//!
//! `[oidc]` in the configuration file wins, and locks the Admin page. Without
//! it, admins set single sign-on up there: the settings are in the main
//! database (`sso_settings`), the client secret in the secret store
//! (`<base>/sso/<random id>`).
//!
//! New settings take effect only after a test sign-in with them worked, so a
//! typo cannot lock everyone out:
//! - `GET /api/admin/sso`: the settings now, and how the test went;
//! - `POST /api/admin/sso/test`: the provider's sign-in page for new settings.
//!   It comes back to `/auth/callback`, which signs nobody in for a test;
//! - `POST /api/admin/sso/activate`: use the tested settings;
//! - `DELETE /api/admin/sso`: turn single sign-on off.
//!
//! Changing anything needs a sign-in from the last 15 minutes (or an API key)
//! and is refused when no admin could sign in afterwards.

// Handlers return a `Response` as their error: that is the answer they give.
#![allow(clippy::result_large_err)]

use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::{Extension, Json};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::api::ConnectionsState;
use crate::auth::AuthIdentity;
use crate::config::OidcConfig;
use crate::db::{self, Db};
use crate::oidc::{self, CallbackParams, OidcState};
use crate::policy::store::{self as policy_store, AuditEvent};
use crate::policy::FRESH_SIGNIN_SECS;

/// How long a test waits for its sign-in, and its result to be used.
const TRIAL_SECS: u64 = 900;

/// What the Admin page can set.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SsoSettings {
    pub issuer_url: String,
    pub client_id: String,
    pub redirect_uri: String,
    #[serde(default = "default_role")]
    pub default_role: String,
    /// Off unless chosen: with a public provider such as Google, everyone in
    /// the world has an account there.
    #[serde(default)]
    pub auto_create_users: bool,
    #[serde(default)]
    pub allow_unverified_email: bool,
    #[serde(default = "default_groups_claim")]
    pub groups_claim: String,
    #[serde(default)]
    pub extra_scopes: Vec<String>,
}

fn default_role() -> String {
    "operator".into()
}

fn default_groups_claim() -> String {
    "groups".into()
}

/// An address people's browsers or this server can trust: https, or http on
/// this machine.
fn is_safe_url(s: &str) -> bool {
    let Ok(u) = url::Url::parse(s) else {
        return false;
    };
    let local = matches!(
        u.host_str(),
        Some("localhost") | Some("127.0.0.1") | Some("[::1]")
    );
    (u.scheme() == "https" || (u.scheme() == "http" && local))
        && u.host_str().is_some()
        && u.username().is_empty()
        && u.password().is_none()
        && u.query().is_none()
        && u.fragment().is_none()
}

impl SsoSettings {
    fn trim(&mut self) {
        for s in [
            &mut self.issuer_url,
            &mut self.client_id,
            &mut self.redirect_uri,
            &mut self.groups_claim,
        ] {
            *s = s.trim().to_string();
        }
        if self.groups_claim.is_empty() {
            self.groups_claim = default_groups_claim();
        }
        self.extra_scopes.retain(|s| !s.trim().is_empty());
    }

    fn check(&self) -> Result<(), &'static str> {
        if !is_safe_url(&self.issuer_url) {
            return Err("the issuer URL must be an https:// address");
        }
        let callback = url::Url::parse(&self.redirect_uri)
            .is_ok_and(|u| u.path() == "/auth/callback" && is_safe_url(&self.redirect_uri));
        if !callback {
            return Err("the redirect URI must be https://<this server>/auth/callback");
        }
        let plain = |s: &str| {
            !s.is_empty() && s.len() <= 255 && !s.chars().any(|c| c.is_control() || c == ' ')
        };
        if !plain(&self.client_id) {
            return Err("the client ID is missing or not valid");
        }
        if !plain(&self.groups_claim) {
            return Err("the groups claim is not valid");
        }
        if self.extra_scopes.len() > 10 || !self.extra_scopes.iter().all(|s| plain(s)) {
            return Err("the extra scopes are not valid");
        }
        // Not admin: that would make everyone who signs in one.
        if !["viewer", "operator", "poweruser"].contains(&self.default_role.as_str()) {
            return Err("the role for new people must be viewer, operator or poweruser");
        }
        Ok(())
    }

    fn config(&self, client_secret: Option<String>) -> OidcConfig {
        OidcConfig {
            issuer_url: self.issuer_url.clone(),
            client_id: self.client_id.clone(),
            client_secret,
            redirect_uri: self.redirect_uri.clone(),
            default_role: self.default_role.clone(),
            auto_create_users: self.auto_create_users,
            allow_unverified_email: self.allow_unverified_email,
            groups_claim: self.groups_claim.clone(),
            extra_scopes: self.extra_scopes.clone(),
            tls_skip_verify: false,
            ca_cert: None,
        }
    }

    fn of(c: &OidcConfig) -> Self {
        Self {
            issuer_url: c.issuer_url.clone(),
            client_id: c.client_id.clone(),
            redirect_uri: c.redirect_uri.clone(),
            default_role: c.default_role.clone(),
            auto_create_users: c.auto_create_users,
            allow_unverified_email: c.allow_unverified_email,
            groups_claim: c.groups_claim.clone(),
            extra_scopes: c.extra_scopes.clone(),
        }
    }
}

// ── The table ──

pub fn migrate(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS sso_settings (
            id         INTEGER PRIMARY KEY CHECK (id = 1),
            settings   TEXT NOT NULL,
            secret_ref TEXT NOT NULL
        );",
    )
}

/// The saved settings, and where their client secret is.
fn saved(conn: &Connection) -> rusqlite::Result<Option<(SsoSettings, String)>> {
    let row: Option<(String, String)> = conn
        .query_row(
            "SELECT settings, secret_ref FROM sso_settings WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    Ok(row.and_then(|(json, secret_ref)| {
        serde_json::from_str(&json)
            .inspect_err(|e| tracing::error!(error = %e, "Saved single sign-on settings"))
            .ok()
            .map(|s| (s, secret_ref))
    }))
}

fn save(conn: &Connection, settings: &SsoSettings, secret_ref: &str) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO sso_settings (id, settings, secret_ref) VALUES (1, ?1, ?2)
         ON CONFLICT (id) DO UPDATE SET settings = excluded.settings,
             secret_ref = excluded.secret_ref",
        params![json!(settings).to_string(), secret_ref],
    )?;
    Ok(())
}

/// Where a client secret is in the secret store.
fn secret_name(secret_ref: &str) -> String {
    format!("sso/{secret_ref}")
}

// ── Single sign-on as it is now ──

/// Who signed in for a test.
#[derive(Clone)]
struct Tester {
    subject: String,
    email: String,
    name: String,
    groups: Vec<String>,
}

/// New settings being tested.
#[derive(Clone)]
struct Trial {
    settings: SsoSettings,
    oidc: OidcState,
    /// The `state` its sign-in comes back with.
    state: String,
    by: String,
    started: Instant,
    result: Option<Result<Tester, String>>,
}

struct Inner {
    /// From the configuration file: the Admin page cannot change it.
    locked: bool,
    current: RwLock<Option<OidcState>>,
    trial: Mutex<Option<Trial>>,
    db: Db,
    conns: ConnectionsState,
    session_ttl_secs: u64,
    password_login: bool,
}

#[derive(Clone)]
pub struct Sso(Arc<Inner>);

impl Sso {
    /// `file`: `[oidc]` from the configuration, `None` when it is not there.
    /// Its state is `None` when it could not be set up.
    pub fn new(
        file: Option<Option<OidcState>>,
        db: Db,
        conns: ConnectionsState,
        session_ttl_secs: u64,
        password_login: bool,
    ) -> Self {
        let locked = file.is_some();
        let current = match file {
            Some(state) => state,
            None => Self::from_db(&db, &conns, session_ttl_secs),
        };
        Self(Arc::new(Inner {
            locked,
            current: RwLock::new(current),
            trial: Mutex::default(),
            db,
            conns,
            session_ttl_secs,
            password_login,
        }))
    }

    fn from_db(db: &Db, conns: &ConnectionsState, ttl: u64) -> Option<OidcState> {
        let (settings, secret_ref) = saved(&db.lock().unwrap())
            .inspect_err(|e| tracing::error!(error = %e, "Single sign-on settings"))
            .ok()??;
        let state = oidc::build(&settings.config(None), ttl)
            .inspect_err(|e| tracing::error!(error = %e, "Single sign-on settings"))
            .ok()?
            .with_stored_secret(conns.clone(), secret_name(&secret_ref));
        tracing::info!(issuer = %settings.issuer_url, "Single sign-on set up on the Admin page");
        state.warm_in_background();
        Some(state)
    }

    pub fn current(&self) -> Option<OidcState> {
        self.0.current.read().unwrap().clone()
    }

    pub fn enabled(&self) -> bool {
        self.0.current.read().unwrap().is_some()
    }

    fn trial(&self) -> Option<Trial> {
        let mut trial = self.0.trial.lock().unwrap();
        if trial
            .as_ref()
            .is_some_and(|t| t.started.elapsed().as_secs() >= TRIAL_SECS)
        {
            *trial = None;
        }
        trial.clone()
    }

    /// If this callback is a test's sign-in, finish it: note who it was, and
    /// sign nobody in. The browser must be the one that started it.
    pub async fn finish_trial(
        &self,
        headers: &HeaderMap,
        params: &CallbackParams,
    ) -> Option<Response> {
        let state = params.state.as_deref()?;
        let trial = self
            .trial()
            .filter(|t| t.state == state && t.result.is_none())?;
        let cookie = crate::auth::cookie_value(headers, "mybastion_oidc_state");
        if cookie.as_deref() != Some(state) {
            return None;
        }
        let result = test_result(&trial, params).await;
        if let Err(e) = &result {
            tracing::warn!(error = %e, "Single sign-on test failed");
        }
        if let Some(t) = self.0.trial.lock().unwrap().as_mut() {
            if t.state == state {
                t.result = Some(result);
            }
        }
        let clear = "mybastion_oidc_state=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0";
        Some(
            (
                [(header::SET_COOKIE, clear)],
                Redirect::to("/admin.html#sso"),
            )
                .into_response(),
        )
    }

    async fn with_db<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Connection) -> rusqlite::Result<T> + Send + 'static,
    ) -> Result<T, Response> {
        let db = self.0.db.clone();
        tokio::task::spawn_blocking(move || f(&db.lock().unwrap()))
            .await
            .map_err(internal)?
            .map_err(internal)
    }

    /// Whether an admin can sign in without single sign-on.
    async fn other_way_in(&self, by_key: bool) -> Result<bool, Response> {
        let passwords = self.0.password_login;
        let has_admin = self.with_db(crate::accounts::store::any_admin).await?;
        Ok(by_key || (passwords && has_admin))
    }

    /// What the tested settings would do for who signed in.
    async fn preview(&self, trial: &Trial, tester: &Tester) -> Result<Preview, Response> {
        let (t, create) = (tester.clone(), trial.settings.auto_create_users);
        let default_role = trial.settings.default_role.clone();
        let login = self
            .with_db(move |c| db::preview_oidc_login(c, &t.email, &t.subject, create))
            .await?;
        let (db, groups) = (self.0.db.clone(), tester.groups.clone());
        let mapped =
            tokio::task::spawn_blocking(move || db::resolve_role_from_groups(&db, &groups))
                .await
                .map_err(internal)?
                .map_err(internal)?;
        Ok(match login {
            db::OidcPreview::User { role, disabled } => Preview {
                account: if disabled { "disabled" } else { "ok" },
                role: (!disabled).then(|| mapped.unwrap_or(role)),
            },
            db::OidcPreview::New => Preview {
                account: "new",
                role: Some(mapped.unwrap_or(default_role)),
            },
            db::OidcPreview::NoAccount => Preview {
                account: "none",
                role: None,
            },
            db::OidcPreview::Mismatch => Preview {
                account: "mismatch",
                role: None,
            },
        })
    }

    async fn audit(&self, event: &'static str, by: &str, detail: String) {
        let by = by.to_string();
        let _ = self
            .with_db(move |c| {
                let row = AuditEvent {
                    event,
                    actor: &by,
                    target: "single sign-on",
                    detail: (!detail.is_empty()).then_some(&*detail),
                    ..Default::default()
                };
                policy_store::audit(c, &row, policy_store::now_secs())
            })
            .await;
    }
}

struct Preview {
    /// `ok`, `new` (made at the first sign-in), `none`, `mismatch`, `disabled`
    account: &'static str,
    /// Their role, when they would be let in.
    role: Option<String>,
}

impl Preview {
    fn is_admin(&self) -> bool {
        // An account that does not exist yet is nobody's way in.
        self.account == "ok" && self.role.as_deref() == Some("admin")
    }
}

/// Check a test's sign-in like a real one, with the reasons spelled out: only
/// admins see them.
async fn test_result(trial: &Trial, params: &CallbackParams) -> Result<Tester, String> {
    if let Some(error) = &params.error {
        let why = params.error_description.as_deref().unwrap_or("no reason");
        return Err(short(&format!("the provider answered {error}: {why}")));
    }
    let code = params.code.clone().ok_or("the provider sent no code")?;
    let (verifier, nonce) = trial
        .oidc
        .take_pending(&trial.state)
        .await
        .ok_or("the test has expired: start it again")?;
    let login = oidc::exchange(&trial.oidc, code, verifier, &nonce)
        .await
        .map_err(|e| short(&format!("{}: {}", e.message, e.detail)))?;
    let email = login.email.ok_or(
        "the provider sent no email address, and people are recognised by theirs: \
         add the email claim there",
    )?;
    if oidc::refuse_unverified_email(
        true,
        login.email_verified,
        trial.settings.allow_unverified_email,
    ) {
        return Err(format!(
            "the provider says {email} is not a verified address. Verify it there, or tick \
             \"accept unverified email addresses\" if people cannot choose their own address there"
        ));
    }
    Ok(Tester {
        subject: login.subject,
        email,
        name: login.name,
        groups: login.groups,
    })
}

fn short(s: &str) -> String {
    s.chars().take(500).collect()
}

fn error(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(json!({ "error": msg.into() }))).into_response()
}

fn internal(e: impl std::fmt::Display) -> Response {
    tracing::error!(error = %e, "Single sign-on settings");
    error(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
}

fn no_store(e: impl std::fmt::Display) -> Response {
    tracing::error!(error = %e, "Single sign-on settings: the secret store failed");
    error(
        StatusCode::SERVICE_UNAVAILABLE,
        "the secret store is not available; try again later",
    )
}

/// The admin calling.
struct Admin {
    name: String,
    by_key: bool,
    /// Signed in within the last 15 minutes, or using an API key.
    fresh: bool,
}

async fn admin(
    sso: &Sso,
    identity: Option<Extension<AuthIdentity>>,
    headers: &HeaderMap,
) -> Result<Admin, Response> {
    let id = match identity {
        Some(Extension(id)) if id.has_role("admin") => id,
        _ => return Err(error(StatusCode::FORBIDDEN, "admin role required")),
    };
    let by_key = matches!(id, AuthIdentity::ApiKey(_));
    let session = crate::auth::cookie_value(headers, "mybastion_session");
    let fresh = sso
        .with_db(move |c| {
            Ok(session
                .and_then(|t| db::auth_session_started(c, &t))
                .is_some_and(|at| policy_store::now_secs() - at <= FRESH_SIGNIN_SECS))
        })
        .await?;
    Ok(Admin {
        name: id.display_name().to_string(),
        by_key,
        fresh: fresh || by_key,
    })
}

/// The admin calling, who may change the settings now.
async fn changing(
    sso: &Sso,
    identity: Option<Extension<AuthIdentity>>,
    headers: &HeaderMap,
) -> Result<Admin, Response> {
    let who = admin(sso, identity, headers).await?;
    if sso.0.locked {
        return Err(error(
            StatusCode::CONFLICT,
            "single sign-on is set in the configuration file ([oidc]): change it there",
        ));
    }
    if !who.fresh {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "confirm it is you: sign in again, then change this within 15 minutes",
                "fresh_signin_required": true,
            })),
        )
            .into_response());
    }
    Ok(who)
}

pub async fn get_settings(
    Extension(sso): Extension<Sso>,
    identity: Option<Extension<AuthIdentity>>,
    headers: HeaderMap,
) -> Result<Response, Response> {
    let who = admin(&sso, identity, &headers).await?;
    let mut trial = None;
    if let Some(t) = sso.trial() {
        let mut row = json!({ "settings": t.settings, "by": t.by, "mine": t.by == who.name });
        match &t.result {
            None => row["waiting"] = json!(true),
            Some(Err(e)) => row["error"] = json!(e),
            Some(Ok(tester)) => {
                let p = sso.preview(&t, tester).await?;
                row["email"] = json!(tester.email);
                row["name"] = json!(tester.name);
                row["groups"] = json!(tester.groups);
                row["account"] = json!(p.account);
                row["role"] = json!(p.role);
                row["safe"] = json!(p.is_admin() || sso.other_way_in(who.by_key).await?);
            }
        }
        trial = Some(row);
    }
    Ok(Json(json!({
        "locked": sso.0.locked,
        "enabled": sso.enabled(),
        "settings": sso.current().map(|o| SsoSettings::of(&o.config)),
        "fresh": who.fresh,
        "trial": trial,
    }))
    .into_response())
}

#[derive(Deserialize)]
pub struct TestRequest {
    settings: SsoSettings,
    /// Empty: the one in use now.
    #[serde(default)]
    client_secret: String,
}

pub async fn test_settings(
    Extension(sso): Extension<Sso>,
    identity: Option<Extension<AuthIdentity>>,
    headers: HeaderMap,
    Json(req): Json<TestRequest>,
) -> Result<Response, Response> {
    let who = changing(&sso, identity, &headers).await?;
    let mut settings = req.settings;
    settings.trim();
    settings
        .check()
        .map_err(|e| error(StatusCode::BAD_REQUEST, e))?;
    let mut secret = req.client_secret.trim().to_string();
    if secret.is_empty() {
        // Only ever sent to the provider it was entered for.
        let same = sso.current().filter(|o| {
            o.config.issuer_url == settings.issuer_url && o.config.client_id == settings.client_id
        });
        secret = match same {
            Some(o) => o.client_secret().await.map_err(no_store)?,
            None => return Err(error(StatusCode::BAD_REQUEST, "enter the client secret")),
        };
    }

    let build = |settings: &SsoSettings| {
        oidc::build(
            &settings.config(Some(secret.clone())),
            sso.0.session_ttl_secs,
        )
        .map_err(|e| error(StatusCode::BAD_REQUEST, short(&e)))
    };
    let mut state = build(&settings)?;
    if let Err(mut e) = state.client().await {
        // Off by a slash at the end, as issuer URLs often are: take the
        // provider's own spelling.
        if let Some(issuer) = oidc::issuer_but_for_slash(&e) {
            settings.issuer_url = issuer;
            state = build(&settings)?;
            e = state.client().await.err().unwrap_or_default();
        }
        if !e.is_empty() {
            return Err(error(
                StatusCode::BAD_REQUEST,
                short(&format!("cannot use this provider. {e}")),
            ));
        }
    }
    let begun = state
        .begin(false)
        .await
        .map_err(|e| error(StatusCode::BAD_REQUEST, short(&e)))?;
    *sso.0.trial.lock().unwrap() = Some(Trial {
        settings,
        oidc: state,
        state: begun.state.clone(),
        by: who.name,
        started: Instant::now(),
        result: None,
    });
    Ok((
        [(header::SET_COOKIE, oidc::state_cookie(&begun.state))],
        Json(json!({ "url": begun.url })),
    )
        .into_response())
}

pub async fn activate(
    Extension(sso): Extension<Sso>,
    identity: Option<Extension<AuthIdentity>>,
    headers: HeaderMap,
) -> Result<Response, Response> {
    let who = changing(&sso, identity, &headers).await?;
    let tested = sso
        .trial()
        .filter(|t| t.by == who.name)
        .and_then(|t| match t.result.clone() {
            Some(Ok(tester)) => Some((t, tester)),
            _ => None,
        });
    let Some((trial, tester)) = tested else {
        return Err(error(
            StatusCode::CONFLICT,
            "test the settings first: a test sign-in has to work before they are used",
        ));
    };
    if !sso.preview(&trial, &tester).await?.is_admin() && !sso.other_way_in(who.by_key).await? {
        return Err(locked_out());
    }

    let secret = trial.oidc.client_secret().await.map_err(internal)?;
    let secret_ref = uuid::Uuid::new_v4().to_string();
    sso.0
        .conns
        .put_server_secret(&secret_name(&secret_ref), &secret)
        .await
        .map_err(no_store)?;
    let settings = trial.settings.clone();
    let old = sso
        .with_db(move |c| {
            let old = saved(c)?;
            save(c, &settings, &secret_ref)?;
            Ok(old)
        })
        .await?;
    *sso.0.current.write().unwrap() = Some(trial.oidc.clone());
    *sso.0.trial.lock().unwrap() = None;
    if let Some((_, old_ref)) = old {
        let _ = sso
            .0
            .conns
            .delete_server_secret(&secret_name(&old_ref))
            .await;
    }
    tracing::info!(issuer = %trial.settings.issuer_url, by = %who.name, "Single sign-on changed");
    sso.audit("sso_changed", &who.name, json!(trial.settings).to_string())
        .await;
    Ok(Json(json!({ "ok": true })).into_response())
}

pub async fn turn_off(
    Extension(sso): Extension<Sso>,
    identity: Option<Extension<AuthIdentity>>,
    headers: HeaderMap,
) -> Result<Response, Response> {
    let who = changing(&sso, identity, &headers).await?;
    if !sso.other_way_in(who.by_key).await? {
        return Err(locked_out());
    }
    let old = sso
        .with_db(|c| {
            let old = saved(c)?;
            c.execute("DELETE FROM sso_settings", [])?;
            Ok(old)
        })
        .await?;
    *sso.0.current.write().unwrap() = None;
    *sso.0.trial.lock().unwrap() = None;
    if let Some((settings, old_ref)) = old {
        let _ = sso
            .0
            .conns
            .delete_server_secret(&secret_name(&old_ref))
            .await;
        tracing::info!(by = %who.name, "Single sign-on turned off");
        sso.audit("sso_turned_off", &who.name, settings.issuer_url)
            .await;
    }
    Ok(Json(json!({ "ok": true })).into_response())
}

fn locked_out() -> Response {
    error(
        StatusCode::CONFLICT,
        "no admin could sign in after this: give an admin a password first (Users, above)",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> SsoSettings {
        serde_json::from_value(json!({
            "issuer_url": " https://login.example.com/realms/main ",
            "client_id": "mybastion",
            "redirect_uri": "https://bastion.example.com:8089/auth/callback",
            "groups_claim": "",
            "extra_scopes": ["groups", " "],
        }))
        .unwrap()
    }

    #[test]
    fn settings_are_checked() {
        let mut ok = settings();
        ok.trim();
        assert_eq!(ok.check(), Ok(()));
        assert_eq!(ok.groups_claim, "groups");
        assert_eq!(ok.extra_scopes, ["groups"]);
        assert!(!ok.auto_create_users, "off unless chosen");

        let bad = |change: fn(&mut SsoSettings)| {
            let mut s = settings();
            s.trim();
            change(&mut s);
            s.check().is_err()
        };
        assert!(bad(|s| s.issuer_url = "http://login.example.com".into()));
        assert!(bad(
            |s| s.issuer_url = "https://a:b@login.example.com".into()
        ));
        assert!(bad(
            |s| s.redirect_uri = "https://x.example.com/other".into()
        ));
        assert!(bad(|s| s.redirect_uri = "javascript:/auth/callback".into()));
        assert!(bad(|s| s.client_id = String::new()));
        assert!(bad(|s| s.default_role = "admin".into()));
        assert!(bad(|s| s.extra_scopes = vec!["a b".into()]));
        assert!(!bad(|s| s.issuer_url = "http://127.0.0.1:9000".into()));
    }

    #[test]
    fn saved_settings_replace_each_other() {
        let c = Connection::open_in_memory().unwrap();
        migrate(&c).unwrap();
        assert!(saved(&c).unwrap().is_none());
        save(&c, &settings(), "one").unwrap();
        save(&c, &settings(), "two").unwrap();
        assert_eq!(saved(&c).unwrap(), Some((settings(), "two".into())));
    }
}
