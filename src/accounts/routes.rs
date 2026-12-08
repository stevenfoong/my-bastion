//! Password accounts over HTTP.
//!
//! Signing in (no authentication, rate-limited by address):
//! - `POST /api/auth/password` `{"email", "password"}`;
//! - `POST /api/auth/password/step` `{"ticket", "code"? | "new_password"?}`.
//!
//! Both answer `{"step": ...}`: `done` (the session cookie is set), or
//! what is still needed, with a ticket for the next call: `code` (the
//! authenticator's, or a recovery code), `new_password` (the password was
//! temporary) or `enroll` (2FA is required: scan `qr`, then send a `code`).
//!
//! With the install's API key: `POST /api/auth/setup`, the first account.
//!
//! Signed in: `GET /api/me/account`, `POST /api/me/password`,
//! `POST /api/me/2fa/{start,confirm,disable,recovery}`.
//!
//! Admins: `POST`/`DELETE /api/users/{email}/password`,
//! `DELETE /api/users/{email}/2fa`.
//!
//! Sign-ins and changes go to the policy audit log, without any secret.

// Handlers return a `Response` as their error: that is the answer they give.
#![allow(clippy::result_large_err)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::extract::{ConnectInfo, Path};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use rusqlite::Connection;
use serde::Deserialize;
use serde_json::json;

use super::{store, Attempts, Ticket, Tickets};
use crate::api::ConnectionsState;
use crate::auth::{AuthIdentity, TrustedProxies};
use crate::config::PasswordLoginConfig;
use crate::db::{self, Db, User};
use crate::policy::store::{self as policy_store, AuditEvent};

/// Password checks at once: each takes 19 MiB and a core for a moment.
const PARALLEL_HASHES: usize = 4;
const ENROLL_SECS: u64 = 600;

pub struct Accounts {
    pub cfg: PasswordLoginConfig,
    db: Db,
    conns: ConnectionsState,
    issuer: String,
    session_ttl_secs: u64,
    attempts: Attempts,
    tickets: Tickets,
    /// Secrets being set up from My account, by user id.
    enrolling: Mutex<HashMap<i64, (String, Instant)>>,
    hashing: tokio::sync::Semaphore,
}

pub type AccountsState = Arc<Accounts>;

fn error(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(json!({ "error": msg.into() }))).into_response()
}

fn internal(e: impl std::fmt::Display) -> Response {
    tracing::error!(error = %e, "Password accounts");
    error(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
}

fn no_store(e: impl std::fmt::Display) -> Response {
    tracing::error!(error = %e, "Password accounts: the secret store failed");
    error(
        StatusCode::SERVICE_UNAVAILABLE,
        "the secret store is not available; try again later",
    )
}

fn paused(secs: u64) -> Response {
    error(
        StatusCode::TOO_MANY_REQUESTS,
        format!(
            "too many attempts: try again in {} minute(s)",
            secs.div_ceil(60)
        ),
    )
}

impl Accounts {
    pub fn new(
        cfg: PasswordLoginConfig,
        db: Db,
        conns: ConnectionsState,
        issuer: String,
        session_ttl_secs: u64,
    ) -> AccountsState {
        Arc::new(Self {
            cfg,
            db,
            conns,
            issuer,
            session_ttl_secs,
            attempts: Attempts::default(),
            tickets: Tickets::default(),
            enrolling: Mutex::default(),
            hashing: tokio::sync::Semaphore::new(PARALLEL_HASHES),
        })
    }

    async fn with_db<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Connection) -> rusqlite::Result<T> + Send + 'static,
    ) -> Result<T, Response> {
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || f(&db.lock().unwrap()))
            .await
            .map_err(internal)?
            .map_err(internal)
    }

    async fn hash(&self, password: String) -> Result<String, Response> {
        let _one = self.hashing.acquire().await.map_err(internal)?;
        tokio::task::spawn_blocking(move || super::hash_password(&password))
            .await
            .map_err(internal)
    }

    async fn verify(&self, password: String, stored: Option<String>) -> Result<bool, Response> {
        let _one = self.hashing.acquire().await.map_err(internal)?;
        tokio::task::spawn_blocking(move || super::verify_password(&password, stored.as_deref()))
            .await
            .map_err(internal)
    }

    async fn audit(&self, event: &'static str, actor: &str, target: &str, ip: &str, detail: &str) {
        let (actor, target, ip, detail) = (
            actor.to_string(),
            target.to_string(),
            ip.to_string(),
            detail.to_string(),
        );
        let _ = self
            .with_db(move |c| {
                let row = AuditEvent {
                    event,
                    actor: &actor,
                    target: &target,
                    detail: (!detail.is_empty()).then_some(&*detail),
                    ip: Some(&ip),
                    ..Default::default()
                };
                policy_store::audit(c, &row, policy_store::now_secs())
            })
            .await;
    }

    /// Check an authenticator or recovery code, and use it up.
    async fn check_code(&self, user_id: i64, code: &str) -> Result<bool, Response> {
        let digits = code.chars().filter(char::is_ascii_digit).count();
        let others = code.chars().any(|c| c.is_ascii_alphabetic());
        if digits == 6 && !others {
            let row = self.with_db(move |c| store::get(c, user_id)).await?;
            let Some(totp_ref) = row.and_then(|r| r.totp_ref) else {
                return Ok(false);
            };
            let secret = self
                .conns
                .get_server_secret(&totp_name(&totp_ref))
                .await
                .map_err(no_store)?;
            let step = secret.and_then(|s| super::totp_step(&s, code, policy_store::now_secs()));
            return match step {
                Some(step) => {
                    self.with_db(move |c| store::use_totp_step(c, user_id, step))
                        .await
                }
                None => Ok(false),
            };
        }
        let hash = super::hash_recovery_code(code);
        self.with_db(move |c| store::use_recovery(c, user_id, &hash))
            .await
    }

    /// Keep the secret and turn 2FA on; returns the recovery codes.
    async fn enroll(&self, user_id: i64, secret: &str, step: i64) -> Result<Vec<String>, Response> {
        let totp_ref = uuid::Uuid::new_v4().to_string();
        self.conns
            .put_server_secret(&totp_name(&totp_ref), secret)
            .await
            .map_err(no_store)?;
        let (codes, hashes) = super::new_recovery_codes();
        let on = self
            .with_db(move |c| store::enable_totp(c, user_id, &totp_ref, step, &hashes))
            .await?;
        if !on {
            return Err(error(StatusCode::NOT_FOUND, "no password account"));
        }
        Ok(codes)
    }

    /// Turn 2FA off (`remove_password`: and the password with it), and forget
    /// its secret. False when there was nothing to do.
    async fn forget(&self, user_id: i64, remove_password: bool) -> Result<bool, Response> {
        let (row, done) = self
            .with_db(move |c| {
                let row = store::get(c, user_id)?;
                let done = if remove_password {
                    store::remove(c, user_id)?
                } else {
                    store::disable_totp(c, user_id)?
                };
                Ok((row, done))
            })
            .await?;
        if let Some(totp_ref) = row.and_then(|r| r.totp_ref) {
            let _ = self.conns.delete_server_secret(&totp_name(&totp_ref)).await;
        }
        Ok(done)
    }

    fn enrollment(&self, email: &str, secret: &str) -> serde_json::Value {
        let uri = super::totp_uri(&self.issuer, email, secret);
        json!({ "secret": secret, "uri": uri, "qr": super::qr_svg(&uri) })
    }

    /// What a sign-in still needs, or the session when nothing is left.
    async fn advance(
        &self,
        mut ticket: Ticket,
        ip: &str,
        recovery_codes: Option<Vec<String>>,
    ) -> Result<Response, Response> {
        let id = ticket.user_id;
        let (user, row) = self
            .with_db(move |c| Ok((db::user_by_id(c, id).ok(), store::get(c, id)?)))
            .await?;
        let (Some(user), Some(row)) = (user, row) else {
            return Err(start_again());
        };
        if row.password_hash != ticket.password_hash {
            return Err(start_again());
        }
        if user.disabled {
            return Err(error(
                StatusCode::FORBIDDEN,
                "your account is disabled: ask an administrator",
            ));
        }
        if row.totp_enabled && !ticket.second_factor {
            return Ok(self.step("code", ticket, json!({})));
        }
        if row.must_change {
            return Ok(self.step("new_password", ticket, json!({})));
        }
        if self.cfg.require_2fa && !row.totp_enabled {
            let secret = ticket
                .enrolling
                .get_or_insert_with(super::new_totp_secret)
                .clone();
            let body = self.enrollment(&user.email, &secret);
            return Ok(self.step("enroll", ticket, body));
        }

        let ttl = self.session_ttl_secs;
        let db = self.db.clone();
        let token = tokio::task::spawn_blocking(move || {
            db::touch_last_login(&db, id)?;
            db::create_auth_session(&db, id, ttl)
        })
        .await
        .map_err(internal)?
        .map_err(internal)?;
        self.attempts.clear(&user.email);
        tracing::info!(email = %user.email, client_ip = %ip, "Password sign-in");
        let detail = if ticket.second_factor {
            "password and code"
        } else {
            "password"
        };
        self.audit("signed_in", &user.email, &user.email, ip, detail)
            .await;
        let cookie = format!(
            "mybastion_session={token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age={ttl}"
        );
        Ok((
            [(header::SET_COOKIE, cookie)],
            Json(json!({
                "step": "done",
                "recovery_codes": recovery_codes,
                "totp_enabled": row.totp_enabled,
            })),
        )
            .into_response())
    }

    fn step(&self, step: &str, ticket: Ticket, mut body: serde_json::Value) -> Response {
        body["step"] = json!(step);
        body["ticket"] = json!(self.tickets.put(ticket));
        Json(body).into_response()
    }

    /// End every session of a user but `keep` (a session token).
    async fn end_sessions(&self, user_id: i64, keep: Option<String>) -> Result<(), Response> {
        self.with_db(move |c| db::end_other_sessions(c, user_id, keep.as_deref()))
            .await
            .map(|_| ())
    }
}

/// Where a TOTP secret is in the secret store.
fn totp_name(totp_ref: &str) -> String {
    format!("totp/{totp_ref}")
}

fn start_again() -> Response {
    error(
        StatusCode::UNAUTHORIZED,
        "this sign-in has expired: start again",
    )
}

fn wrong() -> Response {
    error(StatusCode::UNAUTHORIZED, "wrong email or password")
}

/// The caller's address, for the log.
fn ip_of(
    headers: &HeaderMap,
    addr: SocketAddr,
    trusted: Option<Extension<TrustedProxies>>,
) -> String {
    let proxies = trusted.map(|Extension(t)| t.0).unwrap_or_default();
    crate::auth::client_ip(headers, addr.ip(), &proxies).to_string()
}

// ── Signing in ──

#[derive(Deserialize)]
pub struct SignIn {
    email: String,
    password: String,
}

pub async fn sign_in(
    Extension(s): Extension<AccountsState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    trusted: Option<Extension<TrustedProxies>>,
    headers: HeaderMap,
    Json(req): Json<SignIn>,
) -> Result<Response, Response> {
    let ip = ip_of(&headers, addr, trusted);
    let email = req.email.trim().to_string();
    if email.is_empty() || email.len() > 254 {
        return Err(wrong());
    }
    s.attempts.begin(&email).map_err(paused)?;
    let wanted = email.clone();
    let found = s
        .with_db(move |c| {
            let Some(user) = db::login_user(c, &wanted)? else {
                return Ok(None);
            };
            Ok(store::get(c, user.id)?.map(|row| (user, row)))
        })
        .await?;
    let hash = found.as_ref().map(|(_, row)| row.password_hash.clone());
    let known = found.as_ref().map(|(u, _)| (u.email.clone(), s.clone()));
    let right = s.verify(req.password, hash).await?;
    let Some((user, row)) = found.filter(|_| right) else {
        tracing::warn!(client_ip = %ip, "Password sign-in failed");
        // Only for accounts there are: people type passwords into the email
        // box. In the background, so it takes no longer than for the others.
        if let Some((email, s)) = known {
            tokio::spawn(async move {
                s.audit("sign_in_failed", &email, &email, &ip, "wrong password")
                    .await
            });
        }
        return Err(wrong());
    };
    s.attempts.passed(&email);
    if row
        .expires_at
        .is_some_and(|at| at < policy_store::now_secs())
    {
        return Err(error(
            StatusCode::UNAUTHORIZED,
            "this temporary password has expired: ask an administrator for a new one",
        ));
    }
    s.advance(Ticket::new(user.id, &row.password_hash), &ip, None)
        .await
}

#[derive(Deserialize)]
pub struct Step {
    ticket: String,
    code: Option<String>,
    new_password: Option<String>,
}

pub async fn step(
    Extension(s): Extension<AccountsState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    trusted: Option<Extension<TrustedProxies>>,
    headers: HeaderMap,
    Json(req): Json<Step>,
) -> Result<Response, Response> {
    let ip = ip_of(&headers, addr, trusted);
    let mut ticket = s.tickets.take(&req.ticket).ok_or_else(start_again)?;
    let id = ticket.user_id;
    let (user, row) = s
        .with_db(move |c| Ok((db::user_by_id(c, id).ok(), store::get(c, id)?)))
        .await?;
    let (Some(user), Some(row)) = (user, row) else {
        return Err(start_again());
    };
    if row.password_hash != ticket.password_hash {
        return Err(start_again());
    }
    // A wrong answer gives the ticket back, to try again.
    let retry = |status: StatusCode, msg: &str, ticket: Ticket| {
        (
            status,
            Json(json!({ "error": msg, "ticket": s.tickets.put(ticket) })),
        )
            .into_response()
    };

    if row.totp_enabled && !ticket.second_factor {
        let code = req.code.unwrap_or_default();
        s.attempts.begin(&user.email).map_err(paused)?;
        if !s.check_code(id, &code).await? {
            s.audit(
                "sign_in_failed",
                &user.email,
                &user.email,
                &ip,
                "wrong code",
            )
            .await;
            return Err(retry(StatusCode::UNAUTHORIZED, "wrong code", ticket));
        }
        s.attempts.passed(&user.email);
        ticket.second_factor = true;
        return s.advance(ticket, &ip, None).await;
    }

    if row.must_change {
        let new = req.new_password.unwrap_or_default();
        if let Err(msg) = super::check_new_password(&new, &user.email) {
            return Err(retry(StatusCode::BAD_REQUEST, msg, ticket));
        }
        if s.verify(new.clone(), Some(row.password_hash.clone()))
            .await?
        {
            return Err(retry(
                StatusCode::BAD_REQUEST,
                "choose a password other than the temporary one",
                ticket,
            ));
        }
        let hash = s.hash(new).await?;
        ticket.password_hash = hash.clone();
        s.with_db(move |c| store::set_password(c, id, &hash, None))
            .await?;
        s.end_sessions(id, None).await?;
        s.audit("password_changed", &user.email, &user.email, &ip, "")
            .await;
        return s.advance(ticket, &ip, None).await;
    }

    if let (Some(secret), false) = (ticket.enrolling.clone(), row.totp_enabled) {
        let code = req.code.unwrap_or_default();
        let Some(at) = super::totp_step(&secret, &code, policy_store::now_secs()) else {
            return Err(retry(StatusCode::BAD_REQUEST, "wrong code", ticket));
        };
        let codes = s.enroll(id, &secret, at).await?;
        s.audit("2fa_enabled", &user.email, &user.email, &ip, "")
            .await;
        ticket.second_factor = true;
        return s.advance(ticket, &ip, Some(codes)).await;
    }
    s.advance(ticket, &ip, None).await
}

#[derive(Deserialize)]
pub struct Setup {
    email: String,
    #[serde(default)]
    name: String,
    password: String,
}

/// The first admin account, made with the install's API key. Once an admin
/// has a password, accounts are made on the Admin page.
pub async fn setup(
    Extension(s): Extension<AccountsState>,
    identity: Option<Extension<AuthIdentity>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    trusted: Option<Extension<TrustedProxies>>,
    headers: HeaderMap,
    Json(req): Json<Setup>,
) -> Result<Response, Response> {
    let Some(Extension(AuthIdentity::ApiKey(key_name))) = identity else {
        return Err(error(
            StatusCode::FORBIDDEN,
            "the first account needs an admin API key",
        ));
    };
    let ip = ip_of(&headers, addr, trusted);
    let (email, name) = (req.email.trim().to_string(), req.name.trim().to_string());
    db::check_user_email(&email)
        .and_then(|_| db::check_user_name(&name))
        .and_then(|_| super::check_new_password(&req.password, &email))
        .map_err(|msg| error(StatusCode::BAD_REQUEST, msg))?;
    let hash = s.hash(req.password).await?;
    let wanted = email.clone();
    let made = s
        .with_db(move |c| {
            if store::any_admin(c)? {
                return Ok(None);
            }
            // Someone may have been added for single sign-on already.
            let id = match db::login_user(c, &wanted)? {
                Some(u) => u.id,
                None => db::insert_user(c, &wanted, &name, "admin")?,
            };
            db::make_enabled_admin(c, id)?;
            store::set_password(c, id, &hash, None)?;
            Ok(Some(id))
        })
        .await?;
    if made.is_none() {
        return Err(error(
            StatusCode::CONFLICT,
            "an admin account exists already: sign in with it",
        ));
    }
    s.attempts.clear(&email);
    tracing::info!(email = %email, by = %key_name, "First admin account created");
    s.audit(
        "account_created",
        &key_name,
        &email,
        &ip,
        "first admin account",
    )
    .await;
    Ok((StatusCode::CREATED, Json(json!({ "ok": true }))).into_response())
}

// ── My account ──

/// The signed-in person's row and, if they have one, their password's.
async fn me(
    s: &Accounts,
    identity: Option<Extension<AuthIdentity>>,
) -> Result<(User, Option<store::PasswordRow>), Response> {
    let Some(Extension(AuthIdentity::User { email, .. })) = identity else {
        return Err(error(
            StatusCode::FORBIDDEN,
            "an API key has no account: sign in as a person",
        ));
    };
    s.with_db(move |c| {
        let Some(user) = db::login_user(c, &email)? else {
            return Ok(None);
        };
        let row = store::get(c, user.id)?;
        Ok(Some((user, row)))
    })
    .await?
    .ok_or_else(|| error(StatusCode::NOT_FOUND, "no such user"))
}

/// The signed-in person, after checking their password again.
async fn me_again(
    s: &Accounts,
    identity: Option<Extension<AuthIdentity>>,
    password: String,
) -> Result<(User, store::PasswordRow), Response> {
    let (user, row) = me(s, identity).await?;
    let row = row.ok_or_else(|| {
        error(
            StatusCode::BAD_REQUEST,
            "you sign in with single sign-on: change it at your provider",
        )
    })?;
    s.attempts.begin(&user.email).map_err(paused)?;
    if !s.verify(password, Some(row.password_hash.clone())).await? {
        return Err(error(StatusCode::FORBIDDEN, "wrong password"));
    }
    s.attempts.passed(&user.email);
    Ok((user, row))
}

pub async fn my_account(
    Extension(s): Extension<AccountsState>,
    identity: Option<Extension<AuthIdentity>>,
) -> Result<Response, Response> {
    let (user, row) = me(&s, identity).await?;
    Ok(Json(json!({
        "email": user.email,
        "name": user.name,
        "role": user.role,
        "has_password": row.is_some(),
        "totp_enabled": row.as_ref().is_some_and(|r| r.totp_enabled),
        "recovery_left": row.as_ref().map_or(0, |r| r.recovery_left),
        "require_2fa": s.cfg.require_2fa,
    }))
    .into_response())
}

#[derive(Deserialize)]
pub struct ChangePassword {
    current_password: String,
    new_password: String,
}

pub async fn change_password(
    Extension(s): Extension<AccountsState>,
    identity: Option<Extension<AuthIdentity>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    trusted: Option<Extension<TrustedProxies>>,
    headers: HeaderMap,
    Json(req): Json<ChangePassword>,
) -> Result<Response, Response> {
    let ip = ip_of(&headers, addr, trusted);
    let (user, _) = me_again(&s, identity, req.current_password).await?;
    super::check_new_password(&req.new_password, &user.email)
        .map_err(|msg| error(StatusCode::BAD_REQUEST, msg))?;
    let hash = s.hash(req.new_password).await?;
    let id = user.id;
    s.with_db(move |c| store::set_password(c, id, &hash, None))
        .await?;
    // Whoever else is signed in as this person is not any more.
    s.end_sessions(id, crate::auth::cookie_value(&headers, "mybastion_session"))
        .await?;
    s.audit("password_changed", &user.email, &user.email, &ip, "")
        .await;
    Ok(Json(json!({ "ok": true })).into_response())
}

#[derive(Deserialize)]
pub struct Confirm {
    #[serde(default)]
    password: String,
    #[serde(default)]
    code: String,
}

/// Start setting up 2FA: the secret to scan. Nothing changes until a code
/// from it is confirmed.
pub async fn totp_start(
    Extension(s): Extension<AccountsState>,
    identity: Option<Extension<AuthIdentity>>,
    Json(req): Json<Confirm>,
) -> Result<Response, Response> {
    let (user, row) = me_again(&s, identity, req.password).await?;
    if row.totp_enabled {
        return Err(error(StatusCode::CONFLICT, "2FA is on already"));
    }
    let secret = super::new_totp_secret();
    let body = s.enrollment(&user.email, &secret);
    let mut map = s.enrolling.lock().unwrap();
    map.retain(|_, (_, at)| at.elapsed().as_secs() < ENROLL_SECS);
    map.insert(user.id, (secret, Instant::now()));
    Ok(Json(body).into_response())
}

pub async fn totp_confirm(
    Extension(s): Extension<AccountsState>,
    identity: Option<Extension<AuthIdentity>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    trusted: Option<Extension<TrustedProxies>>,
    headers: HeaderMap,
    Json(req): Json<Confirm>,
) -> Result<Response, Response> {
    let ip = ip_of(&headers, addr, trusted);
    let (user, row) = me(&s, identity).await?;
    if row.is_some_and(|r| r.totp_enabled) {
        return Err(error(StatusCode::CONFLICT, "2FA is on already"));
    }
    let secret = s
        .enrolling
        .lock()
        .unwrap()
        .get(&user.id)
        .filter(|(_, at)| at.elapsed().as_secs() < ENROLL_SECS)
        .map(|(secret, _)| secret.clone())
        .ok_or_else(|| error(StatusCode::BAD_REQUEST, "start setting up 2FA again"))?;
    let step = super::totp_step(&secret, &req.code, policy_store::now_secs())
        .ok_or_else(|| error(StatusCode::BAD_REQUEST, "wrong code"))?;
    let codes = s.enroll(user.id, &secret, step).await?;
    s.enrolling.lock().unwrap().remove(&user.id);
    s.audit("2fa_enabled", &user.email, &user.email, &ip, "")
        .await;
    Ok(Json(json!({ "recovery_codes": codes })).into_response())
}

/// The password and a code, to turn 2FA off or make new recovery codes.
async fn me_with_code(
    s: &Accounts,
    identity: Option<Extension<AuthIdentity>>,
    req: Confirm,
) -> Result<User, Response> {
    let (user, row) = me_again(s, identity, req.password).await?;
    if !row.totp_enabled {
        return Err(error(StatusCode::CONFLICT, "2FA is off"));
    }
    s.attempts.begin(&user.email).map_err(paused)?;
    if !s.check_code(user.id, &req.code).await? {
        return Err(error(StatusCode::FORBIDDEN, "wrong code"));
    }
    s.attempts.passed(&user.email);
    Ok(user)
}

pub async fn totp_disable(
    Extension(s): Extension<AccountsState>,
    identity: Option<Extension<AuthIdentity>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    trusted: Option<Extension<TrustedProxies>>,
    headers: HeaderMap,
    Json(req): Json<Confirm>,
) -> Result<Response, Response> {
    if s.cfg.require_2fa {
        return Err(error(StatusCode::FORBIDDEN, "2FA is required here"));
    }
    let ip = ip_of(&headers, addr, trusted);
    let user = me_with_code(&s, identity, req).await?;
    s.forget(user.id, false).await?;
    s.audit("2fa_disabled", &user.email, &user.email, &ip, "")
        .await;
    Ok(Json(json!({ "ok": true })).into_response())
}

pub async fn new_recovery(
    Extension(s): Extension<AccountsState>,
    identity: Option<Extension<AuthIdentity>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    trusted: Option<Extension<TrustedProxies>>,
    headers: HeaderMap,
    Json(req): Json<Confirm>,
) -> Result<Response, Response> {
    let ip = ip_of(&headers, addr, trusted);
    let user = me_with_code(&s, identity, req).await?;
    let (codes, hashes) = super::new_recovery_codes();
    let id = user.id;
    s.with_db(move |c| store::set_recovery(c, id, &hashes))
        .await?;
    s.audit("recovery_codes_replaced", &user.email, &user.email, &ip, "")
        .await;
    Ok(Json(json!({ "recovery_codes": codes })).into_response())
}

// ── Admins ──

/// The admin calling, and the user they mean.
async fn admin_and_user(
    s: &Accounts,
    identity: Option<Extension<AuthIdentity>>,
    email: String,
) -> Result<(String, User), Response> {
    let by = match identity {
        Some(Extension(id)) if id.has_role("admin") => id.display_name().to_string(),
        _ => return Err(error(StatusCode::FORBIDDEN, "admin role required")),
    };
    let user = s
        .with_db(move |c| db::login_user(c, &email))
        .await?
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "user not found"))?;
    Ok((by, user))
}

/// Give a user a temporary password (a first one, or a reset), shown once.
/// Their sessions end; 2FA stays on.
pub async fn admin_set_password(
    Extension(s): Extension<AccountsState>,
    identity: Option<Extension<AuthIdentity>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    trusted: Option<Extension<TrustedProxies>>,
    headers: HeaderMap,
    Path(email): Path<String>,
) -> Result<Response, Response> {
    let ip = ip_of(&headers, addr, trusted);
    let (by, user) = admin_and_user(&s, identity, email).await?;
    let password = super::temporary_password();
    let hash = s.hash(password.clone()).await?;
    let until = policy_store::now_secs() + store::TEMPORARY_SECS;
    let id = user.id;
    s.with_db(move |c| store::set_password(c, id, &hash, Some(until)))
        .await?;
    s.end_sessions(id, None).await?;
    s.attempts.clear(&user.email);
    tracing::info!(email = %user.email, by = %by, "Temporary password set");
    s.audit(
        "password_reset",
        &by,
        &user.email,
        &ip,
        "temporary password",
    )
    .await;
    Ok(Json(json!({ "temporary_password": password, "expires_at": until })).into_response())
}

/// No more signing in with a password (single sign-on still works).
pub async fn admin_remove_password(
    Extension(s): Extension<AccountsState>,
    identity: Option<Extension<AuthIdentity>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    trusted: Option<Extension<TrustedProxies>>,
    headers: HeaderMap,
    Path(email): Path<String>,
) -> Result<Response, Response> {
    let ip = ip_of(&headers, addr, trusted);
    let (by, user) = admin_and_user(&s, identity, email).await?;
    if s.forget(user.id, true).await? {
        s.end_sessions(user.id, None).await?;
        s.audit("password_removed", &by, &user.email, &ip, "").await;
    }
    Ok(Json(json!({ "ok": true })).into_response())
}

/// Turn a user's 2FA off, for a lost phone with no recovery codes left.
pub async fn admin_reset_totp(
    Extension(s): Extension<AccountsState>,
    identity: Option<Extension<AuthIdentity>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    trusted: Option<Extension<TrustedProxies>>,
    headers: HeaderMap,
    Path(email): Path<String>,
) -> Result<Response, Response> {
    let ip = ip_of(&headers, addr, trusted);
    let (by, user) = admin_and_user(&s, identity, email).await?;
    if s.forget(user.id, false).await? {
        s.end_sessions(user.id, None).await?;
        s.audit("2fa_reset", &by, &user.email, &ip, "").await;
    }
    Ok(Json(json!({ "ok": true })).into_response())
}
