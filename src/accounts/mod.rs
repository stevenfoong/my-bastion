//! Password accounts: people sign in with their email, a password and, when
//! it is on, a code from an authenticator app (TOTP).
//!
//! - `mod.rs`: password hashing and rules, TOTP, recovery codes, the pause
//!   after wrong attempts, and sign-ins in progress;
//! - `store.rs`: the `user_passwords` table;
//! - `routes.rs`: signing in, My account, and what admins do.
//!
//! A password account is a row in `users` like a single sign-on one, so
//! roles, folder access, policies and audit treat both the same. TOTP
//! secrets are in the secret store (`<base>/totp/<random id>`), not in the main
//! database, so a copy of that database alone has neither factor in clear.

pub mod routes;
pub mod store;

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use rand::RngExt;
use subtle::ConstantTimeEq;

// ── Passwords ──

pub const MIN_PASSWORD_CHARS: usize = 12;
const MAX_PASSWORD_BYTES: usize = 256;

/// Argon2id cost (OWASP's minimum: 19 MiB, 2 passes). Stored with each hash,
/// so raising it later does not break existing ones.
const ARGON_MEMORY_KIB: u32 = 19 * 1024;
const ARGON_PASSES: u32 = 2;

fn argon2id(password: &str, salt: &[u8], memory: u32, passes: u32) -> Option<[u8; 32]> {
    use argon2::{Algorithm, Argon2, Params, Version};
    let params = Params::new(memory, passes, 1, Some(32)).ok()?;
    let mut out = [0u8; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), salt, &mut out)
        .ok()?;
    Some(out)
}

/// Hash a password as `argon2id$<KiB>$<passes>$<salt>$<hash>` (hex). Slow on
/// purpose: call it off the async threads.
pub fn hash_password(password: &str) -> String {
    let mut salt = [0u8; 16];
    rand::rng().fill(&mut salt);
    let hash = argon2id(password, &salt, ARGON_MEMORY_KIB, ARGON_PASSES)
        .expect("the Argon2 parameters are valid");
    format!(
        "argon2id${}${}${}${}",
        ARGON_MEMORY_KIB,
        ARGON_PASSES,
        hex::encode(salt),
        hex::encode(hash)
    )
}

/// Check a password against a stored hash. `None` (no such account) does the
/// same work and says no, so the time taken does not tell who has an account.
pub fn verify_password(password: &str, stored: Option<&str>) -> bool {
    // Nobody signs in with more than the longest password allowed.
    if password.len() > MAX_PASSWORD_BYTES {
        return false;
    }
    let parsed = stored.and_then(|s| {
        let mut parts = s.split('$');
        if parts.next()? != "argon2id" {
            return None;
        }
        let memory: u32 = parts.next()?.parse().ok()?;
        let passes: u32 = parts.next()?.parse().ok()?;
        let salt = hex::decode(parts.next()?).ok()?;
        let hash = hex::decode(parts.next()?).ok()?;
        Some((memory, passes, salt, hash))
    });
    match parsed {
        Some((memory, passes, salt, hash)) => argon2id(password, &salt, memory, passes)
            .is_some_and(|h| h.as_slice().ct_eq(&hash).into()),
        None => {
            let _ = argon2id(password, &[0u8; 16], ARGON_MEMORY_KIB, ARGON_PASSES);
            false
        }
    }
}

/// Whether a password someone chose is good enough: length over symbols.
pub fn check_new_password(password: &str, email: &str) -> Result<(), &'static str> {
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err("the password must have at least 12 characters");
    }
    if password.len() > MAX_PASSWORD_BYTES {
        return Err("the password is too long");
    }
    let distinct: std::collections::HashSet<char> = password.chars().collect();
    if distinct.len() < 5 {
        return Err("the password repeats the same few characters");
    }
    if password.eq_ignore_ascii_case(email) {
        return Err("the password must not be your email");
    }
    Ok(())
}

/// Letters and digits that are not mistaken for each other.
const CODE_ALPHABET: &[u8; 32] = b"abcdefghijkmnpqrstuvwxyz23456789";

/// `groups` groups of four random characters (about 5 bits each).
fn random_code(groups: usize) -> String {
    let mut bytes = vec![0u8; groups * 4];
    rand::rng().fill(&mut bytes[..]);
    let chars: Vec<char> = bytes
        .iter()
        .map(|b| CODE_ALPHABET[(b & 31) as usize] as char)
        .collect();
    chars
        .chunks(4)
        .map(|c| c.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join("-")
}

/// A password an admin hands over; it must be changed at the first sign-in.
pub fn temporary_password() -> String {
    random_code(4)
}

// ── TOTP (RFC 6238: SHA-1, 6 digits, 30 seconds) ──

const TOTP_STEP_SECS: i64 = 30;
pub const RECOVERY_CODES: usize = 8;

/// A new TOTP secret, in base32 as authenticator apps take it.
pub fn new_totp_secret() -> String {
    let mut bytes = [0u8; 20];
    rand::rng().fill(&mut bytes);
    data_encoding::BASE32_NOPAD.encode(&bytes)
}

fn totp_at(secret: &[u8], step: i64) -> u32 {
    use ring::hmac;
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let tag = hmac::sign(&key, &step.to_be_bytes());
    let t = tag.as_ref();
    let at = (t[19] & 0xf) as usize;
    (u32::from_be_bytes([t[at], t[at + 1], t[at + 2], t[at + 3]]) & 0x7fff_ffff) % 1_000_000
}

/// The time step `code` is right for: now, or one step either way for clocks
/// that differ. The caller refuses a step that was used before.
pub fn totp_step(secret: &str, code: &str, now: i64) -> Option<i64> {
    let secret = data_encoding::BASE32_NOPAD.decode(secret.as_bytes()).ok()?;
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let current = now / TOTP_STEP_SECS;
    [current, current - 1, current + 1]
        .into_iter()
        .find(|&step| {
            let want = format!("{:06}", totp_at(&secret, step));
            want.as_bytes().ct_eq(code.as_bytes()).into()
        })
}

/// What the authenticator app scans.
pub fn totp_uri(issuer: &str, email: &str, secret: &str) -> String {
    let issuer = urlencoding::encode(issuer);
    format!(
        "otpauth://totp/{issuer}:{}?secret={secret}&issuer={issuer}",
        urlencoding::encode(email)
    )
}

/// `uri` as a QR code, an SVG image.
pub fn qr_svg(uri: &str) -> String {
    qrcode::QrCode::new(uri.as_bytes())
        .map(|q| {
            q.render::<qrcode::render::svg::Color>()
                .min_dimensions(200, 200)
                .build()
        })
        .unwrap_or_default()
}

/// Single-use codes for when the authenticator is lost: the codes to show
/// once, and their hashes to keep.
pub fn new_recovery_codes() -> (Vec<String>, Vec<String>) {
    let codes: Vec<String> = (0..RECOVERY_CODES).map(|_| random_code(3)).collect();
    let hashes = codes.iter().map(|c| hash_recovery_code(c)).collect();
    (codes, hashes)
}

/// Codes are random, so a plain hash is enough. Dashes, spaces and case do
/// not matter when typing one in.
pub fn hash_recovery_code(code: &str) -> String {
    let plain: String = code
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>()
        .to_ascii_lowercase();
    crate::db::hash_key(&plain)
}

// ── Wrong attempts ──

/// Wrong attempts in a row before an account pauses.
const FREE_ATTEMPTS: u32 = 5;
const FIRST_PAUSE_SECS: u64 = 60;
const MAX_PAUSE_SECS: u64 = 900;
/// Attempts are forgotten after this long without another.
const FORGET_SECS: u64 = 3600;
const MAX_TRACKED: usize = 20_000;

struct Tries {
    count: u32,
    last: Instant,
    paused_until: Option<Instant>,
}

/// Wrong attempts by email, whether or not it has an account, so a pause
/// does not tell either. In memory: a restart forgets them.
#[derive(Default)]
pub struct Attempts(Mutex<HashMap<String, Tries>>);

impl Attempts {
    /// Count an attempt before checking it, so many at once cannot slip past
    /// the limit. `Err` is the seconds left of a pause.
    pub fn begin(&self, email: &str) -> Result<(), u64> {
        self.begin_at(email, Instant::now())
    }

    fn begin_at(&self, email: &str, now: Instant) -> Result<(), u64> {
        let mut map = self.0.lock().unwrap();
        if map.len() >= MAX_TRACKED {
            map.retain(|_, t| now.duration_since(t.last).as_secs() < FORGET_SECS);
            if map.len() >= MAX_TRACKED {
                // Someone is trying thousands of names: keep the paused ones.
                map.retain(|_, t| t.paused_until.is_some_and(|p| p > now));
            }
        }
        let t = map.entry(email.to_lowercase()).or_insert(Tries {
            count: 0,
            last: now,
            paused_until: None,
        });
        if let Some(until) = t.paused_until {
            if until > now {
                return Err((until - now).as_secs() + 1);
            }
        }
        if now.duration_since(t.last).as_secs() >= FORGET_SECS {
            t.count = 0;
        }
        t.count += 1;
        t.last = now;
        t.paused_until = (t.count >= FREE_ATTEMPTS).then(|| {
            let doubled = FIRST_PAUSE_SECS << (t.count - FREE_ATTEMPTS).min(8);
            now + Duration::from_secs(doubled.min(MAX_PAUSE_SECS))
        });
        Ok(())
    }

    /// That attempt was right, but the sign-in is not finished: take it back
    /// without forgiving the wrong ones before it.
    pub fn passed(&self, email: &str) {
        if let Some(t) = self.0.lock().unwrap().get_mut(&email.to_lowercase()) {
            t.count = t.count.saturating_sub(1);
            t.paused_until = None;
        }
    }

    /// Signed in, or an admin reset the password: start over.
    pub fn clear(&self, email: &str) {
        self.0.lock().unwrap().remove(&email.to_lowercase());
    }
}

// ── Sign-ins in progress ──

const TICKET_SECS: u64 = 600;

/// Someone who gave the right password and still has a step to do. Only the
/// sign-in endpoint takes a ticket; it opens nothing else.
#[derive(Clone)]
pub struct Ticket {
    pub user_id: i64,
    /// The password hash it was made with: changing or resetting the
    /// password ends the ticket.
    pub password_hash: String,
    /// The authenticator code was right.
    pub second_factor: bool,
    /// The secret being set up, when 2FA is required and not on yet.
    pub enrolling: Option<String>,
    created: Instant,
}

impl Ticket {
    pub fn new(user_id: i64, password_hash: &str) -> Self {
        Self {
            user_id,
            password_hash: password_hash.to_string(),
            second_factor: false,
            enrolling: None,
            created: Instant::now(),
        }
    }
}

#[derive(Default)]
pub struct Tickets(Mutex<HashMap<String, Ticket>>);

impl Tickets {
    /// Keep a ticket; returns the new name for it.
    pub fn put(&self, ticket: Ticket) -> String {
        let name = crate::db::generate_key();
        let mut map = self.0.lock().unwrap();
        map.retain(|_, t| t.created.elapsed().as_secs() < TICKET_SECS);
        map.insert(crate::db::hash_key(&name), ticket);
        name
    }

    /// Take a ticket out: each name works once, and a step that goes on
    /// answers a new one.
    pub fn take(&self, name: &str) -> Option<Ticket> {
        self.0
            .lock()
            .unwrap()
            .remove(&crate::db::hash_key(name))
            .filter(|t| t.created.elapsed().as_secs() < TICKET_SECS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords_hash_and_verify() {
        let h = hash_password("correct horse battery");
        assert!(h.starts_with("argon2id$"));
        assert_ne!(h, hash_password("correct horse battery"), "salted");
        assert!(verify_password("correct horse battery", Some(&h)));
        assert!(!verify_password("correct horse batterx", Some(&h)));
        assert!(!verify_password("", Some(&h)));
        assert!(!verify_password("anything", None));
        assert!(!verify_password("anything", Some("junk")));
        assert!(!verify_password(&"x".repeat(300), Some(&h)));
    }

    #[test]
    fn new_passwords_are_checked() {
        assert!(check_new_password("correct horse", "a@b.c").is_ok());
        assert!(check_new_password("short", "a@b.c").is_err());
        assert!(check_new_password("aaaaaaaaaaaaaaaa", "a@b.c").is_err());
        assert!(check_new_password("Alice@Example.com", "alice@example.com").is_err());
        assert!(check_new_password(&"abcdef".repeat(60), "a@b.c").is_err());
        assert!(check_new_password(&temporary_password(), "a@b.c").is_ok());
    }

    /// RFC 6238 appendix B, SHA-1 (the last six digits).
    #[test]
    fn totp_matches_the_rfc() {
        let secret = data_encoding::BASE32_NOPAD.encode(b"12345678901234567890");
        for (now, code) in [
            (59, "287082"),
            (1111111109, "081804"),
            (1234567890, "005924"),
            (2000000000, "279037"),
        ] {
            assert_eq!(totp_step(&secret, code, now), Some(now / 30), "{now}");
        }
        // A clock one step off is fine, two is not; spaces are.
        assert_eq!(totp_step(&secret, "287 082", 59 + 30), Some(1));
        assert_eq!(totp_step(&secret, "287082", 59 + 61), None);
        assert_eq!(totp_step(&secret, "28708", 59), None);
        assert_eq!(totp_step(&secret, "abcdef", 59), None);
    }

    #[test]
    fn recovery_codes_forgive_typing() {
        let (codes, hashes) = new_recovery_codes();
        assert_eq!(codes.len(), RECOVERY_CODES);
        let typed = codes[0].replace('-', " ").to_uppercase();
        assert_eq!(hash_recovery_code(&typed), hashes[0]);
        assert_ne!(hashes[0], hashes[1]);
    }

    #[test]
    fn wrong_attempts_pause_the_account() {
        let a = Attempts::default();
        let t0 = Instant::now();
        for _ in 0..FREE_ATTEMPTS {
            assert!(a.begin_at("Eve@x.y", t0).is_ok());
        }
        assert!(a.begin_at("eve@X.y", t0).is_err(), "case does not matter");
        assert!(a.begin_at("bob@x.y", t0).is_ok(), "others are not paused");
        // After the pause: one more try, then a longer pause.
        let t1 = t0 + Duration::from_secs(FIRST_PAUSE_SECS + 1);
        assert!(a.begin_at("eve@x.y", t1).is_ok());
        let left = a.begin_at("eve@x.y", t1).unwrap_err();
        assert!(left > FIRST_PAUSE_SECS, "{left}");
        a.clear("eve@x.y");
        assert!(a.begin_at("eve@x.y", t1).is_ok());
    }

    /// Knowing the password does not give free guesses at the code.
    #[test]
    fn a_right_password_does_not_reset_the_count() {
        let a = Attempts::default();
        let now = Instant::now();
        let mut wrong_codes = 0;
        while a.begin_at("eve@x.y", now).is_ok() {
            a.passed("eve@x.y"); // the password
            if a.begin_at("eve@x.y", now).is_err() {
                break;
            }
            wrong_codes += 1; // the code
            assert!(wrong_codes <= FREE_ATTEMPTS);
        }
        assert_eq!(wrong_codes, FREE_ATTEMPTS);
    }

    #[test]
    fn tickets_work_once() {
        let t = Tickets::default();
        let name = t.put(Ticket::new(7, "h"));
        assert_eq!(t.take(&name).map(|t| t.user_id), Some(7));
        assert!(t.take(&name).is_none());
        assert!(t.take("nope").is_none());
    }
}
