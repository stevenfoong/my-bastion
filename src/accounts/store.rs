//! The `user_passwords` table: who may sign in with a password.

use rusqlite::{params, Connection, OptionalExtension};

/// How long a temporary password works.
pub const TEMPORARY_SECS: i64 = 7 * 86400;

#[derive(Debug, Clone)]
pub struct PasswordRow {
    pub password_hash: String,
    /// A temporary password: change it before anything else.
    pub must_change: bool,
    /// When a temporary password stops working (Unix seconds).
    pub expires_at: Option<i64>,
    pub totp_enabled: bool,
    /// Where the TOTP secret is in the secret store (`totp/<ref>`). Random:
    /// servers sharing a Vault have the same user ids.
    pub totp_ref: Option<String>,
    pub recovery_left: usize,
}

pub fn migrate(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS user_passwords (
            user_id         INTEGER PRIMARY KEY REFERENCES users(id),
            password_hash   TEXT NOT NULL,
            must_change     INTEGER NOT NULL DEFAULT 0,
            expires_at      INTEGER,
            totp_enabled    INTEGER NOT NULL DEFAULT 0,
            totp_ref        TEXT,
            totp_last_step  INTEGER NOT NULL DEFAULT 0,
            recovery_hashes TEXT NOT NULL DEFAULT ''
        );",
    )
}

pub fn get(conn: &Connection, user_id: i64) -> rusqlite::Result<Option<PasswordRow>> {
    conn.query_row(
        "SELECT password_hash, must_change, expires_at, totp_enabled, recovery_hashes, totp_ref
         FROM user_passwords WHERE user_id = ?1",
        params![user_id],
        |r| {
            Ok(PasswordRow {
                password_hash: r.get(0)?,
                must_change: r.get(1)?,
                expires_at: r.get(2)?,
                totp_enabled: r.get(3)?,
                recovery_left: r.get::<_, String>(4)?.split_whitespace().count(),
                totp_ref: r.get(5)?,
            })
        },
    )
    .optional()
}

/// Every password account: user id and whether 2FA is on.
pub fn list(conn: &Connection) -> rusqlite::Result<std::collections::HashMap<i64, bool>> {
    let mut stmt = conn.prepare("SELECT user_id, totp_enabled FROM user_passwords")?;
    let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
    rows.collect()
}

/// Whether anyone can sign in with a password.
pub fn any(conn: &Connection) -> rusqlite::Result<bool> {
    conn.query_row("SELECT EXISTS (SELECT 1 FROM user_passwords)", [], |r| {
        r.get(0)
    })
}

/// Whether an admin can sign in with a password.
pub fn any_admin(conn: &Connection) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM user_passwords p JOIN users u ON u.id = p.user_id
                        WHERE u.role = 'admin' AND u.disabled = 0)",
        [],
        |r| r.get(0),
    )
}

/// Set a password: one the person chose, or (`temporary_until`) one an admin
/// hands over. 2FA stays as it is.
pub fn set_password(
    conn: &Connection,
    user_id: i64,
    hash: &str,
    temporary_until: Option<i64>,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO user_passwords (user_id, password_hash, must_change, expires_at)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (user_id) DO UPDATE SET password_hash = excluded.password_hash,
             must_change = excluded.must_change, expires_at = excluded.expires_at",
        params![user_id, hash, temporary_until.is_some(), temporary_until],
    )?;
    Ok(())
}

pub fn remove(conn: &Connection, user_id: i64) -> rusqlite::Result<bool> {
    let n = conn.execute(
        "DELETE FROM user_passwords WHERE user_id = ?1",
        params![user_id],
    )?;
    Ok(n > 0)
}

/// Turn 2FA on. `step` is the code's that confirmed it, so it cannot be used
/// again to sign in.
pub fn enable_totp(
    conn: &Connection,
    user_id: i64,
    totp_ref: &str,
    step: i64,
    recovery_hashes: &[String],
) -> rusqlite::Result<bool> {
    let n = conn.execute(
        "UPDATE user_passwords SET totp_enabled = 1, totp_last_step = ?2, recovery_hashes = ?3, totp_ref = ?4
         WHERE user_id = ?1",
        params![user_id, step, recovery_hashes.join("\n"), totp_ref],
    )?;
    Ok(n > 0)
}

pub fn disable_totp(conn: &Connection, user_id: i64) -> rusqlite::Result<bool> {
    let n = conn.execute(
        "UPDATE user_passwords SET totp_enabled = 0, totp_last_step = 0, recovery_hashes = '',
             totp_ref = NULL
         WHERE user_id = ?1 AND totp_enabled = 1",
        params![user_id],
    )?;
    Ok(n > 0)
}

pub fn set_recovery(conn: &Connection, user_id: i64, hashes: &[String]) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE user_passwords SET recovery_hashes = ?2 WHERE user_id = ?1",
        params![user_id, hashes.join("\n")],
    )?;
    Ok(())
}

/// Use a TOTP step: false if it, or a later one, was used already.
pub fn use_totp_step(conn: &Connection, user_id: i64, step: i64) -> rusqlite::Result<bool> {
    let n = conn.execute(
        "UPDATE user_passwords SET totp_last_step = ?2 WHERE user_id = ?1 AND totp_last_step < ?2",
        params![user_id, step],
    )?;
    Ok(n > 0)
}

/// Use up a recovery code: false if it is not one of the user's.
pub fn use_recovery(conn: &Connection, user_id: i64, hash: &str) -> rusqlite::Result<bool> {
    let hashes: Option<String> = conn
        .query_row(
            "SELECT recovery_hashes FROM user_passwords WHERE user_id = ?1",
            params![user_id],
            |r| r.get(0),
        )
        .optional()?;
    let all: Vec<String> = hashes
        .unwrap_or_default()
        .split_whitespace()
        .map(str::to_string)
        .collect();
    let left: Vec<String> = all.iter().filter(|h| *h != hash).cloned().collect();
    if left.len() == all.len() {
        return Ok(false);
    }
    set_recovery(conn, user_id, &left)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> Connection {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "CREATE TABLE users (id INTEGER PRIMARY KEY, role TEXT, disabled INTEGER DEFAULT 0);
             INSERT INTO users (id, role) VALUES (1, 'admin'), (2, 'viewer');",
        )
        .unwrap();
        migrate(&c).unwrap();
        c
    }

    #[test]
    fn passwords_and_second_factor() {
        let c = db();
        assert!(!any(&c).unwrap());
        set_password(&c, 2, "h1", Some(99)).unwrap();
        assert!(any(&c).unwrap());
        assert!(!any_admin(&c).unwrap(), "only a viewer has one");
        let row = get(&c, 2).unwrap().unwrap();
        assert!(row.must_change && row.expires_at == Some(99) && !row.totp_enabled);

        assert!(enable_totp(&c, 2, "ref", 10, &["a".into(), "b".into()]).unwrap());
        // A reset keeps 2FA on.
        set_password(&c, 2, "h2", None).unwrap();
        let row = get(&c, 2).unwrap().unwrap();
        assert!(!row.must_change && row.expires_at.is_none() && row.totp_enabled);
        assert_eq!(row.recovery_left, 2);

        // Each code once, and none older than the last one used.
        assert!(!use_totp_step(&c, 2, 10).unwrap());
        assert!(use_totp_step(&c, 2, 11).unwrap());
        assert!(!use_totp_step(&c, 2, 11).unwrap());
        assert!(use_recovery(&c, 2, "a").unwrap());
        assert!(!use_recovery(&c, 2, "a").unwrap());
        assert_eq!(get(&c, 2).unwrap().unwrap().recovery_left, 1);

        assert!(disable_totp(&c, 2).unwrap());
        assert!(!use_recovery(&c, 2, "b").unwrap());
        assert!(remove(&c, 2).unwrap());
        assert!(get(&c, 2).unwrap().is_none());
    }

    #[test]
    fn a_disabled_admin_does_not_count() {
        let c = db();
        set_password(&c, 1, "h", None).unwrap();
        assert!(any_admin(&c).unwrap());
        c.execute("UPDATE users SET disabled = 1 WHERE id = 1", [])
            .unwrap();
        assert!(!any_admin(&c).unwrap());
    }
}
