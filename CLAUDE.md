# CLAUDE.md — My Bastion

## What this project is

My Bastion (`mybastion`) is one gateway for privileged access: people and AI
agents reaching desktops, servers and, later, databases, with every action
recorded, controlled and, when it matters, approved. It is a **hard fork** of
[sol1/rustguac](https://github.com/sol1/rustguac) v1.13.4 and does not track
upstream: refactor, rename and delete freely when it makes the design cleaner.

The plan and its phases are in `docs/fork-design.md`; read it before starting
a phase. Status:

- Phase 0 (rename, NOTICE, CI, inherited features off by default): done
- Phase 1 (SQLite secret store): code done (`src/store/`,
  `src/connections/`, SQLite default, DR split dropped, migration CLI). Left
  from its done-when: connecting to a real RDP target from the UI on a
  fresh install with no Vault
- Phase 2 (policy/approval engine): 2a (rules, connect approvals, approvals
  page, admin policies, audit) and 2b (`run_ssh` command mode, `ssh_command`
  rules with regex patterns), 2c (Telegram approvals, web-only policies
  with fresh sign-in), 2d (clipboard/file transfer rules, break-glass) and
  2e (interactive SSH command log from keystrokes, alerts) done
- Phase 3 (MCP): 3a (`/mcp` with AI agent keys, folder `ai_mode`,
  `list_connections`, `run_ssh`, approve mode) and 3b (headless renderer,
  `open_session`/`screenshot`/`wait`/`list_sessions`/`close_session`) and 3c
  (`click`/`type_text`/`key`/`scroll` with the `input` policy action,
  approve mode per input, kill switch, forced recording, rate limits) and
  3d (OAuth 2.1 for people's own AI clients, `[mcp.oauth]`) done. Left
  from its done-when: a real Windows RDP target and a real Claude client
- Phase 4 (DB proxy): 4a (Go `dbproxy/` for PostgreSQL, DB tokens,
  `db_query` policies with statement classes, internal API, audit) and 4b
  (Connections page database entries + DB token dialog; packaging:
  `mybastion-dbproxy.service`, deb/rpm/tarball/Docker/install.sh) and 4c
  (MySQL/MariaDB on `-mysql-listen`, `mysql` entries) done

## Architecture

- **Core** (`mybastion`, Rust): axum web UI + REST API, identity (OIDC, roles,
  API keys), secret store, audit + recordings, desktop proxy (WebSocket <->
  guacd). Later: policy/approval engine and the MCP endpoint.
- **guacd** (C, Apache Guacamole guacamole-server, built with `patches/`):
  RDP/VNC/SSH/SPICE protocol translation. Never modified beyond the patches.
- **Xvnc + Chromium**: web sessions, one per session. Off unless `[web]`.
- **Docker**: VDI containers. Off unless `[vdi]`; socket access is
  root-equivalent, so installers never add the service user to `docker`.

## Key files

- `src/main.rs` — entry point, CLI (clap), server setup, startup wiring
- `src/api.rs` — REST API (sessions, connections, recordings, admin)
- `src/session.rs` — session state machine, `SessionManager`, the
  per-type switches in `create_session`
- `src/config.rs` — TOML config with defaults
- `src/auth.rs` — API key auth (SHA-256, IP allowlists, expiry), roles
- `src/oidc.rs` — OIDC login, callback, logout, group extraction
- `src/accounts/` — password accounts (`[password_login]`, on by default):
  `mod.rs` (Argon2id, TOTP, recovery codes, the pause after wrong attempts,
  sign-in tickets), `store.rs` (`user_passwords` table), `routes.rs`
  (`/api/auth/password` in steps, `/api/auth/setup` for the first admin
  account with an API key, `/api/me/*`, admin resets). TOTP secrets live in
  the secret store (`<base>/totp/<random id>`, `put_server_secret`)
- `src/sso.rs` — `Sso`, single sign-on as it is now (changeable at runtime;
  `sso.current()` is the `OidcState`): `[oidc]` in the file wins and locks
  it, else the Admin page's settings (`sso_settings` table, client secret
  at `<base>/sso/<random id>`), used only after a test sign-in worked
- `src/connections/` — `ConnectionStore` over a `SecretStore`: `model.rs`
  (entries, folder config), `folders.rs` (listing, ACL walk, folder delete),
  `entries.rs`, `defaults.rs` (folder default credentials), `credentials.rs`
  (per-user credential variables), `names.rs` (path validation). In
  `api.rs`, `Connections` wraps the one store cell the handlers use
- `src/store/` — `SecretStore` trait (`mod.rs`), `vault.rs` (Vault/OpenBao
  KV v2 over HTTP: AppRole/JWT login, renewal, TLS), `sqlite.rs`, `crypto.rs`
  (AES-256-GCM envelope: KEK wraps a data key; row AAD = path + version),
  `cli.rs` (`mybastion storage migrate`, `rotate-kek`, `secret put`)
- `src/policy/` — policy engine (`mod.rs`: rules, evaluation, `gate()` used by
  every connect route), `store.rs` (policies, approval_requests,
  policy_audit_log tables), `api.rs` (admin + approvals endpoints). Docs:
  `docs/policies.md`
- `src/policy/filter.rs` — clipboard/file-transfer filter on the WebSocket
  bridge (`SessionControls` from `policy::session_controls`, decided at
  connect and carried on `CreateSessionRequest.policy`; guacd's own
  `disable-*` switches are set from it too)
- `src/policy/keylog.rs` — interactive SSH command log: lines rebuilt from
  `key`/paste instructions on the bridge (`SshWatch`), redaction after
  password-prompting commands, `ssh_command_log` table, alerts from
  `ssh_command` rules (`[ssh_log]`)
- `src/ssh_exec.rs` — run one command over SSH (through `tunnel::start_chain`
  for jump hosts); the `/run` handler is `ab_run_command` in `api.rs`
- `src/telegram.rs` — Telegram bot (long polling, link codes, Approve/Deny
  buttons, message edits); `telegram::notify(request_id)` after any request
  change. Decisions from the web and the bot share `policy::decide_request`
- `dbproxy/` — `mybastion-dbproxy` (Go 1.27.3+, as `go.mod` says; `pgx`/`pgproto3`,
  `pg_query_go`): `proxy.go` (TLS, token as password, relay; checks Query
  and Parse), `classify.go` (statement classes), `core.go` (internal API
  client), `mysql.go` (MySQL/MariaDB: handshake, token in clear inside
  TLS, login to the server, request/response relay checking COM_QUERY,
  COM_STMT_PREPARE, COM_INIT_DB), `mysql_classify.go` (TiDB parser). Core side: `src/dbgate.rs` (DB tokens, `/internal/db/*` with the
  shared secret, audit). Docs: `docs/database-proxy.md`
- `src/oauth/` — OAuth 2.1 authorization server for MCP (`[mcp.oauth]`, on
  top of `[oidc]`): `store.rs` (clients, client names, grants, codes,
  tokens, all hashed), `routes.rs` (metadata, register, authorize +
  consent page, token, revoke, My AI access, admin), `mod.rs` (PKCE,
  redirect rules, issuing, `check_access`). The IdP refresh token for a
  grant lives in the secret store (`<base>/oauth/<grant>`); `oidc.rs`
  keeps it at login (`/auth/login?offline=1`) and `refresh_identity`
  re-asks the IdP on every refresh. Caller: `AuthIdentity::AiUser`
- `src/mcp/` — MCP endpoint (`[mcp] enabled`): `agents.rs` (AI agent keys,
  `ai_agents` table, `ai:<name>` = `AuthIdentity::AiAgent`), `auth.rs`
  (`/mcp` takes agent keys only; REST never does), `server.rs` (rmcp
  `ServerHandler`, stateless; tools reuse `api::run_command` and
  `api::connect_entry`), `sessions.rs` (agent sessions: registry, idle
  reaper), `api.rs` (admin endpoints). Folder `ai_mode` (none/observe/approve/auto) lives in
  `FolderConfig`, inherited down; `approve` forces approval via
  `policy::gate_forced`. Docs: `docs/mcp.md`
- `src/render/` — headless Guacamole client for AI sessions: `client.rs`
  (owns the guacd stream as owner, answers `sync`, tees the recording),
  `display.rs` (layers/buffers, `img`/`copy`/`rect`+`cfill`, screenshots),
  `input.rs` (mouse/key instructions, key combos).
  Owner-connection setup and teardown shared with the browser path:
  `websocket::open_recording`, `websocket::finish_connection`
- `src/db.rs` — main SQLite database (users, sessions, tokens, audit)
- `src/guacd.rs`, `src/protocol.rs`, `src/websocket.rs` — guacd handshake,
  wire format, WebSocket <-> guacd bridge with recording tee
- `src/browser.rs`, `src/vdi/`, `src/pve.rs` — web, VDI, Proxmox sessions
- `static/` — web UI; `shell.js` builds the header, user menu, approvals
  badge and (off the Connections page) the Settings list; `admin.html` shows
  one section at a time by hash (`#policies`); `static/guac/` is the Apache Guacamole JS client
- `install.sh` (Debian 13 from source), `install-release.sh` (tarball),
  `install-docker.sh` (asks, writes `.env` and the `MYBASTION_DATA` folders for
  the image's fixed uid 996, starts Compose),
  `debian/`, `mybastion.spec`, `Dockerfile` + `entrypoint.sh`,
  `docker-compose.yml` (`contrib/docker/mybastion.toml` is the image's own
  config, copied into the config volume on first start; a mounted file and
  the seccomp profile are commented opt-ins; the entrypoint makes the kek,
  the TLS certificate and the first admin key on first start)

## Installed layout

- `/opt/mybastion` — `bin/mybastion`, `sbin/guacd`, `lib/`, `static/`,
  `LICENSE`, `NOTICE`
- `/etc/mybastion` (root:mybastion 0750) — `mybastion.toml` (0640), `env`
  (`VAULT_SECRET_ID`, `OIDC_CLIENT_SECRET`, …), `guacd.env`, `tls/`, `kek`
- `/var/lib/mybastion` (mybastion) — `mybastion.db`, `secrets.db`,
  `recordings/`, `drives.luks`
- systemd: `mybastion.service`, `mybastion-guacd.service`; user `mybastion`
  with a real home (`/home/mybastion`, Chromium's crashpad needs it).
  `mybastion-dbproxy.service` (`bin/mybastion-dbproxy`) is installed but not
  enabled; `/etc/mybastion/dbproxy-secret` and `dbproxy.env` (the core's
  URL) are created by the installers

Config is found via `--config`, else `/etc/mybastion/mybastion.toml`;
`mybastion.example.toml` documents every key.

## Configuration notes

- **Secret store:** SQLite by default (`[storage]`: `path`, `kek_source` =
  `file:`/`env:`/`systemd-creds:`, `base_path`, `instance_name`; installers
  create `/etc/mybastion/kek`). Vault with `[storage] backend = "vault"`, or
  `[vault]` and no `[storage]`: `[vault]`
  (`addr`, `role_id` or `[vault.jwt_auth]`, `mount`, `base_path` default
  `mybastion`, `namespace`, `instance_name`; secret via `VAULT_SECRET_ID`).
  Existing rustguac Vault data lives under `base_path = "rustguac"`.
- Store paths (relative to the KV mount): `<base>/shared/<folder>/<entry>`,
  `<base>/instance/<name>/<folder>/<entry>`, `<folder>/.config` (ACL),
  `<folder>/.defaults` (default credentials, inherited only while a subfolder
  has `inherit_from_parent` and no ACL of its own), `<base>/users/<key>`.
- **Inherited features, off by default:** `[web] enabled`, `[spice] enabled`
  (SPICE + Proxmox), `[vdi] enabled`. NetBox sync has no code of its own: it
  is NetBox calling the REST API with a key an admin creates.
- **OIDC:** `[oidc]` `issuer_url`, `client_id`, `client_secret` (or
  `OIDC_CLIENT_SECRET`), `redirect_uri`, `groups_claim`, `extra_scopes`.
- **Roles:** `admin` (4) > `poweruser` (3, ad-hoc sessions) > `operator` (2,
  connect from connections) > `viewer` (1).

## Licence rules (Apache-2.0)

- Keep `LICENSE` as is and keep `NOTICE` crediting sol1/rustguac and Apache
  Guacamole; every package ships both.
- A file inherited from rustguac that you change must carry the one-line
  "Changed for My Bastion" notice near its top (most already do). New files
  don't need it.

## Build notes

- guacd is built from `../guacamole-server` if present, else cloned at the
  pinned commit; `patches/` (see `patches/README.md`) is applied by every
  build script. Debian 13 ships FreeRDP 3 (`freerdp3-dev`).
- Chromium on headless VMs needs `--in-process-gpu`, `--use-gl=angle`,
  `--use-angle=swiftshader`, `--disable-gpu-*`, `--disable-dev-shm-usage`; each
  session gets its own `--user-data-dir`.
- CI (`.github/workflows/ci.yml`) runs `cargo fmt --check`,
  `cargo clippy -- -D warnings`, `cargo test` on Debian trixie; it is skipped
  when only documentation changed (`*.md`, `.env.example`). `audit.yml` runs
  `cargo audit` every Monday. `cleanup-artifacts.yml`, after every Release
  and CI run, deletes the artifacts of all but the newest 3 runs. Releases
  (`release.yml`, on `v*` tags) build .deb/tarballs and push
  `ghcr.io/stevenfoong/mybastion`.

## Session types

SSH, RDP, VNC (guacd straight to the target); Web (Xvnc + Chromium, `[web]`);
SPICE and Proxmox (`[spice]`); VDI (Docker container with xrdp, `[vdi]`,
`mybastion-vdi-<user>`, image must take `VDI_USERNAME`/`VDI_PASSWORD`; test
image in `contrib/vdi-test-image/`).

## Ports

8089 My Bastion HTTP/WebSocket · 4822 guacd · 6000-6099 Xvnc (:100-:199)

## Testing

- `cargo test` — unit and CLI tests (`tests/cli_*.rs`)
- `tests/test_storage_sqlite.sh` — live: SQLite store with no Vault (API
  create/read across restarts, `secret put`, `rotate-kek`)
- `tests/test_policy_approval.sh` — live: contractors→prod held for approval,
  self-approval refused, deny wins, expiry, audit
- `tests/test_policy_run_ssh.sh` — live: commands through the bastion against
  the machine's own sshd (temporary key): deny/approval patterns, jump host
- `tests/test_password_login.sh` — live: first admin account, password
  changes, 2FA and recovery codes, temporary passwords, the pause,
  `require_2fa`, the CLI, audit without secrets
- `tests/test_sso_settings.sh` — live: single sign-on set up on the Admin
  page against `tests/fake_oidc.py`: test first, no restart, no lock-out,
  fresh sign-in, the provider's key change, the config file wins
- `tests/test_telegram_approval.sh` — live: Telegram linking and decisions
  against a fake Bot API (`tests/fake_telegram.py`), web-only + fresh sign-in
- `tests/test_policy_transfer.sh` — live: clipboard/upload filtering on a
  real SSH session (own plain guacd, `tests/ws_probe.py` as the browser) and
  break-glass
- `tests/test_ssh_command_log.sh` — live: keystrokes typed into a real SSH
  session are logged (editing, paste, redaction) and a denied line alerts
  (audit + fake Telegram)
- `tests/test_mcp_agent.sh` — live: `/mcp` with agent keys (`tests/mcp_call.py`
  as the client): key isolation, AI modes, `run_ssh` on the machine's own
  sshd, approve mode, agent policies, audit
- `tests/test_mcp_session.sh` — live: `open_session` on a local Xvnc and SSH
  through its own guacd; screenshots checked pixel for pixel
  (`tests/png_pixels.py`), ownership, recording, terminate, policies
- `tests/test_dbproxy.sh` — live: a throwaway PostgreSQL cluster, the proxy
  and psql: read-only user, unbounded DELETE, prod approval, extended
  protocol, TLS, audit (needs `go`, `initdb`, `psql`)
- `tests/test_dbproxy_mysql.sh` — live: a throwaway MariaDB, the proxy and
  the mariadb client (both token auth paths), go-sql-driver/mysql for
  prepared and multi-statements (`dbproxy/live_mysql_test.go`, tag
  `live`): same policies, USE, large results, audit (needs `go`,
  `mariadb-server`, `mariadb-client`)
- `cd dbproxy && go test ./...` — statement classification
- `tests/test_mcp_oauth.sh` — live: OAuth against a fake OIDC provider
  (`tests/fake_oidc.py`, RS256 via openssl) with a scripted client/browser
  (`tests/oauth_client.py`): approval, consent, PKCE, refresh rotation and
  reuse, IdP group removal and revocation, scopes, disabled users
- `tests/test_mcp_input.sh` — live: typing into an SSH terminal the bastion
  renders runs on the target; approve mode per input, `input` policies,
  audit without typed text, rate limits, kill switch
- `tests/test_storage_openbao.sh` — live: Vault → SQLite → Vault migration
  against a dev-mode OpenBao (`bao` on PATH); documents must match
- `tests/test_browser_session.sh` — Xvnc + Chromium renders non-black pixels
- `tests/test_web_lockdown.sh` — live: a web session with `allowed_domains`
  (direct and through a jump host) reaches nothing else: other domains,
  raw IPs, localhost, WebRTC, typed URLs (`tests/web_probe_server.py`
  logs what gets through; needs xdotool and sudo for `/etc/hosts`)
- `tests/test_docker_compose.sh` — live (root, docker): `docker-compose.yml`
  as deployed: first start (kek, own TLS cert, admin key), SSH/VNC over
  wss:// with recordings, restart and recreate keep everything, Guacamole
  import, the mounted-config and seccomp opt-ins (`MYBASTION_IMAGE=` to
  reuse a built image)
- `tests/test_install_docker.sh` — live (docker, sudo, internet):
  `install-docker.sh` with the newest published image: folders, `.env`, first
  start, running it again, leaving other programs' files alone
- `tests/e2e/` — Playwright specs against the static UI with a stubbed API
- Remote test machine (Debian 13, Rust and OpenBao installed): see project
  memory for host, key and the `ec2-test.bat` start/stop helper.
