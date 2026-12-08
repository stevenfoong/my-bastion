<!-- Changed for My Bastion (2026). Derived from sol1/rustguac, Apache-2.0; see NOTICE. -->
# Roles and Access Control

## Role hierarchy

My Bastion implements a 4-tier role hierarchy:

| Role | Level | Description |
|------|-------|-------------|
| **admin** | 4 | Full access — manage users, connections, recordings, sessions, group mappings, all API tokens |
| **poweruser** | 3 | Ad-hoc connections (Connect to a host) + connections connect + self-service API tokens |
| **operator** | 2 | Connections connect only (no ad-hoc connections); can view own API tokens |
| **viewer** | 1 | Read-only — view own sessions; no API token access |

Everything except the connections is in **Settings** (click your name, top right). It shows each person what their role allows. The "Admin page" in these docs is the part of Settings only admins see.

Roles are hierarchical: each role includes all permissions of lower roles. For example, a poweruser can do everything an operator can, plus open ad-hoc connections.

## Authentication paths

People sign in with an email and password or with single sign-on (OIDC), and get a session cookie. Scripts use an admin API key or a user API token. A request is checked for an API key first, then a user API token, then the cookie.

### Password accounts

Anyone in the Users list on the Admin page can be given a password. No identity provider is needed, and both ways of signing in can be used side by side, even by one person.

**The first account.** On a new server the sign-in page asks for the API key made at install time, then your email and a password, and creates an admin account. It works only until an admin has a password, and needs the API key so that nobody else can claim a new server. After that, keep the API key for scripts and emergencies. With single sign-on configured the page does not offer this; give someone a password on the Admin page instead.

**Other people.** On the Admin page, **Add User** with "give a temporary password" ticked, or **give password** next to someone in the list. The temporary password is shown once, works for 7 days, and has to be replaced at the first sign-in. People who sign in with a password have no groups: share folders with them by email (`allowed_users`, see [Folder access control](#folder-access-control)).

**Two-factor sign-in (2FA).** Turn it on under **Settings > My account**, with any authenticator app. You get 8 recovery codes, each good for one sign-in without the phone. `require_2fa = true` under [`[password_login]`](configuration.md#password_login-section) makes everyone with a password set it up at their next sign-in.

**Forgotten password or lost phone.** An admin uses **reset password** or **reset 2FA** on the Admin page. A password reset leaves 2FA on. If no admin can sign in, sign in with an API key, or use the command line:

```bash
mybastion set-password --email you@example.com   # prints a temporary password
mybastion reset-2fa --email you@example.com
```

**Wrong passwords.** After 5 wrong attempts in a row the account pauses for a minute, then longer after each further one, up to 15 minutes. People already signed in are not affected, and an admin's password reset ends the pause.

**Single sign-on and passwords.** Removing someone at your identity provider does not stop their My Bastion password from working. Disable them on the Admin page as well, or do not give people who use single sign-on a password.

Sign-ins and every change to a password or 2FA are in the policy audit log on the Admin page. An admin can reset anyone's password, and could sign in as them that way; the log shows it.

### API key admins

API key holders always have full **admin** access (level 4). There is no way to restrict an API key to a lower role. API keys are intended for automation, CI/CD, and system administration.

```bash
# Create an API key admin
mybastion add-admin --name automation

# With IP restrictions and expiry
mybastion add-admin --name ci-bot \
  --allowed-ips "10.0.0.0/8,192.168.1.0/24" \
  --expires "2026-12-31T00:00:00Z"
```

`--if-none` creates the admin only when no admin account exists yet, and otherwise exits successfully without creating anything. It is meant for first-run provisioning, such as a container entrypoint, and works wherever `db_path` points:

```bash
mybastion add-admin --name docker-admin --if-none
```

### User API tokens

User API tokens authenticate as the user who owns the token, with an effective role capped by the token's `max_role`. Tokens use the same `Authorization: Bearer <token>` header as admin API keys — My Bastion tries admin keys first, then user tokens. See [User API tokens](#user-api-tokens) below for details.

### OIDC users

OIDC users are assigned a role through three mechanisms (in order of precedence):

1. **Group-to-role mappings** — evaluated on every OIDC login. If the user's OIDC groups match any mappings, the highest matching role is applied.
2. **Manual role assignment** — admins can set a user's role via CLI, API, or the Admin page.
3. **Default role** — new users get the `default_role` from OIDC config on first login (default: `operator`).

#### Only users you have added

With `auto_create_users = false` in `[oidc]`, or "only people in the Users list" on the Admin page (the default there), My Bastion does not create accounts on login: a user must be added first with `mybastion add-user --email <email> --role <role>`, `POST /api/users`, or **Add User** on the Admin page. Anyone else who authenticates with the identity provider is sent back to the login page with "You do not have an account here". The role the admin chose is kept; `default_role` is not applied, but group-to-role mappings still are.

```bash
mybastion add-user --email jsmith@example.com --role operator --name "J Smith"
```

Emails are matched ignoring case, so it does not matter whether the provider sends `JSmith@Example.com` or `jsmith@example.com`, and two users cannot differ only in case.

#### How a login is matched to a user

Users are found by email, but an email on its own is not proof of who someone is: some identity providers let people set or change their own address. So the first time a user logs in, My Bastion records their provider account's **subject** (the OIDC `sub` claim, a permanent ID the provider never reuses), and from then on that user can only be signed in as by that same provider account. A login with the same email but a different subject is refused with "This sign-in does not match the account used here before", and logged as a warning. This applies whether or not `auto_create_users` is on.

A user an admin added who has not logged in yet has no subject, so their first login records it.

My Bastion also refuses a login when the provider explicitly marks the email as unverified (`email_verified: false`), with "Your identity provider says your email address is not verified" on the login page and a warning in the log. Providers that do not send the claim are trusted as before.

Some providers send `false` for everyone. authentik's default `email` mapping does, so every login is refused until the mapping is changed; the [Authentik setup guide](integrations.md#authentik-setup-guide) has a mapping that marks it verified. Where the provider can't be changed, `allow_unverified_email = true` under `[oidc]` accepts these logins. Only do that if users can't set their own email at the provider: a user an admin added who has never logged in has no subject yet, so whoever the provider gives that email first gets the account. My Bastion logs a warning at startup while it is on.

#### Moving to a different identity provider

Every user's subject changes when you switch providers (for example from JumpCloud to Entra ID), so after the switch everyone would be refused. Clear each user's recorded subject and their next login records the new one:

```bash
mybastion reset-oidc-subject --email jsmith@example.com
```

Their role, group mappings, tokens and credentials are kept. This is CLI-only on purpose: it needs shell access to the My Bastion host, and each use is written to the CLI audit log. The same command fixes a single user whose provider account was deleted and recreated.

## Endpoint access control

### Session management

| Endpoint | Required role | Notes |
|----------|--------------|-------|
| `POST /api/sessions` | poweruser | Create ad-hoc sessions. Non-admins get the [ad-hoc policy](security.md#ad-hoc-sessions-from-non-admins) |
| `GET /api/sessions` | operator | List all sessions |
| `GET /api/sessions/:id` | operator | View session details |
| `DELETE /api/sessions/:id` | operator | Non-admins can only delete their own sessions |

### Connections

| Endpoint | Required role | Notes |
|----------|--------------|-------|
| `GET /api/addressbook/folders` | operator | Filtered by OIDC group membership |
| `GET /api/addressbook/folders/:scope/:folder/entries` | operator | Requires folder group access |
| `POST .../entries/:entry/connect` | operator | Creates session from connections entry |
| `POST /api/addressbook/adhoc/connect` | poweruser | Ad-hoc connection described as an entry (Connect to a host); the caller's own credential variables only, no folder defaults. Works without a secret store |
| `POST /api/addressbook/folders` | admin | Create folders |
| `PUT /api/addressbook/folders/:scope/:folder` | admin | Update folder config |
| `DELETE /api/addressbook/folders/:scope/:folder` | admin | Delete folders |
| `POST .../entries` | admin | Create entries |
| `PUT .../entries/:entry` | admin | Update entries |
| `DELETE .../entries/:entry` | admin | Delete entries |

### Recordings

| Endpoint | Required role | Notes |
|----------|--------------|-------|
| `GET /api/recordings` | any user | Admins: every recording. Anyone else: only those of sessions their own AI client opened |
| `GET /api/recordings/:name` | any user | Download/play; the same rule, `404` otherwise |
| `GET /api/typescripts` | admin | List SSH typescripts |
| `DELETE /api/recordings/:name` | admin | Delete recording |

### User management

| Endpoint | Required role |
|----------|--------------|
| `GET /api/users` | admin |
| `POST /api/users` | admin |
| `PUT /api/users/:email/role` | admin |
| `DELETE /api/users/:email` | admin |
| `POST /api/users/:email/disable` | admin |
| `POST /api/users/:email/enable` | admin |
| `DELETE /api/users/:email/sessions` | admin |
| `POST`, `DELETE /api/users/:email/password` | admin |
| `GET`, `DELETE /api/admin/sso`, `POST /api/admin/sso/test`, `/activate` | admin |
| `DELETE /api/users/:email/2fa` | admin |

### Group-to-role mappings

| Endpoint | Required role |
|----------|--------------|
| `GET /api/admin/group-mappings` | admin |
| `POST /api/admin/group-mappings` | admin |
| `PUT /api/admin/group-mappings/:id` | admin |
| `DELETE /api/admin/group-mappings/:id` | admin |

### User API tokens (self-service)

| Endpoint | Required role | Notes |
|----------|--------------|-------|
| `POST /api/me/tokens` | poweruser | Create a personal API token |
| `GET /api/me/tokens` | operator | List own tokens (metadata only) |
| `DELETE /api/me/tokens/:id` | poweruser | Revoke own token |

Operators can view their tokens (created by an admin on their behalf) but cannot create or revoke them.

### User API tokens (admin)

| Endpoint | Required role | Notes |
|----------|--------------|-------|
| `POST /api/admin/user-tokens` | admin | Create token for any user |
| `GET /api/admin/user-tokens` | admin | List all user tokens |
| `DELETE /api/admin/user-tokens/:id` | admin | Revoke any user token |
| `GET /api/admin/token-audit` | admin | View token audit log |

### Public endpoints

| Endpoint | Auth required | Notes |
|----------|--------------|-------|
| `GET /api/health` | None | Always returns 200 |
| `GET /api/auth/status` | None | Which ways of signing in there are |
| `POST /api/auth/password`, `/api/auth/password/step` | None | Signing in with a password |
| `GET /api/me` | Any authenticated | Returns current user info |

## Folder access control

Each Connections folder decides who can see it, in its `.config` entry in the secret store:

- `allowed_groups`: OIDC groups that can see the folder.
- `allowed_users`: individual users who can see the folder, by login email (compared without regard to case). A user does not need to have logged in before being listed: access is checked from their identity when they use mybastion.

A user can see a folder if any of their groups is in `allowed_groups` **or** their email is in `allowed_users`.

- **Admins** bypass these checks and see all folders.
- **Operators and powerusers** see only folders that grant them access.
- If both lists are empty, the folder is **admin-only**.
- Folders the user cannot access are **hidden** from the tree, not shown-then-denied. This applies at every level, including subfolders.
- A folder the user cannot access is still shown if it leads to a subfolder they can, so a deeper grant is never orphaned out of the tree. Its own entries stay hidden; the user opens the subfolder. For example, a folder `users/jsmith` shared with `jsmith@example.com` shows `users` in jsmith's tree even if `users` itself is admin-only.
- The list of allowed users is only shown to admins. A user who can open a folder does not see who else can.

With Vault, folder settings apply on every My Bastion instance sharing that Vault.

### Inheritance

A subfolder created with `inherit_from_parent: true` (the default for new subfolders) grants access to anyone who can access its parent. A subfolder with `inherit_from_parent: false` is gated solely by its own `allowed_groups` and `allowed_users`, independent of the parent.

The same rules bound [folder default credentials](credential-variables.md#folder-default-credentials): defaults set on a parent flow only into a subfolder that inherits and grants no groups or users of its own. Isolating a folder, or sharing it with anyone the parent doesn't include, keeps the parent's secrets out of it.

### Examples

A folder with `allowed_groups: ["engineering", "devops"]`:
- A user with OIDC groups `["engineering", "marketing"]` **can** access it (engineering matches)
- A user with OIDC groups `["marketing", "sales"]` **cannot** access it (no match)
- An admin **can** always access it regardless of groups

A folder per user, for example a personal VM:
```json
{ "allowed_groups": [], "allowed_users": ["jsmith@example.com"] }
```
Only jsmith (and admins) can see it. Create it with `POST /api/addressbook/folders`, add the VM as an entry, and jsmith finds it in Connections on their first login.

## Group-to-role mappings

Admins can configure automatic role assignment based on OIDC group membership. This is managed in the Admin page, via the API, or with the `map-group` CLI command.

### How it works

1. When a user logs in via OIDC, their group memberships are extracted from the JWT
2. Each group is checked against the `group_role_mappings` table
3. If any groups match, the **highest role** among all matches is applied
4. If no groups match, the user's existing role is preserved

### Example

| OIDC Group | Mapped Role |
|-----------|-------------|
| `sysadmin` | admin |
| `engineering` | poweruser |
| `support` | operator |

A user with groups `["engineering", "support"]` would get `poweruser` (the higher of the two matching roles).

### Managing mappings from the CLI

```bash
# Map a group to a role
mybastion map-group --group sysadmin --role admin

# Change the role an existing group maps to
mybastion map-group --group sysadmin --role poweruser --force

# Roles must be one of: admin, poweruser, operator, viewer
```

Each OIDC group can hold only one mapping. Running `map-group` against a group that is already mapped to a *different* role leaves the existing mapping untouched and exits non-zero, so an unattended provisioning run cannot silently change who has access:

```
$ mybastion map-group --group sysadmin --role admin
Group 'sysadmin' is already mapped to role 'poweruser'. Re-run with --force to change it to 'admin'.
```

Add `--force` to change it. Mapping a group to the role it already has is a no-op and exits zero, so repeated runs of the same provisioning script are safe.

Mappings are applied during OIDC login, not at the moment you create them. A user who is already signed in keeps their current role until their next login. This cuts both ways: granting a role does not take effect immediately, and neither does lowering one, so to revoke access straight away change the mapping *and* disable the user or end their sessions.

Mappings created this way are identical to those made in the Admin page or through the API, and are listed alongside them.

## User API tokens

User API tokens allow OIDC users to authenticate via bearer token for automation and scripting (e.g., creating ad-hoc sessions via CI/CD, or integrating with monitoring tools).

### Who can create tokens

| User role | Self-service | Admin creates for them |
|-----------|-------------|----------------------|
| admin | Yes | Yes |
| poweruser | Yes | Yes |
| operator | No | Yes |
| viewer | No | No |

The primary use case is powerusers creating tokens for service account automation, and admins creating tokens for select operators who need API access.

### Effective role

Each token has an optional `max_role` cap. When the token is used to authenticate, the effective role is:

```
effective_role = min(user_current_role, token_max_role)
```

This means:
- A poweruser who creates a token with `max_role: operator` gets operator-level access when using that token
- If an admin later demotes the user to operator, the token's effective access drops accordingly
- The `max_role` can never grant more access than the user currently has

### Token management UI

- **Tokens page** (`/tokens.html`) — self-service for powerusers and admins to create, view, and revoke their own tokens. Operators can view tokens created for them.
- **Admin page** (`/admin.html`) — admins can create tokens for any user, view all tokens across all users, revoke any token, and view the audit log.

## User management CLI

```bash
# List all users
mybastion list-users

# Add a user ahead of their first login (needed with auto_create_users = false)
mybastion add-user --email user@example.com --role operator --name "A User"

# Forget the identity provider account a user is bound to, after a provider
# migration or a recreated provider account (see "Moving to a different
# identity provider" above)
mybastion reset-oidc-subject --email user@example.com

# Give a user a temporary password, or turn off their 2FA
mybastion set-password --email user@example.com
mybastion reset-2fa --email user@example.com

# Set a user's role
mybastion set-role --email user@example.com --role poweruser

# Disable a user (blocks login)
mybastion disable-user --email user@example.com

# Delete a user
mybastion delete-user --email user@example.com
```

Re-enabling a disabled user is done from the Admin page or the API (`POST /api/users/{email}/enable`); there is no `enable-user` subcommand. Bear that in mind before disabling your own account from the shell.

## Admin (API key) management CLI

```bash
# Create an admin
mybastion add-admin --name myadmin

# With IP restrictions
mybastion add-admin --name myadmin --allowed-ips "10.0.0.0/8,192.168.1.0/24"

# With expiry
mybastion add-admin --name myadmin --expires "2026-12-31T00:00:00Z"

# List admins
mybastion list-admins

# Disable/enable
mybastion disable-admin --name myadmin
mybastion enable-admin --name myadmin

# Rotate key (generates new key, invalidates old immediately)
mybastion rotate-key --name myadmin

# Delete
mybastion delete-admin --name myadmin
```

## CLI audit log

CLI commands act on the database directly, so they never pass through the authenticated API and its audit trail. Without a record of their own, a role grant or an account deletion made from a shell would leave no trace at all. The admin, user-role and group-mapping commands above therefore write to the `cli_audit_log` table.

| Recorded | Never recorded |
|----------|----------------|
| The action, its target, and a timestamp | API keys |
| Non-sensitive detail, such as the role granted or whether an IP allowlist and expiry were set | Passwords |
| The operating system user who ran the command | Full field values |

The actor is taken from `SUDO_USER` when present, so an action run through `sudo` is attributed to the person who ran it rather than to `root`, falling back to `USER` then `LOGNAME`. Only successful actions are recorded; a command that fails validation or finds nothing to change writes no entry.

There is no UI for this log yet. Read it with `sqlite3`:

```bash
sqlite3 -header -column /var/lib/mybastion/mybastion.db \
  "SELECT created_at, os_user, action, target, details
     FROM cli_audit_log ORDER BY id DESC LIMIT 20;"
```

```
created_at           os_user  action       target  details
-------------------  -------  -----------  ------  ------------------------------
2026-09-19 04:11:02  alice    map_group    staff   role=viewer
2026-09-19 04:11:05  alice    remap_group  staff   from=viewer to=admin
2026-09-19 04:11:07  alice    add_admin    ops     ip_allowlist=true expiry=false
2026-09-19 04:11:09  alice    rotate_key   ops
```

Entries are subject to the same retention cleanup as the API audit logs and are removed after 90 days.
