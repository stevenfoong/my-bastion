<!-- Changed for My Bastion (2026). Derived from sol1/rustguac, Apache-2.0; see NOTICE. -->
# Deployment Guide

A step-by-step guide for planning and deploying My Bastion in production. Covers network architecture, server preparation, RDP target setup, security hardening, and ongoing operations.

## Architecture Overview

A typical deployment has three layers:

```
Internet
   |
[HAProxy] ── TLS termination, rate limiting
   |
[mybastion] ── session management, WebSocket proxy, connections
   |
[guacd] ── protocol translation (SSH, RDP, VNC)
   |
[targets] ── SSH servers, RDP desktops, VNC hosts
```

**All components can run on a single server** for small deployments (up to ~50 concurrent sessions). For larger deployments, guacd is the bottleneck (~158 MB per RDP session) and can be scaled separately.

### Port allocation

| Port | Service | Exposure |
|------|---------|----------|
| 443 | HAProxy (HTTPS) | Public |
| 8089 | My Bastion (HTTPS) | Loopback only (behind HAProxy) |
| 4822 | guacd (TLS) | Loopback only |
| 6000-6099 | Xvnc displays | Loopback only (web sessions) |

## Step 1: Install My Bastion

### Debian 13 (recommended)

```bash
# Download the latest .deb from GitHub releases
wget https://github.com/stevenfoong/my-bastion/releases/latest/download/mybastion_amd64.deb
sudo apt install ./mybastion_amd64.deb
```

This installs My Bastion + guacd to `/opt/mybastion` with systemd services.

### Docker (recommended for non-Debian-13 hosts)

```bash
docker pull ghcr.io/stevenfoong/mybastion:latest
docker run --rm --entrypoint cat ghcr.io/stevenfoong/mybastion:latest /opt/mybastion/seccomp-chromium.json > seccomp-chromium.json
docker run -d \
  -p 443:8089 \
  --security-opt seccomp=seccomp-chromium.json \
  -v mybastion-data:/var/lib/mybastion \
  -v mybastion-recordings:/var/lib/mybastion/recordings \
  -v ./mybastion.toml:/etc/mybastion/mybastion.toml \
  ghcr.io/stevenfoong/mybastion:latest
```

The Docker image bundles guacd + FreeRDP + dependencies, so it runs cleanly on Ubuntu, RHEL, Rocky, Arch, and other distros where the bare-metal `.deb` would hit a FreeRDP ABI mismatch. See [installation.md](installation.md#other-linux-distributions) for the full story on non-Debian-13 targets.

See [installation.md](installation.md) for all install options.

## Step 2: Initial Configuration

### Create an admin API key

```bash
/opt/mybastion/bin/mybastion --config /etc/mybastion/mybastion.toml add-admin --name admin
```

Save the printed key (`mbt_...`) — it is shown only once. The sign-in page asks for it once, to create your admin account. **Delete it once you have an admin account** (see Step 5), or keep it somewhere safe for emergencies.

### Edit mybastion.toml

```bash
sudo nano /etc/mybastion/mybastion.toml
```

Key settings for a production deployment:

```toml
listen_addr = "127.0.0.1:8089"      # Loopback only — HAProxy handles public TLS
guacd_addr = "localhost:4822"

[tls]
cert_path = "/etc/mybastion/tls/cert.pem"
key_path = "/etc/mybastion/tls/key.pem"
guacd_cert_path = "/etc/mybastion/tls/cert.pem"

# Trust HAProxy's X-Forwarded-For header
trusted_proxies = ["127.0.0.1/32"]

# Network allowlists — restrict what targets guacd can connect to.
# Prevents SSRF via crafted session requests.
[network]
allowed_ssh_cidrs = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
allowed_rdp_cidrs = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
allowed_vnc_cidrs = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
```

See [configuration.md](configuration.md) for the full reference.

### Start services

```bash
sudo systemctl enable --now mybastion
```

Verify: `curl -k https://localhost:8089/api/health`

## Step 3: Set Up HAProxy

HAProxy provides TLS termination, HTTP/2 and WebSocket support.

**Using nginx, Caddy, Apache, or Traefik instead?** See [reverse-proxies.md](reverse-proxies.md) for per-proxy configs and an important `%2F` gotcha that affects nested folder paths on several of them.

### Install

```bash
sudo apt install haproxy
```

### Configure

Create `/etc/haproxy/haproxy.cfg`:

```
global
    log /dev/log local0
    maxconn 4096
    stats socket /run/haproxy/admin.sock mode 0660 level admin
    ssl-default-bind-options no-sslv3 no-tlsv10 no-tlsv11

defaults
    log     global
    mode    http
    option  httplog
    timeout connect 5s
    timeout client  30s
    timeout server  30s
    timeout tunnel  8h              # Long-lived WebSocket sessions
    timeout http-request 10s        # Slowloris protection

frontend https
    bind *:443 ssl crt /etc/ssl/private/mybastion.pem alpn h2,http/1.1
    bind *:80
    http-request redirect scheme https unless { ssl_fc }
    http-request del-header X-Forwarded-For
    option forwardfor
    http-response set-header Strict-Transport-Security "max-age=31536000; includeSubDomains"
    default_backend mybastion

backend mybastion
    option httpchk GET /api/health
    server mybastion 127.0.0.1:8089 ssl verify none check inter 30s
```

### TLS certificate

Use Let's Encrypt or your organisation's CA:

```bash
# Let's Encrypt example (certbot + HAProxy)
sudo certbot certonly --standalone -d console.example.com
sudo cat /etc/letsencrypt/live/console.example.com/{fullchain,privkey}.pem \
    > /etc/ssl/private/mybastion.pem
sudo systemctl restart haproxy
```

## Step 4: Prepare RDP Targets

### Linux (xrdp with H.264)

For the best video experience with Linux desktops, use xrdp with x264 H.264 encoding. A single setup script handles everything — desktop environment, audio, xrdp rebuild with x264, and GFX configuration:

```bash
# On the RDP target machine (not the mybastion server):
wget -O setup-xrdp-gfx.sh https://raw.githubusercontent.com/stevenfoong/my-bastion/main/contrib/setup-xrdp-gfx.sh
sudo bash setup-xrdp-gfx.sh --desktop mate
```

The `--desktop` flag installs a desktop environment (default: `mate`). Options: `mate`, `xfce`, `kde`, `gnome`, `none`. MATE is recommended — it's lightweight, Windows-like, and works reliably over xrdp without GPU.

The script runs in three phases:
1. **Phase 1 (pure trixie):** Installs desktop, Firefox, Chromium, build tools, PulseAudio xrdp audio module, switches from PipeWire to real PulseAudio
2. **Phase 2 (temporary sid):** Adds Debian sid repo, installs matching xorgxrdp, rebuilds xrdp with `--enable-x264`, removes sid
3. **Phase 3 (configure):** Xorg backend, startwm.sh, gfx.toml with H.264 + x264 encoder

Run `bash setup-xrdp-gfx.sh --help` for all options, or `bash setup-xrdp-gfx.sh --diagnose` to troubleshoot after setup.

In the My Bastion connections, enable these settings on the RDP entry:
- **Enable Graphics Pipeline (GFX)** -- checked
- **H.264 Passthrough** -- checked
- **Enable Desktop Composition** -- not needed for Linux (Windows-only DWM setting)

See [rdp-video-performance.md](rdp-video-performance.md) for manual setup and tuning.

### Windows

Windows RDP works out of the box. For video-heavy workloads:

```powershell
# On the Windows RDP server (as Administrator):
.\contrib\setup-rdp-performance.ps1

# With GPU hardware encoding:
.\contrib\setup-rdp-performance.ps1 -EnableGPU
```

This enables AVC 4:4:4, 60 FPS, desktop composition, and GPU encoding.

**Note:** Windows only sends H.264 when a GPU (physical or virtual) is available. Without GPU, it uses Planar/RemoteFX which guacd re-encodes as JPEG/WebP. This is still good quality — just not as low-latency as H.264 passthrough.

## Step 5: Configure Authentication

### OIDC Single Sign-On (recommended)

Set it up under **Admin > Single sign-on** ([how](integrations.md#setup-on-the-admin-page)), or in the configuration file, which locks it:

Add to `mybastion.toml`:

```toml
# Top-level key, so it must appear before the first [section] header
auth_session_ttl_secs = 28800    # how long a sign-in lasts (default 86400, 24h)

[oidc]
issuer_url = "https://your-idp.example.com"
client_id = "mybastion"
redirect_uri = "https://console.example.com/auth/callback"
groups_claim = "groups"
```

Set the client secret in `/etc/mybastion/env`:

```bash
echo 'OIDC_CLIENT_SECRET=your-secret-here' | sudo tee -a /etc/mybastion/env
sudo chmod 600 /etc/mybastion/env
sudo systemctl restart mybastion
```

Group-to-role mappings are stored in the database rather than in `mybastion.toml`. Create them with the CLI once the service is running:

```bash
/opt/mybastion/bin/mybastion --config /etc/mybastion/mybastion.toml \
    map-group --group RemoteConsoleAdmins --role admin
/opt/mybastion/bin/mybastion --config /etc/mybastion/mybastion.toml \
    map-group --group RemoteConsoleUsers --role operator
```

They can also be managed in the Admin page or through the API. See [Group-to-role mappings](roles-and-access-control.md#group-to-role-mappings).

See [integrations.md](integrations.md) for provider-specific guides (Authentik, JumpCloud, Entra ID, etc.).

### Delete the bootstrap API key

Once you can sign in as an admin, with single sign-on or with a password and 2FA, remove the initial API key:

```bash
# List admin keys
/opt/mybastion/bin/mybastion --config /etc/mybastion/mybastion.toml list-admins

# Delete by name
/opt/mybastion/bin/mybastion --config /etc/mybastion/mybastion.toml delete-admin --name admin
```

API keys are powerful (full admin, no MFA). For day-to-day use, OIDC with group-based roles or a password with 2FA is more secure. If you need programmatic API access, create scoped [user API tokens](roles-and-access-control.md) instead.

## Step 6: Connection Storage (optional: Vault)

Connections and their credentials are kept in an encrypted SQLite file, `/var/lib/mybastion/secrets.db`, with no setup. Credentials stay server-side — they never reach the browser. To use HashiCorp Vault or OpenBao instead:

```toml
[vault]
addr = "https://vault.example.com:8200"
mount = "secret"
base_path = "mybastion"
role_id = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
```

```bash
echo 'VAULT_SECRET_ID=your-secret-id' | sudo tee -a /etc/mybastion/env
sudo systemctl restart mybastion
```

See [integrations.md](integrations.md) for Vault setup, AppRole configuration, and mTLS.

## Step 7: Enable Drive Mapping (optional)

Drive mapping lets users transfer files to/from remote sessions.

### Basic (unencrypted)

```toml
[drive]
enabled = true
drive_path = "/opt/mybastion/drives"
drive_name = "Shared Drive"
```

### Encrypted (LUKS + Vault)

For environments requiring at-rest encryption:

```bash
sudo /opt/mybastion/bin/drive-setup.sh
```

This creates a LUKS-encrypted volume with the encryption key stored in Vault. See [integrations.md](integrations.md) for details.

## Step 8: Session Recording (optional)

Session recordings are enabled by default and stored in `/var/lib/mybastion/recordings`.

```toml
recording_path = "/var/lib/mybastion/recordings"

[recording_rotation]
enabled = true
max_disk_percent = 80    # Auto-delete oldest when disk usage exceeds 80%
interval_secs = 300      # Check every 5 minutes
```

Recordings can be played back in the browser via the Sessions page, or exported for compliance.

## Ongoing Operations

### Monitoring

- **Health check:** `GET /api/health` returns 200 when My Bastion and guacd are running
- **System status:** `GET /api/system/status` (admin only) shows version, uptime, active sessions
- **Reports:** Session history, top connections, top users available at `/reports.html` (poweruser+ role)

### Upgrading

```bash
# Debian package
sudo apt install ./mybastion_new-version.deb
sudo systemctl restart mybastion
```

Config files are preserved across upgrades (`--force-confold`). Database migrations run automatically on startup.

### Backup

Back up these paths:
- `/etc/mybastion/mybastion.toml` — configuration
- `/var/lib/mybastion/mybastion.db` — users, tokens, session history
- `/etc/mybastion/env` — secrets (Vault secret ID, OIDC client secret)
- `/var/lib/mybastion/recordings/` — session recordings (if needed for compliance)
- `/var/lib/mybastion/secrets.db` — connections and stored credentials, encrypted
- `/etc/mybastion/kek` — the key to `secrets.db`; without it the stored credentials cannot be read. Keep it apart from the backup of `secrets.db`.

If you use Vault, connections are there instead: back up Vault separately.

### Security checklist

- [ ] HAProxy terminates TLS with a valid certificate (not self-signed)
- [ ] My Bastion listens on loopback only (`listen_addr = "127.0.0.1:8089"`)
- [ ] Network allowlists configured (prevent SSRF to unintended targets)
- [ ] OIDC configured with group-based role mappings
- [ ] Bootstrap API key deleted once an admin can sign in
- [ ] `require_2fa = true` under `[password_login]` if people sign in with passwords, `enabled = false` if nobody does
- [ ] Drive encryption enabled if file transfer is used in regulated environments
- [ ] Session recording enabled for audit compliance
- [ ] `/etc/mybastion/env` has `chmod 600` permissions
- [ ] Trusted proxies configured to match HAProxy IP
