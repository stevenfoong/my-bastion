<!-- Changed for My Bastion (2026). Derived from sol1/rustguac, Apache-2.0; see NOTICE. -->
# Installation

> **Target platform**: My Bastion is built and tested against **Debian 13
> (Trixie)**. The pre-built `.deb` package and the `install.sh` script
> both assume FreeRDP 3.15+ (Debian 13's `freerdp3-dev`). On other Linux
> distributions, the recommended path is the Docker image (Option C),
> which avoids the FreeRDP ABI issue entirely. See
> [Other Linux distributions](#other-linux-distributions) below.

## Option A: Debian package (recommended)

Pre-built `.deb` packages are available from the [releases page](https://github.com/stevenfoong/my-bastion/releases) for Debian 13 (Trixie) and compatible distributions.

```bash
sudo apt install ./mybastion_*.deb
```

Using `apt install` (not `dpkg -i`) ensures all runtime dependencies are resolved automatically.

The package installs to `/opt/mybastion` and creates systemd services for both guacd and mybastion.

### Post-install

1. **Create an admin API key:**

```bash
/opt/mybastion/bin/mybastion --config /etc/mybastion/mybastion.toml add-admin --name admin
```

Save the printed API key — it is only shown once. The sign-in page asks for it to create your admin account.

2. **Configure** — edit `/etc/mybastion/mybastion.toml` as needed (see [Configuration](configuration.md)).

3. **Start the services:**

```bash
sudo systemctl enable --now mybastion
```

This starts both `mybastion-guacd` (the protocol daemon) and `mybastion` (the web proxy).

4. **(Required for connections) Set up Vault or OpenBao:**

The connections page is My Bastion's primary user-facing feature. It stores SSH, RDP, VNC, web session, and VDI entries in [HashiCorp Vault](https://www.vaultproject.io/) or [OpenBao](https://openbao.org/) KV v2 — credentials never reach the browser. **Without one of these, the Connections UI is unavailable** and users can only open ad-hoc connections (**Connect to a host**, beside the search box on every page) or use the API.

For a single-host install the fastest path is the bundled quickstart helper, which auto-detects vault or bao and provisions everything:

```bash
# Against an existing Vault or OpenBao:
export VAULT_ADDR=https://vault.example.com:8200
export VAULT_TOKEN=hvs.xxxxxxxx
./contrib/vault-quickstart.sh

# Or install Vault locally on this box with on-disk auto-unseal:
sudo ./contrib/vault-quickstart.sh --local
```

See [Vault / OpenBao Connections](integrations.md#vault--openbao-connections) for the manual walkthrough, mTLS, multi-instance setup, and the security caveat for `--local` mode.

5. **(Optional) Set up encrypted drive storage:**

```bash
sudo /opt/mybastion/bin/drive-setup.sh
```

See [Drive / File Transfer](integrations.md#drive--file-transfer--luks-encryption) for details.

6. **(Optional) Enable VDI desktop containers:**

If you want to use VDI sessions (ephemeral Docker desktop containers), install Docker and grant My Bastion access:

```bash
# Install Docker (if not already installed)
curl -fsSL https://get.docker.com | sh

# Allow mybastion to manage containers
sudo usermod -aG docker mybastion
sudo systemctl restart mybastion
```

Then add a `[vdi]` section to your config — see [VDI Desktop Containers](vdi.md) for full setup.

## Option B: Bare-metal install script

For fresh Debian 13 systems, the install script builds everything from source:

```bash
sudo ./install.sh
```

This performs the following steps:

1. Installs system packages (build tools, Xvnc, Chromium, cryptsetup, etc.)
2. Installs the Rust toolchain (if not present)
3. Clones and builds guacd from [guacamole-server](https://github.com/apache/guacamole-server) source, applying patches automatically
4. Builds My Bastion with `cargo build --release`
5. Creates the `mybastion` system user (home: `/home/mybastion`)
6. Generates a self-signed TLS certificate
7. Installs binaries, static files, and config to `/opt/mybastion`
8. Sets up systemd services

### Install flags

| Flag | Description |
|------|-------------|
| `--no-tls` | Skip TLS certificate generation, listen on HTTP port 8089 |
| `--hostname=FQDN` | Hostname for the TLS certificate (default: system hostname) |
| `--deps-only` | Only install system packages, then exit |
| `--no-deps` | Skip apt package installation |

### Installed layout

```
/opt/mybastion/
  bin/mybastion          # Main binary
  bin/drive-setup.sh     # LUKS drive setup script
  sbin/guacd             # Guacamole protocol daemon
  lib/                   # guacd shared libraries
  static/                # Web UI files
/etc/mybastion/          # root:mybastion, mode 0750
  mybastion.toml         # Configuration file (mode 0640)
  env                    # Environment variables (VAULT_SECRET_ID, etc.)
  tls/                   # TLS certificates
/var/lib/mybastion/      # owned by the mybastion user
  mybastion.db           # SQLite database
  recordings/            # Session recordings
```

### Systemd services

| Service | Description |
|---------|-------------|
| `mybastion-guacd` | guacd protocol daemon (TLS, loopback only) |
| `mybastion` | My Bastion web proxy (depends on guacd) |

Both services run as the `mybastion` user and restart on failure.

The `mybastion` service loads environment variables from `/etc/mybastion/env` via systemd's `EnvironmentFile` directive. Use this for secrets like `VAULT_SECRET_ID` and `OIDC_CLIENT_SECRET`.

## Option C: Docker

The image holds everything: guacd (built from source with `patches/`), My
Bastion and the database proxy, on Debian 13 (trixie-slim), running as the
unprivileged `mybastion` user.

### Setup script (recommended)

On a Linux server:

```bash
mkdir mybastion && cd mybastion
curl -fsSLO https://raw.githubusercontent.com/stevenfoong/my-bastion/main/install-docker.sh
bash install-docker.sh
```

`install-docker.sh` uses `sudo` when you are not root. It:

1. checks for Docker, and offers to install it with Docker's own installer;
2. downloads `docker-compose.yml` into the current folder;
3. asks where to keep the data (default `/data/mybastion`) and for the
   [settings in .env](#settings-in-env). Enter takes the default; for the
   version, that is the newest release's number;
4. creates the folders and `.env`, and says which step succeeded or failed;
5. starts My Bastion and shows the address and the first admin API key, or
   shows the commands for you to run.

The data folder holds `config`, `data`, `recordings` and `drives`, the same as
the volumes below. They belong to user 996, which the container runs as. The
configuration is `/data/mybastion/config/mybastion.toml` after the first
start: edit it there (with `sudo`), then run `docker compose restart mybastion`.

Run the script again in the same folder to change a setting or move to the
newest version. It offers your current settings as defaults, and the data is
kept. `docker compose down -v` does not delete the data folder.

### Docker Compose by hand

`docker-compose.yml` in the repository root is ready to use. The image
carries its own configuration, so the compose file is all a deployment
needs:

```bash
mkdir mybastion && cd mybastion
curl -fsSLO https://raw.githubusercontent.com/stevenfoong/my-bastion/main/docker-compose.yml
echo "MYBASTION_HOSTNAME=bastion.example.com" > .env   # optional
docker compose up -d
docker compose logs mybastion     # the first admin API key (shown once)
```

Open `https://<host>:8089` and create your admin account there with that key.
From then on you sign in with your email and password; see
[Password accounts](roles-and-access-control.md#password-accounts).

- **The image.** Compose pulls `ghcr.io/stevenfoong/mybastion:latest`, or
  the version in `MYBASTION_VERSION` (for example `2.0.2`); releases publish
  amd64 and arm64. To build it yourself instead, run the same steps in a
  clone of the repository with `docker compose build` before `up`. The build
  compiles guacd and My Bastion: allow 15 to 30 minutes and a few GB of
  disk.
- **The configuration.** The image's own is
  [`contrib/docker/mybastion.toml`](../contrib/docker/mybastion.toml). On
  first start the container copies it to `/etc/mybastion/mybastion.toml` in
  the config volume and runs with it. To change it, see
  [Changing the configuration](#changing-the-configuration). A new image does
  not change the copy in the volume; compare yours with the new default after
  an upgrade.
- **Networks.** Sessions may only reach the networks in
  `ssh_allowed_networks`, `rdp_allowed_networks` and `vnc_allowed_networks`.
  The default outside Docker is localhost, which inside a container is the
  container itself, so the image's configuration lists the private ranges
  (10/8, 172.16/12, 192.168/16). Narrow them to where your machines are.
- **HTTPS.** On first start the container makes its own self-signed
  certificate (named by `MYBASTION_HOSTNAME`) in the `mybastion-config`
  volume, for port 8089 and for the link to guacd. Put your own
  `cert.pem`/`key.pem` there, or a reverse proxy in front (proxy to
  `https://<host>:8089`, with WebSocket upgrades; see
  [Reverse proxies](reverse-proxies.md)) and set `trusted_proxies`.
- **Volumes.** Keep them: `docker compose down` keeps volumes,
  `docker compose down -v` deletes them.

  | Volume | Holds |
  |---|---|
  | `mybastion-config` | `/etc/mybastion`: the key that unlocks stored passwords (`kek`) and the TLS certificate. Without it, the stored passwords cannot be read. |
  | `mybastion-data` | users, sessions, the audit log, and the encrypted connections (`secrets.db`) |
  | `mybastion-recordings` | session recordings |
  | `mybastion-drives` | file-transfer drives |

  Back up `mybastion-config` and `mybastion-data`, and keep the two apart:
  the key and the data it unlocks should not sit in one backup.
- **Port, version, hostname and the OIDC secret** go in `.env` next to the
  compose file, all optional: see [Settings in .env](#settings-in-env).
- **More admin keys:**
  `docker compose exec mybastion /opt/mybastion/bin/mybastion --config /etc/mybastion/mybastion.toml add-admin --name my-admin`.
- **Updating:** `docker compose pull && docker compose up -d` (with
  `MYBASTION_VERSION` set, change it first). Building yourself: `git pull`,
  then `docker compose up -d --build`.

Web browser sessions (`[web]`) also need a seccomp profile that lets
Chromium's sandbox start: Docker's default profile blocks the namespaces
the sandbox uses. Docker takes seccomp profiles from the host only, so the
image carries one to copy out
(`docker compose cp mybastion:/opt/mybastion/seccomp-chromium.json .`);
then uncomment `security_opt` in `docker-compose.yml` and run
`docker compose up -d`. SSH, RDP and VNC sessions don't need it. The
profile is Docker's default with only that change; see
[Web sessions: Running under Docker](web-sessions.md#running-under-docker).

### Settings in .env

Compose reads a file named `.env` next to `docker-compose.yml`. Every setting
in it is optional, and My Bastion starts without the file. To start from the
commented example:

```bash
curl -fsSL -o .env https://raw.githubusercontent.com/stevenfoong/my-bastion/main/.env.example
chmod 600 .env
```

| Variable | Default | When to set it |
|---|---|---|
| `MYBASTION_DATA` | none (Docker volumes) | Before the first start, to keep the data in a folder such as `/data/mybastion`. The setup script sets it and creates the folders. Setting it later starts empty: nothing is moved from the volumes. |
| `MYBASTION_HOSTNAME` | `mybastion` | Recommended, before the first start: the name or IP address you open in the browser. It goes in the self-signed certificate, which is made once. |
| `MYBASTION_VERSION` | `latest` | To stay on one release, such as `2.0.2`. |
| `MYBASTION_PORT` | `8089` | When 8089 is taken. `127.0.0.1:8089` listens on this machine only, for a reverse proxy on it. |
| `OIDC_CLIENT_SECRET` | none | Single sign-on only, with `[oidc]` in `mybastion.toml`. Not needed when you set it up on the Admin page. |
| `RUST_LOG` | `info` | `debug` when troubleshooting. |

- After a change, run `docker compose up -d`. `docker compose restart` does
  not read `.env` again.
- Put single quotes around secrets (`OIDC_CLIENT_SECRET='...'`): outside them,
  Compose gives `$` a meaning.
- Compose passes the container only the variables `docker-compose.yml` names.
  Anything else, such as the allowed networks, goes in `mybastion.toml`.
- To put a new `MYBASTION_HOSTNAME` in the self-signed certificate later,
  remove the old certificate first. The next start makes a new one:

  ```bash
  docker compose exec mybastion rm /etc/mybastion/tls/cert.pem
  docker compose up -d
  ```

### Changing the configuration

With a data folder (`MYBASTION_DATA`), edit `config/mybastion.toml` in it (with `sudo`), then run `docker compose restart mybastion`.

Otherwise, run these in the directory that holds `docker-compose.yml`, with the container running:

1. Copy the configuration out of the container:

   ```bash
   docker compose cp mybastion:/etc/mybastion/mybastion.toml .
   ```

2. Edit `mybastion.toml`. For example, to let SSH sessions reach one network and one public server:

   ```toml
   ssh_allowed_networks = ["192.168.10.0/24", "203.0.113.10/32"]
   ```

3. In `docker-compose.yml`, under `volumes:`, remove the `# ` in front of these lines, so that they read:

   ```yaml
         - type: bind
           source: ./mybastion.toml
           target: /etc/mybastion/mybastion.toml
           read_only: true
           bind:
             create_host_path: false
   ```

4. Recreate the container with your file mounted. Connections, users and recordings are kept:

   ```bash
   docker compose up -d
   ```

After later edits to `mybastion.toml`, `docker compose restart mybastion` is enough. If the container does not come back, `docker compose logs mybastion` names the mistake. Keep the file readable by everyone (`chmod 644`), since the container runs as its own user, and put secrets such as `OIDC_CLIENT_SECRET` in `.env` instead.

### Coming from Guacamole

My Bastion runs its own guacd inside the container, so it can run next to an
existing Guacamole without touching it. To bring the Guacamole connections
over, dump its connection tables and import them (see [Migration](migration.md)):

```bash
mysqldump -u guacamole_user -p guacamole_db \
  guacamole_connection guacamole_connection_parameter guacamole_connection_group \
  > guacamole-dump.sql
docker compose cp guacamole-dump.sql mybastion:/tmp/guacamole-dump.sql
docker compose exec mybastion /opt/mybastion/bin/mybastion \
  --config /etc/mybastion/mybastion.toml \
  import-guacamole --file /tmp/guacamole-dump.sql --folder guacamole --dry-run
```

Run it again without `--dry-run` to write the connections.

### docker run

Without Compose, the same pieces by hand:

```bash
docker run -d --name mybastion -p 8089:8089 \
  -e MYBASTION_HOSTNAME=bastion.example.com \
  -v mybastion-config:/etc/mybastion \
  -v mybastion-data:/var/lib/mybastion \
  -v mybastion-recordings:/var/lib/mybastion/recordings \
  -v mybastion-drives:/opt/mybastion/drives \
  ghcr.io/stevenfoong/mybastion:latest
```

It runs with the image's own configuration. For one of yours, add
`-v "$PWD/mybastion.toml:/etc/mybastion/mybastion.toml:ro"`; for web
sessions, `--security-opt seccomp=seccomp-chromium.json` (both copied out of
the image as above, with `docker cp`).

## Option D: RPM package (build from source)

Pre-built RPM packages are not currently provided. An RPM spec file (`mybastion.spec`) and build script (`build-rpm.sh`) are included for Red Hat / Fedora / Rocky Linux based systems. You will need FreeRDP 3.x development headers installed.

```bash
# Install build dependencies (example for Rocky/RHEL 9)
sudo dnf install -y epel-release
sudo dnf config-manager --set-enabled crb
sudo dnf install -y gcc gcc-c++ make git autoconf automake libtool \
    freerdp-devel cairo-devel libjpeg-turbo-devel libpng-devel libwebp-devel \
    libssh2-devel openssl-devel libvncserver-devel pango-devel \
    pulseaudio-libs-devel rpm-build

# Build the RPM
bash build-rpm.sh
sudo rpm -i mybastion-*.rpm
```

RPM builds are untested — contributions and feedback are welcome.

## Option E: Development

```bash
# Clone guacamole-server alongside mybastion
git clone https://github.com/apache/guacamole-server.git ../guacamole-server

# Install build deps, build guacd, build + run mybastion
./dev.sh deps
./dev.sh build-guacd
./dev.sh start
```

For development with TLS:

```bash
./dev.sh generate-cert

cat > config.local.toml <<EOF
[tls]
cert_path = "cert.pem"
key_path = "key.pem"
guacd_cert_path = "cert.pem"
EOF

./dev.sh start
```

## Other Linux distributions

My Bastion is built and tested against Debian 13 (Trixie). On other Linux
distributions the FreeRDP ABI is typically different, and the prebuilt
`.deb` will fail at runtime even if it installs cleanly. The most common
symptom is RDP sessions working visually but drive redirection and audio
failing with messages in the guacd log like:

```
Cannot create static channel "rdpdr": failed to load "guac-common-svc" plugin for FreeRDP.
Cannot create static channel "rdpsnd": failed to load "guac-common-svc" plugin for FreeRDP.
```

That is FreeRDP's plugin loader silently failing symbol resolution
against a different FreeRDP version than what guacd was compiled against.

### Recommended: Docker (Option C above)

The Docker image bundles guacd, FreeRDP, and all dependencies as a single
artifact and runs cleanly on any host that can run a recent Docker
daemon. This is the supported path for Ubuntu, RHEL/Rocky/Alma, Arch,
and any other non-Debian-13 distribution.

```bash
docker pull ghcr.io/stevenfoong/mybastion:latest
```

See [Option C: Docker](#option-c-docker) above for the full setup.

### Untested: building from source on Ubuntu 24.04 LTS

If you really need a bare-metal install on Ubuntu 24.04, you can build
locally, but be aware that **Ubuntu 24.04 ships FreeRDP 3.5.1**, which
is older than what our `patches/` directory targets (FreeRDP 3.15+ as
shipped by Debian 13). The patches will fail to apply or apply against
the wrong lines.

Two options:

**Option 1: skip the patches and build against system FreeRDP 3.5.**

```bash
# Build deps
sudo apt-get install -y \
    git build-essential autoconf automake libtool pkg-config cmake \
    libcairo2-dev libjpeg-dev libpng-dev libwebp-dev libssh2-1-dev \
    libssl-dev libvncserver-dev libpango1.0-dev libpulse-dev \
    libavcodec-dev libavformat-dev libavutil-dev libswscale-dev \
    libtelnet-dev libwebsockets-dev freerdp3-dev uuid-dev \
    chromium-browser tigervnc-standalone-server cryptsetup \
    curl ca-certificates

# Rust toolchain (1.96+ required for rusqlite 0.40 build)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y

# Build guacd against system FreeRDP 3.5 (skip our 3.15+ patches)
git clone https://github.com/stevenfoong/my-bastion.git
git clone https://github.com/apache/guacamole-server.git
cd guacamole-server
git checkout 6719b20d   # same pin mybastion uses
autoreconf -fi
./configure --prefix=/opt/mybastion --with-rdp
make -j"$(nproc)"
sudo make install

# Build mybastion
cd ../mybastion
cargo build --release
bash build-deb.sh
sudo dpkg -i ../mybastion_*_amd64.deb
```

Drive redirection, audio, and clipboard should work. The 3.15-specific
bugs our patches address are not present in 3.5.x, so the unpatched
build is fine for that vintage of FreeRDP.

**Option 2: install FreeRDP 3.15+ from a third-party source** (e.g. a
PPA or build from source) and then run `install.sh` normally. Out of
scope for this guide.

Both paths are **untested by us**: we don't run CI against Ubuntu 24.04
and we don't ship `.deb`s for it. Issues experienced on Ubuntu will be
triaged as best-effort and will generally close with a pointer back to
the Docker image. If you do run My Bastion on Ubuntu successfully (or
unsuccessfully), reports via GitHub issues are welcome and help inform
whether we eventually add a CI target.

### Other distributions

For RPM-based distros see [Option D: RPM package (build from source)](#option-d-rpm-package-build-from-source).
For everything else, the Docker image is the path of least resistance.

## System dependencies

For bare-metal installs, My Bastion requires:

- **Rust toolchain** (1.75+)
- **guacd** (built from guacamole-server source)
- **Xvnc** (tigervnc-standalone-server) — for web browser sessions
- **Chromium** — for web browser sessions
- **cryptsetup** — for LUKS encrypted drive storage
- **Build libraries** for guacd: libcairo2, libjpeg, libpng, libwebp, libssh2, libssl, libvncserver, libpango, libpulse, ffmpeg, freerdp3

See `install.sh` for the full package list.

## guacamole-server patches

guacd requires patches to build and run correctly with FreeRDP 3.15+ as shipped in Debian 13. These patches are in the `patches/` directory and are applied automatically by all build scripts.

The patches fix:
1. **Autoconf `-Werror` vs deprecated FreeRDP headers** — FreeRDP 3.15 deprecates `codecs_free()`, breaking compile tests
2. **Deprecated function pointer API** — replaces `->input->MouseEvent()` etc. with safe FreeRDP 3.x functions
3. **NULL pointer dereference** — FreeRDP 3.x fires PubSub events before `guac_rdp_disp` is allocated
4. **Struct layout mismatch** — channel source files missing `config.h` see wrong field offsets when SSH support is enabled
