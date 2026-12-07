# Changed for My Bastion (2026). Derived from sol1/rustguac, Apache-2.0; see NOTICE.
# =============================================================================
# Multi-stage Dockerfile for mybastion
#
# Stages:
#   1. guacd-builder  — compile guacd from guacamole-server source
#   2. rust-builder   — compile mybastion binary
#   3. runtime        — minimal image with both binaries + runtime deps
#
# Build:
#   docker build -t mybastion .
#
# Run:
#   docker run -d -p 8089:8089 mybastion
#
# Run with VDI (Docker desktop containers):
#   docker run -d -p 8089:8089 \
#     -v /var/run/docker.sock:/var/run/docker.sock \
#     --group-add $(getent group docker | cut -d: -f3) \
#     mybastion
#
# The image runs both guacd and mybastion under a simple entrypoint script.
# =============================================================================

# ---------------------------------------------------------------------------
# Stage 1: Build guacd from source
# ---------------------------------------------------------------------------
FROM debian:trixie-slim AS guacd-builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    autoconf automake libtool pkg-config make gcc g++ git ca-certificates \
    libcairo2-dev libjpeg-dev libpng-dev libwebp-dev \
    libssh2-1-dev libssl-dev libvncserver-dev \
    libpango1.0-dev libpulse-dev \
    libavcodec-dev libavformat-dev libavutil-dev libswscale-dev \
    libcunit1-dev libtelnet-dev libwebsockets-dev \
    uuid-dev freerdp3-dev libspice-client-glib-2.0-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
# Pin to known-good commit to avoid upstream -Werror breakage
RUN git clone https://github.com/apache/guacamole-server.git \
    && cd guacamole-server && git checkout 6719b20d

# Apply patches for FreeRDP 3.x / Debian 13 compatibility
COPY patches/ /build/patches/
COPY scripts/check-guacd-plugins.sh /build/
WORKDIR /build/guacamole-server
RUN for patch in /build/patches/*.patch; do \
        [ -f "$patch" ] || continue; \
        echo "Applying patch: $(basename "$patch")"; \
        git apply "$patch"; \
    done

RUN autoreconf -fi

WORKDIR /build/guacd-build
RUN /build/guacamole-server/configure \
        --prefix=/opt/mybastion \
        --with-ssh \
        --with-vnc \
        --with-rdp \
        --with-spice \
        --without-telnet \
        --disable-kubernetes \
        --disable-guaclog \
        --disable-guacclip \
        --disable-static \
    && make -j"$(nproc)" \
    && make install \
    && bash /build/check-guacd-plugins.sh /opt/mybastion/lib \
    && mkdir -p /opt/mybastion/lib/freerdp3 \
    && cp /opt/mybastion/lib/libguac*.so* /opt/mybastion/lib/freerdp3/ \
    && { cp /usr/lib/x86_64-linux-gnu/freerdp3/libguac*.so* /opt/mybastion/lib/freerdp3/ 2>/dev/null || true; }

# ---------------------------------------------------------------------------
# Stage 2: Build mybastion
# ---------------------------------------------------------------------------
FROM rust:1-bookworm AS rust-builder

WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY build.rs ./
COPY src/ src/
COPY docs/ docs/
COPY static/ static/

RUN cargo build --release

# ---------------------------------------------------------------------------
# Stage 2b: Build the database proxy (Go, cgo for the PostgreSQL parser)
# ---------------------------------------------------------------------------
# Keep in step with the go line in dbproxy/go.mod (the TiDB parser needs 1.27.3+).
FROM golang:1.27-bookworm AS go-builder

WORKDIR /build
COPY dbproxy/ ./
RUN go build -trimpath -ldflags "-s -w" -o mybastion-dbproxy .

# ---------------------------------------------------------------------------
# Stage 3: Runtime image
# ---------------------------------------------------------------------------
FROM debian:trixie-slim AS runtime

# Runtime libraries for guacd
RUN apt-get update && apt-get install -y --no-install-recommends \
    libcairo2 libjpeg62-turbo libpng16-16t64 libwebp7 \
    libssh2-1 libssl3t64 libvncclient1 \
    libpango-1.0-0 libpulse0 \
    libspice-client-glib-2.0-8 \
    libavcodec61 libavformat61 libavutil59 libswscale8 \
    libtelnet2 libwebsockets19t64 \
    libfreerdp3-3 libfreerdp-client3-3 libwinpr3-3 \
    # Xvnc + Chromium for web browser sessions
    tigervnc-standalone-server \
    chromium chromium-sandbox \
    x11-utils \
    # Minimal runtime utilities
    ca-certificates \
    tini \
    && rm -rf /var/lib/apt/lists/*

# Install guacd
COPY --from=guacd-builder /opt/mybastion/sbin/ /opt/mybastion/sbin/
# guacenc converts recordings to video for MP4 downloads
COPY --from=guacd-builder /opt/mybastion/bin/guacenc /opt/mybastion/bin/guacenc
COPY --from=guacd-builder /opt/mybastion/lib/ /opt/mybastion/lib/

# Install mybastion binary
COPY --from=rust-builder /build/target/release/mybastion /opt/mybastion/bin/mybastion
# The database proxy: run it as its own container from this image, e.g.
# `--entrypoint /opt/mybastion/bin/mybastion-dbproxy` (docs/database-proxy.md)
COPY --from=go-builder /build/mybastion-dbproxy /opt/mybastion/bin/mybastion-dbproxy

# Install static web assets
COPY static/ /opt/mybastion/static/

# Seccomp profile that lets Chromium's sandbox start, for web sessions. Docker
# takes seccomp profiles from the host only, so it is here to be copied out
# (docker compose cp mybastion:/opt/mybastion/seccomp-chromium.json .) and
# passed back with --security-opt seccomp=... (see docs/web-sessions.md).
COPY contrib/docker/seccomp-chromium.json /opt/mybastion/seccomp-chromium.json

# Library path for guacd
RUN echo "/opt/mybastion/lib" > /etc/ld.so.conf.d/mybastion.conf && ldconfig

# FreeRDP plugin setup: guacd loads "guac-common-svc" by name, which FreeRDP
# resolves to "guac-common-svc.so" in its plugin path. The build installs it as
# "libguac-common-svc-client.so", so we create a symlink with the expected name.
# We also ensure the system FreeRDP plugin dir exists and contains the plugins.
RUN mkdir -p /usr/lib/x86_64-linux-gnu/freerdp3 && \
    if [ -d /opt/mybastion/lib/freerdp3 ]; then \
        cp /opt/mybastion/lib/freerdp3/*.so* /usr/lib/x86_64-linux-gnu/freerdp3/ 2>/dev/null; \
        ln -sf libguac-common-svc-client.so /opt/mybastion/lib/freerdp3/guac-common-svc.so; \
        ln -sf libguac-common-svc-client.so /usr/lib/x86_64-linux-gnu/freerdp3/guac-common-svc.so; \
        echo "FreeRDP plugins installed:"; \
        ls /usr/lib/x86_64-linux-gnu/freerdp3/guac* /opt/mybastion/lib/freerdp3/guac-common-svc.so 2>/dev/null; \
    fi

# Create writable runtime directories
RUN mkdir -p /var/lib/mybastion /var/lib/mybastion/recordings /etc/mybastion/tls \
    /opt/mybastion/certs /opt/mybastion/drives /opt/mybastion/scripts \
    /opt/mybastion/vdi-homes

# Chromium policy: web session hardening.
# DeveloperToolsAvailability=0: CDP needed for login scripts. Users can't reach DevTools
# through the UI anyway — chrome://* is in URLBlocklist.
RUN mkdir -p /etc/chromium/policies/managed && \
    echo '{"AllowFileSelectionDialogs": false, "PasswordManagerEnabled": true, "ImportSavedPasswords": false, "DeveloperToolsAvailability": 0, "DownloadRestrictions": 3, "PrintingEnabled": false, "EditBookmarksEnabled": false, "BrowserSignin": 0, "SyncDisabled": true, "ExtensionInstallBlocklist": ["*"], "URLBlocklist": ["file://*", "chrome://*", "chrome-extension://*", "view-source:*", "javascript:*"], "URLAllowlist": ["chrome://policy"]}' \
    > /etc/chromium/policies/managed/mybastion.json

# Create non-root user with a real home directory (Chromium crashpad needs it).
# The id is fixed at what every release so far got: volumes and data folders
# (MYBASTION_DATA, install-docker.sh) belong to it.
RUN groupadd -r -g 996 mybastion && useradd -r -u 996 -g mybastion -m -d /home/mybastion -s /bin/sh mybastion

# The self-signed TLS certificate (HTTPS and the link to guacd) is made by the
# entrypoint on first start, in the /etc/mybastion volume: one made here would
# put the same private key in every copy of the image.

# Default config, copied to /etc/mybastion/mybastion.toml on first start
# unless one is there (the volume) or mounted. The same file as
# contrib/docker/mybastion.toml, so the image runs without one of yours.
COPY contrib/docker/mybastion.toml /opt/mybastion/mybastion.toml.default

# Set ownership so the non-root user can write to runtime dirs.
# /etc/mybastion is chowned (not recursive) so the entrypoint can create
# mybastion.toml there; subdirs are chowned recursively for data, certs, etc.
RUN chown mybastion:mybastion /opt/mybastion /etc/mybastion && \
    chown -R mybastion:mybastion /var/lib/mybastion /var/lib/mybastion/recordings \
    /etc/mybastion/tls /opt/mybastion/certs /opt/mybastion/drives \
    /opt/mybastion/scripts /opt/mybastion/vdi-homes /opt/mybastion/mybastion.toml.default

COPY entrypoint.sh /opt/mybastion/entrypoint.sh
COPY LICENSE NOTICE /opt/mybastion/
RUN chmod +x /opt/mybastion/entrypoint.sh

WORKDIR /opt/mybastion
EXPOSE 8089
# /etc/mybastion holds the config and the KEK: keep it on its own volume, apart
# from the data in /var/lib/mybastion (secrets.db cannot be opened without the KEK).
VOLUME ["/etc/mybastion", "/var/lib/mybastion", "/var/lib/mybastion/recordings", "/opt/mybastion/drives", "/opt/mybastion/vdi-homes"]

ENV RUST_LOG=info
ENV GUACD_LOG_LEVEL=info
ENV HOME=/home/mybastion

USER mybastion
ENV TINI_KILL_PROCESS_GROUP=1
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["/opt/mybastion/entrypoint.sh"]
