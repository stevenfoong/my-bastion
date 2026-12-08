#!/usr/bin/env bash
#
# Set up My Bastion with Docker Compose, in the current folder:
#
#   mkdir mybastion && cd mybastion
#   curl -fsSLO https://raw.githubusercontent.com/stevenfoong/my-bastion/main/install-docker.sh
#   bash install-docker.sh
#
# It downloads docker-compose.yml, asks where to keep the data and for the
# settings (Enter takes the default), creates the data folders and .env, and
# starts My Bastion if you want it to. Run it again in the same folder to
# change a setting or move to the newest version; the data is kept.
#
# Uses sudo when not run as root. See docs/installation.md (Option C).

set -uo pipefail

REPO=stevenfoong/my-bastion
IMAGE=ghcr.io/stevenfoong/mybastion
# Another compose file, for testing (file:// works).
COMPOSE_URL="${MYBASTION_COMPOSE_URL:-https://raw.githubusercontent.com/$REPO/main/docker-compose.yml}"
# The user the container runs as (Dockerfile): it must own the data folders.
CONTAINER_ID=996
ENV_KEYS="MYBASTION_DATA MYBASTION_HOSTNAME MYBASTION_VERSION MYBASTION_PORT OIDC_CLIENT_SECRET RUST_LOG"
ENV_HEADER="# Written by install-docker.sh. After a change: docker compose up -d"

SUDO=()
DOCKER=(docker)
TMP=

if [ -t 1 ]; then
    GREEN=$'\e[32m' RED=$'\e[31m' BOLD=$'\e[1m' OFF=$'\e[0m'
else
    GREEN='' RED='' BOLD='' OFF=''
fi
title() { printf '\n%s%s%s\n' "$BOLD" "$1" "$OFF"; }
ok() { printf '  [%sSUCCESS%s] %s\n' "$GREEN" "$OFF" "$1"; }
failed() { printf '  [%sFAILED%s]  %s\n' "$RED" "$OFF" "$1"; }
die() {
    failed "$1"
    shift
    [ $# = 0 ] || printf '            %s\n' "$@"
    exit 1
}

# ask VAR "Question" "default" [hidden]
ask() {
    local answer='' hint=''
    [ -z "$3" ] || hint=" [$3]"
    printf '  %s%s: ' "$2" "$hint"
    if [ "${4:-}" = hidden ]; then
        IFS= read -rs answer <&3 || { echo; die "No answer: run this script in a terminal."; }
        echo
    else
        IFS= read -r answer <&3 || { echo; die "No answer: run this script in a terminal."; }
    fi
    printf -v "$1" '%s' "${answer:-$3}"
}

# confirm "Question" y|n (the default)
confirm() {
    local reply hint='y/N'
    [ "$2" = n ] || hint='Y/n'
    while :; do
        ask reply "$1 ($hint)" ''
        case "${reply:-$2}" in
            [Yy] | [Yy][Ee][Ss]) return 0 ;;
            [Nn] | [Nn][Oo]) return 1 ;;
        esac
    done
}

# The value of a setting in the .env that is already here, without quotes.
old_env() {
    [ -f .env ] || return 0
    sed -n "s/^$1=//p" .env | tail -n 1 | sed "s/^'\(.*\)'\$/\1/; s/^\"\(.*\)\"\$/\1/"
}

# The newest release, from where GitHub's "latest release" page points.
latest_version() {
    local url
    url=$(curl -fsS --max-time 20 -o /dev/null -w '%{redirect_url}' "https://github.com/$REPO/releases/latest" 2>/dev/null)
    case "$url" in
        */tag/v[0-9]*) echo "${url##*/tag/v}" ;;
    esac
}

# This machine's own address, as a default for the name opened in the browser.
own_address() {
    ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") {print $(i + 1); exit}}'
}

valid_port() {
    local port=$1
    if [[ $port == *:* ]]; then
        [[ ${port%:*} =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || return 1
        port=${port##*:}
    fi
    [[ $port =~ ^[1-9][0-9]{0,4}$ ]] && [ "$port" -le 65535 ]
}

check_docker() {
    title "Docker"
    if ! command -v docker >/dev/null; then
        echo "  Docker is not installed on this machine."
        if ! confirm "Install it now with Docker's own installer (get.docker.com)?" y; then
            die "Docker is needed." "Install it, then run this script again:" "curl -fsSL https://get.docker.com | sudo sh"
        fi
        curl -fsSL -o "$TMP/get-docker.sh" https://get.docker.com || die "Could not download Docker's installer."
        ${SUDO[@]+"${SUDO[@]}"} sh "$TMP/get-docker.sh" </dev/null || die "Docker's installer failed; its messages are above."
        hash -r
    fi
    if ! docker info >/dev/null 2>&1; then
        DOCKER=(${SUDO[@]+"${SUDO[@]}"} docker)
        "${DOCKER[@]}" info >/dev/null 2>&1 || die "Docker is installed but not answering." \
            "Start it (sudo systemctl start docker), then run this script again."
    fi
    "${DOCKER[@]}" compose version >/dev/null 2>&1 || die "Docker is here, but not Docker Compose v2." \
        "Install the docker-compose-plugin package (docker-compose on Debian 13), then run this script again."
    ok "Docker $("${DOCKER[@]}" version --format '{{.Server.Version}}'), Compose $("${DOCKER[@]}" compose version --short)"
}

get_compose_file() {
    local saved
    title "Compose file"
    curl -fsSL -o "$TMP/docker-compose.yml" "$COMPOSE_URL" || die "Could not download $COMPOSE_URL"
    if [ -f docker-compose.yml ] && ! cmp -s docker-compose.yml "$TMP/docker-compose.yml"; then
        grep -q "$IMAGE" docker-compose.yml || die "The docker-compose.yml in this folder belongs to something else." \
            "Run this script in a new, empty folder."
        echo "  This folder has a My Bastion docker-compose.yml that differs from the newest one."
        saved="docker-compose.yml.$(date +%Y%m%d-%H%M%S)"
        if confirm "Replace it? Yours is kept as $saved" n; then
            cp -p docker-compose.yml "$saved" || die "Could not write $PWD/$saved"
        else
            grep -q 'MYBASTION_DATA' docker-compose.yml || die "Your docker-compose.yml is too old to take a data folder." \
                "Run this script again and replace it."
            ok "Kept your $PWD/docker-compose.yml"
            return
        fi
    fi
    cat "$TMP/docker-compose.yml" >docker-compose.yml || die "Could not write $PWD/docker-compose.yml"
    ok "Downloaded $PWD/docker-compose.yml"
}

ask_data_folder() {
    local old
    old=$(old_env MYBASTION_DATA)
    title "Data folder"
    # An install that keeps its data in Docker volumes would seem to lose it.
    if [ -z "$old" ] && "${DOCKER[@]}" volume ls -q | grep -Eq '(^|_)mybastion-config$'; then
        echo "  This machine already has My Bastion data in Docker volumes (mybastion-config)."
        echo "  This script starts an empty My Bastion in a folder; the volumes are left as they are."
        confirm "Start an empty one?" n || die "Stopped; nothing was started." \
            "To update the one you have, run in its folder: docker compose pull && docker compose up -d"
    fi
    while :; do
        ask DATA "Where to keep the data (created if missing)" "${old:-/data/mybastion}"
        while [[ $DATA == ?*/ ]]; do DATA=${DATA%/}; done
        if ! [[ $DATA =~ ^/[A-Za-z0-9._/-]+$ ]] || [[ $DATA/ == */../* ]]; then
            echo "  Give a full path such as /data/mybastion: letters, digits and . _ - only."
        elif [ -n "$old" ] && [ "$DATA" != "$old" ]; then
            echo "  The data in $old is not moved: My Bastion starts empty in $DATA."
            confirm "Use $DATA?" n && break
        else
            break
        fi
    done
}

ask_settings() {
    local old_name version old_secret default
    title "Settings (press Enter for the default)"

    old_name=$(old_env MYBASTION_HOSTNAME)
    default=${old_name:-$(own_address)}
    while :; do
        ask NAME "Name or IP address you will open in the browser" "${default:-mybastion}"
        [[ $NAME =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]] && break
        echo "  A host name or IPv4 address only, without https:// or a port."
    done
    if [ -n "$old_name" ] && [ "$NAME" != "$old_name" ]; then
        echo "  The TLS certificate keeps the old name; docs/installation.md says how to renew it."
    fi

    version=$(latest_version)
    if [ -z "$version" ]; then
        version=$(old_env MYBASTION_VERSION)
        version=${version:-latest}
        echo "  Could not ask GitHub for the newest version."
    fi
    while :; do
        ask VERSION "Version" "$version"
        [[ $VERSION =~ ^v[0-9] ]] && VERSION=${VERSION#v}
        [[ $VERSION =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]*$ ]] && break
        echo "  A version such as $version, or latest."
    done

    default=$(old_env MYBASTION_PORT)
    while :; do
        ask PORT "Port (127.0.0.1:8089 for a reverse proxy on this machine)" "${default:-8089}"
        valid_port "$PORT" && break
        echo "  A port from 1 to 65535, with an IPv4 address and : in front if you like."
    done

    old_secret=$(old_env OIDC_CLIENT_SECRET)
    default='Enter for none'
    [ -z "$old_secret" ] || default='Enter keeps the current one'
    while :; do
        ask SECRET "Single sign-on (OIDC) client secret, not shown as you type ($default)" '' hidden
        SECRET=${SECRET:-$old_secret}
        # .env holds it in single quotes.
        case "$SECRET" in
            *\'* | *\\) echo "  A secret with ' in it or \\ at the end cannot go in .env." ;;
            *) break ;;
        esac
        old_secret=
    done

    default=$(old_env RUST_LOG)
    while :; do
        ask LOG "Log detail (error, warn, info, debug, trace)" "${default:-info}"
        # Anything else already in .env (such as a filter) stays allowed.
        case "$LOG" in error | warn | info | debug | trace | "$default") break ;; esac
    done
}

make_folders() {
    local dir owner sub
    if ! ${SUDO[@]+"${SUDO[@]}"} test -d "$DATA"; then
        # Parents as usual; the folder itself is root's alone, as the key to
        # the stored passwords is in it. (Docker mounts what is inside.)
        ${SUDO[@]+"${SUDO[@]}"} mkdir -p "$DATA" && ${SUDO[@]+"${SUDO[@]}"} chmod 700 "$DATA" || die "Could not create $DATA"
    fi
    ok "Folder $DATA"
    for sub in config data recordings drives; do
        dir=$DATA/$sub
        if ${SUDO[@]+"${SUDO[@]}"} test -e "$dir"; then
            owner=$(${SUDO[@]+"${SUDO[@]}"} stat -c %u "$dir")
            # Not ours and not empty: some other program's. Leave it alone.
            if [ "$owner" != "$CONTAINER_ID" ] && [ -n "$(${SUDO[@]+"${SUDO[@]}"} ls -A "$dir")" ]; then
                die "$dir already holds something else." "Run this script again with another data folder."
            fi
        fi
        ${SUDO[@]+"${SUDO[@]}"} install -d -m 700 -o "$CONTAINER_ID" -g "$CONTAINER_ID" "$dir" || die "Could not create $dir"
        ok "Folder $dir"
    done
}

write_env() {
    local key pattern
    # Lines for anything else that was in .env are kept.
    pattern="^(${ENV_KEYS// /|})="
    (
        umask 077
        {
            echo "$ENV_HEADER"
            echo "MYBASTION_DATA=$DATA"
            echo "MYBASTION_HOSTNAME=$NAME"
            echo "MYBASTION_VERSION=$VERSION"
            echo "MYBASTION_PORT=$PORT"
            [ -z "$SECRET" ] || echo "OIDC_CLIENT_SECRET='$SECRET'"
            echo "RUST_LOG=$LOG"
            [ ! -f .env ] || grep -Ev "$pattern" .env | grep -Fxv "$ENV_HEADER"
            true
        } >"$TMP/env"
        [ -e .env ] || : >.env
        chmod 600 .env && cat "$TMP/env" >.env
    ) || die "Could not write $PWD/.env"
    ok "Settings $PWD/.env"
    # What Compose makes of the two files together.
    "${DOCKER[@]}" compose config >"$TMP/config" 2>"$TMP/config.err" || die "Docker Compose does not accept the files:" "$(cat "$TMP/config.err")"
    for key in config data recordings drives; do
        grep -Fq "source: $DATA/$key" "$TMP/config" || die "docker-compose.yml does not use $DATA/$key." \
            "Run this script again and replace docker-compose.yml."
    done
    ok "Docker Compose accepts the files"
}

start() {
    local first=1 url i key=''
    ! ${SUDO[@]+"${SUDO[@]}"} test -e "$DATA/data/mybastion.db" || first=
    title "Starting My Bastion (the first download is about 1 GB unpacked)"
    "${DOCKER[@]}" compose pull || die "Could not download $IMAGE:$VERSION" "Docker's message is above."
    "${DOCKER[@]}" compose up -d --no-build || die "Docker Compose could not start it." "Its message is above."
    case "$PORT" in
        0.0.0.0:*) url="https://127.0.0.1:${PORT##*:}/" ;;
        *:*) url="https://$PORT/" ;;
        *) url="https://127.0.0.1:$PORT/" ;;
    esac
    for ((i = 0; i < 60; i++)); do
        curl -fsk --noproxy '*' --max-time 5 -o /dev/null "$url" && break
        sleep 1
    done
    if [ "$i" = 60 ]; then
        "${DOCKER[@]}" compose logs --tail 30 mybastion
        die "My Bastion does not answer on $url" "Its last log lines are above."
    fi
    ok "My Bastion $VERSION is running"

    echo
    case "$PORT" in
        127.*:*) echo "  Open:    through your reverse proxy, to https://$PORT" ;;
        *) echo "  Open:    https://$NAME:${PORT##*:}  (your browser warns about the self-signed certificate)" ;;
    esac
    if [ -n "$first" ]; then
        key=$("${DOCKER[@]}" compose logs --no-log-prefix mybastion 2>/dev/null | sed -n 's/^.*API Key: *//p' | tr -d '\r' | tail -n 1)
        if [ -n "$key" ]; then
            echo "  API key: $BOLD$key$OFF"
            echo "           Save it now: it is made only once. The page asks for it to create your account."
        else
            echo "  API key: ${DOCKER[*]} compose logs mybastion"
        fi
    fi
}

main() {
    # Answers come from the terminal even when the script itself is piped in.
    if [ -f "$0" ]; then
        exec 3<&0
    else
        { exec 3</dev/tty; } 2>/dev/null || die "Run this script in a terminal."
    fi
    [ "$(uname -s)" = Linux ] || die "This script is for Linux servers."
    command -v curl >/dev/null || die "curl is needed. Install it, then run this script again."
    if [ "$(id -u)" != 0 ]; then
        command -v sudo >/dev/null || die "Run this script as root (sudo is not installed)."
        SUDO=(sudo)
    fi
    TMP=$(mktemp -d) || exit 1
    trap 'rm -rf "$TMP"' EXIT

    echo "${BOLD}My Bastion: Docker setup in $PWD$OFF"
    check_docker
    get_compose_file
    ask_data_folder
    ask_settings
    title "Creating the folders and .env"
    make_folders
    write_env

    echo
    if confirm "Start My Bastion now with docker compose?" y; then
        start
    else
        title "Ready. To start it yourself:"
        echo "  cd $PWD"
        echo "  ${DOCKER[*]} compose up -d"
        echo "  ${DOCKER[*]} compose logs mybastion     # the first admin API key"
        echo
        case "$PORT" in
            127.*:*) echo "  Then open it through your reverse proxy, to https://$PORT" ;;
            *) echo "  Then open https://$NAME:${PORT##*:}" ;;
        esac
    fi
    echo
    echo "  Configuration: $DATA/config/mybastion.toml (after the first start)"
    echo "  Back up $DATA/config and $DATA/data, apart from each other:"
    echo "  config holds the key that unlocks the passwords stored in data."
}

main "$@"
