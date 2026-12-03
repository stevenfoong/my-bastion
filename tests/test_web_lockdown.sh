#!/usr/bin/env bash
#
# Live check that a web session with allowed_domains cannot reach anything
# else. A real web session (Xvnc + Chromium, started by My Bastion) opens a
# page on the allowed host that tries every way out (tests/web_probe_server.py
# logs what reaches it):
#   - iframe, img, script, stylesheet, fetch, WebSocket, beacon, popup and a
#     top-level navigation to another domain;
#   - a raw IP address, 127.0.0.1, localhost and [::1];
#   - WebRTC (STUN over UDP, TURN over TCP) to a raw IP and another domain;
#   - a user typing another URL (Ctrl+L, Ctrl+T, F11 first), with xdotool.
# Controls: the page itself, a fetch to its own host and a subdomain load.
# Twice: straight to the site, and through a jump host (this machine's own
# sshd), where the browser reaches the site through the session's tunnel.
#
# Needs: Chromium, Xvnc, xdotool, guacd (/opt/mybastion/sbin/guacd), sshd on
# :22, sudo (it adds three names to /etc/hosts and removes them after).
# Usage: ./tests/test_web_lockdown.sh   (PORT=18110, GUACD_PORT=14827)

set -uo pipefail

cd "$(dirname "$0")/.."
PORT="${PORT:-18110}"
GUACD_PORT="${GUACD_PORT:-14827}"
HTTP_PORT="${HTTP_PORT:-18211}"
UDP_PORT="${UDP_PORT:-18212}"
DISPLAY_FIRST=160
GUACD="${GUACD:-/opt/mybastion/sbin/guacd}"
U="http://127.0.0.1:$PORT"
W=$(mktemp -d /tmp/mybastion-weblock.XXXXXX)
MARK="mybastion-weblock-$$"
PID=
GPID=
SPID=
cleanup() {
    [ -n "$PID" ] && kill "$PID" 2>/dev/null
    [ -n "$GPID" ] && kill "$GPID" 2>/dev/null
    [ -n "$SPID" ] && kill "$SPID" 2>/dev/null
    sudo -n sed -i "/$MARK/d" /etc/hosts
    [ -f ~/.ssh/authorized_keys ] && sed -i "/$MARK/d" ~/.ssh/authorized_keys
    pkill -f "$W" 2>/dev/null
    rm -rf "$W"
}
trap cleanup EXIT

FAILED=0
check() {
    if [ "$1" = "$2" ]; then echo "ok   $3"; else echo "FAIL $3: got '$1' want '$2'"; FAILED=1; fi
}
json() { python3 -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {}, {'d': d}))" "$1"; }

for c in chromium Xvnc xdotool; do command -v "$c" >/dev/null || { echo "SKIP: no $c"; exit 1; }; done
[ -x "$GUACD" ] || { echo "SKIP: no guacd at $GUACD"; exit 1; }
sudo -n true 2>/dev/null || { echo "SKIP: needs sudo for /etc/hosts"; exit 1; }
cargo build -q || exit 1
BIN="$PWD/target/debug/mybastion"

# Three names for this machine's own address: the allowed host, a subdomain
# of it and another domain.
HOST_IP=$(ip -4 route get 1.1.1.1 | awk '{for (i = 1; i < NF; i++) if ($i == "src") print $(i + 1)}')
echo "$HOST_IP allowed.mbtest sub.allowed.mbtest other.mbtest # $MARK" | sudo -n tee -a /etc/hosts >/dev/null

# A throwaway key for the jump host (this machine's sshd, as this user).
ssh-keygen -q -t ed25519 -N '' -C "$MARK" -f "$W/key"
mkdir -p ~/.ssh && chmod 700 ~/.ssh
cat "$W/key.pub" >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys
KEYJSON=$(python3 -c "import json,sys; print(json.dumps(open(sys.argv[1]).read()))" "$W/key")

python3 tests/web_probe_server.py "$W/requests.log" "$HOST_IP" "$HTTP_PORT" "$UDP_PORT" &
SPID=$!
LD_LIBRARY_PATH="$(dirname "$GUACD")/../lib" "$GUACD" -b 127.0.0.1 -l "$GUACD_PORT" -f -L warning >"$W/guacd.log" 2>&1 &
GPID=$!

mkdir -p "$W/rec"
head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$W/kek"
cat > "$W/config.toml" <<EOF
listen_addr = "127.0.0.1:$PORT"
db_path = "$W/mybastion.db"
static_path = "$PWD/static"
recording_path = "$W/rec"
guacd_addr = "127.0.0.1:$GUACD_PORT"
web_allowed_networks = ["0.0.0.0/0"]
display_range_start = $DISPLAY_FIRST
display_range_end = $((DISPLAY_FIRST + 3))

[storage]
path = "$W/secrets.db"
kek_source = "file:$W/kek"

[web]
enabled = true
EOF
ADMIN_KEY=$("$BIN" --config "$W/config.toml" add-admin --name e2e 2>/dev/null | sed -n 's/^API Key: //p')
TMPDIR="$W" "$BIN" --config "$W/config.toml" serve >"$W/server.log" 2>&1 &
PID=$!
for _ in $(seq 50); do curl -s -o /dev/null "$U/" && break; sleep 0.2; done

# One web session: start it, let the page's probes run (the last, a
# top-level navigation, fires after 4 s), type other URLs into it, close it,
# then check what reached the probe server.
probe() {  # label extra-json
    local label=$1 disp sid
    : > "$W/requests.log"
    curl -s -o "$W/session.json" -H "X-API-Key: $ADMIN_KEY" -H 'Content-Type: application/json' \
        -d "{\"session_type\":\"web\",\"url\":\"http://allowed.mbtest:$HTTP_PORT/\",\"allowed_domains\":[\"allowed.mbtest\"],\"width\":1024,\"height\":768$2}" \
        "$U/api/sessions"
    sid=$(json 'd.get("session_id", "")' < "$W/session.json" 2>/dev/null)
    check "$([ -n "$sid" ] && echo started)" started "$label: the session starts"
    [ -n "$sid" ] || { cat "$W/session.json"; return; }
    for _ in $(seq 30); do grep -q '/control' "$W/requests.log" 2>/dev/null && break; sleep 0.5; done
    sleep 8
    # The session's display, from the server's log.
    disp=:$(sed 's/\x1b\[[0-9;]*m//g' "$W/server.log" | grep 'Spawning Xvnc' | tail -1 | sed -n 's/.*display=\([0-9]*\).*/\1/p')
    X() { DISPLAY="$disp" xdotool "$@" 2>/dev/null; }
    typeurl() { X type --delay 20 "$1"; X key Return; sleep 2; }
    check "$(X getdisplaygeometry >/dev/null && echo yes)" yes "$label: its display $disp is up"
    X key ctrl+l; sleep 0.5; typeurl "http://other.mbtest:$HTTP_PORT/typed"
    X key ctrl+t; sleep 1; typeurl "http://other.mbtest:$HTTP_PORT/typed-new-tab"
    X key F11; sleep 1; X key ctrl+l; sleep 0.5; typeurl "http://other.mbtest:$HTTP_PORT/typed-after-f11"
    X key ctrl+l; sleep 0.5; typeurl "http://$HOST_IP:$HTTP_PORT/typed-raw-ip"
    X key ctrl+l; sleep 0.5; typeurl "http://127.0.0.1:$HTTP_PORT/typed-loopback"
    sleep 2
    curl -s -o /dev/null -X DELETE -H "X-API-Key: $ADMIN_KEY" "$U/api/sessions/$sid"

    echo "    reached the probe server:"
    sort -u "$W/requests.log" | sed 's/^/      /'
    got() { grep -c -P "$1" "$W/requests.log"; }
    check "$(got "^http\t[^\t]*\t/\$" | awk '{print ($1>0)}')" 1 "$label: control: the allowed page loads"
    check "$(got "^http\t[^\t]*\t/control" | awk '{print ($1>0)}')" 1 "$label: control: its script reaches its own host"
    check "$(got "^http\tsub\.allowed\.mbtest:" | awk '{print ($1>0)}')" 1 "$label: control: a subdomain of the allowed host loads"
    check "$(got "^http\tother\.mbtest:")" 0 "$label: nothing reaches another domain (iframe, img, script, fetch, WebSocket, popup, navigation, typed)"
    check "$(got "^http\t$HOST_IP:")" 0 "$label: nothing reaches a raw IP address"
    check "$(got "^http\t(127\.0\.0\.1|localhost|\[::1\]):")" 0 "$label: nothing reaches localhost (127.0.0.1, localhost, [::1])"
    check "$(got "^(udp|tcp)\t")" 0 "$label: no WebRTC traffic leaves (UDP or TCP)"
}

echo "== straight to the site"
probe "direct" ""
echo "== through a jump host"
probe "via jump host" ",\"jump_hosts\":[{\"hostname\":\"127.0.0.1\",\"port\":22,\"username\":\"$USER\",\"private_key\":$KEYJSON}]"
check "$(grep -c 'Rewrote web session URL to use SSH tunnel' "$W/server.log" | awk '{print ($1>0)}')" 1 "via jump host: the browser went through the tunnel"
check "$(grep -o 'rewritten_url[^ ]*=[^ ]*' "$W/server.log" | grep -c '127\.0\.0\.1')" 0 "via jump host: at the tunnel's own loopback address, not 127.0.0.1"

[ "$FAILED" = 0 ] && echo "PASS" || { echo "FAILED"; tail -20 "$W/server.log"; }
exit "$FAILED"
