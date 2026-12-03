#!/usr/bin/env bash
#
# Live check of the Docker Compose setup, the way a person deploys it:
#   - docker-compose.yml and .env only: the container runs with the image's
#     own config (contrib/docker/mybastion.toml);
#   - first start: the kek, a TLS certificate of its own (none in the image)
#     and the first admin key; HTTPS on the published port;
#   - SSH (key) and VNC (password) sessions through the container's guacd to
#     this machine, over wss://, with recordings;
#   - restart and recreate (down + up) keep the key, the certificate, the
#     admin key, the stored credentials and the recordings;
#   - a Guacamole dump imports (dry run, then for real) into entries that
#     connect;
#   - the opt-ins in docker-compose.yml: a config of your own copied out,
#     edited and mounted read-only takes effect; the seccomp profile for web
#     sessions, copied out of the image, is applied.
#
# Needs: docker with compose, Xvnc (tigervnc-standalone-server), sshd on
# :22, root (it adds a temporary SSH user). Builds the image unless
# MYBASTION_IMAGE names one already built.
# Usage: sudo ./tests/test_docker_compose.sh   (PORT=18089)

set -uo pipefail

cd "$(dirname "$0")/.."
REPO=$PWD
PORT="${PORT:-18089}"
U="https://127.0.0.1:$PORT"
TAG=compose-test
IMG="ghcr.io/stevenfoong/mybastion:$TAG"
P="mbcompose$$"
W=$(mktemp -d /tmp/mybastion-compose.XXXXXX)
TUSER="mbtest$$"
VNCPID=
cleanup() {
    (cd "$W" && docker compose -p "$P" down -v >/dev/null 2>&1)
    [ -n "$VNCPID" ] && kill "$VNCPID" 2>/dev/null
    id "$TUSER" >/dev/null 2>&1 && userdel -r "$TUSER" >/dev/null 2>&1
    rm -rf "$W"
}
trap cleanup EXIT

FAILED=0
check() {
    if [ "$1" = "$2" ]; then echo "ok   $3"; else echo "FAIL $3: got '$1' want '$2'"; FAILED=1; fi
}
json() { python3 -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {}, {'d': d}))" "$1"; }
[ "$(id -u)" = 0 ] || { echo "run as root (sudo)"; exit 1; }

if [ -n "${MYBASTION_IMAGE:-}" ]; then
    docker tag "$MYBASTION_IMAGE" "$IMG" || exit 1
else
    docker build -q -t "$IMG" . >/dev/null || { echo "FAIL: docker build"; exit 1; }
fi

# A deployment directory, as a person would have it: the compose file and .env.
cp docker-compose.yml "$W/"
printf 'MYBASTION_PORT=%s\nMYBASTION_VERSION=%s\nMYBASTION_HOSTNAME=bastion.test\n' "$PORT" "$TAG" > "$W/.env"
DC() { (cd "$W" && docker compose -p "$P" "$@"); }

echo "== first start"
DC up -d >/dev/null 2>&1 || { echo "FAIL: compose up"; DC logs; exit 1; }
for _ in $(seq 60); do curl -sk -o /dev/null "$U/" && break; sleep 1; done
check "$(curl -sk -o /dev/null -w '%{http_code}' "$U/")" 200 "HTTPS on the published port"
KEY=$(DC logs mybastion 2>/dev/null | sed -n 's/^.*API Key: //p' | head -1 | tr -d '\r')
check "${#KEY}" 64 "the first admin API key is in the logs"
A="X-API-Key: $KEY"
check "$(curl -sk -o /dev/null -w '%{http_code}' -H "$A" "$U/api/addressbook/folders")" 200 "and it works"
check "$(docker run --rm --entrypoint sh "$IMG" -c 'ls /etc/mybastion/tls | wc -l')" 0 "no TLS key in the image"
check "$(echo | openssl s_client -connect "127.0.0.1:$PORT" 2>/dev/null | openssl x509 -noout -text | grep -c 'DNS:bastion.test')" 1 "a certificate of its own, named by MYBASTION_HOSTNAME"
state() { DC exec -T mybastion sh -c 'sha256sum /etc/mybastion/kek /etc/mybastion/tls/key.pem' | awk '{print $1}' | tr '\n' ' '; }
STATE=$(state)
check "$(echo "$STATE" | wc -w)" 2 "the kek and the key are in the config volume"

# Targets on this machine, at its own address (the compose network's gateway
# changes when the network is made again).
GW=$(ip -4 route get 1.1.1.1 | awk '{for (i = 1; i < NF; i++) if ($i == "src") print $(i + 1)}')
useradd -m -s /bin/bash "$TUSER"
ssh-keygen -q -t ed25519 -N '' -f "$W/key"
install -d -m 700 -o "$TUSER" "/home/$TUSER/.ssh"
install -m 600 -o "$TUSER" "$W/key.pub" "/home/$TUSER/.ssh/authorized_keys"
KEYJSON=$(python3 -c "import json,sys; print(json.dumps(open(sys.argv[1]).read()))" "$W/key")
VNCPW="vnc$$pw"
echo "$VNCPW" | vncpasswd -f > "$W/vncpasswd"
Xvnc :57 -rfbport 5957 -rfbauth "$W/vncpasswd" -geometry 640x480 -localhost no >"$W/xvnc.log" 2>&1 &
VNCPID=$!

post() { curl -sk -o "$W/out.json" -w '%{http_code}' -H "$A" -H 'Content-Type: application/json' -d "${2:-{\}}" "$U$1"; }
post /api/addressbook/folders '{"name":"lab","allowed_groups":[],"allowed_users":[]}' >/dev/null
check "$(post /api/addressbook/folders/shared/lab/entries "{\"name\":\"host-ssh\",\"type\":\"ssh\",\"hostname\":\"$GW\",\"port\":22,\"username\":\"$TUSER\",\"private_key\":$KEYJSON}")" 201 "an SSH entry with a stored key"
check "$(post /api/addressbook/folders/shared/lab/entries "{\"name\":\"host-vnc\",\"type\":\"vnc\",\"hostname\":\"$GW\",\"port\":5957,\"password\":\"$VNCPW\"}")" 201 "a VNC entry with a stored password"

# Connect an entry and play the browser on its tunnel over wss://.
connect() {  # folder entry -> prints what guacd sent
    post "/api/addressbook/folders/shared/$1/entries/$2/connect" '{"width":800,"height":600}' >/dev/null
    local sid
    sid=$(json 'd.get("session_id", "")' < "$W/out.json")
    [ -n "$sid" ] || { cat "$W/out.json" >&2; return; }
    WS_PROBE_TLS=1 python3 tests/ws_probe.py "127.0.0.1:$PORT" "/ws/$sid" "$A" 4
}
sessions() {  # what each kind of session must show
    local since
    since=$(date '+%Y-%m-%d %H:%M:%S')
    connect lab host-ssh > "$W/ssh.out"
    check "$(grep -c '4.sync,' "$W/ssh.out" | awk '{print ($1>0)}')" 1 "SSH: the session is live ($1)"
    check "$(journalctl -u ssh --since "$since" 2>/dev/null | grep -c "Accepted publickey for $TUSER" | awk '{print ($1>0)}')" 1 "SSH: logged in to the target with the stored key ($1)"
    connect lab host-vnc > "$W/vnc.out"
    check "$(grep -c '3.img,' "$W/vnc.out" | awk '{print ($1>0)}')" 1 "VNC: the desktop's images come through ($1)"
}
echo "== sessions"
sessions "first start"
sleep 2
RECS=$(DC exec -T mybastion sh -c 'ls /var/lib/mybastion/recordings | wc -l' | tr -d '\r ')
check "$([ "$RECS" -ge 2 ] && echo yes)" yes "recordings are written ($RECS)"
check "$(curl -sk -H "$A" "$U/api/recordings" | json 'len(d) >= 2' 2>/dev/null)" True "and listed"

echo "== restart"
DC restart >/dev/null 2>&1
for _ in $(seq 60); do curl -sk -o /dev/null "$U/" && break; sleep 1; done
check "$(state)" "$STATE" "the kek and the TLS key are unchanged"
check "$(curl -sk -o /dev/null -w '%{http_code}' -H "$A" "$U/api/addressbook/folders")" 200 "the admin key still works"
sessions "after a restart"

echo "== recreate (down, then up)"
DC down >/dev/null 2>&1
DC up -d >/dev/null 2>&1
for _ in $(seq 60); do curl -sk -o /dev/null "$U/" && break; sleep 1; done
check "$(state)" "$STATE" "the kek and the TLS key are unchanged"
check "$(curl -sk -o /dev/null -w '%{http_code}' -H "$A" "$U/api/addressbook/folders")" 200 "the admin key still works"
check "$(DC logs mybastion 2>/dev/null | grep -c 'API Key:')" 0 "no second admin key is made"
check "$(DC exec -T mybastion cat /etc/mybastion/mybastion.toml | sha256sum)" "$(sha256sum < contrib/docker/mybastion.toml)" "it runs with the image's own config"
sessions "after a recreate"
RECS2=$(DC exec -T mybastion sh -c 'ls /var/lib/mybastion/recordings | wc -l' | tr -d '\r ')
check "$([ "$RECS2" -ge $((RECS + 4)) ] && echo yes)" yes "older recordings are kept ($RECS2)"

echo "== import from Guacamole"
cat > "$W/guacamole-dump.sql" <<EOF
LOCK TABLES \`guacamole_connection_group\` WRITE;
INSERT INTO \`guacamole_connection_group\` VALUES (1,NULL,'Linux','ORGANIZATIONAL',NULL,NULL,0);
UNLOCK TABLES;
LOCK TABLES \`guacamole_connection\` WRITE;
INSERT INTO \`guacamole_connection\` VALUES (1,'imported-vnc',1,'vnc',NULL,NULL,NULL,0,NULL,NULL,NULL),(2,'imported-rdp',NULL,'rdp',NULL,NULL,NULL,0,NULL,NULL,NULL);
UNLOCK TABLES;
LOCK TABLES \`guacamole_connection_parameter\` WRITE;
INSERT INTO \`guacamole_connection_parameter\` VALUES (1,'hostname','$GW'),(1,'port','5957'),(1,'password','$VNCPW'),(2,'hostname','10.0.0.5'),(2,'port','3389'),(2,'username','admin'),(2,'ignore-cert','true');
UNLOCK TABLES;
EOF
DC cp "$W/guacamole-dump.sql" mybastion:/tmp/guacamole-dump.sql >/dev/null 2>&1
IMP() { DC exec -T mybastion /opt/mybastion/bin/mybastion --config /etc/mybastion/mybastion.toml import-guacamole --file /tmp/guacamole-dump.sql --folder guacamole "$@" 2>&1; }
IMP --dry-run > "$W/dry.out"
check "$(grep -c 'imported-vnc\|imported-rdp' "$W/dry.out" | awk '{print ($1>=2)}')" 1 "the dry run lists both connections"
check "$(curl -sk -H "$A" "$U/api/addressbook/folders" | grep -c guacamole)" 0 "and writes nothing"
IMP > "$W/import.out"
# Guacamole's connection group "Linux" becomes the subfolder guacamole/Linux.
check "$(curl -sk -H "$A" "$U/api/addressbook/folders/shared/guacamole%2FLinux/entries" | grep -c imported-vnc)" 1 "the import writes the entries, groups as subfolders"
FOUND="guacamole%2FLinux"
connect "$FOUND" imported-vnc > "$W/imp.out"
check "$(grep -c '3.img,' "$W/imp.out" | awk '{print ($1>0)}')" 1 "an imported VNC entry connects with its imported password"

echo "== your own config, mounted read-only"
# As docker-compose.yml says: copy it out, edit it, uncomment the mount.
DC cp mybastion:/etc/mybastion/mybastion.toml "$W/mybastion.toml" >/dev/null 2>&1
sed -i 's|^vnc_allowed_networks = .*|vnc_allowed_networks = ["192.0.2.0/24"]|' "$W/mybastion.toml"
sed -i -e 's/^      # - type: bind/      - type: bind/' \
    -e 's/^      #   \(source\|target\|read_only\|bind\):/        \1:/' \
    -e 's/^      #     create_host_path/          create_host_path/' "$W/docker-compose.yml"
DC up -d >/dev/null 2>&1 || { echo "FAIL: compose up with the mount"; DC logs --tail 20; }
for _ in $(seq 60); do curl -sk -o /dev/null "$U/" && break; sleep 1; done
check "$(DC exec -T mybastion sh -c 'echo x >> /etc/mybastion/mybastion.toml' >/dev/null 2>&1 && echo writable || echo read-only)" read-only "the mounted config is read-only"
check "$(post /api/addressbook/folders/shared/lab/entries/host-vnc/connect '{"width":800,"height":600}')" 400 "its change takes effect: VNC is refused"
check "$(grep -c 'not in the allowed network list' "$W/out.json")" 1 "because of the network the mounted config allows"
connect lab host-ssh > "$W/ssh2.out"
check "$(grep -c '4.sync,' "$W/ssh2.out" | awk '{print ($1>0)}')" 1 "and the rest still works (SSH)"
check "$(state)" "$STATE" "the kek and the TLS key are unchanged"

echo "== the seccomp profile for web sessions"
DC cp mybastion:/opt/mybastion/seccomp-chromium.json "$W/seccomp-chromium.json" >/dev/null 2>&1
check "$(cmp -s "$W/seccomp-chromium.json" contrib/docker/seccomp-chromium.json && echo same)" same "it is in the image, to copy out"
sed -i -e 's/^    # security_opt:/    security_opt:/' \
    -e 's/^    #   - seccomp=/      - seccomp=/' "$W/docker-compose.yml"
DC up -d >/dev/null 2>&1 || { echo "FAIL: compose up with seccomp"; DC logs --tail 20; }
for _ in $(seq 60); do curl -sk -o /dev/null "$U/" && break; sleep 1; done
check "$(docker inspect mybastion --format '{{json .HostConfig.SecurityOpt}}' | grep -c 'seccomp')" 1 "uncommented, it is applied"
check "$(curl -sk -o /dev/null -w '%{http_code}' "$U/")" 200 "and the container runs"

[ "$FAILED" = 0 ] && echo "PASS" || { echo "FAILED"; DC logs --tail 30 mybastion; cat "$W/import.out" 2>/dev/null; }
exit "$FAILED"
