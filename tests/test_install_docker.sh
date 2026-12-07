#!/usr/bin/env bash
#
# Live check of install-docker.sh with this checkout's docker-compose.yml and
# the newest published image:
#   - the files and folders only: path typed, defaults for the rest, bad
#     answers asked again, folders owned by the container's user, .env private;
#   - run again and start: data in the folders, the printed admin key works;
#   - run again: settings and data are kept, a new port takes effect;
#   - it leaves other programs' folders and compose files alone, and asks
#     before starting empty next to an install in Docker volumes.
#
# Needs: docker with compose, curl, sudo (or root), the internet, and no
# container named mybastion.
# Usage: ./tests/test_install_docker.sh   (PORT=18090)

set -uo pipefail

cd "$(dirname "$0")/.."
REPO=$PWD
PORT="${PORT:-18090}"
W=$(mktemp -d /tmp/mybastion-install.XXXXXX)
D="$W/new/parent/mybastion"
export MYBASTION_COMPOSE_URL="file://$REPO/docker-compose.yml"
VOL="mbinstall$$_mybastion-config"
[ -z "$(sudo docker ps -aq --filter name='^mybastion$')" ] || { echo "a container named mybastion exists"; exit 1; }
[ -z "$(sudo docker volume ls -q | grep -E '(^|_)mybastion-config$')" ] || { echo "a mybastion-config volume exists"; exit 1; }
cleanup() {
    [ -f "$W/app/.env" ] && (cd "$W/app" && sudo docker compose down -v >/dev/null 2>&1)
    sudo docker volume rm "$VOL" >/dev/null 2>&1
    sudo rm -rf "$W"
}
trap cleanup EXIT

FAILED=0
check() {
    if [ "$1" = "$2" ]; then echo "ok   $3"; else echo "FAIL $3: got '$1' want '$2'"; FAILED=1; fi
}
# run FOLDER ANSWER... : the script in that folder, one answer a line
run() {
    local dir=$1
    shift
    mkdir -p "$dir"
    (cd "$dir" && printf '%s\n' "$@" | bash "$REPO/install-docker.sh") >"$W/out" 2>&1
}
has() { grep -cF -- "$1" "$W/out" | awk '{print ($1>0)}'; }
setting() { sed -n "s/^$1=//p" "$W/app/.env"; }
code() { curl -sk -o /dev/null -w '%{http_code}' -H "X-API-Key: $KEY" "https://127.0.0.1:$1/api/addressbook/folders"; }
LATEST=$(curl -fsS -o /dev/null -w '%{redirect_url}' https://github.com/stevenfoong/my-bastion/releases/latest)
LATEST=${LATEST##*/v}

echo "== files and folders only"
# path (relative: refused), path; name (a URL: refused), name; version; port
# (refused), port; secret; log; start?
run "$W/app" data "$D/" https://x bastion.test "" 99999 "$PORT" 'pa$s "w#rd' "" n
check "$?" 0 "it finishes"
check "$(has FAILED)" 0 "with no failure"
check "$(sudo stat -c '%u:%g %a' "$D"/{config,data,recordings,drives} | sort -u)" "996:996 700" "parents and folders made, for the container's user"
check "$(sudo stat -c '%u %a' "$D")" "0 700" "the data folder is root's alone"
check "$(stat -c %a "$W/app/.env")" 600 ".env is private"
check "$(setting MYBASTION_VERSION)" "$LATEST" "the version is the newest release's number"
check "$(setting MYBASTION_HOSTNAME) $(setting MYBASTION_PORT) $(setting RUST_LOG)" "bastion.test $PORT info" "the settings are in .env"
check "$(has 'pa$s')" 0 "the secret is not shown"
check "$(cd "$W/app" && sudo docker compose config --format json | python3 -c 'import json,sys; print(json.load(sys.stdin)["services"]["mybastion"]["environment"]["OIDC_CLIENT_SECRET"])' | sed 's/\$\$/$/g')" 'pa$s "w#rd' "Compose reads the secret as typed"
check "$(sudo docker ps -aq --filter name='^mybastion$' | wc -l)" 0 "nothing was started"
check "$(has 'compose up -d')" 1 "the command to start it is shown"

echo "== run again, and start"
echo "OTHER=kept" >>"$W/app/.env"
run "$W/app" "" "" "" "" "" "" ""
check "$?" 0 "it finishes"
KEY=$(sed -n 's/^  API key: //p' "$W/out")
check "${#KEY}" 64 "the admin key is shown"
check "$(code "$PORT")" 200 "and it works"
check "$(sudo test -s "$D/config/kek" && sudo test -s "$D/data/secrets.db" && echo yes)" yes "the data is in the folders"
check "$(sudo docker inspect mybastion --format '{{range .Mounts}}{{if and (eq .Type "volume") (ne .Destination "/opt/mybastion/vdi-homes")}}{{.Destination}} {{end}}{{end}}')" "" "and not in volumes"
check "$(setting OIDC_CLIENT_SECRET) $(setting OTHER)" "'pa\$s \"w#rd' kept" "the secret and other lines in .env are kept"
check "$(grep -c 'Written by' "$W/app/.env")" 1 "the header is there once"
KEK=$(sudo sha256sum "$D/config/kek")

echo "== run again with another port"
run "$W/app" "" "" "" "$((PORT + 1))" "" "" y
check "$?" 0 "it finishes"
check "$(code $((PORT + 1)))" 200 "it answers on the new port with the same key"
check "$(sudo sha256sum "$D/config/kek")" "$KEK" "the kek is unchanged"
check "$(has 'API key:')" 0 "no key is shown this time"

echo "== a changed docker-compose.yml"
echo "# mine" >>"$W/app/docker-compose.yml"
run "$W/app" "" "" "" "" "" "" "" n
check "$(tail -n 1 "$W/app/docker-compose.yml")" "# mine" "is kept by default"
run "$W/app" y "" "" "" "" "" "" n
check "$(cmp -s docker-compose.yml "$W/app/docker-compose.yml" && echo same)" same "is replaced on a yes"
check "$(cat "$W/app"/docker-compose.yml.* | tail -n 1)" "# mine" "and a copy is kept"
(cd "$W/app" && sudo docker compose down >/dev/null 2>&1)

echo "== what belongs to others"
mkdir -p "$W/other" "$W/taken/config"
echo "services: {}" >"$W/other/docker-compose.yml"
run "$W/other" ""
check "$?" 1 "another program's docker-compose.yml: stops"
check "$(cat "$W/other/docker-compose.yml")" "services: {}" "and leaves it"
touch "$W/taken/config/theirs"
run "$W/app2" "$W/taken" "" "" "" "" ""
check "$?" 1 "another program's folder: stops"
check "$(stat -c %u "$W/taken/config")" "$(id -u)" "and leaves its owner"
sudo docker volume create "$VOL" >/dev/null
run "$W/app3" ""
check "$? $(has 'already has My Bastion data')" "1 1" "data in Docker volumes: stops unless told to go on"
run "$W/app4" y
check "$? $(has 'No answer')" "1 1" "no more answers: stops"

[ "$FAILED" = 0 ] && echo "PASS" || { echo "FAILED; the last run said:"; cat "$W/out"; }
exit "$FAILED"
