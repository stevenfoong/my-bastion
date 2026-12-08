#!/usr/bin/env bash
#
# Live check of single sign-on settings on the Admin page, against a fake
# OIDC provider (tests/fake_oidc.py):
#   - nothing is used until a test sign-in worked, and a test signs nobody in;
#   - a wrong client secret or issuer is reported; a missing slash is fixed;
#   - only people in the Users list get in, unless chosen otherwise;
#   - no restart needed, and the settings are still there after one; the
#     client secret is in no database as plain text, and goes to no other
#     provider;
#   - changes need an admin who signed in within 15 minutes, and are refused
#     when no admin could sign in afterwards; all are in the audit log;
#   - the provider changing its signing key does not need a restart;
#   - [oidc] in the configuration file wins.
#
# Usage: ./tests/test_sso_settings.sh   (PORT=18112, IDP_PORT=18113)

set -uo pipefail

cd "$(dirname "$0")/.."
PORT="${PORT:-18112}"
IDP_PORT="${IDP_PORT:-18113}"
U="http://127.0.0.1:$PORT"
IDP="http://127.0.0.1:$IDP_PORT"
cargo build -q || exit 1
BIN="$PWD/target/debug/mybastion"
W=$(mktemp -d /tmp/mybastion-sso.XXXXXX)
PID=
IPID=
cleanup() {
    [ -n "$PID" ] && kill "$PID" 2>/dev/null
    [ -n "$IPID" ] && kill "$IPID" 2>/dev/null
    rm -rf "$W"
}
trap cleanup EXIT

FAILED=0
check() {
    if [ "$1" = "$2" ]; then echo "ok   $3"; else echo "FAIL $3: got '$1' want '$2'"; FAILED=1; fi
}
json() { python3 -c "import json,sys; d=json.load(open(sys.argv[2])); print(eval(sys.argv[1], {}, {'d': d}))" "$1" "$W/out.json"; }

python3 tests/fake_oidc.py "$IDP_PORT" mybastion-test "$W" &
IPID=$!
for _ in $(seq 50); do curl -s -o /dev/null "$IDP/jwks" && break; sleep 0.2; done
idp() { curl -s -o /dev/null -X POST -d "$2" "$IDP/test/$1"; }
SECRET=the-real-client-secret
idp secret "{\"secret\":\"$SECRET\"}"

mkdir -p "$W/rec"
head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$W/kek"
cat > "$W/config.toml" <<EOF
listen_addr = "127.0.0.1:$PORT"
db_path = "$W/mybastion.db"
static_path = "$PWD/static"
recording_path = "$W/rec"

[storage]
path = "$W/secrets.db"
kek_source = "file:$W/kek"
EOF
start() {
    [ -n "$PID" ] && kill "$PID" && wait "$PID" 2>/dev/null
    "$BIN" --config "$W/config.toml" serve >>"$W/server.log" 2>&1 &
    PID=$!
    for _ in $(seq 50); do curl -s -o /dev/null "$U/" && break; sleep 0.2; done
}
KEY=$("$BIN" --config "$W/config.toml" add-admin --name e2e 2>/dev/null | sed -n 's/^API Key: //p')
start

# call METHOD PATH BODY [HEADER]: prints the status; body in out.json. Curl
# keeps no Secure cookie over http, so cookies are passed by hand.
call() {
    curl -s -o "$W/out.json" -D "$W/head" -w '%{http_code}' -X "$1" -H "${4:-X-None: 1}" \
        -H 'Content-Type: application/json' -d "$3" "$U$2"
}
cookie() { sed -n "s/^set-cookie: \($1=[^;]\{1,\}\).*/\1/Ip" "$W/head" | tr -d '\r'; }
location() { sed -n 's/^location: //Ip' "$W/head" | tr -d '\r'; }
# Follow a sign-in page ($1) to the provider and back, as the browser with
# cookie $2; prints where it ends up.
provider() {
    local back
    back=$(curl -s -o /dev/null -w '%{redirect_url}' "$1")
    curl -s -o "$W/back.html" -D "$W/head" -H "Cookie: $2" "$back"
    location
}
# A whole single sign-on; the session cookie is then in $W/head.
signin() {
    curl -s -o /dev/null -D "$W/head" "$U/auth/login"
    case "$(location)" in /*) location; return ;; esac
    provider "$(location)" "$(cookie mybastion_oidc_state)"
}
body() {
    echo "{\"settings\":{\"issuer_url\":\"$1\",\"client_id\":\"mybastion-test\",\"redirect_uri\":\"$U/auth/callback\",\"auto_create_users\":${3:-false}},\"client_secret\":\"$2\"}"
}
A="X-API-Key: $KEY"
PW='correct horse battery'
call POST /api/auth/setup "{\"email\":\"boss@example.com\",\"password\":\"$PW\"}" "$A" >/dev/null
call POST /api/auth/password "{\"email\":\"boss@example.com\",\"password\":\"$PW\"}" >/dev/null
BOSS="Cookie: $(cookie mybastion_session)"
call POST /api/users '{"email":"vera@example.com","role":"viewer"}' "$A" >/dev/null

echo "-- testing settings"
check "$(call GET /api/admin/sso '' "$BOSS") $(json "d['enabled'], d['locked'], d['fresh']")" "200 (False, False, True)" "off at first"
check "$(call GET /api/admin/sso '')" 401 "not for strangers"
check "$(signin)" "/?sso_error=1" "no signing in with it"
check "$(call POST /api/admin/sso/activate '' "$BOSS")" 409 "nothing to use without a test"
check "$(call POST /api/admin/sso/test "$(body http://idp.example.com x)" "$BOSS")" 400 "an issuer without https is refused"
check "$(call POST /api/admin/sso/test "$(body "http://127.0.0.1:1" x)" "$BOSS")" 400 "a provider that is not there is reported"
check "$(call POST /api/admin/sso/test "$(body "$IDP" "")" "$BOSS")" 400 "the client secret is needed"
idp user '{"email":"boss@example.com","sub":"boss","groups":["ops"]}'
check "$(call POST /api/admin/sso/test "$(body "$IDP" wrong-secret)" "$BOSS")" 200 "a test with a wrong client secret starts"
check "$(provider "$(json "d['url']")" "$(cookie mybastion_oidc_state)")" "/admin.html#sso" "and comes back"
call GET /api/admin/sso '' "$BOSS" >/dev/null
check "$(json "'invalid_client' in d['trial']['error'], d['enabled']")" "(True, False)" "saying why it failed"
check "$(call POST /api/admin/sso/activate '' "$BOSS")" 409 "those settings cannot be used"

call POST /api/admin/sso/test "$(body "$IDP/" $SECRET)" "$BOSS" >/dev/null
URL=$(json "d['url']")
STATE=$(cookie mybastion_oidc_state)
provider "$URL" "mybastion_oidc_state=other" >/dev/null
call GET /api/admin/sso '' "$BOSS" >/dev/null
check "$(json "d['trial'].get('waiting')")" True "another browser cannot finish the test"
check "$(provider "$URL" "$STATE")" "/admin.html#sso" "the right one can"
check "$(cookie mybastion_session)" "" "and the test signs nobody in"
call GET /api/admin/sso '' "$BOSS" >/dev/null
check "$(json "d['trial']['email'], d['trial']['groups'], d['trial']['account'], d['trial']['role'], d['trial']['safe']")" \
    "('boss@example.com', ['ops'], 'ok', 'admin', True)" "the page shows who it was"
check "$(json "d['trial']['settings']['issuer_url']")" "$IDP" "the extra slash is gone"
check "$(json "d['enabled']")" False "still nothing in use"
check "$(call POST /api/admin/sso/activate '' "$A")" 409 "only who tested can go on"
check "$(call POST /api/admin/sso/activate '' "$BOSS")" 200 "use them"

echo "-- signing in, no restart"
call GET /api/auth/status '' >/dev/null
check "$(json "d['oidc_enabled'], d['oidc_available'], d['password_login']")" "(True, True, True)" "the sign-in page offers both ways"
check "$(signin)" /addressbook.html "the admin signs in"
idp user '{"email":"stranger@example.com","sub":"s"}'
check "$(signin)" "/?sso_error=no_account" "a stranger does not"
idp user '{"email":"vera@example.com","sub":"vera"}'
check "$(signin)" /addressbook.html "someone in the Users list does"
VERA="Cookie: $(cookie mybastion_session)"
check "$(call GET /api/admin/sso '' "$VERA") $(call DELETE /api/admin/sso '' "$VERA")" "403 403" "a viewer cannot see or change the settings"
check "$(grep -c "$SECRET" "$W"/*.db* "$W/server.log" | grep -vc ':0$')" 0 "the client secret is in no database or log as plain text"
check "$(call GET /api/admin/sso '' "$BOSS") $(grep -c "$SECRET" "$W/out.json")" "200 0" "or shown to admins"
idp rotate ''
check "$(signin)" /addressbook.html "the provider's new signing key works"
start
check "$(signin)" /addressbook.html "and so does everything after a restart"

echo "-- changing the settings"
check "$(call POST /api/admin/sso/test "$(body http://127.0.0.1:1 "")" "$BOSS") $(json "d['error']")" "400 enter the client secret" "the saved secret goes to no other provider"
call POST /api/admin/sso/test "$(body "$IDP" "" true)" "$BOSS" >/dev/null
idp user '{"email":"stranger@example.com","sub":"s"}'
provider "$(json "d['url']")" "$(cookie mybastion_oidc_state)" >/dev/null
call GET /api/admin/sso '' "$BOSS" >/dev/null
check "$(json "d['trial']['account'], d['trial']['role'], d['trial']['safe']")" "('new', 'operator', True)" "the secret in use is kept; a stranger would get an account"
check "$(call POST /api/admin/sso/activate '' "$BOSS") $(signin)" "200 /addressbook.html" "and then does"
sqlite() { python3 -c "import sqlite3,sys; c=sqlite3.connect(sys.argv[1], timeout=10); c.execute(sys.argv[2]); c.commit()" "$W/mybastion.db" "$1"; }
sqlite "UPDATE auth_sessions SET created_at = datetime('now', '-20 minutes')"
check "$(call GET /api/admin/sso '' "$BOSS") $(json "d['fresh']")" "200 False" "a sign-in from 20 minutes ago"
check "$(call DELETE /api/admin/sso '' "$BOSS") $(json "d['fresh_signin_required']")" "403 True" "is too old to change anything"
check "$(call POST /api/admin/sso/test "$(body "$IDP" "")" "$BOSS")" 403 "or to start a test"

echo "-- not locking yourself out"
idp user '{"email":"boss@example.com","sub":"boss"}'
signin >/dev/null
BOSS="Cookie: $(cookie mybastion_session)"
sqlite "DELETE FROM user_passwords"
check "$(call DELETE /api/admin/sso '' "$BOSS")" 409 "no admin has a password: it stays on"
call POST /api/admin/sso/test "$(body "$IDP" "")" "$BOSS" >/dev/null
idp user '{"email":"boss@example.com","sub":"someone-else"}'
provider "$(json "d['url']")" "$(cookie mybastion_oidc_state)" >/dev/null
call GET /api/admin/sso '' "$BOSS" >/dev/null
check "$(json "d['trial']['account'], d['trial']['safe']")" "('mismatch', False)" "a test as someone who could not sign in"
check "$(call POST /api/admin/sso/activate '' "$BOSS")" 409 "is not enough either"
check "$(call DELETE /api/admin/sso '' "$A")" 200 "an API key can turn it off"
check "$(signin)" "/?sso_error=1" "then it is off"
start
call GET /api/auth/status '' >/dev/null
check "$(json "d['oidc_enabled']")" False "also after a restart"

echo "-- the audit log"
call GET '/api/admin/policy-audit?limit=200' '' "$A" >/dev/null
check "$(grep -o '"sso_changed"' "$W/out.json" | wc -l) $(grep -o '"sso_turned_off"' "$W/out.json" | wc -l)" "2 1" "has every change"
check "$(grep -c "$SECRET" "$W/out.json")" 0 "without the secret"

echo "-- the configuration file wins"
cat >> "$W/config.toml" <<EOF

[oidc]
issuer_url = "$IDP"
client_id = "mybastion-test"
client_secret = "$SECRET"
redirect_uri = "$U/auth/callback"
EOF
start
check "$(call GET /api/admin/sso '' "$A") $(json "d['enabled'], d['locked']")" "200 (True, True)" "on, and locked"
check "$(call POST /api/admin/sso/test "$(body "$IDP" x)" "$A") $(call DELETE /api/admin/sso '' "$A")" "409 409" "the page cannot change it"

[ $FAILED = 0 ] && echo "PASS" || { tail -20 "$W/server.log"; echo "FAILED"; exit 1; }
