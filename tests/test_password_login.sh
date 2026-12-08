#!/usr/bin/env bash
#
# Live check of password accounts against a running server:
#   - the first admin account needs the install's API key, and works once;
#   - signing in, changing the password (other browsers are signed out);
#   - two-factor sign-in: turned on with a code, a code works once, recovery
#     codes, turning it off; its secret is not in the main database;
#   - a temporary password from an admin or the command line must be changed;
#   - wrong passwords pause an account, whether or not it exists;
#   - `require_2fa` sets it up at the next sign-in;
#   - disabled users and removed passwords; the audit log has no secrets.
#
# Usage: ./tests/test_password_login.sh   (PORT=18111)

set -uo pipefail

cd "$(dirname "$0")/.."
PORT="${PORT:-18111}"
U="http://127.0.0.1:$PORT"
cargo build -q || exit 1
BIN="$PWD/target/debug/mybastion"
W=$(mktemp -d /tmp/mybastion-password.XXXXXX)
PID=
cleanup() {
    [ -n "$PID" ] && kill "$PID" 2>/dev/null
    rm -rf "$W"
}
trap cleanup EXIT

FAILED=0
check() {
    if [ "$1" = "$2" ]; then echo "ok   $3"; else echo "FAIL $3: got '$1' want '$2'"; FAILED=1; fi
}
json() { python3 -c "import json,sys; d=json.load(open(sys.argv[2])); print(eval(sys.argv[1], {}, {'d': d}))" "$1" "$W/out.json"; }
# The code for a secret, $2 steps of 30 seconds from now
totp() {
    python3 - "$1" "${2:-0}" <<'EOF'
import base64, hashlib, hmac, struct, sys, time
secret, offset = sys.argv[1], int(sys.argv[2])
key = base64.b32decode(secret + "=" * (-len(secret) % 8))
mac = hmac.new(key, struct.pack(">Q", int(time.time()) // 30 + offset), hashlib.sha1).digest()
at = mac[-1] & 15
print("%06d" % ((struct.unpack(">I", mac[at:at + 4])[0] & 0x7FFFFFFF) % 1000000))
EOF
}

mkdir -p "$W/rec"
head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$W/kek"
config() {
    cat > "$W/config.toml" <<EOF
listen_addr = "127.0.0.1:$PORT"
db_path = "$W/mybastion.db"
static_path = "$PWD/static"
recording_path = "$W/rec"

[storage]
path = "$W/secrets.db"
kek_source = "file:$W/kek"

[password_login]
$1
EOF
}
start() {
    [ -n "$PID" ] && kill "$PID" && wait "$PID" 2>/dev/null
    "$BIN" --config "$W/config.toml" serve >>"$W/server.log" 2>&1 &
    PID=$!
    for _ in $(seq 50); do curl -s -o /dev/null "$U/" && break; sleep 0.2; done
}
CLI() { "$BIN" --config "$W/config.toml" "$@" 2>/dev/null; }

config ""
KEY=$(CLI add-admin --name e2e | sed -n 's/^API Key: //p')
start

# call METHOD PATH BODY [HEADER]: prints the status; body in out.json. Curl
# keeps no Secure cookie over http, so the session token is passed by hand.
call() {
    curl -s -o "$W/out.json" -D "$W/head" -w '%{http_code}' -X "$1" -H "${4:-X-None: 1}" \
        -H 'Content-Type: application/json' -d "$3" "$U$2"
}
cookie() { sed -n 's/^set-cookie: \(mybastion_session=[^;]*\).*/Cookie: \1/Ip' "$W/head" | tr -d '\r'; }
login() { call POST /api/auth/password "{\"email\":\"$1\",\"password\":\"$2\"}"; }
step() { call POST /api/auth/password/step "{\"ticket\":\"$(json "d['ticket']")\",\"$1\":\"$2\"}"; }
A="X-API-Key: $KEY"
BOSS=boss@example.com
PW='correct horse battery'

echo "-- the first account"
call GET /api/auth/status '' >/dev/null
check "$(json "d['setup_needed'], d['password_login']")" "(True, False)" "a new server offers setup"
SETUP="{\"email\":\"$BOSS\",\"name\":\"Boss\",\"password\":\"$PW\"}"
check "$(call POST /api/auth/setup "$SETUP")" 401 "setup without the API key is refused"
check "$(call POST /api/auth/setup "$SETUP" "X-API-Key: wrong")" 401 "setup with a wrong key is refused"
check "$(call POST /api/auth/setup "{\"email\":\"$BOSS\",\"password\":\"short\"}" "$A")" 400 "a short password is refused"
check "$(call POST /api/auth/setup "$SETUP" "$A")" 201 "setup with the API key works"
check "$(call POST /api/auth/setup "{\"email\":\"b@example.com\",\"password\":\"$PW\"}" "$A")" 409 "and only once"
call GET /api/auth/status '' >/dev/null
check "$(json "d['setup_needed'], d['password_login']")" "(False, True)" "then the page asks for a password"

echo "-- signing in"
check "$(login $BOSS 'wrong horse battery')" 401 "wrong password"
check "$(login BOSS@example.com "$PW")" 200 "right password (email in capitals)"
check "$(json "d['step']")" done "no more steps"
C1=$(cookie)
check "$(call GET /api/me '' "$C1") $(json "d['role']")" "200 admin" "the session is an admin's"
login $BOSS "$PW" >/dev/null; C2=$(cookie)
check "$(grep -ci '^set-cookie:.*HttpOnly; Secure; SameSite=Lax' "$W/head")" 1 "the cookie is HttpOnly and Secure"

echo "-- changing the password"
NEW='staple battery horse'
check "$(call POST /api/me/password "{\"current_password\":\"nope\",\"new_password\":\"$NEW\"}" "$C1")" 403 "needs the current one"
check "$(call POST /api/me/password "{\"current_password\":\"$PW\",\"new_password\":\"$BOSS\"}" "$C1")" 400 "not the email address"
check "$(call POST /api/me/password "{\"current_password\":\"$PW\",\"new_password\":\"$NEW\"}" "$C1")" 200 "changed"
check "$(call GET /api/me '' "$C1")" 200 "this browser stays signed in"
check "$(call GET /api/me '' "$C2")" 401 "the other one does not"
check "$(login $BOSS "$PW")" 401 "the old password is gone"

echo "-- two-factor sign-in"
check "$(call POST /api/me/2fa/start '{"password":"nope"}' "$C1")" 403 "needs the password"
check "$(call POST /api/me/2fa/start "{\"password\":\"$NEW\"}" "$C1")" 200 "started"
SECRET=$(json "d['secret']")
check "$(json "d['qr'].count('<svg'), d['uri'][:15]")" "(1, 'otpauth://totp/')" "a QR code to scan"
check "$(call POST /api/me/2fa/confirm '{"code":"12"}' "$C1")" 400 "a wrong code changes nothing"
check "$(call POST /api/me/2fa/confirm "{\"code\":\"$(totp "$SECRET" -1)\"}" "$C1")" 200 "on"
RECOVERY=$(json "d['recovery_codes'][0]")
check "$(json "len(d['recovery_codes'])")" 8 "eight recovery codes"
check "$(grep -c "$SECRET" "$W"/*.db* | grep -vc ':0$')" 0 "the secret is in no database file as plain text"
check "$(login $BOSS "$NEW") $(json "d['step']") $(cookie)" "200 code " "the password alone gives no session"
check "$(step code 000000)" 401 "a wrong code is refused"
CODE=$(totp "$SECRET")
check "$(step code "$CODE") $(json "d['step']")" "200 done" "then the right one works"
C1=$(cookie)
login $BOSS "$NEW" >/dev/null
check "$(step code "$CODE")" 401 "the same code does not work twice"
check "$(step code "$RECOVERY") $(json "d['step']")" "200 done" "a recovery code works"
login $BOSS "$NEW" >/dev/null
check "$(step code "$RECOVERY")" 401 "once"
check "$(call GET /api/me/account '' "$C1") $(json "d['totp_enabled'], d['recovery_left']")" "200 (True, 7)" "seven are left"
start
sleep 1
login $BOSS "$NEW" >/dev/null
check "$(step code "$(totp "$SECRET" 1)") $(json "d['step']")" "200 done" "it still works after a restart"

echo "-- temporary passwords"
check "$(call POST /api/users '{"email":"ann@example.com","role":"operator"}' "$C1")" 201 "the admin adds Ann"
check "$(login ann@example.com 'whatever it is')" 401 "who has no password yet"
check "$(call POST /api/users/ann@example.com/password '' "$C1")" 200 "a temporary one"
TEMP=$(json "d['temporary_password']")
check "$(login ann@example.com "$TEMP") $(json "d['step']") $(cookie)" "200 new_password " "must be changed first"
check "$(step new_password "$TEMP")" 400 "to another one"
check "$(step new_password 'ann likes long words') $(json "d['step']")" "200 done" "then she is in"
ANN=$(cookie)
check "$(call GET /api/me '' "$ANN") $(json "d['role']")" "200 operator" "as an operator"
check "$(call POST "/api/users/$BOSS/password" '' "$ANN")" 403 "who cannot reset an admin's password"
check "$(call DELETE "/api/users/$BOSS/2fa" '' "$ANN")" 403 "or their 2FA"
TEMP=$(CLI set-password --email ann@example.com | sed -n 's/^Temporary password.*: //p')
check "$(call GET /api/me '' "$ANN")" 401 "a reset on the command line signs her out"
check "$(login ann@example.com "$TEMP") $(json "d['step']")" "200 new_password" "and its password works"
step new_password 'ann likes longer words' >/dev/null

echo "-- the pause"
for _ in 1 2 3 4 5 6; do LAST=$(login ann@example.com 'wrong wrong wrong'); done
check "$LAST" 429 "six wrong passwords pause the account"
check "$(login ann@example.com 'ann likes longer words')" 429 "also for the right one"
sleep 8 # the limit by address
for _ in 1 2 3 4 5 6; do LAST=$(login nobody@example.com 'wrong wrong wrong'); done
check "$LAST $(json "'too many attempts' in d['error']")" "429 True" "an account that does not exist pauses the same way"
check "$(call POST /api/users/ann@example.com/password '' "$C1")" 200 "an admin's reset ends the pause"
TEMP=$(json "d['temporary_password']")
sleep 3
check "$(login ann@example.com "$TEMP")" 200 "and she can sign in"

echo "-- required 2FA"
config "require_2fa = true"
start
check "$(login ann@example.com "$TEMP") $(json "d['step']")" "200 new_password" "first her own password"
check "$(step new_password 'ann likes short words') $(json "d['step']") $(cookie)" "200 enroll " "then the authenticator"
check "$(step code "$(totp "$(json "d['secret']")")") $(json "d['step'], len(d['recovery_codes'])")" "200 ('done', 8)" "then she is in"
ANN=$(cookie)
check "$(call POST /api/me/2fa/disable '{"password":"ann likes short words","code":"1"}' "$ANN")" 403 "it cannot be turned off"
CLI reset-2fa --email ann@example.com >/dev/null
check "$(login ann@example.com 'ann likes short words') $(json "d['step']")" "200 enroll" "reset-2fa on the command line: set it up again"

echo "-- taking access away"
call POST /api/users/ann@example.com/disable '' "$A" >/dev/null
check "$(login ann@example.com 'ann likes short words')" 403 "a disabled user"
call POST /api/users/ann@example.com/enable '' "$A" >/dev/null
check "$(call DELETE /api/users/ann@example.com/password '' "$A")" 200 "password removed"
check "$(login ann@example.com 'ann likes short words')" 401 "no more signing in"

echo "-- the audit log"
call GET '/api/admin/policy-audit?limit=200' '' "$A" >/dev/null
for e in account_created signed_in sign_in_failed password_changed password_reset password_removed 2fa_enabled; do
    check "$(grep -c "\"$e\"" "$W/out.json")" 1 "has $e"
done
check "$(grep -c -e "$NEW" -e "$TEMP" -e "$SECRET" -e 'wrong wrong' -e nobody@ "$W/out.json" "$W/server.log" | grep -vc ':0$')" 0 "no secrets in it or the server's log"

config "enabled = false"
start
check "$(login $BOSS "$NEW")" 405 "turned off: no password sign-in"
call GET /api/auth/status '' >/dev/null
check "$(json "d['setup_needed'], d['password_login']")" "(False, False)" "and nothing offered"

[ $FAILED = 0 ] && echo "PASS" || { tail -20 "$W/server.log"; echo "FAILED"; exit 1; }
