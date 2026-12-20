#!/usr/bin/env bash
# Reachability smoke test: every OWASP Top 10:2025 lab endpoint answers.
# Exploit assertions live in scripts/attacks (Step 3); this only proves wiring.
set -euo pipefail

source "$(dirname "$0")/lib.sh"

APP="http://app:8000"
FORGED_TOKEN="$(python3 - <<'PY'
import base64, json
print(base64.urlsafe_b64encode(json.dumps({"user": "attacker", "role": "admin"}, separators=(",", ":")).encode()).decode().rstrip("="))
PY
)"
STAMP="$(date +%s)"
failures=0
checks=0

run() { # name expected method path [json]
  local name="$1" expected="$2" method="$3" path="$4" data="${5:-}"
  local args=(-s -o /dev/null -w '%{http_code}' -X "$method" "${APP}${path}")
  [[ -n "$data" ]] && args+=(-H 'Content-Type: application/json' -d "$data")
  local code
  code="$("${COMPOSE[@]}" exec -T attacker curl "${args[@]}" 2>/dev/null || echo 000)"
  checks=$((checks + 1))
  if [[ " $expected " == *" $code "* ]]; then
    printf '  PASS  %-46s %s %s -> %s\n' "$name" "$method" "$path" "$code"
  else
    printf '  FAIL  %-46s %s %s -> %s (want %s)\n' "$name" "$method" "$path" "$code" "$expected"
    failures=$((failures + 1))
  fi
}

echo "Smoke testing ${APP} from the attacker container (APP_MODE=${APP_MODE:-vulnerable})"

run "A00 health"                200 GET  /healthz
run "A00 index"                 200 GET  /
run "A00 version"               200 GET  /version
run "A01 IDOR user record"      200 GET  /api/users/1
run "A01 IDOR unknown user"     404 GET  /api/users/9999
run "A01 SSRF to internal API"  200 GET  '/fetch?url=http://internal:8080/secret.txt'
run "A02 debug config"          200 GET  /debug/config
run "A04 weak password hash"    200 POST /register "{\"username\":\"smoke-${STAMP}\",\"password\":\"local-demo-smoke\"}"
run "A07 login"                 200 POST /login '{"username":"demo","password":"local-demo-user"}'
run "A07 login failure"         401 POST /login '{"username":"demo","password":"wrong"}'
run "A05 SQL search"            200 GET  '/search?q=welcome'
run "A05 comment list"          200 GET  /comments
run "A05 comment write"         200 POST /comments '{"content":"smoke"}'
run "A06 reset token"           200 POST /reset/request '{"username":"admin"}'
run "A08 token issue"           200 POST /token '{"username":"demo","password":"local-demo-user"}'
run "A10 traceback on /0"       500 GET  '/divide?a=1&b=0'

# The forged token only needs the X-Auth-Token header, so check it explicitly.
code="$("${COMPOSE[@]}" exec -T attacker curl -s -o /dev/null -w '%{http_code}' \
  -H "X-Auth-Token: ${FORGED_TOKEN}" "${APP}/admin" 2>/dev/null || echo 000)"
checks=$((checks + 1))
if [[ "$code" == "200" ]]; then
  printf '  PASS  %-46s GET /admin -> %s\n' "A08 unsigned token accepted" "$code"
else
  printf '  FAIL  %-46s GET /admin -> %s (want 200)\n' "A08 unsigned token accepted" "$code"
  failures=$((failures + 1))
fi

echo
if (( failures == 0 )); then
  echo "SMOKE PASS: ${checks}/${checks} checks"
else
  echo "SMOKE FAIL: ${failures}/${checks} checks failed"
  exit 1
fi
