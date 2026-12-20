#!/usr/bin/env bash
# Reachability smoke test: every OWASP Top 10:2025 lab endpoint answers with
# the status expected for the current APP_MODE. Exploit assertions live in
# scripts/attacks.
set -euo pipefail

source "$(dirname "$0")/lib.sh"

MODE="${APP_MODE:-vulnerable}"
APP="http://app:8000"
FORGED_TOKEN="$(python3 - <<'PY'
import base64, json
print(base64.urlsafe_b64encode(json.dumps({"user": "attacker", "role": "admin"}, separators=(",", ":")).encode()).decode().rstrip("="))
PY
)"
STAMP="$(date +%s)"
failures=0
checks=0

if [[ "$MODE" == "secure" ]]; then
  IDOR_EXPECT=401
  IDOR_UNKNOWN_EXPECT=401
  SSRF_EXPECT=403
  DEBUG_EXPECT=404
  FORGED_EXPECT=401
  DIVIDE_EXPECT=400
else
  IDOR_EXPECT=200
  IDOR_UNKNOWN_EXPECT=404
  SSRF_EXPECT=200
  DEBUG_EXPECT=200
  FORGED_EXPECT=200
  DIVIDE_EXPECT=500
fi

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

echo "Smoke testing ${APP} from the attacker container (APP_MODE=${MODE})"

run "A00 health"                     200 GET  /healthz
run "A00 index"                      200 GET  /
run "A00 version"                    200 GET  /version
run "A01 IDOR user record"           "$IDOR_EXPECT" GET  /api/users/1
run "A01 IDOR unknown user"          "$IDOR_UNKNOWN_EXPECT" GET  /api/users/9999
run "A01 SSRF to internal API"       "$SSRF_EXPECT" GET  '/fetch?url=http://internal:8080/secret.txt'
run "A02 debug config"               "$DEBUG_EXPECT" GET  /debug/config
run "A04 register"                   200 POST /register "{\"username\":\"smoke-${STAMP}\",\"password\":\"local-demo-smoke\"}"
run "A07 login"                      200 POST /login '{"username":"demo","password":"local-demo-user"}'
run "A07 login failure"              401 POST /login "{\"username\":\"smoke-bad-${STAMP}\",\"password\":\"wrong\"}"
run "A05 SQL search"                 200 GET  '/search?q=welcome'
run "A05 comment list"               200 GET  /comments
run "A05 comment write"              200 POST /comments '{"content":"smoke"}'
run "A06 reset request"              200 POST /reset/request '{"username":"admin"}'
run "A08 token issue"                200 POST /token '{"username":"demo","password":"local-demo-user"}'
run "A10 divide by zero"             "$DIVIDE_EXPECT" GET  '/divide?a=1&b=0'

# The forged token only needs the X-Auth-Token header, so check it explicitly.
code="$("${COMPOSE[@]}" exec -T attacker curl -s -o /dev/null -w '%{http_code}' \
  -H "X-Auth-Token: ${FORGED_TOKEN}" "${APP}/admin" 2>/dev/null || echo 000)"
checks=$((checks + 1))
if [[ "$code" == "$FORGED_EXPECT" ]]; then
  printf '  PASS  %-46s GET /admin -> %s\n' "A08 unsigned token rejected/allowed" "$code"
else
  printf '  FAIL  %-46s GET /admin -> %s (want %s)\n' "A08 unsigned token rejected/allowed" "$code" "$FORGED_EXPECT"
  failures=$((failures + 1))
fi

echo
if (( failures == 0 )); then
  echo "SMOKE PASS: ${checks}/${checks} checks"
else
  echo "SMOKE FAIL: ${failures}/${checks} checks failed"
  exit 1
fi
