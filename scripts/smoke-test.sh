#!/usr/bin/env bash
set -euo pipefail

BASE_URL="${KEYWARD_ISSUER_URL:-http://127.0.0.1:8080}"
ADMIN_KEY="${KEYWARD_ADMIN_API_KEY:-dev-admin-secret}"

echo "==> 1. Health & Readiness probes"
curl -fsS "${BASE_URL}/healthz" | grep -q '"ok"'
curl -fsS "${BASE_URL}/readyz" | grep -q '"ready"'
echo "    OK: /healthz & /readyz"

echo "==> 2. OIDC Discovery & JWKS"
curl -fsS "${BASE_URL}/.well-known/openid-configuration" | grep -q 'urn:ietf:params:oauth:grant-type:token-exchange'
curl -fsS "${BASE_URL}/.well-known/jwks.json" | grep -q '"Ed25519"'
echo "    OK: discovery & JWKS"

echo "==> 3. OAuth 2.1 Client Credentials (acme-m2m)"
M2M_TOKEN=$(curl -fsS -X POST "${BASE_URL}/oauth2/token" \
  -u "acme-m2m:dev-m2m-secret" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=client_credentials&scope=billing:read" \
  | python3 -c 'import json, sys; print(json.load(sys.stdin)["access_token"])')
test -n "${M2M_TOKEN}"
echo "    OK: issued M2M JWT"

echo "==> 4. Headless Auth Flow + PKCE S256 (alice@acme.test -> acme-web)"
VERIFIER="keyward-smoke-test-pkce-verifier-0123456789abcdef"
CHALLENGE=$(python3 -c '
import base64, hashlib, sys
d = hashlib.sha256(sys.argv[1].encode()).digest()
print(base64.urlsafe_b64encode(d).decode().rstrip("="))
' "${VERIFIER}")

FLOW_ID=$(curl -fsS -X POST "${BASE_URL}/api/v1/flows/start" \
  -H "Content-Type: application/json" \
  -d "{
    \"org_slug\": \"acme\",
    \"oauth\": {
      \"response_type\": \"code\",
      \"client_id\": \"acme-web\",
      \"redirect_uri\": \"http://localhost:3000/callback\",
      \"scope\": \"openid profile email offline_access docs:read docs:write billing:admin\",
      \"state\": \"smoke-state\",
      \"code_challenge\": \"${CHALLENGE}\",
      \"code_challenge_method\": \"S256\"
    }
  }" | python3 -c 'import json, sys; print(json.load(sys.stdin)["flow_id"])')

curl -fsS -X POST "${BASE_URL}/api/v1/flows/${FLOW_ID}/submit" \
  -H "Content-Type: application/json" \
  -d '{"action":"password","identifier":"alice@acme.test","password":"Password123!"}' >/dev/null

AUTH_CODE=$(curl -fsS -X POST "${BASE_URL}/api/v1/flows/${FLOW_ID}/submit" \
  -H "Content-Type: application/json" \
  -d '{"action":"consent","approve":true}' \
  | python3 -c 'import json, sys; print(json.load(sys.stdin)["result"]["authorization_code"])')

TOKENS_JSON=$(curl -fsS -X POST "${BASE_URL}/oauth2/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=authorization_code" \
  --data-urlencode "client_id=acme-web" \
  --data-urlencode "code=${AUTH_CODE}" \
  --data-urlencode "redirect_uri=http://localhost:3000/callback" \
  --data-urlencode "code_verifier=${VERIFIER}")

USER_ACCESS_TOKEN=$(echo "${TOKENS_JSON}" | python3 -c 'import json, sys; print(json.load(sys.stdin)["access_token"])')
echo "    OK: exchanged PKCE auth code for user JWT"

echo "==> 5. OIDC /oauth2/userinfo"
curl -fsS -H "Authorization: Bearer ${USER_ACCESS_TOKEN}" "${BASE_URL}/oauth2/userinfo" \
  | grep -q '"alice@acme.test"'
echo "    OK: userinfo verified"

echo "==> 6. RFC 8693 AI Agent Delegation (acme-ai-agent)"
AGENT_RESP=$(curl -fsS -X POST "${BASE_URL}/oauth2/token" \
  -u "acme-ai-agent:dev-agent-secret" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:token-exchange" \
  --data-urlencode "subject_token=${USER_ACCESS_TOKEN}" \
  --data-urlencode "subject_token_type=urn:ietf:params:oauth:token-type:access_token" \
  --data-urlencode "audience=docs-api")

echo "${AGENT_RESP}" | python3 -c '
import base64, json, sys
resp = json.load(sys.stdin)
assert resp["scope"] == "docs:read docs:write", f"unexpected scope: {resp}"
payload = resp["access_token"].split(".")[1]
payload += "=" * (-len(payload) % 4)
claims = json.loads(base64.urlsafe_b64decode(payload))
assert claims["act"]["sub"] == "acme-ai-agent", f"missing act claim: {claims}"
sub = claims["sub"]
act_sub = claims["act"]["sub"]
scope = claims["scope"]
print(f"    OK: delegated sub={sub} act={act_sub} scope=\"{scope}\"")
'

echo "==> 7. Embedded Login UI & Admin Console"
curl -fsS "${BASE_URL}/login" | grep -q "Keyward"
curl -fsS "${BASE_URL}/admin" | grep -q "Keyward Admin"
echo "    OK: embedded UI served"

echo "==> 8. Append-only Audit Logs query"
ORG_ID=$(curl -fsS -H "Authorization: Bearer ${ADMIN_KEY}" "${BASE_URL}/api/v1/orgs" \
  | python3 -c 'import json, sys; print([o["id"] for o in json.load(sys.stdin) if o["slug"] == "acme"][0])')
LOG_TOTAL=$(curl -fsS -H "Authorization: Bearer ${ADMIN_KEY}" \
  "${BASE_URL}/api/v1/orgs/${ORG_ID}/audit-logs?limit=5" \
  | python3 -c 'import json, sys; print(json.load(sys.stdin)["total"])')
echo "    OK: audit_logs has ${LOG_TOTAL} immutable event(s) for org acme"

echo ""
echo "All smoke tests passed!"
