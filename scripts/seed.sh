#!/usr/bin/env bash
set -euo pipefail

BASE_URL="${KEYWARD_ISSUER_URL:-http://127.0.0.1:8080}"
ADMIN_KEY="${KEYWARD_ADMIN_API_KEY:-dev-admin-secret}"
DB_URL="${KEYWARD_DATABASE_URL:-sqlite://keyward.db?mode=rwc}"
SEED_FILE="${SEED_FILE:-config/seed-identity.yaml}"

echo "==> 1/3 Applying declarative GitOps seed manifest (${SEED_FILE})..."
if [[ "${SEED_TARGET:-auto}" == "docker" ]] || (
  [[ "${SEED_TARGET:-auto}" == "auto" ]] &&
  command -v docker >/dev/null 2>&1 &&
  docker compose ps --status running --services 2>/dev/null | grep -qx "keyward"
); then
  echo "    (detected running Docker Compose 'keyward' service — applying inside container against PostgreSQL)"
  CONTAINER_FILE="/app/${SEED_FILE#./}"
  docker compose exec -T keyward keyward config apply --file "${CONTAINER_FILE}"
else
  if [[ -x "./target/release/keyward" ]]; then
    BIN="./target/release/keyward"
  elif [[ -x "./target/debug/keyward" ]]; then
    BIN="./target/debug/keyward"
  else
    echo "Building keyward binary..."
    cargo build
    BIN="./target/debug/keyward"
  fi
  KEYWARD_DATABASE_URL="${DB_URL}" "${BIN}" config apply --file "${SEED_FILE}"
fi

echo "==> 2/3 Waiting for Keyward API at ${BASE_URL}/readyz..."
if ! curl -fsS "${BASE_URL}/readyz" >/dev/null 2>&1; then
  echo "ERROR: Keyward server is not reachable at ${BASE_URL}."
  echo "Start it first with: make run-release  (or: make docker-up)"
  exit 1
fi

auth_hdr="Authorization: Bearer ${ADMIN_KEY}"

ORGS_HTTP=$(curl -sS -o /tmp/keyward_seed_orgs.json -w "%{http_code}" -H "${auth_hdr}" "${BASE_URL}/api/v1/orgs")
if [[ "${ORGS_HTTP}" != "200" ]]; then
  echo "ERROR: GET ${BASE_URL}/api/v1/orgs returned HTTP ${ORGS_HTTP}."
  if [[ "${ORGS_HTTP}" == "401" ]]; then
    echo "Check that KEYWARD_ADMIN_API_KEY ('${ADMIN_KEY}') matches the running Keyward server."
  fi
  cat /tmp/keyward_seed_orgs.json || true
  rm -f /tmp/keyward_seed_orgs.json
  exit 1
fi

ORG_ID=$(python3 -c '
import json, sys
orgs = json.load(open("/tmp/keyward_seed_orgs.json"))
for o in orgs:
    if o["slug"] == "acme":
        print(o["id"])
        break
')
rm -f /tmp/keyward_seed_orgs.json

if [[ -z "${ORG_ID}" ]]; then
  echo "ERROR: Organization 'acme' not found after config apply."
  exit 1
fi

PROJECT_ID=$(curl -fsS -H "${auth_hdr}" "${BASE_URL}/api/v1/orgs/${ORG_ID}/projects" | python3 -c '
import json, sys
for p in json.load(sys.stdin):
    if p["slug"] == "core":
        print(p["id"])
        break
')

ROLES_JSON=$(curl -fsS -H "${auth_hdr}" "${BASE_URL}/api/v1/projects/${PROJECT_ID}/roles")
get_role_id() {
  local role_name="$1"
  echo "${ROLES_JSON}" | python3 -c '
import json, sys
target = sys.argv[1]
for r in json.load(sys.stdin):
    if r["name"] == target:
        print(r["id"])
        break
' "${role_name}"
}

ADMIN_ROLE_ID=$(get_role_id "admin")
DEV_ROLE_ID=$(get_role_id "developer")

create_or_find_user() {
  local email="$1"
  local username="$2"
  local display_name="$3"
  local password="$4"
  local role_id="$5"

  local status
  status=$(curl -sS -o /tmp/keyward_seed_user.json -w "%{http_code}" \
    -X POST "${BASE_URL}/api/v1/orgs/${ORG_ID}/users" \
    -H "${auth_hdr}" \
    -H "Content-Type: application/json" \
    -d "{
      \"email\": \"${email}\",
      \"username\": \"${username}\",
      \"display_name\": \"${display_name}\",
      \"password\": \"${password}\",
      \"email_verified\": true
    }")

  local user_id=""
  if [[ "${status}" == "201" ]]; then
    user_id=$(python3 -c 'import json; print(json.load(open("/tmp/keyward_seed_user.json"))["id"])')
    echo "    + Created user ${email} (${user_id})"
  elif [[ "${status}" == "409" ]]; then
    user_id=$(curl -fsS -H "${auth_hdr}" "${BASE_URL}/api/v1/orgs/${ORG_ID}/users" | python3 -c '
import json, sys
target = sys.argv[1]
for u in json.load(sys.stdin):
    if u["email"] == target:
        print(u["id"])
        break
' "${email}")
    echo "    = User ${email} already exists (${user_id})"
  else
    echo "ERROR creating user ${email} (HTTP ${status}):"
    cat /tmp/keyward_seed_user.json
    exit 1
  fi

  if [[ -n "${role_id}" && -n "${user_id}" ]]; then
    curl -fsS -X POST -H "${auth_hdr}" \
      "${BASE_URL}/api/v1/users/${user_id}/roles/${role_id}" >/dev/null
  fi
}

echo "==> 3/3 Seeding demo users and role assignments..."
create_or_find_user "alice@acme.test" "alice" "Alice Admin" "Password123!" "${ADMIN_ROLE_ID}"
create_or_find_user "bob@acme.test" "bob" "Bob Developer" "Password123!" "${DEV_ROLE_ID}"
rm -f /tmp/keyward_seed_user.json

echo ""
echo "Seed complete! Demo credentials:"
echo "  Admin Console:  ${BASE_URL}/admin   (Bearer token: ${ADMIN_KEY})"
echo "  Login UI:       ${BASE_URL}/login?org_slug=acme"
echo "  Users:          alice@acme.test / Password123!  (role: admin)"
echo "                  bob@acme.test   / Password123!  (role: developer)"
echo "  OAuth Clients:  acme-web       (public, PKCE S256)"
echo "                  acme-m2m       (confidential, secret: dev-m2m-secret)"
echo "                  acme-ai-agent  (confidential, secret: dev-agent-secret, RFC 8693)"
