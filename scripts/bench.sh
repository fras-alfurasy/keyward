#!/usr/bin/env bash
# Reproducible local benchmark for Keyward (binary size, cold start, idle RSS,
# JWKS throughput, and EdDSA OAuth 2.1 client_credentials token issuance).
set -euo pipefail

BIN="${KEYWARD_BIN:-./target/release/keyward}"
PORT="${BENCH_PORT:-18089}"
ADMIN_KEY="bench-admin-secret"
REQUESTS="${BENCH_REQUESTS:-500}"
CONCURRENCY="${BENCH_CONCURRENCY:-16}"

if [[ ! -x "$BIN" ]]; then
  echo "==> Release binary not found at $BIN — building cargo build --release ..."
  cargo build --release
fi

TMP_DIR="$(mktemp -d)"
DB_FILE="${TMP_DIR}/bench.db"
PID=""

cleanup() {
  if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
    kill "$PID" 2>/dev/null || true
    wait "$PID" 2>/dev/null || true
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

BIN_BYTES="$(wc -c < "$BIN" | tr -d ' ')"
BIN_MB="$(python3 -c "print(f'{${BIN_BYTES}/1048576:.2f}')")"

START_NS="$(date +%s%N)"
KEYWARD_LISTEN_ADDR="127.0.0.1:${PORT}" \
KEYWARD_DATABASE_URL="sqlite://${DB_FILE}?mode=rwc" \
KEYWARD_ISSUER_URL="http://127.0.0.1:${PORT}" \
KEYWARD_ADMIN_API_KEY="${ADMIN_KEY}" \
KEYWARD_RATE_LIMIT_IP_PER_MINUTE="100000" \
KEYWARD_RATE_LIMIT_ACCOUNT_PER_MINUTE="100000" \
"$BIN" serve >"${TMP_DIR}/keyward.log" 2>&1 &
PID="$!"

for _ in $(seq 1 200); do
  if curl -fsS "http://127.0.0.1:${PORT}/readyz" >/dev/null 2>&1; then
    break
  fi
  sleep 0.01
done
READY_NS="$(date +%s%N)"
COLD_START_MS="$(python3 -c "print(f'{(${READY_NS}-${START_NS})/1e6:.1f}')")"

RSS_KB="$(ps -o rss= -p "$PID" | tr -d ' ')"
RSS_MB="$(python3 -c "print(f'{${RSS_KB}/1024:.2f}')")"

# Provision 1 org, 1 project, and 1 confidential M2M client for token issuance benchmarking
ORG_ID="$(curl -fsS -X POST "http://127.0.0.1:${PORT}/api/v1/orgs" \
  -H "Authorization: Bearer ${ADMIN_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"name":"Bench Org","slug":"bench"}' | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')"

PROJ_ID="$(curl -fsS -X POST "http://127.0.0.1:${PORT}/api/v1/orgs/${ORG_ID}/projects" \
  -H "Authorization: Bearer ${ADMIN_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"name":"Bench App","slug":"app"}' | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')"

CLIENT_SECRET="$(curl -fsS -X POST "http://127.0.0.1:${PORT}/api/v1/projects/${PROJ_ID}/clients" \
  -H "Authorization: Bearer ${ADMIN_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"name":"Bench M2M","client_id":"bench-m2m","client_type":"confidential","allowed_scopes":["api:read"],"grant_types":["client_credentials"]}' \
  | python3 -c 'import sys,json; print(json.load(sys.stdin)["client_secret"])')"

echo ""
echo "=============================================================="
echo " Keyward Reproducible Local Benchmark"
echo "=============================================================="
echo " Binary size      : ${BIN_MB} MB (${BIN})"
echo " Cold start       : ${COLD_START_MS} ms (migrations + EdDSA keygen + /readyz)"
echo " Idle RSS memory  : ${RSS_MB} MB"
echo "--------------------------------------------------------------"

python3 - "$PORT" "$CLIENT_SECRET" "$REQUESTS" "$CONCURRENCY" <<'PY'
import base64, concurrent.futures, statistics, sys, time, urllib.request, urllib.parse

port = sys.argv[1]
secret = sys.argv[2]
total = int(sys.argv[3])
workers = int(sys.argv[4])

def bench(label, fn, n):
    latencies = []
    t0 = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        for dt in ex.map(lambda _: fn(), range(n)):
            latencies.append(dt * 1000.0)
    elapsed = time.perf_counter() - t0
    latencies.sort()
    p50 = statistics.median(latencies)
    p95 = latencies[int(0.95 * len(latencies)) - 1]
    rps = n / elapsed
    print(f" {label:<28} {rps:8.1f} req/s  |  p50={p50:5.2f}ms  p95={p95:5.2f}ms  (n={n})")

def get_url(path):
    url = f"http://127.0.0.1:{port}{path}"
    def run():
        s = time.perf_counter()
        with urllib.request.urlopen(url, timeout=5) as r:
            assert r.status == 200
            r.read()
        return time.perf_counter() - s
    return run

auth_b64 = base64.b64encode(f"bench-m2m:{secret}".encode()).decode()
tok_data = urllib.parse.urlencode({"grant_type": "client_credentials", "scope": "api:read"}).encode()

def issue_token():
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/oauth2/token",
        data=tok_data,
        headers={
            "Authorization": f"Basic {auth_b64}",
            "Content-Type": "application/x-www-form-urlencoded",
        },
        method="POST",
    )
    s = time.perf_counter()
    with urllib.request.urlopen(req, timeout=10) as r:
        assert r.status == 200
        r.read()
    return time.perf_counter() - s

bench("GET /.well-known/jwks.json", get_url("/.well-known/jwks.json"), total)
bench("GET /readyz", get_url("/readyz"), total)
# client_credentials exercises Argon2id verification + EdDSA JWT signing
bench("POST /oauth2/token (M2M)", issue_token, min(40, total))
PY

RSS_AFTER_KB="$(ps -o rss= -p "$PID" | tr -d ' ')"
RSS_AFTER_MB="$(python3 -c "print(f'{${RSS_AFTER_KB}/1024:.2f}')")"
echo "--------------------------------------------------------------"
echo " Post-load RSS    : ${RSS_AFTER_MB} MB"
echo "=============================================================="
