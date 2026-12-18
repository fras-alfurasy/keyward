# Keyward Example Wasm Claim Hook

This standalone crate demonstrates Keyward's zero-import, JSON-in / JSON-out WebAssembly hook ABI for the `pre_token_issue` lifecycle event.

## Build

```bash
rustup target add wasm32-unknown-unknown
cargo build --target wasm32-unknown-unknown --release
```

The compiled module is written to:

```text
target/wasm32-unknown-unknown/release/wasm_claim_hook.wasm
```

## Upload to Keyward

```bash
WASM_B64=$(base64 -w0 target/wasm32-unknown-unknown/release/wasm_claim_hook.wasm)
curl -X POST "http://127.0.0.1:8080/api/v1/orgs/${ORG_ID}/hooks" \
  -H "Authorization: Bearer ${KEYWARD_ADMIN_API_KEY}" \
  -H "Content-Type: application/json" \
  -d "{
    \"name\": \"inject-tenant-tier\",
    \"hook_type\": \"pre_token_issue\",
    \"wasm_base64\": \"${WASM_B64}\",
    \"fuel_limit\": 1000000,
    \"timeout_ms\": 50
  }"
```
