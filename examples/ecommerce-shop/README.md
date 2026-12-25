# NovaShop — Full-Experience E-Commerce Demo with Keyward

A complete, zero-dependency Node.js + modern storefront example showing how a real web application integrates with **Keyward IdP** — both locally and inside Docker Compose.

## What It Demonstrates

- **OAuth 2.1 Authorization Code + PKCE (`S256`)** redirect flow (`/auth/login` → Keyward `/oauth2/authorize` → Keyward `/login` → `/callback` → `/oauth2/token`)
- **Cryptographic JWKS JWT Verification** on every API request using Node's native `crypto.verify` against Keyward's live `/.well-known/jwks.json` (EdDSA / ES256)
- **Declarative GitOps Bootstrapping** (`KEYWARD_BOOTSTRAP_CONFIG=/app/config/keyward-shop.yaml`) so orgs, policies, roles, permissions, and OAuth clients are provisioned automatically on container boot
- **Fine-Grained RBAC Enforcement**:
  - `shopper@novashop.test` (`Shopper123!`, role `customer`, permission `orders:create`): browse, checkout, view own orders; receives `403 Forbidden` on Store Manager APIs
  - `manager@novashop.test` (`Manager123!`, role `store-admin`, permissions `orders:create`, `orders:read_all`, `products:manage`): unlocks Store Manager to publish/restock/delete products and view all customer orders
  - **Self-Service Sign-Up**: click **Sign in with Keyward** → **Create an account** to register a brand-new shopper account directly on Keyward
- **AI Shopping Assistant (RFC 8693 + RFC 8707 + Live Kill Switch)**:
  - Open the **AI Assistant** tab after signing in.
  - Delegate either **Browse & Read Only** (`orders:read`) or **Shop & Checkout on My Behalf** (`orders:read orders:create`) via Keyward's real RFC 8693 token exchange (`novashop-ai-assistant`), scoped to RFC 8707 resource `http://localhost:3000/api`.
  - Test **RFC 8693 Scope Narrowing** (`403` when read-only assistant tries to buy), **Orders with `act` attribution** (when checkout is delegated), and Keyward's real-time **Per-Agent Kill Switch** (in Keyward Admin → **AI Agents & MCP**) or **Connected AI Agents** revocation (in Keyward `/login`)!
- **Rotating Refresh Tokens** (test live rotation inside the **Identity Inspector** drawer)
- **OIDC RP-Initiated Logout** (`/auth/logout` → Keyward `/oauth2/logout`) clearing both NovaShop and Keyward sessions

## Option 1: Run Everything with Docker Compose (Recommended)

From the Keyward repository root:

```bash
make docker-demo
```

Or directly:

```bash
docker compose -f docker-compose.yml -f examples/ecommerce-shop/docker-compose.demo.yml up --build
```

Then open:
- **NovaShop Storefront:** http://localhost:3000
- **Keyward Landing / Docs / Admin:** http://localhost:8080 (Admin key: `dev-admin-secret`)

## Option 2: Run Locally (SQLite + Node.js)

In Terminal 1 (start Keyward with NovaShop's GitOps manifest auto-applied):

```bash
KEYWARD_BOOTSTRAP_CONFIG=examples/ecommerce-shop/keyward-shop.yaml make run
```

In Terminal 2 (start NovaShop):

```bash
make demo-shop
```

Open http://localhost:3000 and click **Sign in with Keyward**!
