/**
 * NovaShop — Full-Experience E-Commerce Demo Integrated with Keyward IdP
 *
 * Zero external npm dependencies (uses Node.js built-in http, crypto, fs, path).
 * Demonstrates:
 *   1. OAuth 2.1 Authorization Code + PKCE (S256) flow with Keyward
 *   2. Real cryptographic JWT verification against Keyward's live /.well-known/jwks.json (EdDSA & ES256)
 *   3. Rotating Refresh Token renewal via /oauth2/token
 *   4. Role & Fine-Grained Permission RBAC enforcement (customer vs store-admin)
 *   5. OIDC RP-Initiated Logout via /oauth2/logout
 *   6. Docker-aware networking (KEYWARD_PUBLIC_URL for browser vs KEYWARD_INTERNAL_URL for backend)
 */

const http = require("node:http");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || "0.0.0.0";
const APP_URL = (process.env.APP_URL || `http://localhost:${PORT}`).replace(/\/$/, "");
const KEYWARD_PUBLIC_URL = (process.env.KEYWARD_PUBLIC_URL || "http://localhost:8080").replace(/\/$/, "");
const KEYWARD_INTERNAL_URL = (process.env.KEYWARD_INTERNAL_URL || KEYWARD_PUBLIC_URL).replace(/\/$/, "");
const KEYWARD_CLIENT_ID = process.env.KEYWARD_CLIENT_ID || "novashop-web";
const KEYWARD_CLIENT_SECRET = process.env.KEYWARD_CLIENT_SECRET || "novashop-dev-secret";
const KEYWARD_AGENT_CLIENT_ID = process.env.KEYWARD_AGENT_CLIENT_ID || "novashop-ai-assistant";
const KEYWARD_AGENT_CLIENT_SECRET = process.env.KEYWARD_AGENT_CLIENT_SECRET || "novashop-agent-secret";
const KEYWARD_ORG_SLUG = process.env.KEYWARD_ORG_SLUG || "novashop";
const KEYWARD_ADMIN_API_KEY = process.env.KEYWARD_ADMIN_API_KEY || "dev-admin-secret";
const AUTO_SEED_DEMO_USERS = process.env.AUTO_SEED_DEMO_USERS !== "false";

const PUBLIC_DIR = path.join(__dirname, "public");
const SESSION_COOKIE = "novashop_sid";

// ---------------------------------------------------------------------------
// In-Memory State (Sessions, Pending PKCE Flows, JWKS Cache, Catalog, Orders)
// ---------------------------------------------------------------------------

const pendingFlows = new Map(); // state -> { verifier, nonce, createdAt }
const sessions = new Map(); // sid -> { accessToken, refreshToken, idToken, expiresAt, userinfo, claims, alg, kid, rotatedCount }
let jwksCache = { keys: [], fetchedAt: 0 };

let nextProductId = 9;
let products = [
  {
    id: 1,
    sku: "NS-AUD-01",
    name: "Aether Studio ANC Headphones",
    category: "Audio",
    price: 299.0,
    stock: 18,
    rating: 4.9,
    badge: "Bestseller",
    accent: "#6366f1",
    icon: "headphones",
    description: "Spatial lossless wireless headphones with 42-hour battery and titanium acoustic drivers.",
  },
  {
    id: 2,
    sku: "NS-WRB-02",
    name: "Chronos Titanium Smartwatch",
    category: "Wearables",
    price: 389.0,
    stock: 12,
    rating: 4.8,
    badge: "New",
    accent: "#10b981",
    icon: "watch",
    description: "Sapphire glass AMOLED display, dual-frequency GPS, and 10-day expedition battery life.",
  },
  {
    id: 3,
    sku: "NS-DSK-03",
    name: "Keycraft 75% Aluminum Mechanical Keyboard",
    category: "Desk Gear",
    price: 189.0,
    stock: 25,
    rating: 4.9,
    badge: "Editor's Pick",
    accent: "#8b5cf6",
    icon: "keyboard",
    description: "CNC-milled 6063 aluminum chassis, gasket mount, hot-swappable tactile switches, USB-C & BLE.",
  },
  {
    id: 4,
    sku: "NS-CMP-04",
    name: "NovaDock Thunderbolt 4 Pro Hub",
    category: "Computing",
    price: 229.0,
    stock: 14,
    rating: 4.7,
    badge: "Pro",
    accent: "#0ea5e9",
    icon: "hub",
    description: "14-port 96W charging dock with dual 4K@60Hz display output and 2.5GbE Ethernet.",
  },
  {
    id: 5,
    sku: "NS-AUD-05",
    name: "Pulse Mini Hi-Res DAC & Amp",
    category: "Audio",
    price: 149.0,
    stock: 31,
    rating: 4.8,
    badge: null,
    accent: "#ec4899",
    icon: "speaker",
    description: "32-bit/384kHz studio-grade pocket DAC with balanced 4.4mm output for audiophile IEMs.",
  },
  {
    id: 6,
    sku: "NS-DSK-06",
    name: "Halo OLED Task Light Bar",
    category: "Desk Gear",
    price: 119.0,
    stock: 22,
    rating: 4.6,
    badge: null,
    accent: "#f59e0b",
    icon: "lamp",
    description: "Zero-glare asymmetric optical monitor light bar with wireless rotary dimmer puck.",
  },
  {
    id: 7,
    sku: "NS-CMP-07",
    name: "VaultKey FIDO2 Hardware Passkey",
    category: "Computing",
    price: 69.0,
    stock: 44,
    rating: 5.0,
    badge: "Security",
    accent: "#14b8a6",
    icon: "key",
    description: "USB-C + NFC WebAuthn/FIDO2 security key — pairs seamlessly with Keyward Passkey auth.",
  },
  {
    id: 8,
    sku: "NS-WRB-08",
    name: "AeroLens Smart Audio Glasses",
    category: "Wearables",
    price: 249.0,
    stock: 9,
    rating: 4.7,
    badge: "Limited",
    accent: "#f43f5e",
    icon: "glasses",
    description: "Featherweight polarized frames with open-ear directional acoustic chambers.",
  },
];

let nextOrderId = 1002;
const orders = [
  {
    id: "ORD-1001",
    userId: "seed-sample",
    customerEmail: "shopper@novashop.test",
    customerName: "Sam Shopper",
    status: "Shipped",
    createdAt: new Date(Date.now() - 86400 * 1000 * 2).toISOString(),
    items: [
      { productId: 7, name: "VaultKey FIDO2 Hardware Passkey", price: 69.0, qty: 1 },
      { productId: 6, name: "Halo OLED Task Light Bar", price: 119.0, qty: 1 },
    ],
    total: 188.0,
  },
];

// ---------------------------------------------------------------------------
// Crypto & OAuth / JWKS Verification Helpers
// ---------------------------------------------------------------------------

function base64UrlEncode(buf) {
  return Buffer.from(buf)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function base64UrlDecode(str) {
  const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (str.length % 4)) % 4);
  return Buffer.from(padded, "base64");
}

function generatePkcePair() {
  const verifier = base64UrlEncode(crypto.randomBytes(32));
  const challenge = base64UrlEncode(crypto.createHash("sha256").update(verifier).digest());
  return { verifier, challenge };
}

function parseCookies(req) {
  const out = {};
  const raw = req.headers.cookie || "";
  for (const part of raw.split(";")) {
    const idx = part.indexOf("=");
    if (idx > 0) {
      const k = part.slice(0, idx).trim();
      const v = part.slice(idx + 1).trim();
      out[k] = decodeURIComponent(v);
    }
  }
  return out;
}

async function fetchJwks(force = false) {
  const now = Date.now();
  if (!force && jwksCache.keys.length > 0 && now - jwksCache.fetchedAt < 60_000) {
    return jwksCache.keys;
  }
  const res = await fetch(`${KEYWARD_INTERNAL_URL}/.well-known/jwks.json`);
  if (!res.ok) {
    throw new Error(`Failed to fetch Keyward JWKS (HTTP ${res.status})`);
  }
  const data = await res.json();
  jwksCache = { keys: data.keys || [], fetchedAt: now };
  return jwksCache.keys;
}

/**
 * Cryptographically verifies a Keyward JWT (EdDSA / Ed25519 or ES256 / P-256)
 * against Keyward's live JWKS endpoint, checking signature, issuer, and expiry.
 */
async function verifyKeywardJwt(token) {
  const parts = String(token || "").split(".");
  if (parts.length !== 3) {
    throw new Error("Malformed JWT");
  }
  const [headerB64, payloadB64, sigB64] = parts;
  const header = JSON.parse(base64UrlDecode(headerB64).toString("utf8"));
  const payload = JSON.parse(base64UrlDecode(payloadB64).toString("utf8"));
  const signingInput = Buffer.from(`${headerB64}.${payloadB64}`, "utf8");
  const signature = base64UrlDecode(sigB64);

  let keys = await fetchJwks(false);
  let jwk = keys.find((k) => k.kid === header.kid);
  if (!jwk) {
    keys = await fetchJwks(true);
    jwk = keys.find((k) => k.kid === header.kid);
  }
  if (!jwk) {
    throw new Error(`No matching JWK found for kid '${header.kid}'`);
  }

  const publicKey = crypto.createPublicKey({ key: jwk, format: "jwk" });
  let valid = false;
  if (header.alg === "EdDSA") {
    valid = crypto.verify(null, signingInput, publicKey, signature);
  } else if (header.alg === "ES256") {
    valid = crypto.verify(
      "sha256",
      signingInput,
      { key: publicKey, dsaEncoding: "ieee-p1363" },
      signature
    );
  } else {
    throw new Error(`Unsupported JWT algorithm '${header.alg}'`);
  }

  if (!valid) {
    throw new Error("JWT cryptographic signature verification failed");
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (typeof payload.exp === "number" && payload.exp <= nowSec - 5) {
    throw new Error("JWT has expired");
  }
  const expectedIssuer = KEYWARD_PUBLIC_URL.replace(/\/$/, "");
  const actualIssuer = String(payload.iss || "").replace(/\/$/, "");
  if (actualIssuer !== expectedIssuer && actualIssuer !== KEYWARD_INTERNAL_URL.replace(/\/$/, "")) {
    throw new Error(`Unexpected JWT issuer '${actualIssuer}' (expected '${expectedIssuer}')`);
  }

  return { header, payload };
}

async function exchangeToken(formParams, clientId = KEYWARD_CLIENT_ID, clientSecret = KEYWARD_CLIENT_SECRET) {
  const basic = Buffer.from(`${clientId}:${clientSecret}`).toString("base64");
  const res = await fetch(`${KEYWARD_INTERNAL_URL}/oauth2/token`, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Authorization: `Basic ${basic}`,
    },
    body: new URLSearchParams(formParams).toString(),
  });
  const text = await res.text();
  let json;
  try {
    json = JSON.parse(text);
  } catch {
    throw new Error(`Keyward /oauth2/token returned non-JSON (HTTP ${res.status}): ${text}`);
  }
  if (!res.ok) {
    const err = new Error(json.error_description || json.error || `Token request failed (HTTP ${res.status})`);
    err.status = res.status;
    err.oauthError = json.error;
    throw err;
  }
  return json;
}

async function introspectToken(rawToken) {
  const basic = Buffer.from(`${KEYWARD_CLIENT_ID}:${KEYWARD_CLIENT_SECRET}`).toString("base64");
  const res = await fetch(`${KEYWARD_INTERNAL_URL}/oauth2/introspect`, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Authorization: `Basic ${basic}`,
    },
    body: new URLSearchParams({ token: rawToken }).toString(),
  });
  if (!res.ok) {
    throw new Error(`Keyward /oauth2/introspect failed (HTTP ${res.status})`);
  }
  return res.json();
}

async function fetchUserInfo(accessToken) {
  const res = await fetch(`${KEYWARD_INTERNAL_URL}/oauth2/userinfo`, {
    headers: { Authorization: `Bearer ${accessToken}` },
  });
  if (!res.ok) {
    throw new Error(`Keyward /oauth2/userinfo failed (HTTP ${res.status})`);
  }
  return res.json();
}

async function refreshSessionTokens(session) {
  if (!session.refreshToken) {
    throw new Error("No refresh_token available on session");
  }
  const tokens = await exchangeToken({
    grant_type: "refresh_token",
    refresh_token: session.refreshToken,
  });
  const verified = await verifyKeywardJwt(tokens.access_token);
  const userinfo = await fetchUserInfo(tokens.access_token);
  session.accessToken = tokens.access_token;
  if (tokens.refresh_token) session.refreshToken = tokens.refresh_token;
  if (tokens.id_token) session.idToken = tokens.id_token;
  session.expiresAt = Date.now() + (tokens.expires_in || 600) * 1000;
  session.claims = verified.payload;
  session.alg = verified.header.alg;
  session.kid = verified.header.kid;
  session.userinfo = userinfo;
  session.rotatedCount = (session.rotatedCount || 0) + 1;
  return session;
}

async function getVerifiedSession(req) {
  const cookies = parseCookies(req);
  const sid = cookies[SESSION_COOKIE];
  if (!sid) return null;
  const session = sessions.get(sid);
  if (!session) return null;

  // Auto-refresh access token when within 30s of expiry
  if (Date.now() > session.expiresAt - 30_000 && session.refreshToken) {
    try {
      await refreshSessionTokens(session);
    } catch (err) {
      console.warn("[novashop] Auto-refresh failed, clearing session:", err.message);
      sessions.delete(sid);
      return null;
    }
  }

  // Re-verify JWT signature against Keyward JWKS on every API request
  try {
    const verified = await verifyKeywardJwt(session.accessToken);
    session.claims = verified.payload;
    session.alg = verified.header.alg;
    session.kid = verified.header.kid;
    return { sid, session };
  } catch (err) {
    console.warn("[novashop] Access token verification failed:", err.message);
    sessions.delete(sid);
    return null;
  }
}

// ---------------------------------------------------------------------------
// Idempotent Demo Bootstrapper (ensures NovaShop org + 2 demo users exist)
// ---------------------------------------------------------------------------

async function adminApi(method, apiPath, body) {
  const res = await fetch(`${KEYWARD_INTERNAL_URL}${apiPath}`, {
    method,
    headers: {
      Authorization: `Bearer ${KEYWARD_ADMIN_API_KEY}`,
      "Content-Type": "application/json",
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = text;
  }
  return { status: res.status, ok: res.ok, data };
}

async function bootstrapDemoAccounts() {
  if (!AUTO_SEED_DEMO_USERS || !KEYWARD_ADMIN_API_KEY) return;

  // Wait up to 30s for Keyward /readyz
  for (let attempt = 1; attempt <= 30; attempt++) {
    try {
      const r = await fetch(`${KEYWARD_INTERNAL_URL}/readyz`);
      if (r.ok) break;
    } catch {
      // retry
    }
    if (attempt === 30) {
      console.warn(`[novashop] Keyward not reachable at ${KEYWARD_INTERNAL_URL} yet; skipping auto-seed.`);
      return;
    }
    await new Promise((r) => setTimeout(r, 1000));
  }

  try {
    // 1. Ensure org exists (in case Keyward booted without KEYWARD_BOOTSTRAP_CONFIG)
    let orgsRes = await adminApi("GET", "/api/v1/orgs");
    if (!orgsRes.ok || !Array.isArray(orgsRes.data)) {
      console.warn("[novashop] Admin API unavailable or unauthorized; skipping demo user auto-seed.");
      return;
    }
    let org = orgsRes.data.find((o) => o.slug === KEYWARD_ORG_SLUG);
    if (!org) {
      const created = await adminApi("POST", "/api/v1/orgs", {
        slug: KEYWARD_ORG_SLUG,
        name: "NovaShop Store",
      });
      if (!created.ok) return;
      org = created.data;
    }

    // Ensure branding + self-signup policy
    await adminApi("PUT", `/api/v1/orgs/${org.id}/policy`, {
      min_password_length: 8,
      require_uppercase: true,
      require_lowercase: true,
      require_number: true,
      require_symbol: false,
      allow_self_signup: true,
      require_email_verification: false,
      brand_title: "NovaShop — Sign in with Keyward",
      brand_primary_color: "#6366f1",
    });

    // 2. Ensure project exists
    let projectsRes = await adminApi("GET", `/api/v1/orgs/${org.id}/projects`);
    let project = (projectsRes.data || []).find((p) => p.slug === "storefront");
    if (!project) {
      const created = await adminApi("POST", `/api/v1/orgs/${org.id}/projects`, {
        slug: "storefront",
        name: "NovaShop Storefront",
      });
      if (!created.ok) return;
      project = created.data;
    }

    // 3. Ensure permissions exist
    const desiredPerms = [
      { name: "orders:create", description: "Place orders in the NovaShop checkout" },
      { name: "orders:read_all", description: "View orders across all NovaShop customers" },
      { name: "products:manage", description: "Create, update, and delete storefront products" },
    ];
    let permsRes = await adminApi("GET", `/api/v1/projects/${project.id}/permissions`);
    let existingPerms = Array.isArray(permsRes.data) ? permsRes.data : [];
    const permByName = new Map(existingPerms.map((p) => [p.name, p]));
    for (const dp of desiredPerms) {
      if (!permByName.has(dp.name)) {
        const cr = await adminApi("POST", `/api/v1/projects/${project.id}/permissions`, dp);
        if (cr.ok && cr.data) permByName.set(dp.name, cr.data);
      }
    }

    // 4. Ensure roles exist & have permissions attached
    let rolesRes = await adminApi("GET", `/api/v1/projects/${project.id}/roles`);
    let existingRoles = Array.isArray(rolesRes.data) ? rolesRes.data : [];
    const roleByName = new Map(existingRoles.map((r) => [r.name, r]));

    const desiredRoles = [
      { name: "customer", description: "Standard e-commerce shopper", perms: ["orders:create"] },
      {
        name: "store-admin",
        description: "Full catalog and order manager",
        perms: ["orders:create", "orders:read_all", "products:manage"],
      },
    ];
    for (const dr of desiredRoles) {
      let role = roleByName.get(dr.name);
      if (!role) {
        const cr = await adminApi("POST", `/api/v1/projects/${project.id}/roles`, {
          name: dr.name,
          description: dr.description,
        });
        if (cr.ok && cr.data) {
          role = cr.data;
          roleByName.set(dr.name, role);
        }
      }
      if (role) {
        for (const pName of dr.perms) {
          const p = permByName.get(pName);
          if (p) {
            await adminApi("POST", `/api/v1/roles/${role.id}/permissions/${p.id}`);
          }
        }
      }
    }

    // 5. Ensure OAuth web client + AI Agent client exist
    let clientsRes = await adminApi("GET", `/api/v1/projects/${project.id}/clients`);
    let existingClients = Array.isArray(clientsRes.data) ? clientsRes.data : [];
    let client = existingClients.find((c) => c.client_id === KEYWARD_CLIENT_ID);
    const webScopes = ["openid", "profile", "email", "offline_access", "orders:read", "orders:create"];
    if (!client) {
      await adminApi("POST", `/api/v1/projects/${project.id}/clients`, {
        client_id: KEYWARD_CLIENT_ID,
        name: "NovaShop Web Storefront",
        client_type: "confidential",
        client_secret: KEYWARD_CLIENT_SECRET,
        redirect_uris: [
          `${APP_URL}/callback`,
          "http://localhost:3000/callback",
          "http://127.0.0.1:3000/callback",
        ],
        post_logout_redirect_uris: [APP_URL, "http://localhost:3000", "http://127.0.0.1:3000"],
        allowed_scopes: webScopes,
        grant_types: ["authorization_code", "refresh_token"],
      });
    } else if (!Array.isArray(client.allowed_scopes) || !client.allowed_scopes.includes("orders:create")) {
      await adminApi("PUT", `/api/v1/clients/${client.id}`, { allowed_scopes: webScopes });
    }

    let agentClient = existingClients.find((c) => c.client_id === KEYWARD_AGENT_CLIENT_ID);
    if (!agentClient) {
      await adminApi("POST", `/api/v1/projects/${project.id}/clients`, {
        client_id: KEYWARD_AGENT_CLIENT_ID,
        name: "NovaShop AI Shopping Assistant",
        client_type: "confidential",
        is_agent: true,
        agent_max_ttl_secs: 300,
        agent_allowed_resources: [`${APP_URL}/api`, "http://localhost:3000/api", "http://127.0.0.1:3000/api"],
        allowed_scopes: ["openid", "profile", "email", "orders:read", "orders:create"],
        grant_types: ["urn:ietf:params:oauth:grant-type:token-exchange"],
      });
    }

    // 6. Ensure two demo users exist (Shopper + Store Admin)
    let usersRes = await adminApi("GET", `/api/v1/orgs/${org.id}/users`);
    let existingUsers = Array.isArray(usersRes.data) ? usersRes.data : [];
    const demoUsers = [
      {
        email: "shopper@novashop.test",
        username: "shopper",
        display_name: "Sam Shopper",
        password: "Shopper123!",
        role: "customer",
      },
      {
        email: "manager@novashop.test",
        username: "manager",
        display_name: "Maya Manager",
        password: "Manager123!",
        role: "store-admin",
      },
    ];

    for (const du of demoUsers) {
      let user = existingUsers.find((u) => u.email === du.email);
      if (!user) {
        const cr = await adminApi("POST", `/api/v1/orgs/${org.id}/users`, {
          email: du.email,
          username: du.username,
          display_name: du.display_name,
          password: du.password,
        });
        if (cr.ok && cr.data) user = cr.data;
      }
      const role = roleByName.get(du.role);
      if (user && role) {
        await adminApi("POST", `/api/v1/users/${user.id}/roles/${role.id}`);
      }
    }

    console.log(
      `[novashop] Keyward org '${KEYWARD_ORG_SLUG}' & demo accounts ready (shopper@novashop.test, manager@novashop.test).`
    );
  } catch (err) {
    console.warn("[novashop] Demo bootstrap warning:", err.message);
  }
}

// ---------------------------------------------------------------------------
// HTTP Helpers
// ---------------------------------------------------------------------------

function sendJson(res, status, data, extraHeaders = {}) {
  const payload = JSON.stringify(data);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...extraHeaders,
  });
  res.end(payload);
}

function redirect(res, location, extraHeaders = {}) {
  res.writeHead(302, { Location: location, ...extraHeaders });
  res.end();
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let raw = "";
    req.on("data", (chunk) => {
      raw += chunk;
      if (raw.length > 1_000_000) {
        reject(new Error("Payload too large"));
        req.destroy();
      }
    });
    req.on("end", () => {
      if (!raw.trim()) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error("Invalid JSON body"));
      }
    });
    req.on("error", reject);
  });
}

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".svg": "image/svg+xml",
  ".json": "application/json; charset=utf-8",
  ".png": "image/png",
};

function serveStatic(res, relPath) {
  const safePath = path.normalize(relPath).replace(/^(\.\.(\/|\\|$))+/, "");
  const fullPath = path.join(PUBLIC_DIR, safePath);
  if (!fullPath.startsWith(PUBLIC_DIR) || !fs.existsSync(fullPath)) {
    res.writeHead(404, { "Content-Type": "text/plain" });
    res.end("Not found");
    return;
  }
  const ext = path.extname(fullPath);
  res.writeHead(200, {
    "Content-Type": MIME_TYPES[ext] || "application/octet-stream",
    "Cache-Control": "no-cache",
  });
  fs.createReadStream(fullPath).pipe(res);
}

// ---------------------------------------------------------------------------
// Route Handler
// ---------------------------------------------------------------------------

async function handleRequest(req, res) {
  const url = new URL(req.url, APP_URL);
  const pathname = url.pathname;
  const method = req.method;

  try {
    // Health probe
    if (method === "GET" && pathname === "/healthz") {
      return sendJson(res, 200, { status: "ok", service: "novashop" });
    }

    // -------- OAuth 2.1 + PKCE S256 Auth Routes --------
    if (method === "GET" && pathname === "/auth/login") {
      const { verifier, challenge } = generatePkcePair();
      const state = base64UrlEncode(crypto.randomBytes(24));
      const nonce = base64UrlEncode(crypto.randomBytes(16));
      pendingFlows.set(state, { verifier, nonce, createdAt: Date.now() });

      // Clean up stale PKCE states (> 15 min)
      const cutoff = Date.now() - 15 * 60_000;
      for (const [k, v] of pendingFlows.entries()) {
        if (v.createdAt < cutoff) pendingFlows.delete(k);
      }

      const authParams = new URLSearchParams({
        response_type: "code",
        client_id: KEYWARD_CLIENT_ID,
        redirect_uri: `${APP_URL}/callback`,
        scope: "openid profile email offline_access orders:read orders:create",
        state,
        nonce,
        code_challenge: challenge,
        code_challenge_method: "S256",
      });
      if (url.searchParams.get("prompt") === "login") {
        authParams.set("prompt", "login");
      }

      return redirect(res, `${KEYWARD_PUBLIC_URL}/oauth2/authorize?${authParams.toString()}`);
    }

    if (method === "GET" && pathname === "/callback") {
      const error = url.searchParams.get("error");
      if (error) {
        const desc = url.searchParams.get("error_description") || error;
        return redirect(res, `/?auth_error=${encodeURIComponent(desc)}`);
      }
      const code = url.searchParams.get("code");
      const state = url.searchParams.get("state");
      const flow = state ? pendingFlows.get(state) : null;
      if (!code || !flow) {
        return redirect(res, `/?auth_error=${encodeURIComponent("Invalid or expired OAuth state. Please try signing in again.")}`);
      }
      pendingFlows.delete(state);

      const tokens = await exchangeToken({
        grant_type: "authorization_code",
        code,
        redirect_uri: `${APP_URL}/callback`,
        code_verifier: flow.verifier,
      });

      const verified = await verifyKeywardJwt(tokens.access_token);
      const userinfo = await fetchUserInfo(tokens.access_token);

      const sid = base64UrlEncode(crypto.randomBytes(32));
      sessions.set(sid, {
        accessToken: tokens.access_token,
        refreshToken: tokens.refresh_token || null,
        idToken: tokens.id_token || null,
        expiresAt: Date.now() + (tokens.expires_in || 600) * 1000,
        userinfo,
        claims: verified.payload,
        alg: verified.header.alg,
        kid: verified.header.kid,
        rotatedCount: 0,
      });

      const cookieFlags = `${SESSION_COOKIE}=${encodeURIComponent(sid)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=86400`;
      return redirect(res, "/?signed_in=1", { "Set-Cookie": cookieFlags });
    }

    if (method === "POST" && pathname === "/auth/refresh") {
      const auth = await getVerifiedSession(req);
      if (!auth) {
        return sendJson(res, 401, { error: "Not authenticated" });
      }
      await refreshSessionTokens(auth.session);
      return sendJson(res, 200, {
        status: "rotated",
        rotated_count: auth.session.rotatedCount,
        expires_at: auth.session.expiresAt,
        jti: auth.session.claims.jti,
        kid: auth.session.kid,
        alg: auth.session.alg,
      });
    }

    if (method === "GET" && pathname === "/auth/logout") {
      const cookies = parseCookies(req);
      const sid = cookies[SESSION_COOKIE];
      const session = sid ? sessions.get(sid) : null;
      if (sid) sessions.delete(sid);

      const clearCookie = `${SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`;
      const logoutParams = new URLSearchParams({
        client_id: KEYWARD_CLIENT_ID,
        post_logout_redirect_uri: APP_URL,
      });
      if (session && session.idToken) {
        logoutParams.set("id_token_hint", session.idToken);
      }
      return redirect(res, `${KEYWARD_PUBLIC_URL}/oauth2/logout?${logoutParams.toString()}`, {
        "Set-Cookie": clearCookie,
      });
    }

    // -------- Storefront API Routes --------
    if (method === "GET" && pathname === "/api/me") {
      const auth = await getVerifiedSession(req);
      if (!auth) {
        return sendJson(res, 200, {
          authenticated: false,
          keyward_public_url: KEYWARD_PUBLIC_URL,
          org_slug: KEYWARD_ORG_SLUG,
          client_id: KEYWARD_CLIENT_ID,
        });
      }
      const { session } = auth;
      const roles = Array.isArray(session.claims.roles) ? session.claims.roles : [];
      const permissions = Array.isArray(session.claims.permissions) ? session.claims.permissions : [];
      return sendJson(res, 200, {
        authenticated: true,
        keyward_public_url: KEYWARD_PUBLIC_URL,
        org_slug: KEYWARD_ORG_SLUG,
        client_id: KEYWARD_CLIENT_ID,
        user: session.userinfo,
        roles,
        permissions,
        can_manage_products: permissions.includes("products:manage"),
        can_read_all_orders: permissions.includes("orders:read_all"),
        claims: session.claims,
        token_meta: {
          alg: session.alg,
          kid: session.kid,
          expires_at: session.expiresAt,
          has_refresh_token: Boolean(session.refreshToken),
          rotated_count: session.rotatedCount || 0,
          jwks_verified: true,
        },
        ai_agent: session.agentDelegation
          ? {
              active: Date.now() < session.agentDelegation.expiresAt,
              mode: session.agentDelegation.mode,
              agent_client_id: KEYWARD_AGENT_CLIENT_ID,
              scope: session.agentDelegation.scope,
              resource: session.agentDelegation.resource,
              expires_at: session.agentDelegation.expiresAt,
              claims: session.agentDelegation.claims,
              alg: session.agentDelegation.alg,
              kid: session.agentDelegation.kid,
            }
          : null,
      });
    }

    // -------- AI Shopping Assistant (RFC 8693 Token Exchange + RFC 8707 + Live Introspect) --------
    if (method === "POST" && pathname === "/api/ai-agent/delegate") {
      const auth = await getVerifiedSession(req);
      if (!auth) {
        return sendJson(res, 401, { error: "Sign in with Keyward before authorizing the AI assistant." });
      }
      const body = await readJsonBody(req);
      const mode = body.mode === "shop" ? "shop" : "browse";
      const requestedScope =
        mode === "shop"
          ? "openid profile orders:read orders:create"
          : "openid profile orders:read";
      const targetResource = `${APP_URL}/api`;

      try {
        const delegated = await exchangeToken(
          {
            grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
            subject_token: auth.session.accessToken,
            subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
            scope: requestedScope,
            resource: targetResource,
          },
          KEYWARD_AGENT_CLIENT_ID,
          KEYWARD_AGENT_CLIENT_SECRET
        );

        const verified = await verifyKeywardJwt(delegated.access_token);
        const expiresAt = Date.now() + (delegated.expires_in || 300) * 1000;
        auth.session.agentDelegation = {
          token: delegated.access_token,
          claims: verified.payload,
          alg: verified.header.alg,
          kid: verified.header.kid,
          expiresAt,
          scope: delegated.scope || requestedScope,
          resource: targetResource,
          mode,
        };

        return sendJson(res, 200, {
          status: "delegated",
          mode,
          agent_client_id: KEYWARD_AGENT_CLIENT_ID,
          scope: auth.session.agentDelegation.scope,
          resource: targetResource,
          expires_in: delegated.expires_in,
          expires_at: expiresAt,
          claims: verified.payload,
          alg: verified.header.alg,
          kid: verified.header.kid,
        });
      } catch (err) {
        const status = err.status === 403 ? 403 : 400;
        return sendJson(res, status, {
          error: err.oauthError || "delegation_failed",
          message: err.message,
        });
      }
    }

    if (method === "POST" && pathname === "/api/ai-agent/revoke") {
      const auth = await getVerifiedSession(req);
      if (!auth) return sendJson(res, 401, { error: "Not authenticated." });
      const del = auth.session.agentDelegation;
      let revokedInKeyward = false;

      if (del && del.claims?.jti && KEYWARD_ADMIN_API_KEY) {
        try {
          const orgsRes = await adminApi("GET", "/api/v1/orgs");
          const org = (orgsRes.data || []).find((o) => o.slug === KEYWARD_ORG_SLUG);
          if (org) {
            const listRes = await adminApi("GET", `/api/v1/orgs/${org.id}/delegations?limit=100`);
            const match = (listRes.data || []).find((d) => d.token_jti === del.claims.jti);
            if (match) {
              const r = await adminApi("DELETE", `/api/v1/delegations/${match.id}`);
              revokedInKeyward = r.ok;
            }
          }
        } catch {
          // best-effort
        }
      }
      auth.session.agentDelegation = null;
      return sendJson(res, 200, { status: "revoked", revoked_in_keyward: revokedInKeyward });
    }

    if (method === "POST" && pathname === "/api/ai-agent/chat") {
      const auth = await getVerifiedSession(req);
      if (!auth) return sendJson(res, 401, { error: "Sign in with Keyward first." });
      const del = auth.session.agentDelegation;
      if (!del || !del.token) {
        return sendJson(res, 401, {
          error: "agent_not_authorized",
          message: "Authorize the AI Shopping Assistant via RFC 8693 token exchange first.",
        });
      }

      // 1. Cryptographically verify the delegated JWT via Keyward JWKS
      let verified;
      try {
        verified = await verifyKeywardJwt(del.token);
      } catch (err) {
        return sendJson(res, 401, {
          error: "agent_token_invalid",
          message: `Delegated JWT rejected: ${err.message}`,
        });
      }

      // 2. Live check against Keyward /oauth2/introspect so Kill Switch & User Revocation take effect immediately!
      const intro = await introspectToken(del.token);
      if (!intro.active) {
        return sendJson(res, 401, {
          error: "agent_revoked",
          message:
            "Blocked by Keyward! This AI agent delegation was revoked (or the Admin Kill Switch was activated on novashop-ai-assistant).",
          introspect: intro,
        });
      }

      const body = await readJsonBody(req);
      const prompt = String(body.prompt || "").trim();
      if (!prompt) {
        return sendJson(res, 400, { error: "Please enter a request for the AI assistant." });
      }

      const delegatedScopes = String(verified.payload.scope || "").split(/\s+/).filter(Boolean);
      const lower = prompt.toLowerCase();
      const toolTrace = {
        verified_by: `Keyward JWKS (${verified.header.alg}) + Live /oauth2/introspect`,
        sub: verified.payload.sub,
        aud: verified.payload.aud,
        act: verified.payload.act,
        scopes: delegatedScopes,
      };

      // Intent 1: Place an order on the user's behalf
      if (/\b(order|buy|purchase|checkout)\b/.test(lower) && !/\b(show|list|view|my|history|check)\s+(my\s+)?orders?\b/.test(lower)) {
        if (!delegatedScopes.includes("orders:create")) {
          return sendJson(res, 403, {
            error: "scope_narrowed",
            message:
              "Blocked by RFC 8693 Scope Narrowing! Your delegated AI token only has scopes [" +
              delegatedScopes.join(", ") +
              "] and is missing 'orders:create'. Switch delegation mode to 'Shop & Checkout' to let the AI place orders.",
            tool_trace: toolTrace,
          });
        }

        // Find best matching product from prompt (or cheapest matching category/keyword)
        let target = products.find((p) => {
          const words = p.name.toLowerCase().split(/\s+/).filter((w) => w.length >= 4);
          return words.some((w) => lower.includes(w)) || lower.includes(p.sku.toLowerCase());
        });
        if (!target && /\b(audio|headphone|dac)\b/.test(lower)) {
          target = products.filter((p) => p.category === "Audio" && p.stock > 0).sort((a, b) => a.price - b.price)[0];
        }
        if (!target && /\b(watch|wearable|glasses)\b/.test(lower)) {
          target = products.filter((p) => p.category === "Wearables" && p.stock > 0).sort((a, b) => a.price - b.price)[0];
        }
        if (!target && /\b(desk|keyboard|lamp|light)\b/.test(lower)) {
          target = products.filter((p) => p.category === "Desk Gear" && p.stock > 0).sort((a, b) => a.price - b.price)[0];
        }
        if (!target && /\b(key|passkey|fido|security|hub|dock)\b/.test(lower)) {
          target = products.find((p) => p.id === 7) || products.find((p) => p.stock > 0);
        }
        if (!target) {
          return sendJson(res, 200, {
            reply:
              "Tell me which product you'd like me to order (for example: \"Order the VaultKey Passkey\" or \"Buy Aether Studio Headphones\").",
            tool_trace: toolTrace,
            recommendations: products.slice(0, 3),
          });
        }
        if (target.stock < 1) {
          return sendJson(res, 200, {
            reply: `"${target.name}" is currently out of stock.`,
            tool_trace: toolTrace,
          });
        }

        target.stock -= 1;
        const order = {
          id: `ORD-${nextOrderId++}`,
          userId: verified.payload.sub,
          customerEmail: auth.session.userinfo?.email || verified.payload.sub,
          customerName:
            auth.session.userinfo?.name ||
            auth.session.userinfo?.preferred_username ||
            auth.session.userinfo?.email ||
            "Customer",
          status: "Confirmed (AI Agent)",
          actedByAgent: verified.payload.act?.sub || KEYWARD_AGENT_CLIENT_ID,
          actorChain: verified.payload.act || null,
          delegatedResource: verified.payload.aud,
          createdAt: new Date().toISOString(),
          items: [{ productId: target.id, name: target.name, price: target.price, qty: 1 }],
          total: Number(target.price.toFixed(2)),
        };
        orders.unshift(order);

        return sendJson(res, 201, {
          reply: `Done! I placed order **${order.id}** for 1x **${target.name}** ($${target.price.toFixed(2)}) on behalf of ${order.customerEmail} using your RFC 8693 delegated token.`,
          order,
          tool_trace: toolTrace,
        });
      }

      // Intent 2: Inspect user's orders
      if (/\b(orders?|history|bought|purchased)\b/.test(lower)) {
        if (!delegatedScopes.includes("orders:read")) {
          return sendJson(res, 403, {
            error: "scope_narrowed",
            message: "Delegated token lacks 'orders:read' scope.",
            tool_trace: toolTrace,
          });
        }
        const sub = verified.payload.sub;
        const email = auth.session.userinfo?.email;
        const myOrders = orders.filter((o) => o.userId === sub || (email && o.customerEmail === email));
        return sendJson(res, 200, {
          reply: myOrders.length
            ? `You have ${myOrders.length} order(s) on file. Most recent: ${myOrders[0].id} ($${myOrders[0].total.toFixed(2)} — ${myOrders[0].status}).`
            : "You haven't placed any orders yet. Want me to order the VaultKey FIDO2 Passkey ($69)?",
          orders: myOrders.slice(0, 5),
          tool_trace: toolTrace,
        });
      }

      // Intent 3: Browse / Search / Budget recommendations
      const priceMatch = lower.match(/(?:under|below|less than|<)\s*\$?(\d+)/);
      const maxPrice = priceMatch ? Number(priceMatch[1]) : Infinity;
      let catFilter = null;
      if (/\b(audio|headphone|dac|music|sound)\b/.test(lower)) catFilter = "Audio";
      else if (/\b(wearable|watch|glasses)\b/.test(lower)) catFilter = "Wearables";
      else if (/\b(desk|keyboard|lamp|light)\b/.test(lower)) catFilter = "Desk Gear";
      else if (/\b(comput|dock|hub|passkey|fido|security|key)\b/.test(lower)) catFilter = "Computing";

      let matches = products.filter(
        (p) => p.price <= maxPrice && (!catFilter || p.category === catFilter)
      );
      if (!matches.length) matches = products.filter((p) => p.price <= maxPrice);
      matches = matches.sort((a, b) => b.rating - a.rating).slice(0, 4);

      const summary = matches.length
        ? `Here are ${matches.length} top pick(s)${catFilter ? ` in ${catFilter}` : ""}${Number.isFinite(maxPrice) ? ` under $${maxPrice}` : ""}: ` +
          matches.map((p) => `${p.name} ($${p.price.toFixed(2)})`).join(", ") +
          `. Ask me to order any of them!`
        : `I couldn't find items under $${maxPrice}. Our most affordable item is the VaultKey FIDO2 Hardware Passkey at $69.00.`;

      return sendJson(res, 200, {
        reply: summary,
        recommendations: matches,
        tool_trace: toolTrace,
      });
    }

    if (method === "GET" && pathname === "/api/products") {
      return sendJson(res, 200, { products });
    }

    if (method === "GET" && pathname === "/api/orders") {
      const auth = await getVerifiedSession(req);
      if (!auth) {
        return sendJson(res, 401, { error: "Sign in with Keyward to view orders." });
      }
      const permissions = Array.isArray(auth.session.claims.permissions)
        ? auth.session.claims.permissions
        : [];
      const canReadAll = permissions.includes("orders:read_all");
      const sub = auth.session.claims.sub;
      const email = auth.session.userinfo?.email;
      const visible = canReadAll
        ? orders
        : orders.filter((o) => o.userId === sub || (email && o.customerEmail === email));
      return sendJson(res, 200, { scope: canReadAll ? "all_customers" : "own", orders: visible });
    }

    if (method === "POST" && pathname === "/api/orders") {
      const auth = await getVerifiedSession(req);
      if (!auth) {
        return sendJson(res, 401, { error: "Please sign in with Keyward before checking out." });
      }
      const body = await readJsonBody(req);
      const cartItems = Array.isArray(body.items) ? body.items : [];
      if (cartItems.length === 0) {
        return sendJson(res, 400, { error: "Your shopping cart is empty." });
      }

      const lineItems = [];
      let total = 0;
      for (const item of cartItems) {
        const prod = products.find((p) => p.id === Number(item.productId));
        const qty = Math.max(1, Math.floor(Number(item.qty || 1)));
        if (!prod) {
          return sendJson(res, 400, { error: `Product #${item.productId} is no longer available.` });
        }
        if (prod.stock < qty) {
          return sendJson(res, 400, { error: `Only ${prod.stock} left in stock for '${prod.name}'.` });
        }
        lineItems.push({ productId: prod.id, name: prod.name, price: prod.price, qty });
        total += prod.price * qty;
      }

      // Deduct stock after validation
      for (const li of lineItems) {
        const prod = products.find((p) => p.id === li.productId);
        prod.stock -= li.qty;
      }

      const order = {
        id: `ORD-${nextOrderId++}`,
        userId: auth.session.claims.sub,
        customerEmail: auth.session.userinfo?.email || auth.session.claims.sub,
        customerName:
          auth.session.userinfo?.name ||
          auth.session.userinfo?.preferred_username ||
          auth.session.userinfo?.email ||
          "Customer",
        status: "Confirmed",
        createdAt: new Date().toISOString(),
        items: lineItems,
        total: Number(total.toFixed(2)),
      };
      orders.unshift(order);
      return sendJson(res, 201, { order });
    }

    // -------- RBAC-Gated Store Admin Routes (requires Keyward JWT permission `products:manage`) --------
    if (method === "POST" && pathname === "/api/admin/products") {
      const auth = await getVerifiedSession(req);
      if (!auth) {
        return sendJson(res, 401, { error: "Authentication required." });
      }
      const permissions = Array.isArray(auth.session.claims.permissions)
        ? auth.session.claims.permissions
        : [];
      if (!permissions.includes("products:manage")) {
        return sendJson(res, 403, {
          error: "forbidden",
          message:
            "Access denied by Keyward RBAC: your verified JWT does not contain the 'products:manage' permission.",
          your_roles: auth.session.claims.roles || [],
          your_permissions: permissions,
          required_permission: "products:manage",
        });
      }

      const body = await readJsonBody(req);
      const name = String(body.name || "").trim();
      const category = String(body.category || "Computing").trim();
      const price = Number(body.price);
      const stock = Math.max(0, Math.floor(Number(body.stock ?? 10)));
      const description = String(body.description || "Added via NovaShop Store Manager.").trim();
      if (!name || !Number.isFinite(price) || price <= 0) {
        return sendJson(res, 400, { error: "Valid product name and positive price are required." });
      }

      const product = {
        id: nextProductId++,
        sku: `NS-NEW-${String(nextProductId).padStart(2, "0")}`,
        name,
        category,
        price: Number(price.toFixed(2)),
        stock,
        rating: 5.0,
        badge: "New Drop",
        accent: "#6366f1",
        icon: "box",
        description,
      };
      products.unshift(product);
      return sendJson(res, 201, { product });
    }

    const adminProductMatch = pathname.match(/^\/api\/admin\/products\/(\d+)$/);
    if (adminProductMatch && (method === "PATCH" || method === "DELETE")) {
      const auth = await getVerifiedSession(req);
      if (!auth) return sendJson(res, 401, { error: "Authentication required." });
      const permissions = Array.isArray(auth.session.claims.permissions)
        ? auth.session.claims.permissions
        : [];
      if (!permissions.includes("products:manage")) {
        return sendJson(res, 403, {
          error: "forbidden",
          message: "Missing Keyward JWT permission 'products:manage'.",
          required_permission: "products:manage",
        });
      }

      const id = Number(adminProductMatch[1]);
      const idx = products.findIndex((p) => p.id === id);
      if (idx === -1) return sendJson(res, 404, { error: "Product not found." });

      if (method === "DELETE") {
        const [removed] = products.splice(idx, 1);
        return sendJson(res, 200, { deleted: removed.id });
      }

      const body = await readJsonBody(req);
      if (body.stock !== undefined) products[idx].stock = Math.max(0, Math.floor(Number(body.stock)));
      if (body.price !== undefined && Number(body.price) > 0) {
        products[idx].price = Number(Number(body.price).toFixed(2));
      }
      return sendJson(res, 200, { product: products[idx] });
    }

    // -------- Static Storefront Assets --------
    if (method === "GET") {
      if (pathname === "/" || pathname === "/index.html") {
        return serveStatic(res, "index.html");
      }
      if (pathname.startsWith("/")) {
        return serveStatic(res, pathname.slice(1));
      }
    }

    res.writeHead(404, { "Content-Type": "text/plain" });
    res.end("Not found");
  } catch (err) {
    console.error("[novashop] Error handling", method, pathname, err);
    sendJson(res, 500, { error: err.message || "Internal server error" });
  }
}

const server = http.createServer(handleRequest);
server.listen(PORT, HOST, () => {
  console.log(`NovaShop storefront listening on ${APP_URL} (Keyward public: ${KEYWARD_PUBLIC_URL}, internal: ${KEYWARD_INTERNAL_URL})`);
  bootstrapDemoAccounts();
});
