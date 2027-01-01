(() => {
  const CART_KEY = "novashop_cart_v1";
  let me = { authenticated: false, keyward_public_url: "http://localhost:8080" };
  let products = [];
  let orders = [];
  let activeCategory = "All";
  let searchQuery = "";
  let cart = loadCart();

  const ICONS = {
    headphones: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M3 18v-6a9 9 0 0 1 18 0v6"/><path d="M21 19a2 2 0 0 1-2 2h-1a2 2 0 0 1-2-2v-3a2 2 0 0 1 2-2h3zM3 19a2 2 0 0 0 2 2h1a2 2 0 0 0 2-2v-3a2 2 0 0 0-2-2H3z"/></svg>`,
    watch: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="7"/><polyline points="12 9 12 12 13.5 13.5"/><path d="M16.51 17.35l-.35 3.83a2 2 0 0 1-2 1.82H9.83a2 2 0 0 1-2-1.82l-.35-3.83m.01-10.7l.35-3.83A2 2 0 0 1 9.83 1h4.35a2 2 0 0 1 2 1.82l.35 3.83"/></svg>`,
    keyboard: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="2" y="4" width="20" height="16" rx="2"/><path d="M6 8h.01M10 8h.01M14 8h.01M18 8h.01M8 12h.01M12 12h.01M16 12h.01M7 16h10"/></svg>`,
    hub: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="2" y="7" width="20" height="10" rx="2"/><path d="M6 12h.01M10 12h.01M14 12h4"/></svg>`,
    speaker: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="4" y="2" width="16" height="20" rx="2"/><circle cx="12" cy="14" r="4"/><line x1="12" y1="6" x2="12.01" y2="6"/></svg>`,
    lamp: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M9 18h6M10 22h4M12 2v2M4.93 4.93l1.41 1.41M20 12h2M2 12h2M17.66 6.34l1.41-1.41M15 14a5 5 0 1 0-6 0c.65.58 1 1.4 1 2.26V17h4v-.74c0-.86.35-1.68 1-2.26z"/></svg>`,
    key: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg>`,
    glasses: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="6" cy="14" r="4"/><circle cx="18" cy="14" r="4"/><path d="M10 14h4M2 14l2-6M22 14l-2-6"/></svg>`,
    box: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/><polyline points="3.27 6.96 12 12.01 20.73 6.96"/><line x1="12" y1="22.08" x2="12" y2="12"/></svg>`,
  };

  function esc(str) {
    return String(str ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;");
  }

  function loadCart() {
    try {
      const parsed = JSON.parse(localStorage.getItem(CART_KEY) || "[]");
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  }

  function saveCart() {
    localStorage.setItem(CART_KEY, JSON.stringify(cart));
    renderCartBadge();
  }

  let toastTimer = null;
  function showToast(msg, kind = "info") {
    const el = document.getElementById("toast");
    el.textContent = msg;
    el.className = `toast ${kind}`;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add("hidden"), 4000);
  }

  async function api(url, opts = {}) {
    const res = await fetch(url, {
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
      ...opts,
    });
    const data = await res.json().catch(() => ({}));
    return { ok: res.ok, status: res.status, data };
  }

  // ---------- Views ----------
  function switchView(viewName) {
    document.querySelectorAll(".nav-tab").forEach((t) => {
      t.classList.toggle("active", t.dataset.view === viewName);
    });
    document.querySelectorAll(".view-section").forEach((s) => {
      s.classList.toggle("hidden", s.id !== `view-${viewName}`);
    });
    if (viewName === "orders") loadOrders();
    if (viewName === "assistant") renderAssistantView();
    if (viewName === "manager") renderManagerView();
  }

  document.querySelectorAll(".nav-tab").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });

  // ---------- Auth & Identity UI ----------
  async function loadMe() {
    const { data } = await api("/api/me");
    me = data || { authenticated: false };

    const issuer = me.keyward_public_url || "http://localhost:8080";
    document.getElementById("idp-issuer-label").textContent = `Issuer: ${issuer}`;
    document.getElementById("link-keyward-admin").href = `${issuer}/admin`;
    document.getElementById("link-manage-mfa").href = `${issuer}/login?org_slug=${encodeURIComponent(me.org_slug || "novashop")}`;
    const linkKill = document.getElementById("link-ai-killswitch");
    if (linkKill) linkKill.href = `${issuer}/admin`;
    const linkSelfRevoke = document.getElementById("link-ai-selfrevoke");
    if (linkSelfRevoke) linkSelfRevoke.href = `${issuer}/login?org_slug=${encodeURIComponent(me.org_slug || "novashop")}`;

    const guestArea = document.getElementById("auth-guest-area");
    const userArea = document.getElementById("auth-user-area");
    const heroLoginBtn = document.getElementById("hero-login-btn");
    const heroBadge = document.getElementById("hero-auth-badge");
    const lockIcon = document.getElementById("manager-lock-icon");

    if (me.authenticated) {
      guestArea.classList.add("hidden");
      userArea.classList.remove("hidden");

      const displayName = me.user?.name || me.user?.preferred_username || me.user?.email || "User";
      const rolesText = (me.roles && me.roles.length) ? me.roles.join(", ") : "authenticated";
      document.getElementById("user-avatar").textContent = displayName.charAt(0).toUpperCase();
      document.getElementById("user-name").textContent = displayName;
      document.getElementById("user-role-label").textContent = rolesText;

      heroLoginBtn.textContent = `Signed in as ${displayName} — Inspect JWT`;
      heroLoginBtn.href = "#";
      heroLoginBtn.onclick = (e) => {
        e.preventDefault();
        openIdentityDrawer();
      };

      heroBadge.textContent = `Verified: ${rolesText}`;
      heroBadge.className = "chip chip-emerald";
      document.getElementById("step-1").classList.add("done");
      document.getElementById("step-2").classList.add("done");
      document.getElementById("step-3").classList.add("done");

      if (me.can_manage_products) {
        lockIcon.textContent = "ADMIN";
        lockIcon.classList.add("unlocked");
      } else {
        lockIcon.textContent = "RBAC";
        lockIcon.classList.remove("unlocked");
      }

      renderInspector();
      loadOrders();
    } else {
      guestArea.classList.remove("hidden");
      userArea.classList.add("hidden");
      heroLoginBtn.textContent = "Sign in / Create Account via Keyward";
      heroLoginBtn.href = "/auth/login";
      heroLoginBtn.onclick = null;
      heroBadge.textContent = "Guest Session";
      heroBadge.className = "chip chip-amber";
      lockIcon.textContent = "RBAC";
      lockIcon.classList.remove("unlocked");
    }

    renderCartDrawer();
    renderManagerView();
    renderAssistantView();
  }

  function renderInspector() {
    if (!me.authenticated) return;
    document.getElementById("insp-alg-kid").textContent =
      `${me.token_meta?.alg || "EdDSA"} · kid: ${(me.token_meta?.kid || "").slice(0, 14)}…`;
    document.getElementById("insp-email").textContent = me.user?.email || "—";
    document.getElementById("insp-sub").textContent = me.claims?.sub || "—";

    const rolesEl = document.getElementById("insp-roles");
    rolesEl.innerHTML = (me.roles || []).length
      ? me.roles.map((r) => `<span class="chip chip-indigo">${esc(r)}</span>`).join("")
      : `<span class="muted">none (self-registered)</span>`;

    const permsEl = document.getElementById("insp-perms");
    permsEl.innerHTML = (me.permissions || []).length
      ? me.permissions.map((p) => `<span class="chip chip-emerald">${esc(p)}</span>`).join("")
      : `<span class="muted">none</span>`;

    const expDate = me.token_meta?.expires_at ? new Date(me.token_meta.expires_at).toLocaleTimeString() : "—";
    document.getElementById("insp-exp").textContent = expDate;
    document.getElementById("insp-rotations").textContent = String(me.token_meta?.rotated_count ?? 0);

    document.getElementById("insp-claims-json").textContent = JSON.stringify(me.claims, null, 2);
    document.getElementById("insp-userinfo-json").textContent = JSON.stringify(me.user, null, 2);
  }

  // ---------- Catalog ----------
  async function loadProducts() {
    const { data } = await api("/api/products");
    products = data.products || [];
    renderProducts();
    renderManagerInventory();
    renderCartDrawer();
  }

  function renderProducts() {
    const grid = document.getElementById("product-grid");
    const q = searchQuery.trim().toLowerCase();
    const filtered = products.filter((p) => {
      const catOk = activeCategory === "All" || p.category === activeCategory;
      const qOk =
        !q ||
        p.name.toLowerCase().includes(q) ||
        p.description.toLowerCase().includes(q) ||
        p.sku.toLowerCase().includes(q);
      return catOk && qOk;
    });

    if (!filtered.length) {
      grid.innerHTML = `<div class="empty-state" style="grid-column:1/-1;">No products match your search.</div>`;
      return;
    }

    grid.innerHTML = filtered
      .map((p) => {
        const iconSvg = ICONS[p.icon] || ICONS.box;
        const grad = `linear-gradient(135deg, ${p.accent || "#6366f1"}44, rgba(15, 23, 42, 0.9))`;
        return `
          <article class="product-card">
            <div class="product-visual" style="background:${grad};">
              ${p.badge ? `<span class="product-badge">${esc(p.badge)}</span>` : ""}
              ${iconSvg}
            </div>
            <div class="product-body">
              <div class="product-meta">
                <span>${esc(p.category)} &middot; ${esc(p.sku)}</span>
                <span>&#9733; ${Number(p.rating || 4.8).toFixed(1)}</span>
              </div>
              <h3>${esc(p.name)}</h3>
              <p>${esc(p.description)}</p>
              <div class="product-foot">
                <div>
                  <span class="price">$${Number(p.price).toFixed(2)}</span>
                  <span class="stock-note">${p.stock > 0 ? `${p.stock} in stock` : "Out of stock"}</span>
                </div>
                <button class="btn btn-primary btn-sm" data-add-cart="${p.id}" ${p.stock <= 0 ? "disabled" : ""} type="button">
                  ${p.stock > 0 ? "Add to Cart" : "Sold Out"}
                </button>
              </div>
            </div>
          </article>
        `;
      })
      .join("");

    grid.querySelectorAll("[data-add-cart]").forEach((btn) => {
      btn.addEventListener("click", () => addToCart(Number(btn.dataset.addCart)));
    });
  }

  document.getElementById("category-pills").addEventListener("click", (e) => {
    const btn = e.target.closest(".pill");
    if (!btn) return;
    activeCategory = btn.dataset.cat;
    document.querySelectorAll("#category-pills .pill").forEach((p) => p.classList.toggle("active", p === btn));
    renderProducts();
  });

  document.getElementById("catalog-search").addEventListener("input", (e) => {
    searchQuery = e.target.value;
    renderProducts();
  });

  // ---------- Cart & Checkout ----------
  function addToCart(productId) {
    const prod = products.find((p) => p.id === productId);
    if (!prod || prod.stock <= 0) return;
    const existing = cart.find((c) => c.productId === productId);
    if (existing) {
      if (existing.qty >= prod.stock) {
        showToast(`Max available stock (${prod.stock}) already in cart.`, "error");
        return;
      }
      existing.qty += 1;
    } else {
      cart.push({ productId, qty: 1 });
    }
    saveCart();
    renderCartDrawer();
    showToast(`Added "${prod.name}" to cart.`, "success");
  }

  function updateCartQty(productId, delta) {
    const idx = cart.findIndex((c) => c.productId === productId);
    if (idx === -1) return;
    const prod = products.find((p) => p.id === productId);
    cart[idx].qty += delta;
    if (cart[idx].qty <= 0) {
      cart.splice(idx, 1);
    } else if (prod && cart[idx].qty > prod.stock) {
      cart[idx].qty = prod.stock;
    }
    saveCart();
    renderCartDrawer();
  }

  function renderCartBadge() {
    const count = cart.reduce((sum, item) => sum + item.qty, 0);
    document.getElementById("cart-badge").textContent = String(count);
  }

  function renderCartDrawer() {
    const body = document.getElementById("cart-items");
    const checkoutBtn = document.getElementById("btn-checkout");
    const note = document.getElementById("checkout-note");

    let subtotal = 0;
    const rows = [];
    for (const item of cart) {
      const prod = products.find((p) => p.id === item.productId);
      if (!prod) continue;
      subtotal += prod.price * item.qty;
      rows.push(`
        <div class="cart-item">
          <div>
            <strong>${esc(prod.name)}</strong>
            <div class="mono-sm">$${prod.price.toFixed(2)} each</div>
          </div>
          <div class="qty-controls">
            <button class="qty-btn" data-qty-dec="${prod.id}" type="button">&minus;</button>
            <span>${item.qty}</span>
            <button class="qty-btn" data-qty-inc="${prod.id}" type="button">+</button>
          </div>
        </div>
      `);
    }

    body.innerHTML = rows.length
      ? rows.join("")
      : `<div class="empty-state">Your cart is empty.<br />Add some gear from the storefront!</div>`;

    body.querySelectorAll("[data-qty-dec]").forEach((b) =>
      b.addEventListener("click", () => updateCartQty(Number(b.dataset.qtyDec), -1))
    );
    body.querySelectorAll("[data-qty-inc]").forEach((b) =>
      b.addEventListener("click", () => updateCartQty(Number(b.dataset.qtyInc), 1))
    );

    document.getElementById("cart-subtotal").textContent = `$${subtotal.toFixed(2)}`;
    document.getElementById("cart-total").textContent = `$${subtotal.toFixed(2)}`;

    if (!cart.length) {
      checkoutBtn.disabled = true;
      checkoutBtn.textContent = "Add items to checkout";
    } else if (!me.authenticated) {
      checkoutBtn.disabled = false;
      checkoutBtn.textContent = "Sign in with Keyward to Checkout";
      note.textContent = "Your cart stays saved while you authenticate on Keyward.";
    } else {
      checkoutBtn.disabled = false;
      checkoutBtn.textContent = `Place Order ($${subtotal.toFixed(2)})`;
      note.textContent = `Authorizing checkout as ${me.user?.email || "user"} via Keyward JWT.`;
    }
  }

  document.getElementById("btn-checkout").addEventListener("click", async () => {
    if (!cart.length) return;
    if (!me.authenticated) {
      window.location.assign("/auth/login");
      return;
    }
    const { ok, data } = await api("/api/orders", {
      method: "POST",
      body: JSON.stringify({ items: cart }),
    });
    if (!ok) {
      showToast(data.error || "Checkout failed.", "error");
      return;
    }
    cart = [];
    saveCart();
    closeDrawers();
    await loadProducts();
    await loadOrders();
    switchView("orders");
    showToast(`Order ${data.order.id} confirmed ($${data.order.total.toFixed(2)})!`, "success");
  });

  // ---------- Orders ----------
  async function loadOrders() {
    const container = document.getElementById("orders-container");
    const badge = document.getElementById("orders-scope-badge");
    const countPill = document.getElementById("orders-count-pill");

    if (!me.authenticated) {
      badge.textContent = "Sign in required";
      badge.className = "chip chip-amber";
      countPill.classList.add("hidden");
      container.innerHTML = `
        <div class="empty-state">
          <p>Sign in with Keyward to view your order history.</p>
          <a class="btn btn-primary" href="/auth/login">Sign in with Keyward</a>
        </div>
      `;
      return;
    }

    const { ok, data } = await api("/api/orders");
    if (!ok) {
      container.innerHTML = `<div class="empty-state">${esc(data.error || "Could not load orders.")}</div>`;
      return;
    }
    orders = data.orders || [];
    countPill.textContent = String(orders.length);
    countPill.classList.remove("hidden");

    if (data.scope === "all_customers") {
      document.getElementById("orders-heading").textContent = "All Store Orders";
      document.getElementById("orders-subtitle").textContent =
        "Showing orders across all customers because your Keyward JWT carries permission orders:read_all.";
      badge.textContent = "RBAC Scope: orders:read_all";
      badge.className = "chip chip-emerald";
    } else {
      document.getElementById("orders-heading").textContent = "My Orders";
      document.getElementById("orders-subtitle").textContent =
        `Showing orders scoped to your Keyward identity (${me.user?.email || ""}).`;
      badge.textContent = "Scope: Own Orders";
      badge.className = "chip chip-indigo";
    }

    if (!orders.length) {
      container.innerHTML = `<div class="empty-state">No orders placed yet. Add an item to your cart and try checking out!</div>`;
      return;
    }

    container.innerHTML = orders
      .map(
        (o) => `
        <div class="order-card">
          <div class="order-head">
            <div>
              <strong>${esc(o.id)}</strong>
              <span class="mono-sm"> &middot; ${new Date(o.createdAt).toLocaleString()}</span>
              <div class="mono-sm">Customer: ${esc(o.customerName)} (${esc(o.customerEmail)})</div>
              ${o.actedByAgent ? `<div style="margin-top:5px;"><span class="chip chip-indigo">AI Agent: ${esc(o.actedByAgent)} (RFC 8693 act)</span></div>` : ""}
            </div>
            <div style="display:flex;align-items:center;gap:10px;">
              <span class="chip chip-emerald">${esc(o.status)}</span>
              <strong>$${Number(o.total).toFixed(2)}</strong>
            </div>
          </div>
          <ul class="order-items">
            ${o.items
              .map(
                (i) =>
                  `<li><span>${i.qty}&times; ${esc(i.name)}</span><span class="mono-sm">$${(i.price * i.qty).toFixed(2)}</span></li>`
              )
              .join("")}
          </ul>
        </div>
      `
      )
      .join("");
  }

  // ---------- Store Manager (RBAC) ----------
  function renderManagerView() {
    const locked = document.getElementById("manager-locked");
    const unlocked = document.getElementById("manager-unlocked");
    const badge = document.getElementById("manager-access-badge");
    const errOut = document.getElementById("rbac-403-output");
    errOut.classList.add("hidden");

    if (me.authenticated && me.can_manage_products) {
      locked.classList.add("hidden");
      unlocked.classList.remove("hidden");
      badge.textContent = "Granted: products:manage";
      badge.className = "chip chip-emerald";
      renderManagerInventory();
    } else {
      locked.classList.remove("hidden");
      unlocked.classList.add("hidden");
      badge.textContent = me.authenticated ? "Denied: missing products:manage" : "Not signed in";
      badge.className = "chip chip-amber";
    }
  }

  function renderManagerInventory() {
    const list = document.getElementById("manager-inventory-list");
    if (!list) return;
    list.innerHTML = products
      .map(
        (p) => `
        <div class="inv-row">
          <div>
            <strong>${esc(p.name)}</strong>
            <small>${esc(p.sku)} &middot; $${Number(p.price).toFixed(2)} &middot; Stock: ${p.stock}</small>
          </div>
          <div class="inv-actions">
            <button class="btn btn-secondary btn-sm" data-restock="${p.id}" data-stock="${p.stock}" type="button">+10 Stock</button>
            <button class="btn btn-danger btn-sm" data-del-prod="${p.id}" type="button">Delete</button>
          </div>
        </div>
      `
      )
      .join("");

    list.querySelectorAll("[data-restock]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = Number(btn.dataset.restock);
        const nextStock = Number(btn.dataset.stock) + 10;
        const { ok, data } = await api(`/api/admin/products/${id}`, {
          method: "PATCH",
          body: JSON.stringify({ stock: nextStock }),
        });
        if (!ok) return showToast(data.message || data.error || "Update failed", "error");
        showToast(`Restocked "${data.product.name}" to ${data.product.stock} units.`, "success");
        await loadProducts();
      });
    });

    list.querySelectorAll("[data-del-prod]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = Number(btn.dataset.delProd);
        const { ok, data } = await api(`/api/admin/products/${id}`, { method: "DELETE" });
        if (!ok) return showToast(data.message || data.error || "Delete failed", "error");
        showToast("Product removed from catalog.", "success");
        await loadProducts();
      });
    });
  }

  document.getElementById("btn-test-403").addEventListener("click", async () => {
    const out = document.getElementById("rbac-403-output");
    const res = await api("/api/admin/products", {
      method: "POST",
      body: JSON.stringify({ name: "Unauthorized Test Item", price: 99, stock: 5 }),
    });
    out.textContent = `HTTP ${res.status}\n${JSON.stringify(res.data, null, 2)}`;
    out.classList.remove("hidden");
  });

  document.getElementById("form-add-product").addEventListener("submit", async (e) => {
    e.preventDefault();
    const { ok, data } = await api("/api/admin/products", {
      method: "POST",
      body: JSON.stringify({
        name: document.getElementById("prod-name").value.trim(),
        category: document.getElementById("prod-cat").value,
        price: Number(document.getElementById("prod-price").value),
        stock: Number(document.getElementById("prod-stock").value),
        description: document.getElementById("prod-desc").value.trim(),
      }),
    });
    if (!ok) return showToast(data.message || data.error || "Failed to publish product", "error");
    e.target.reset();
    document.getElementById("prod-price").value = "159.00";
    document.getElementById("prod-stock").value = "15";
    showToast(`Published "${data.product.name}" to the storefront!`, "success");
    await loadProducts();
  });

  // ---------- AI Shopping Assistant (RFC 8693 + RFC 8707 + Kill Switch) ----------
  function renderAssistantView() {
    const guestGate = document.getElementById("ai-guest-gate");
    const workspace = document.getElementById("ai-workspace");
    const statusBadge = document.getElementById("ai-status-badge");
    const navBadge = document.getElementById("ai-nav-badge");
    const tokenCard = document.getElementById("ai-token-card");
    const btnRevoke = document.getElementById("btn-ai-revoke");
    const btnDelegate = document.getElementById("btn-ai-delegate");
    if (!guestGate || !workspace) return;

    if (!me.authenticated) {
      guestGate.classList.remove("hidden");
      workspace.classList.add("hidden");
      statusBadge.textContent = "Sign in required";
      statusBadge.className = "chip chip-amber";
      navBadge.textContent = "RFC 8693";
      navBadge.classList.remove("live");
      return;
    }

    guestGate.classList.add("hidden");
    workspace.classList.remove("hidden");

    const ag = me.ai_agent;
    if (ag && ag.active && ag.claims) {
      statusBadge.textContent = ag.mode === "shop" ? "Delegated: Shop & Checkout" : "Delegated: Read-Only";
      statusBadge.className = "chip chip-emerald";
      navBadge.textContent = "LIVE";
      navBadge.classList.add("live");
      tokenCard.classList.remove("hidden");
      btnRevoke.classList.remove("hidden");
      btnDelegate.textContent = "Re-Authorize / Change Scope (RFC 8693)";

      document.getElementById("ai-token-alg").textContent =
        `${ag.alg || "EdDSA"} · exp ${new Date(ag.expires_at).toLocaleTimeString()}`;
      document.getElementById("ai-token-act").textContent =
        `Human (${me.user?.email || ag.claims.sub}) → ${ag.claims.act?.sub || ag.agent_client_id}`;
      document.getElementById("ai-token-aud").textContent = ag.claims.aud || ag.resource || "—";
      const scopes = String(ag.claims.scope || ag.scope || "").split(/\s+/).filter(Boolean);
      document.getElementById("ai-token-scopes").innerHTML = scopes
        .map((s) => `<span class="chip chip-indigo">${esc(s)}</span>`)
        .join("");
    } else {
      statusBadge.textContent = "Not Delegated";
      statusBadge.className = "chip chip-indigo";
      navBadge.textContent = "RFC 8693";
      navBadge.classList.remove("live");
      tokenCard.classList.add("hidden");
      btnRevoke.classList.add("hidden");
      btnDelegate.textContent = "Authorize AI Assistant (RFC 8693)";
    }
  }

  function appendChatMsg(kind, title, text, opts = {}) {
    const feed = document.getElementById("ai-chat-feed");
    const div = document.createElement("div");
    div.className = `chat-msg ${kind}`;
    let extra = "";
    if (opts.toolTrace) {
      const t = opts.toolTrace;
      extra += `<div class="trace-pill">${esc(t.verified_by)} · act=${esc(t.act?.sub || "agent")} · aud=${esc(t.aud)}</div>`;
    }
    if (Array.isArray(opts.recommendations) && opts.recommendations.length) {
      extra += `<div class="chat-recs">${opts.recommendations
        .map(
          (p) =>
            `<button class="btn btn-secondary btn-sm" type="button" data-ai-buy="${esc(p.name)}">Ask AI to buy ${esc(p.name)} ($${Number(p.price).toFixed(0)})</button>`
        )
        .join("")}</div>`;
    }
    const formatted = esc(text).replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>");
    div.innerHTML = `<strong>${esc(title)}</strong><p>${formatted}</p>${extra}`;
    feed.appendChild(div);
    div.querySelectorAll("[data-ai-buy]").forEach((b) => {
      b.addEventListener("click", () => sendAiPrompt(`Order ${b.dataset.aiBuy} for me`));
    });
    feed.scrollTop = feed.scrollHeight;
  }

  async function sendAiPrompt(promptText) {
    const text = String(promptText || "").trim();
    if (!text) return;
    appendChatMsg("user", me.user?.name || "You", text);
    const { ok, status, data } = await api("/api/ai-agent/chat", {
      method: "POST",
      body: JSON.stringify({ prompt: text }),
    });
    if (!ok) {
      const heading =
        status === 403
          ? "Blocked by RFC 8693 Scope Narrowing (HTTP 403)"
          : data.error === "agent_revoked"
          ? "Blocked by Keyward Kill Switch / Revocation (HTTP 401)"
          : `Assistant Error (HTTP ${status})`;
      appendChatMsg("blocked", heading, data.message || data.error || "Request rejected.", {
        toolTrace: data.tool_trace,
      });
      if (data.error === "agent_revoked") {
        showToast("Keyward blocked the AI agent in real time!", "error");
      }
      return;
    }
    appendChatMsg("bot", "NovaShop AI Assistant", data.reply || "Done!", {
      toolTrace: data.tool_trace,
      recommendations: data.recommendations,
    });
    if (data.order) {
      showToast(`AI Agent placed order ${data.order.id} on your behalf!`, "success");
      await Promise.all([loadProducts(), loadOrders()]);
    }
  }

  const btnAiDelegate = document.getElementById("btn-ai-delegate");
  if (btnAiDelegate) {
    btnAiDelegate.addEventListener("click", async () => {
      const checked = document.querySelector('input[name="ai-mode"]:checked');
      const mode = checked ? checked.value : "browse";
      const { ok, data } = await api("/api/ai-agent/delegate", {
        method: "POST",
        body: JSON.stringify({ mode }),
      });
      if (!ok) {
        showToast(data.message || data.error || "Delegation failed", "error");
        appendChatMsg("blocked", "Keyward Denied Token Exchange", data.message || data.error || "Delegation failed");
        return;
      }
      showToast(`RFC 8693 delegated token issued (${mode === "shop" ? "Read + Checkout" : "Read-Only"})!`, "success");
      appendChatMsg(
        "bot",
        "Keyward Delegation Active",
        `Authorized via RFC 8693 (${data.alg}, ${data.expires_in}s TTL) with scopes [${data.scope}] for resource ${data.resource}.`
      );
      await loadMe();
    });
  }

  const btnAiRevoke = document.getElementById("btn-ai-revoke");
  if (btnAiRevoke) {
    btnAiRevoke.addEventListener("click", async () => {
      const { ok } = await api("/api/ai-agent/revoke", { method: "POST" });
      if (ok) {
        showToast("AI agent delegation revoked in Keyward!", "success");
        appendChatMsg("blocked", "Delegation Revoked", "Your AI assistant token has been revoked in Keyward.");
        await loadMe();
      }
    });
  }

  const formAiChat = document.getElementById("form-ai-chat");
  if (formAiChat) {
    formAiChat.addEventListener("submit", async (e) => {
      e.preventDefault();
      const input = document.getElementById("ai-chat-input");
      const val = input.value.trim();
      if (!val) return;
      input.value = "";
      await sendAiPrompt(val);
    });
  }

  const quickPrompts = document.getElementById("ai-quick-prompts");
  if (quickPrompts) {
    quickPrompts.addEventListener("click", (e) => {
      const btn = e.target.closest("[data-prompt]");
      if (btn) sendAiPrompt(btn.dataset.prompt);
    });
  }

  // ---------- Token Rotation Test ----------
  document.getElementById("btn-rotate-token").addEventListener("click", async () => {
    const { ok, data } = await api("/auth/refresh", { method: "POST" });
    if (!ok) return showToast(data.error || "Refresh rotation failed", "error");
    showToast(`Rotated refresh token & issued fresh JWT (jti: ${data.jti.slice(0, 12)}…)`, "success");
    await loadMe();
  });

  // ---------- Drawers & Modals ----------
  function openCartDrawer() {
    document.getElementById("cart-backdrop").classList.remove("hidden");
    document.getElementById("cart-drawer").classList.remove("hidden");
    renderCartDrawer();
  }
  function openIdentityDrawer() {
    document.getElementById("id-backdrop").classList.remove("hidden");
    document.getElementById("id-drawer").classList.remove("hidden");
    renderInspector();
  }
  function closeDrawers() {
    document.getElementById("cart-backdrop").classList.add("hidden");
    document.getElementById("cart-drawer").classList.add("hidden");
    document.getElementById("id-backdrop").classList.add("hidden");
    document.getElementById("id-drawer").classList.add("hidden");
  }

  document.getElementById("btn-open-cart").addEventListener("click", openCartDrawer);
  document.getElementById("btn-close-cart").addEventListener("click", closeDrawers);
  document.getElementById("cart-backdrop").addEventListener("click", closeDrawers);

  document.getElementById("btn-open-identity").addEventListener("click", openIdentityDrawer);
  document.getElementById("btn-close-identity").addEventListener("click", closeDrawers);
  document.getElementById("id-backdrop").addEventListener("click", closeDrawers);

  const guideModal = document.getElementById("guide-modal");
  document.getElementById("btn-open-guide").addEventListener("click", () => guideModal.classList.remove("hidden"));
  document.getElementById("btn-hero-demo-info").addEventListener("click", () => guideModal.classList.remove("hidden"));
  document.getElementById("btn-close-guide").addEventListener("click", () => guideModal.classList.add("hidden"));
  guideModal.addEventListener("click", (e) => {
    if (e.target === guideModal) guideModal.classList.add("hidden");
  });

  document.querySelectorAll("[data-copy]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(btn.dataset.copy);
        showToast(`Copied ${btn.dataset.copy}`, "success");
      } catch {
        showToast(btn.dataset.copy, "info");
      }
    });
  });

  // ---------- Boot ----------
  const qs = new URLSearchParams(window.location.search);
  if (qs.get("auth_error")) {
    showToast(`Keyward Auth Error: ${qs.get("auth_error")}`, "error");
    window.history.replaceState({}, "", "/");
  } else if (qs.get("signed_in") === "1") {
    showToast("Signed in via Keyward OAuth 2.1 + PKCE S256!", "success");
    window.history.replaceState({}, "", "/");
  }

  renderCartBadge();
  Promise.all([loadProducts(), loadMe()]);
})();
