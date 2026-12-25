(() => {
  "use strict";

  // ---- 0. Shared Dark / Light Theme Toggle ----
  function applyTheme(theme) {
    const isLight = theme === "light";
    document.documentElement.setAttribute("data-theme", isLight ? "light" : "dark");
    localStorage.setItem("keyward_site_theme", isLight ? "light" : "dark");
    const sun = document.getElementById("theme-sun");
    const moon = document.getElementById("theme-moon");
    if (sun && moon) {
      sun.classList.toggle("hidden", isLight);
      moon.classList.toggle("hidden", !isLight);
    }
  }
  applyTheme(localStorage.getItem("keyward_site_theme") || "dark");
  const themeBtn = document.getElementById("site-theme-toggle");
  if (themeBtn) {
    themeBtn.addEventListener("click", () => {
      const cur = document.documentElement.getAttribute("data-theme");
      applyTheme(cur === "light" ? "dark" : "light");
    });
  }

  // ---- 0b. Mobile Navbar Drawer Toggle ----
  const mobileNavBtn = document.getElementById("btn-mobile-nav");
  const mobileNavDrawer = document.getElementById("mobile-nav-drawer");
  if (mobileNavBtn && mobileNavDrawer) {
    mobileNavBtn.addEventListener("click", () => {
      const willOpen = mobileNavDrawer.classList.contains("hidden");
      mobileNavDrawer.classList.toggle("hidden", !willOpen);
      mobileNavBtn.setAttribute("aria-expanded", String(willOpen));
    });
    mobileNavDrawer.querySelectorAll("a").forEach((link) => {
      link.addEventListener("click", () => {
        mobileNavDrawer.classList.add("hidden");
        mobileNavBtn.setAttribute("aria-expanded", "false");
      });
    });
  }

  // ---- 1. Live Instance Readiness Pill ----
  async function loadLivePill() {
    const pill = document.getElementById("live-status-text");
    if (!pill) return;
    try {
      const t0 = performance.now();
      const res = await fetch("/readyz");
      const ms = Math.max(1, Math.round(performance.now() - t0));
      const data = await res.json();
      if (data && data.status === "ready") {
        const kid = (data.signing_key && data.signing_key.active_kid) || "active";
        pill.textContent = `Live Instance Ready • Key ${kid} • ${ms}ms probe`;
      } else {
        pill.textContent = "Keyward v0.1 • Single-Binary Rust Identity Provider";
      }
    } catch {
      pill.textContent = "Keyward v0.1 • Single-Binary Rust Identity Provider";
    }
  }
  loadLivePill();

  // ---- 2. Interactive 3D Identity Vault & Token Orbit Engine ----
  const canvas = document.getElementById("vault-3d");
  if (canvas) {
    const ctx = canvas.getContext("2d");
    let width = 0;
    let height = 0;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);

    function resize() {
      const rect = canvas.getBoundingClientRect();
      width = rect.width;
      height = rect.height;
      canvas.width = Math.max(1, Math.floor(width * dpr));
      canvas.height = Math.max(1, Math.floor(height * dpr));
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    }
    resize();
    window.addEventListener("resize", resize);

    const phi = (1 + Math.sqrt(5)) / 2;
    const rawVerts = [
      [-1, phi, 0], [1, phi, 0], [-1, -phi, 0], [1, -phi, 0],
      [0, -1, phi], [0, 1, phi], [0, -1, -phi], [0, 1, -phi],
      [phi, 0, -1], [phi, 0, 1], [-phi, 0, -1], [-phi, 0, 1],
    ];
    const verts = rawVerts.map(([x, y, z]) => {
      const len = Math.hypot(x, y, z);
      return [x / len, y / len, z / len];
    });
    const edges = [];
    for (let i = 0; i < verts.length; i++) {
      for (let j = i + 1; j < verts.length; j++) {
        const d = Math.hypot(
          verts[i][0] - verts[j][0],
          verts[i][1] - verts[j][1],
          verts[i][2] - verts[j][2]
        );
        if (d < 1.15) edges.push([i, j]);
      }
    }

    const innerVerts = [];
    for (const sx of [-1, 1]) {
      for (const sy of [-1, 1]) {
        for (const sz of [-1, 1]) {
          innerVerts.push([sx * 0.42, sy * 0.42, sz * 0.42]);
        }
      }
    }
    const innerEdges = [];
    for (let i = 0; i < innerVerts.length; i++) {
      for (let j = i + 1; j < innerVerts.length; j++) {
        const diff =
          (innerVerts[i][0] !== innerVerts[j][0] ? 1 : 0) +
          (innerVerts[i][1] !== innerVerts[j][1] ? 1 : 0) +
          (innerVerts[i][2] !== innerVerts[j][2] ? 1 : 0);
        if (diff === 1) innerEdges.push([i, j]);
      }
    }

    const satellites = [
      { label: "OAuth 2.1 PKCE", radius: 1.55, speed: 0.42, phase: 0.0, tiltX: 0.48, tiltZ: 0.25, color: "#60a5fa" },
      { label: "Wasmtime 50ms", radius: 1.72, speed: -0.34, phase: 1.6, tiltX: -0.55, tiltZ: 0.42, color: "#34d399" },
      { label: "RFC 8693 Agent", radius: 1.62, speed: 0.29, phase: 3.1, tiltX: 0.22, tiltZ: -0.62, color: "#a78bfa" },
      { label: "EdDSA / JWKS", radius: 1.48, speed: -0.47, phase: 4.5, tiltX: -0.25, tiltZ: -0.32, color: "#22d3ee" },
      { label: "Passkeys + TOTP", radius: 1.82, speed: 0.24, phase: 2.3, tiltX: 0.72, tiltZ: 0.15, color: "#fbbf24" },
    ];

    const particles = Array.from({ length: 56 }, (_, idx) => {
      const theta = idx * 2.39996;
      const r = 1.9 + (idx % 7) * 0.22;
      const y = ((idx % 11) - 5) * 0.34;
      return { x: Math.cos(theta) * r, y, z: Math.sin(theta) * r, size: 1.2 + (idx % 3) * 0.55 };
    });

    let rotY = 0.4;
    let rotX = 0.25;
    let targetTiltX = 0;
    let targetTiltY = 0;
    let isDragging = false;
    let lastX = 0;
    let lastY = 0;

    canvas.addEventListener("pointerdown", (e) => {
      isDragging = true;
      lastX = e.clientX;
      lastY = e.clientY;
    });
    window.addEventListener("pointerup", () => { isDragging = false; });
    window.addEventListener("pointermove", (e) => {
      const rect = canvas.getBoundingClientRect();
      if (isDragging) {
        rotY += (e.clientX - lastX) * 0.008;
        rotX += (e.clientY - lastY) * 0.008;
        lastX = e.clientX;
        lastY = e.clientY;
      } else if (
        e.clientX >= rect.left &&
        e.clientX <= rect.right &&
        e.clientY >= rect.top &&
        e.clientY <= rect.bottom
      ) {
        targetTiltY = ((e.clientX - rect.left) / rect.width - 0.5) * 0.45;
        targetTiltX = ((e.clientY - rect.top) / rect.height - 0.5) * 0.35;
      }
    });

    function rotate3D(p, rx, ry, rz = 0) {
      let [x, y, z] = p;
      const cy = Math.cos(ry), sy = Math.sin(ry);
      [x, z] = [x * cy - z * sy, x * sy + z * cy];
      const cx = Math.cos(rx), sx = Math.sin(rx);
      [y, z] = [y * cx - z * sx, y * sx + z * cx];
      if (rz !== 0) {
        const cz = Math.cos(rz), sz = Math.sin(rz);
        [x, y] = [x * cz - y * sz, x * sz + y * cz];
      }
      return [x, y, z];
    }

    function project(p, scale) {
      const fov = 4.2;
      const dist = fov / (fov - p[2]);
      return {
        x: width / 2 + p[0] * scale * dist,
        y: height / 2 + p[1] * scale * dist,
        z: p[2],
        dist,
      };
    }

    let t = 0;
    function frame() {
      t += 0.012;
      if (!isDragging) {
        rotY += 0.0045;
        rotX += (0.26 + targetTiltX - rotX) * 0.04;
      }
      const rx = rotX;
      const ry = rotY + targetTiltY;
      const scale = Math.min(width, height) * 0.255;

      ctx.clearRect(0, 0, width, height);

      const glow = ctx.createRadialGradient(width / 2, height / 2, 10, width / 2, height / 2, scale * 1.65);
      glow.addColorStop(0, "rgba(59, 130, 246, 0.24)");
      glow.addColorStop(0.5, "rgba(16, 185, 129, 0.08)");
      glow.addColorStop(1, "rgba(5, 8, 17, 0)");
      ctx.fillStyle = glow;
      ctx.fillRect(0, 0, width, height);

      for (const pt of particles) {
        const rp = rotate3D([pt.x, pt.y, pt.z], rx * 0.5, ry * 0.4);
        const pr = project(rp, scale);
        const alpha = Math.max(0.08, Math.min(0.55, (rp[2] + 2.5) / 5));
        ctx.fillStyle = `rgba(148, 163, 184, ${alpha.toFixed(2)})`;
        ctx.beginPath();
        ctx.arc(pr.x, pr.y, pt.size * pr.dist * 0.75, 0, Math.PI * 2);
        ctx.fill();
      }

      for (const sat of satellites) {
        ctx.beginPath();
        const steps = 64;
        for (let i = 0; i <= steps; i++) {
          const a = (i / steps) * Math.PI * 2;
          let p = [Math.cos(a) * sat.radius, 0, Math.sin(a) * sat.radius];
          p = rotate3D(p, sat.tiltX, 0, sat.tiltZ);
          p = rotate3D(p, rx, ry);
          const pr = project(p, scale);
          if (i === 0) ctx.moveTo(pr.x, pr.y);
          else ctx.lineTo(pr.x, pr.y);
        }
        ctx.strokeStyle = "rgba(148, 163, 184, 0.12)";
        ctx.lineWidth = 1;
        ctx.stroke();
      }

      const innerProj = innerVerts.map((v) =>
        project(rotate3D(v, -rx * 1.4 + t * 0.6, -ry * 1.5 - t * 0.8), scale)
      );
      ctx.strokeStyle = "rgba(52, 211, 153, 0.78)";
      ctx.lineWidth = 1.5;
      for (const [a, b] of innerEdges) {
        ctx.beginPath();
        ctx.moveTo(innerProj[a].x, innerProj[a].y);
        ctx.lineTo(innerProj[b].x, innerProj[b].y);
        ctx.stroke();
      }

      const outerProj = verts.map((v) => project(rotate3D(v, rx, ry), scale));
      for (const [a, b] of edges) {
        const depth = (outerProj[a].z + outerProj[b].z) * 0.5;
        const alpha = Math.max(0.16, Math.min(0.85, (depth + 1.3) / 2.2));
        ctx.strokeStyle = `rgba(96, 165, 250, ${alpha.toFixed(2)})`;
        ctx.lineWidth = depth > 0 ? 1.6 : 0.9;
        ctx.beginPath();
        ctx.moveTo(outerProj[a].x, outerProj[a].y);
        ctx.lineTo(outerProj[b].x, outerProj[b].y);
        ctx.stroke();
      }

      for (const p of outerProj) {
        const alpha = Math.max(0.25, Math.min(1, (p.z + 1.3) / 2.2));
        ctx.fillStyle = `rgba(147, 197, 253, ${alpha.toFixed(2)})`;
        ctx.beginPath();
        ctx.arc(p.x, p.y, 2.8 * p.dist, 0, Math.PI * 2);
        ctx.fill();
      }

      const renderedSats = satellites.map((sat) => {
        const angle = sat.phase + t * sat.speed * 1.8;
        let p = [Math.cos(angle) * sat.radius, 0, Math.sin(angle) * sat.radius];
        p = rotate3D(p, sat.tiltX, 0, sat.tiltZ);
        p = rotate3D(p, rx, ry);
        return { sat, pr: project(p, scale) };
      });
      renderedSats.sort((a, b) => a.pr.z - b.pr.z);

      for (const { sat, pr } of renderedSats) {
        const alpha = Math.max(0.35, Math.min(1, (pr.z + 2.0) / 3.2));
        ctx.fillStyle = sat.color;
        ctx.globalAlpha = alpha * 0.25;
        ctx.beginPath();
        ctx.arc(pr.x, pr.y, 11 * pr.dist, 0, Math.PI * 2);
        ctx.fill();

        ctx.globalAlpha = alpha;
        ctx.beginPath();
        ctx.arc(pr.x, pr.y, 4.2 * pr.dist, 0, Math.PI * 2);
        ctx.fill();

        if (pr.z > -0.75) {
          ctx.font = "600 11px ui-monospace, SFMono-Regular, Menlo, monospace";
          const tw = ctx.measureText(sat.label).width;
          const bx = pr.x + 10;
          const by = pr.y - 11;
          ctx.fillStyle = "rgba(5, 8, 17, 0.86)";
          ctx.strokeStyle = sat.color;
          ctx.lineWidth = 1;
          ctx.beginPath();
          ctx.roundRect(bx, by, tw + 14, 21, 6);
          ctx.fill();
          ctx.stroke();
          ctx.fillStyle = "#f1f5f9";
          ctx.fillText(sat.label, bx + 7, by + 14);
        }
        ctx.globalAlpha = 1;
      }

      requestAnimationFrame(frame);
    }
    requestAnimationFrame(frame);
  }

  // ---- 3. Bento Card Mouse Spotlight ----
  document.querySelectorAll(".bento-card").forEach((card) => {
    card.addEventListener("pointermove", (e) => {
      const rect = card.getBoundingClientRect();
      card.style.setProperty("--mx", `${e.clientX - rect.left}px`);
      card.style.setProperty("--my", `${e.clientY - rect.top}px`);
    });
  });

  // ---- 4. Clean Single-Pass IDE Syntax Highlighter ----
  function escHtml(s) {
    return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  }

  const TOKEN_RE =
    /("(?:\\.|[^"\n])*"|'(?:\\.|[^'\n])*'|\b(?:GET|POST|PUT|DELETE|curl|make|cargo|keyward|rustup)\b|\b(?:pub|extern|fn|let|mut|static|struct|import|from|export|async|function|const|return|if|throw|def|new|true|false)\b|\b\d+(?:\.\d+)?\b)/g;

  function tokenizeChunk(text) {
    let out = "";
    let last = 0;
    TOKEN_RE.lastIndex = 0;
    let m;
    while ((m = TOKEN_RE.exec(text)) !== null) {
      if (m.index > last) out += escHtml(text.slice(last, m.index));
      const tok = m[0];
      if (tok.startsWith('"') || tok.startsWith("'")) {
        out += `<span class="tok-s">${escHtml(tok)}</span>`;
      } else if (/^\d/.test(tok)) {
        out += `<span class="tok-n">${escHtml(tok)}</span>`;
      } else if (/^(GET|POST|PUT|DELETE|curl|make|cargo|keyward|rustup)$/.test(tok)) {
        out += `<span class="tok-m">${escHtml(tok)}</span>`;
      } else {
        out += `<span class="tok-k">${escHtml(tok)}</span>`;
      }
      last = TOKEN_RE.lastIndex;
    }
    if (last < text.length) out += escHtml(text.slice(last));
    return out;
  }

  function highlightLine(line) {
    const trimmed = line.trim();
    if (trimmed.startsWith("#") || trimmed.startsWith("//")) {
      return `<span class="tok-c">${escHtml(line)}</span>`;
    }
    const yamlKey = line.match(/^(\s*-?\s*)([a-zA-Z0-9_-]+)(:\s*)(.*)$/);
    if (yamlKey && !trimmed.startsWith("http") && !trimmed.startsWith("curl")) {
      return `${escHtml(yamlKey[1])}<span class="tok-p">${escHtml(yamlKey[2])}</span>${escHtml(yamlKey[3])}${tokenizeChunk(yamlKey[4])}`;
    }
    return tokenizeChunk(line);
  }

  document.querySelectorAll("pre[data-lang]").forEach((pre) => {
    const raw = pre.textContent;
    pre.dataset.raw = raw;
    pre.innerHTML = raw.split("\n").map(highlightLine).join("\n");
  });

  // ---- 5. Interactive Code Showcase Tabs & Animated Copy ----
  const tabs = document.querySelectorAll(".code-tab");
  const panels = document.querySelectorAll(".code-panel");
  tabs.forEach((tab) => {
    tab.addEventListener("click", () => {
      const target = tab.dataset.panel;
      tabs.forEach((t) => t.classList.toggle("active", t === tab));
      panels.forEach((p) => p.classList.toggle("hidden", p.id !== `panel-${target}`));
    });
  });

  document.querySelectorAll("[data-copy-target]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const targetId = btn.getAttribute("data-copy-target");
      const el = document.getElementById(targetId);
      if (!el) return;
      const text = (el.dataset.raw || el.textContent).trim();
      try {
        await navigator.clipboard.writeText(text);
        const prev = btn.textContent;
        btn.textContent = "✓ Copied";
        btn.classList.add("copied");
        setTimeout(() => {
          btn.textContent = prev;
          btn.classList.remove("copied");
        }, 1600);
      } catch {
        btn.textContent = "Copy failed";
      }
    });
  });
})();
