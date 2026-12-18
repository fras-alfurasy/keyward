(() => {
  // ---- 1. Live Instance Readiness Pill ----
  async function loadLivePill() {
    const pill = document.getElementById("live-status-text");
    if (!pill) return;
    try {
      const res = await fetch("/readyz");
      const data = await res.json();
      if (data && data.status === "ready") {
        const kid = (data.signing_key && data.signing_key.active_kid) || "active";
        const ms = data.database && data.database.latency_ms != null ? `${data.database.latency_ms}ms DB` : "DB ok";
        pill.textContent = `Live Instance Ready • Key ${kid} • ${ms}`;
      } else {
        pill.textContent = "Keyward v0.1 • Single-Binary Rust Identity Provider";
      }
    } catch {
      pill.textContent = "Keyward v0.1 • Single-Binary Rust Identity Provider";
    }
  }
  loadLivePill();

  // ---- 2. Interactive 3D Identity Vault & Token Orbit Engine (Vanilla 3D Canvas) ----
  const canvas = document.getElementById("vault-3d");
  if (canvas) {
    const ctx = canvas.getContext("2d");
    let width = 0;
    let height = 0;
    let dpr = Math.min(window.devicePixelRatio || 1, 2);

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

    // Build icosahedron vertices & edges for the 3D cryptographic core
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

    // Inner cube vertices (representing the sandboxed Wasm core)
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

    // Orbiting capability satellites
    const satellites = [
      { label: "OAuth 2.1 PKCE", radius: 1.55, speed: 0.42, phase: 0.0, tiltX: 0.48, tiltZ: 0.25, color: "#60a5fa" },
      { label: "Wasmtime 50ms", radius: 1.72, speed: -0.34, phase: 1.6, tiltX: -0.55, tiltZ: 0.42, color: "#34d399" },
      { label: "RFC 8693 Agent", radius: 1.62, speed: 0.29, phase: 3.1, tiltX: 0.22, tiltZ: -0.62, color: "#a78bfa" },
      { label: "EdDSA / JWKS", radius: 1.48, speed: -0.47, phase: 4.5, tiltX: -0.25, tiltZ: -0.32, color: "#22d3ee" },
      { label: "Passkeys + TOTP", radius: 1.82, speed: 0.24, phase: 2.3, tiltX: 0.72, tiltZ: 0.15, color: "#fbbf24" },
    ];

    // Background 3D starfield / audit particles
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
        const dx = e.clientX - lastX;
        const dy = e.clientY - lastY;
        rotY += dx * 0.008;
        rotX += dy * 0.008;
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
      // Rotate Y
      const cy = Math.cos(ry), sy = Math.sin(ry);
      [x, z] = [x * cy - z * sy, x * sy + z * cy];
      // Rotate X
      const cx = Math.cos(rx), sx = Math.sin(rx);
      [y, z] = [y * cx - z * sx, y * sx + z * cx];
      // Rotate Z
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

      // Core ambient glow
      const glow = ctx.createRadialGradient(width / 2, height / 2, 10, width / 2, height / 2, scale * 1.65);
      glow.addColorStop(0, "rgba(59, 130, 246, 0.24)");
      glow.addColorStop(0.5, "rgba(16, 185, 129, 0.08)");
      glow.addColorStop(1, "rgba(5, 8, 17, 0)");
      ctx.fillStyle = glow;
      ctx.fillRect(0, 0, width, height);

      // Background 3D particles
      for (const pt of particles) {
        const rp = rotate3D([pt.x, pt.y, pt.z], rx * 0.5, ry * 0.4);
        const pr = project(rp, scale);
        const alpha = Math.max(0.08, Math.min(0.55, (rp[2] + 2.5) / 5));
        ctx.fillStyle = `rgba(148, 163, 184, ${alpha.toFixed(2)})`;
        ctx.beginPath();
        ctx.arc(pr.x, pr.y, pt.size * pr.dist * 0.75, 0, Math.PI * 2);
        ctx.fill();
      }

      // Orbit rings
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

      // Inner Wasm Sandbox Cube (counter-rotating)
      const innerProj = innerVerts.map((v) => project(rotate3D(v, -rx * 1.4 + t * 0.6, -ry * 1.5 - t * 0.8), scale));
      ctx.strokeStyle = "rgba(52, 211, 153, 0.75)";
      ctx.lineWidth = 1.5;
      for (const [a, b] of innerEdges) {
        ctx.beginPath();
        ctx.moveTo(innerProj[a].x, innerProj[a].y);
        ctx.lineTo(innerProj[b].x, innerProj[b].y);
        ctx.stroke();
      }

      // Outer Icosahedron Identity Vault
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

      // Vault vertices
      for (const p of outerProj) {
        const alpha = Math.max(0.25, Math.min(1, (p.z + 1.3) / 2.2));
        ctx.fillStyle = `rgba(147, 197, 253, ${alpha.toFixed(2)})`;
        ctx.beginPath();
        ctx.arc(p.x, p.y, 2.8 * p.dist, 0, Math.PI * 2);
        ctx.fill();
      }

      // Orbiting satellites (depth-sorted)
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
        // Glow halo
        ctx.fillStyle = sat.color;
        ctx.globalAlpha = alpha * 0.25;
        ctx.beginPath();
        ctx.arc(pr.x, pr.y, 11 * pr.dist, 0, Math.PI * 2);
        ctx.fill();
        // Node core
        ctx.globalAlpha = alpha;
        ctx.beginPath();
        ctx.arc(pr.x, pr.y, 4.2 * pr.dist, 0, Math.PI * 2);
        ctx.fill();

        // Crisp pill label when in foreground half
        if (pr.z > -0.75) {
          ctx.font = "600 11px ui-monospace, SFMono-Regular, Menlo, monospace";
          const tw = ctx.measureText(sat.label).width;
          const bx = pr.x + 10;
          const by = pr.y - 11;
          ctx.fillStyle = "rgba(5, 8, 17, 0.84)";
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

  // ---- 4. Interactive Code Showcase Tabs & Copy ----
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
      try {
        await navigator.clipboard.writeText(el.textContent.trim());
        const prev = btn.textContent;
        btn.textContent = "Copied!";
        setTimeout(() => (btn.textContent = prev), 1500);
      } catch {
        btn.textContent = "Copy failed";
      }
    });
  });
})();
