(() => {
  // ---- 1. Copy buttons on all documentation code blocks ----
  document.querySelectorAll(".doc-code .copy-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const code = btn.closest(".doc-code")?.querySelector("pre")?.textContent?.trim();
      if (!code) return;
      try {
        await navigator.clipboard.writeText(code);
        const prev = btn.textContent;
        btn.textContent = "Copied!";
        setTimeout(() => (btn.textContent = prev), 1500);
      } catch {
        btn.textContent = "Failed";
      }
    });
  });

  // ---- 2. Live API Explorer Playground ----
  const out = document.getElementById("playground-out");
  document.querySelectorAll("[data-live-get]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const path = btn.getAttribute("data-live-get");
      out.textContent = `Fetching ${path} ...`;
      try {
        const started = performance.now();
        const res = await fetch(path);
        const ms = (performance.now() - started).toFixed(1);
        const body = await res.json();
        out.textContent = `// HTTP ${res.status} (${ms} ms) — GET ${path}\n${JSON.stringify(body, null, 2)}`;
      } catch (err) {
        out.textContent = `Error calling ${path}: ${err.message}`;
      }
    });
  });

  // ---- 3. Instant Sidebar Filter & `/` Shortcut ----
  const search = document.getElementById("docs-search");
  const navLinks = Array.from(document.querySelectorAll(".docs-nav-link"));

  if (search) {
    window.addEventListener("keydown", (e) => {
      if (e.key === "/" && document.activeElement !== search && !["INPUT", "TEXTAREA"].includes(document.activeElement?.tagName)) {
        e.preventDefault();
        search.focus();
      }
    });

    search.addEventListener("input", () => {
      const q = search.value.trim().toLowerCase();
      navLinks.forEach((link) => {
        const secId = link.getAttribute("href")?.slice(1);
        const sec = secId ? document.getElementById(secId) : null;
        const haystack = `${link.textContent} ${sec ? sec.textContent.slice(0, 600) : ""}`.toLowerCase();
        link.classList.toggle("hidden", q.length > 0 && !haystack.includes(q));
      });
    });
  }

  // ---- 4. Scroll-spy for Sidebar & Right TOC ----
  const sections = Array.from(document.querySelectorAll(".docs-section"));
  const tocLinks = Array.from(document.querySelectorAll(".docs-toc a"));

  const observer = new IntersectionObserver(
    (entries) => {
      const visible = entries.filter((e) => e.isIntersecting);
      if (visible.length === 0) return;
      const activeId = visible[0].target.id;
      navLinks.forEach((l) => l.classList.toggle("active", l.getAttribute("href") === `#${activeId}`));
      tocLinks.forEach((l) => l.classList.toggle("active", l.getAttribute("href") === `#${activeId}`));
    },
    { rootMargin: "-90px 0px -65% 0px", threshold: 0.05 }
  );

  sections.forEach((s) => observer.observe(s));
})();
