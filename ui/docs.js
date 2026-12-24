(() => {
  "use strict";

  // =========================================================================
  // 1. Shared Dark / Light Theme Toggle
  // =========================================================================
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

  // =========================================================================
  // 2. Reading Progress Bar (Tracks Independent .docs-content Scroll Pane)
  // =========================================================================
  const progressBar = document.getElementById("read-progress");
  const docsContent = document.querySelector(".docs-content");

  function isPaneScrollMode() {
    return (
      docsContent &&
      window.innerWidth > 760 &&
      docsContent.scrollHeight > docsContent.clientHeight + 2
    );
  }

  function updateProgress() {
    if (!progressBar) return;
    let pct = 0;
    if (isPaneScrollMode()) {
      const max = Math.max(1, docsContent.scrollHeight - docsContent.clientHeight);
      pct = (docsContent.scrollTop / max) * 100;
    } else if (window.innerWidth <= 760) {
      const doc = document.documentElement;
      const max = Math.max(1, doc.scrollHeight - window.innerHeight);
      pct = (window.scrollY / max) * 100;
    }
    progressBar.style.width = `${Math.min(100, Math.max(0, pct)).toFixed(1)}%`;
  }
  if (docsContent) docsContent.addEventListener("scroll", updateProgress, { passive: true });
  window.addEventListener("scroll", updateProgress, { passive: true });
  window.addEventListener("resize", updateProgress, { passive: true });

  // =========================================================================
  // 3. Clean Single-Pass IDE Syntax Highlighter
  // =========================================================================
  function escHtml(s) {
    return String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;");
  }

  const TOKEN_RE =
    /("(?:\\.|[^"\n])*"|'(?:\\.|[^'\n])*'|\b(?:GET|POST|PUT|DELETE|curl|make|cargo|keyward|rustup)\b|\b(?:pub|extern|fn|let|mut|static|struct|import|from|export|async|function|const|return|if|throw|def|new|true|false|raise)\b|\b\d+(?:\.\d+)?\b)/g;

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

  function highlightCode(raw) {
    return raw
      .split("\n")
      .map((line) => {
        const trimmed = line.trim();
        if (trimmed.startsWith("#") || trimmed.startsWith("//")) {
          return `<span class="tok-c">${escHtml(line)}</span>`;
        }
        const yamlKey = line.match(/^(\s*-?\s*)([a-zA-Z0-9_-]+)(:\s*)(.*)$/);
        if (yamlKey && !trimmed.startsWith("http") && !trimmed.startsWith("curl")) {
          return `${escHtml(yamlKey[1])}<span class="tok-p">${escHtml(yamlKey[2])}</span>${escHtml(yamlKey[3])}${tokenizeChunk(yamlKey[4])}`;
        }
        return tokenizeChunk(line);
      })
      .join("\n");
  }

  document.querySelectorAll("pre[data-lang]").forEach((pre) => {
    const raw = pre.textContent;
    pre.dataset.raw = raw;
    pre.innerHTML = highlightCode(raw);
  });

  // =========================================================================
  // 4. Copy Buttons & Multi-Tab Code Groups
  // =========================================================================
  async function copyWithFeedback(btn, text) {
    try {
      await navigator.clipboard.writeText(text);
      const prev = btn.textContent;
      btn.textContent = "✓ Copied";
      btn.classList.add("copied");
      setTimeout(() => {
        btn.textContent = prev;
        btn.classList.remove("copied");
      }, 1500);
    } catch {
      btn.textContent = "Failed";
    }
  }

  document.querySelectorAll(".doc-code .copy-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const pre = btn.closest(".doc-code")?.querySelector("pre");
      const code = (pre?.dataset.raw || pre?.textContent || "").trim();
      if (code) copyWithFeedback(btn, code);
    });
  });

  document.querySelectorAll("[data-code-group]").forEach((group) => {
    const tabs = group.querySelectorAll("[data-group-tab]");
    const panels = group.querySelectorAll("[data-group-panel]");
    tabs.forEach((tab) => {
      tab.addEventListener("click", () => {
        const id = tab.dataset.groupTab;
        tabs.forEach((t) => t.classList.toggle("active", t === tab));
        panels.forEach((p) => p.classList.toggle("hidden", p.dataset.groupPanel !== id));
      });
    });

    const copyBtn = group.querySelector("[data-group-copy]");
    if (copyBtn) {
      copyBtn.addEventListener("click", () => {
        const activePanel = group.querySelector("[data-group-panel]:not(.hidden)");
        const pre = activePanel?.querySelector("pre");
        const code = (pre?.dataset.raw || pre?.textContent || "").trim();
        if (code) copyWithFeedback(copyBtn, code);
      });
    }
  });

  // =========================================================================
  // 5. True Multi-Page Router (/docs + /docs/<slug>) + Dynamic Page TOC
  // =========================================================================
  const pages = Array.from(document.querySelectorAll(".docs-section"));
  const pageIds = pages.map((p) => p.id);
  const navLinks = Array.from(document.querySelectorAll(".docs-nav-link"));
  const dynamicTocEl = document.getElementById("dynamic-toc");
  const crumbCatEl = document.getElementById("doc-crumb-cat");
  const crumbPageEl = document.getElementById("doc-crumb-page");
  const readTimeEl = document.getElementById("doc-read-time");
  const prevBtn = document.getElementById("btn-prev-page");
  const prevTitle = document.getElementById("prev-page-title");
  const nextBtn = document.getElementById("btn-next-page");
  const nextTitle = document.getElementById("next-page-title");

  let tocObserver = null;
  let playgroundBooted = false;

  function pageHref(pageId) {
    return pageId === "intro" ? "/docs" : `/docs/${pageId}`;
  }

  function slugFromUrl() {
    // Support legacy /docs#rbac-roles links seamlessly
    if (window.location.hash) {
      const h = window.location.hash.slice(1);
      if (pageIds.includes(h)) return h;
    }
    const clean = window.location.pathname.replace(/\/+$/, "");
    if (clean === "/docs" || clean === "") return "intro";
    const m = clean.match(/^\/docs\/(.+)$/);
    if (m && pageIds.includes(m[1])) return m[1];
    return "intro";
  }

  function buildDynamicToc(activeSection) {
    if (!dynamicTocEl) return;
    if (tocObserver) {
      tocObserver.disconnect();
      tocObserver = null;
    }
    const headings = Array.from(activeSection.querySelectorAll("h2, h3"));
    if (!headings.length) {
      dynamicTocEl.innerHTML = `<span class="muted" style="font-size:12px;">Overview page</span>`;
      return;
    }

    headings.forEach((h, idx) => {
      if (!h.id) {
        const slug = h.textContent
          .toLowerCase()
          .replace(/[^a-z0-9]+/g, "-")
          .replace(/^-|-$/g, "");
        h.id = `${activeSection.id}-${slug || idx}`;
      }
    });

    dynamicTocEl.innerHTML = headings
      .map(
        (h, i) =>
          `<a href="#${escHtml(h.id)}" class="${h.tagName === "H3" ? "toc-sub" : ""} ${i === 0 ? "active" : ""}" data-toc-id="${escHtml(h.id)}">${escHtml(h.textContent.trim())}</a>`
      )
      .join("");

    const tocLinks = Array.from(dynamicTocEl.querySelectorAll("a"));
    tocLinks.forEach((a) => {
      a.addEventListener("click", (e) => {
        const target = document.getElementById(a.dataset.tocId);
        if (!target) return;
        e.preventDefault();
        scrollToHeading(target);
      });
    });

    tocObserver = new IntersectionObserver(
      (entries) => {
        const visible = entries.filter((e) => e.isIntersecting);
        if (!visible.length) return;
        const activeId = visible[0].target.id;
        tocLinks.forEach((a) => a.classList.toggle("active", a.dataset.tocId === activeId));
      },
      {
        root: window.innerWidth > 760 ? docsContent : null,
        rootMargin: "-16px 0px -65% 0px",
        threshold: 0.05,
      }
    );
    headings.forEach((h) => tocObserver.observe(h));
  }

  function scrollToHeading(targetEl) {
    if (docsContent && window.innerWidth > 760) {
      const containerTop = docsContent.getBoundingClientRect().top;
      const targetTop = targetEl.getBoundingClientRect().top;
      docsContent.scrollTo({
        top: Math.max(0, docsContent.scrollTop + (targetTop - containerTop) - 24),
        behavior: "smooth",
      });
    } else {
      targetEl.scrollIntoView({ behavior: "smooth" });
    }
  }

  function activatePage(pageId, { pushState = true, scrollTop = true, headingId = "" } = {}) {
    const id = pageIds.includes(pageId) ? pageId : "intro";
    const idx = pageIds.indexOf(id);
    const activeSection = pages[idx];

    pages.forEach((p) => p.classList.toggle("active", p.id === id));
    navLinks.forEach((l) => l.classList.toggle("active", l.dataset.page === id));

    const title = activeSection.dataset.title || "Documentation";
    const group = activeSection.dataset.group || "Docs";
    document.title = `${title} — Keyward Docs`;
    if (crumbCatEl) crumbCatEl.textContent = group;
    if (crumbPageEl) crumbPageEl.textContent = title;

    // Estimated reading time
    if (readTimeEl) {
      const words = (activeSection.textContent || "").trim().split(/\s+/).filter(Boolean).length;
      const mins = Math.max(1, Math.round(words / 180));
      readTimeEl.textContent = `${mins} min read`;
    }

    // Dynamic Previous / Next cards
    const prevPage = idx > 0 ? pages[idx - 1] : null;
    const nextPage = idx < pages.length - 1 ? pages[idx + 1] : null;

    if (prevBtn && prevTitle) {
      if (prevPage) {
        prevBtn.classList.remove("disabled");
        prevBtn.href = pageHref(prevPage.id);
        prevBtn.dataset.page = prevPage.id;
        prevTitle.textContent = prevPage.dataset.title || prevPage.id;
      } else {
        prevBtn.classList.add("disabled");
      }
    }

    if (nextBtn && nextTitle) {
      if (nextPage) {
        nextBtn.classList.remove("disabled");
        nextBtn.href = pageHref(nextPage.id);
        nextBtn.dataset.page = nextPage.id;
        nextTitle.textContent = nextPage.dataset.title || nextPage.id;
      } else {
        nextBtn.classList.add("disabled");
      }
    }

    // Push clean multi-page URL (/docs or /docs/<slug>)
    if (pushState) {
      const targetUrl = pageHref(id) + (headingId ? `#${headingId}` : "");
      if (window.location.pathname + window.location.hash !== targetUrl) {
        history.pushState({ pageId: id }, "", targetUrl);
      }
    }

    buildDynamicToc(activeSection);

    if (id === "live-playground" && !playgroundBooted) {
      playgroundBooted = true;
      runPlayground("/readyz");
    }

    if (headingId) {
      const targetHeading = document.getElementById(headingId);
      if (targetHeading) {
        scrollToHeading(targetHeading);
      }
    } else if (scrollTop) {
      if (docsContent && window.innerWidth > 760) {
        docsContent.scrollTo({ top: 0, behavior: "instant" });
      } else {
        window.scrollTo({ top: 0, behavior: "instant" });
      }
    }
    updateProgress();
  }

  // Intercept all internal multi-page doc links ([data-page])
  document.addEventListener("click", (e) => {
    const link = e.target.closest("a[data-page]");
    if (!link) return;
    if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    e.preventDefault();
    activatePage(link.dataset.page, { pushState: true, scrollTop: true });
  });

  window.addEventListener("popstate", () => {
    activatePage(slugFromUrl(), { pushState: false, scrollTop: true });
  });

  // =========================================================================
  // 6. Upgraded Live API Explorer Playground
  // =========================================================================
  const pgOut = document.getElementById("playground-out");
  const pgStatus = document.getElementById("pg-status");
  const pgLatency = document.getElementById("pg-latency");
  const pgCopy = document.getElementById("pg-copy");
  let lastPgRaw = "";

  async function runPlayground(path, clickedBtn = null) {
    if (!pgOut) return;
    if (clickedBtn) {
      document
        .querySelectorAll("[data-live-get]")
        .forEach((b) => b.classList.toggle("active", b === clickedBtn));
    }
    pgOut.textContent = `Fetching ${path} …`;
    try {
      const started = performance.now();
      const res = await fetch(path);
      const ms = (performance.now() - started).toFixed(1);
      const body = await res.json();
      lastPgRaw = JSON.stringify(body, null, 2);
      if (pgStatus) {
        pgStatus.textContent = `${res.status} ${res.ok ? "OK" : "ERR"}`;
        pgStatus.classList.toggle("err", !res.ok);
      }
      if (pgLatency) pgLatency.textContent = `${ms} ms`;
      pgOut.innerHTML = highlightCode(`// GET ${path}\n${lastPgRaw}`);
    } catch (err) {
      if (pgStatus) {
        pgStatus.textContent = "ERROR";
        pgStatus.classList.add("err");
      }
      pgOut.textContent = `Error calling ${path}: ${err.message}`;
    }
  }

  document.querySelectorAll("[data-live-get]").forEach((btn) => {
    btn.addEventListener("click", () => runPlayground(btn.getAttribute("data-live-get"), btn));
  });
  if (pgCopy) {
    pgCopy.addEventListener("click", () => {
      if (lastPgRaw) copyWithFeedback(pgCopy, lastPgRaw);
    });
  }

  // =========================================================================
  // 7. Instant Sidebar Page Filter (`/` Shortcut)
  // =========================================================================
  const search = document.getElementById("docs-search");
  if (search) {
    search.addEventListener("input", () => {
      const q = search.value.trim().toLowerCase();
      navLinks.forEach((link) => {
        const sec = document.getElementById(link.dataset.page);
        const haystack = `${link.textContent} ${sec ? sec.textContent.slice(0, 800) : ""}`.toLowerCase();
        link.classList.toggle("hidden", q.length > 0 && !haystack.includes(q));
      });
    });
  }

  // =========================================================================
  // 8. Mintlify Cmd+K / Ctrl+K Global Multi-Page Command Search Modal
  // =========================================================================
  const cmdModal = document.getElementById("docs-cmd-modal");
  const cmdInput = document.getElementById("docs-cmd-input");
  const cmdList = document.getElementById("docs-cmd-list");
  const cmdBtn = document.getElementById("btn-docs-cmd");

  const searchIndex = [];
  pages.forEach((sec) => {
    const title = sec.dataset.title || sec.id;
    const group = sec.dataset.group || "Docs";
    searchIndex.push({
      title,
      sub: `${group} · ${pageHref(sec.id)}`,
      snippet: `${title} ${group} ${sec.textContent.slice(0, 1200)}`.toLowerCase(),
      pageId: sec.id,
      headingId: "",
    });
    sec.querySelectorAll("h2").forEach((h2, idx) => {
      if (!h2.id) {
        const slug = h2.textContent.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
        h2.id = `${sec.id}-${slug || idx}`;
      }
      searchIndex.push({
        title: `${title} → ${h2.textContent.trim()}`,
        sub: pageHref(sec.id),
        snippet: `${title} ${h2.textContent} ${sec.textContent.slice(0, 600)}`.toLowerCase(),
        pageId: sec.id,
        headingId: h2.id,
      });
    });
  });
  searchIndex.push(
    { title: "Open Admin Console", sub: "/admin", snippet: "admin dashboard orgs users roles clients audit", url: "/admin" },
    { title: "Launch Hosted Login Demo", sub: "/login?org_slug=acme", snippet: "login passkey totp pkce demo", url: "/login?org_slug=acme" },
    { title: "Product Overview Website", sub: "/", snippet: "home landing 3d vault overview", url: "/" }
  );

  let cmdFiltered = [];
  let cmdIdx = 0;

  function renderCmd(query = "") {
    const q = query.trim().toLowerCase();
    cmdFiltered = q
      ? searchIndex.filter((item) => item.title.toLowerCase().includes(q) || item.snippet.includes(q))
      : searchIndex.filter((item) => !item.headingId).slice(0, 14);
    cmdIdx = 0;

    if (!cmdFiltered.length) {
      cmdList.innerHTML = `<div style="padding:20px;text-align:center;color:var(--muted);">No matching pages or sections found</div>`;
      return;
    }

    cmdList.innerHTML = cmdFiltered
      .slice(0, 12)
      .map(
        (item, i) => `
          <button class="cmd-item ${i === 0 ? "selected" : ""}" type="button" data-idx="${i}">
            <span>${escHtml(item.title)}</span>
            <span class="cmd-item-sub">${escHtml(item.sub)}</span>
          </button>
        `
      )
      .join("");

    cmdList.querySelectorAll(".cmd-item").forEach((el) => {
      el.addEventListener("click", () => runCmd(Number(el.dataset.idx)));
    });
  }

  function runCmd(idx) {
    const item = cmdFiltered[idx];
    if (!item) return;
    closeCmd();
    if (item.url) {
      window.location.href = item.url;
    } else {
      activatePage(item.pageId, { pushState: true, scrollTop: true, headingId: item.headingId });
    }
  }

  function openCmd() {
    if (!cmdModal) return;
    cmdInput.value = "";
    renderCmd("");
    cmdModal.classList.remove("hidden");
    setTimeout(() => cmdInput.focus(), 20);
  }
  function closeCmd() {
    if (cmdModal) cmdModal.classList.add("hidden");
  }

  if (cmdBtn) cmdBtn.addEventListener("click", openCmd);
  if (cmdModal) {
    cmdModal.addEventListener("click", (e) => {
      if (e.target === cmdModal) closeCmd();
    });
    cmdInput.addEventListener("input", (e) => renderCmd(e.target.value));
    cmdInput.addEventListener("keydown", (e) => {
      const max = Math.min(cmdFiltered.length, 12) - 1;
      if (max < 0) return;
      if (e.key === "ArrowDown") {
        e.preventDefault();
        cmdIdx = Math.min(max, cmdIdx + 1);
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        cmdIdx = Math.max(0, cmdIdx - 1);
      } else if (e.key === "Enter") {
        e.preventDefault();
        return runCmd(cmdIdx);
      }
      cmdList.querySelectorAll(".cmd-item").forEach((el, i) => el.classList.toggle("selected", i === cmdIdx));
    });
  }

  window.addEventListener("keydown", (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      if (cmdModal?.classList.contains("hidden")) openCmd();
      else closeCmd();
      return;
    }
    if (e.key === "Escape") closeCmd();
    if (
      e.key === "/" &&
      search &&
      document.activeElement !== search &&
      !["INPUT", "TEXTAREA"].includes(document.activeElement?.tagName)
    ) {
      e.preventDefault();
      search.focus();
    }
  });

  // =========================================================================
  // 9. Boot Initial Page from URL Path (/docs or /docs/<slug>)
  // =========================================================================
  const initialSlug = slugFromUrl();
  activatePage(initialSlug, { pushState: Boolean(window.location.hash), scrollTop: false });
})();
