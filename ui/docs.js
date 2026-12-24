(() => {
  "use strict";

  // ---- 1. Shared Dark / Light Theme Toggle ----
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

  // ---- 2. Reading Progress Bar ----
  const progressBar = document.getElementById("read-progress");
  if (progressBar) {
    window.addEventListener(
      "scroll",
      () => {
        const doc = document.documentElement;
        const max = Math.max(1, doc.scrollHeight - window.innerHeight);
        const pct = Math.min(100, Math.max(0, (window.scrollY / max) * 100));
        progressBar.style.width = `${pct.toFixed(1)}%`;
      },
      { passive: true }
    );
  }

  // ---- 3. Clean Single-Pass IDE Syntax Highlighter ----
  function escHtml(s) {
    return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  }

  const TOKEN_RE =
    /("(?:\\.|[^"\n])*"|'(?:\\.|[^'\n])*'|\b(?:GET|POST|PUT|DELETE|curl|make|cargo|keyward|rustup)\b|\b(?:pub|extern|fn|let|mut|static|struct|import|from|export|async|function|const|return|if|throw|def|new|true|false|raise)\b|\b\d+(?:\.\d+)?\b)/g;

  function highlightCode(raw) {
    return raw
      .split("\n")
      .map((line) => {
        const trimmed = line.trim();
        if (trimmed.startsWith("#") || trimmed.startsWith("//")) {
          return `<span class="tok-c">${escHtml(line)}</span>`;
        }
        // Highlight YAML key prefix before tokenizing value
        const yamlKey = line.match(/^(\s*-?\s*)([a-zA-Z0-9_-]+)(:\s*)(.*)$/);
        if (yamlKey && !trimmed.startsWith("http") && !trimmed.startsWith("curl")) {
          return `${escHtml(yamlKey[1])}<span class="tok-p">${escHtml(yamlKey[2])}</span>${escHtml(yamlKey[3])}${tokenizeChunk(yamlKey[4])}`;
        }
        return tokenizeChunk(line);
      })
      .join("\n");
  }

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

  document.querySelectorAll("pre[data-lang]").forEach((pre) => {
    const raw = pre.textContent;
    pre.dataset.raw = raw;
    pre.innerHTML = highlightCode(raw);
  });

  // ---- 4. Copy Buttons (Single Code Blocks & Multi-Tab Code Groups) ----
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

  // ---- 5. Upgraded Live API Explorer Playground ----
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
  runPlayground("/readyz");

  // ---- 6. Instant Sidebar Filter (`/` Shortcut) ----
  const search = document.getElementById("docs-search");
  const navLinks = Array.from(document.querySelectorAll(".docs-nav-link"));

  if (search) {
    search.addEventListener("input", () => {
      const q = search.value.trim().toLowerCase();
      navLinks.forEach((link) => {
        const secId = link.getAttribute("href")?.slice(1);
        const sec = secId ? document.getElementById(secId) : null;
        const haystack = `${link.textContent} ${sec ? sec.textContent.slice(0, 700) : ""}`.toLowerCase();
        link.classList.toggle("hidden", q.length > 0 && !haystack.includes(q));
      });
    });
  }

  // ---- 7. Mintlify Cmd+K / Ctrl+K Global Docs Command Search Modal ----
  const cmdModal = document.getElementById("docs-cmd-modal");
  const cmdInput = document.getElementById("docs-cmd-input");
  const cmdList = document.getElementById("docs-cmd-list");
  const cmdBtn = document.getElementById("btn-docs-cmd");

  const searchIndex = [];
  document.querySelectorAll(".docs-section").forEach((sec) => {
    const h = sec.querySelector("h1, h2");
    if (h) {
      searchIndex.push({
        title: h.textContent.trim(),
        sub: `#${sec.id}`,
        snippet: sec.textContent.slice(0, 900).toLowerCase(),
        href: `#${sec.id}`,
      });
    }
    sec.querySelectorAll("h3").forEach((subH) => {
      searchIndex.push({
        title: `${h ? h.textContent.trim() + " → " : ""}${subH.textContent.trim()}`,
        sub: `#${sec.id}`,
        snippet: `${subH.textContent} ${sec.textContent.slice(0, 600)}`.toLowerCase(),
        href: `#${sec.id}`,
      });
    });
  });
  searchIndex.push(
    { title: "Open Admin Console", sub: "/admin", snippet: "admin dashboard orgs users roles clients audit", href: "/admin" },
    { title: "Launch Hosted Login Demo", sub: "/login?org_slug=acme", snippet: "login passkey totp pkce demo", href: "/login?org_slug=acme" },
    { title: "Product Overview Website", sub: "/", snippet: "home landing 3d vault overview", href: "/" }
  );

  let cmdFiltered = [];
  let cmdIdx = 0;

  function renderCmd(query = "") {
    const q = query.trim().toLowerCase();
    cmdFiltered = q
      ? searchIndex.filter((item) => item.title.toLowerCase().includes(q) || item.snippet.includes(q))
      : searchIndex.slice(0, 12);
    cmdIdx = 0;

    if (!cmdFiltered.length) {
      cmdList.innerHTML = `<div style="padding:20px;text-align:center;color:var(--muted);">No matching sections found</div>`;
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
    if (item.href.startsWith("#")) {
      const target = document.getElementById(item.href.slice(1));
      if (target) target.scrollIntoView({ behavior: "smooth" });
      history.replaceState(null, "", item.href);
    } else {
      window.location.href = item.href;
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

  // ---- 8. Scroll-Spy for Sidebar & Right TOC ----
  const sections = Array.from(document.querySelectorAll(".docs-section"));
  const tocLinks = Array.from(document.querySelectorAll(".docs-toc a"));

  const observer = new IntersectionObserver(
    (entries) => {
      const visible = entries.filter((e) => e.isIntersecting);
      if (!visible.length) return;
      const activeId = visible[0].target.id;
      navLinks.forEach((l) => l.classList.toggle("active", l.getAttribute("href") === `#${activeId}`));
      tocLinks.forEach((l) => l.classList.toggle("active", l.getAttribute("href") === `#${activeId}`));
    },
    { rootMargin: "-90px 0px -65% 0px", threshold: 0.05 }
  );

  sections.forEach((s) => observer.observe(s));
})();
