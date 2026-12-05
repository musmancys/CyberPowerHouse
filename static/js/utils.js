export function escapeHtml(str) {
  if (str === null || str === undefined) return "";
  return String(str)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function showToast(msg) {
  const el = document.getElementById("toast");
  if (!el) return;
  el.textContent = msg;
  el.classList.remove("hidden");
  clearTimeout(window.__toastTimer);
  window.__toastTimer = setTimeout(() => el.classList.add("hidden"), 3000);
}

export function sevBadge(sev) {
  const safe = escapeHtml(sev || "Info");
  return `<span class="sev sev-${safe}">${safe}</span>`;
}

/**
 * Safely render basic markdown (fenced code blocks with Copy button, inline code, bold)
 * after escaping all raw HTML.
 */
export function renderMarkdownSafe(raw) {
  const escaped = escapeHtml(raw || "");
  const codeBlocks = [];
  let text = escaped.replace(/```([a-zA-Z0-9_-]*)\n([\s\S]*?)```/g, (_m, _lang, code) => {
    const idx = codeBlocks.length;
    codeBlocks.push(
      `<div class="code-wrap"><button type="button" class="code-copy-btn">Copy</button><pre class="code-block"><code>${code}</code></pre></div>`
    );
    return `@@CODEBLOCK_${idx}@@`;
  });

  text = text.replace(/`([^`]+)`/g, "<code>$1</code>");
  text = text.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
  text = text.replace(/\n/g, "<br>");

  codeBlocks.forEach((html, idx) => {
    text = text.replace(`@@CODEBLOCK_${idx}@@`, html);
  });
  return text;
}

export function wireCodeCopyButtons(container) {
  container.querySelectorAll(".code-copy-btn").forEach((btn) => {
    if (btn.dataset.wired) return;
    btn.dataset.wired = "1";
    btn.addEventListener("click", () => {
      const codeEl = btn.parentElement?.querySelector("code");
      if (codeEl) {
        navigator.clipboard?.writeText(codeEl.textContent || "");
        btn.textContent = "Copied";
        setTimeout(() => (btn.textContent = "Copy"), 1500);
      }
    });
  });
}

export const REVIEWER_DEFS = [
  { name: "ReconMapper", display: "Surface mapper", initial: "Mapping pages, forms, scripts, and exposed files..." },
  { name: "TransportAndCookieAnalyst", display: "Cookie and TLS reviewer", initial: "Checking TLS, security headers, and every cookie..." },
  { name: "CodeInspector", display: "Code reviewer", initial: "Inspecting source code, DOM sinks, and AI prompt paths..." },
  { name: "SecretsAndSupplyChain", display: "Secrets and dependencies", initial: "Scanning for leaked keys and vulnerable dependencies..." },
  { name: "InfraAndThreatHunter", display: "Infrastructure and malware", initial: "Reviewing containers, IaC, DNS, and threat signatures..." },
  { name: "AuthPrivacyCompliance", display: "Login and privacy reviewer", initial: "Checking login forms, CSRF, PII logs, and privacy..." },
];
