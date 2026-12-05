import {
  REVIEWER_DEFS,
  escapeHtml,
  renderMarkdownSafe,
  sevBadge,
  showToast,
  wireCodeCopyButtons,
} from "./utils.js";
import {
  renderChainsTab,
  renderComplianceTab,
  renderCookiesTab,
  renderExpertTab,
  renderHeadersTab,
  renderReplayTab,
  renderRoadmapTab,
  renderSbomTab,
  renderSimpleTab,
  renderThreatModelTab,
} from "./renderers.js";

let sessionScans = [];
let currentScan = null;
let activePage = "overview";
let modalTab = "website";
let lastFocusedBeforeModal = null;
let activeEventSource = null;
let attachedFinding = null;
let activeStreamAbort = null;
let ovDonutChart = null;
let ovSevFilter = "ALL";
let gKeyArmed = false;
let consolePaused = false;
let consoleBuffer = [];
let consolePlainLines = [];
let lastSseEventId = 0;
let isServerlessMode = false;
let maxUploadMb = 10;
const SERVERLESS_STORAGE_KEY = "cph_serverless_scans";
const chatHistories = {};

function getServerlessScans() {
  try {
    const raw = sessionStorage.getItem(SERVERLESS_STORAGE_KEY);
    return raw ? JSON.parse(raw) : [];
  } catch {
    return [];
  }
}

function saveServerlessScan(scan) {
  if (!scan || !scan.scan_id) return;
  const list = getServerlessScans().filter((s) => s.scan_id !== scan.scan_id);
  list.unshift(scan);
  try {
    sessionStorage.setItem(SERVERLESS_STORAGE_KEY, JSON.stringify(list.slice(0, 15)));
  } catch {
    // Ignore storage quota errors
  }
}

function deleteServerlessScan(scanId) {
  const list = getServerlessScans().filter((s) => s.scan_id !== scanId);
  sessionStorage.setItem(SERVERLESS_STORAGE_KEY, JSON.stringify(list));
}

function clearServerlessScans() {
  sessionStorage.removeItem(SERVERLESS_STORAGE_KEY);
}

async function downloadStatelessExport(scanObj, exportKey) {
  const id = scanObj.scan_id;
  const map = {
    "pdf-simple": [`/api/scan/export/pdf?variant=simple`, `cyberpowerhouse-simple-${id}.pdf`],
    "pdf-expert": [`/api/scan/export/pdf?variant=expert`, `cyberpowerhouse-expert-${id}.pdf`],
    json: [`/api/scan/export/json`, `cyberpowerhouse-${id}.json`],
    sarif: [`/api/scan/export/sarif`, `cyberpowerhouse-${id}.sarif`],
    markdown: [`/api/scan/export/markdown`, `cyberpowerhouse-${id}.md`],
    sbom: [`/api/scan/export/sbom`, `cyberpowerhouse-${id}-sbom.json`],
  };
  const entry = map[exportKey];
  if (!entry) return;
  const resp = await fetch(entry[0], {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(scanObj),
  });
  if (!resp.ok) {
    const err = await resp.json().catch(() => ({ detail: "Export failed" }));
    showToast(err.detail || "Export failed");
    return;
  }
  const blob = await resp.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = entry[1];
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function formatRelativeTime(iso) {
  if (!iso) return "";
  const diffSec = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
  if (diffSec < 60) return "just now";
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  return `${Math.floor(diffSec / 86400)}d ago`;
}

function applyTheme(mode) {
  let effective = mode;
  if (mode === "system") {
    effective = window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
  }
  document.body.classList.toggle("light-theme", effective === "light");
  const btn = document.getElementById("theme-toggle-btn");
  if (btn) btn.textContent = effective === "light" ? "☾" : "☀";
  localStorage.setItem("cph_theme", mode);
  const sel = document.getElementById("set-theme");
  if (sel) sel.value = mode;
}

function switchPage(page) {
  if (page === "reports" && currentScan) {
    page = "results";
  }
  activePage = page;
  document.querySelectorAll("main > section").forEach((s) => s.classList.add("hidden"));
  document.getElementById(`page-${page}`)?.classList.remove("hidden");
  document.querySelectorAll(".nav-item[data-page]").forEach((b) => {
    const isRep = (page === "results" || page === "reports") && b.dataset.page === "reports";
    b.classList.toggle("active", b.dataset.page === page || isRep);
  });
  document.getElementById("sidebar")?.classList.remove("open");

  const panel = document.getElementById("analyst-panel");
  if ((page === "results" || page === "live") && window.innerWidth > 768) {
    panel.classList.remove("hidden");
  } else if (page !== "results" && page !== "live") {
    panel.classList.add("hidden");
  }
  updateAnalystChips();
}

async function refreshStatus() {
  try {
    const resp = await fetch("/api/status");
    const st = await resp.json();
    const verEl = document.getElementById("sec-app-version");
    if (verEl && st.version) verEl.textContent = `v${st.version}`;
    const dot = document.getElementById("sidebar-ai-dot");
    const txt = document.getElementById("sidebar-ai-text");

    if (st.ai_connected) {
      dot.className = "status-dot dot-ok";
      txt.textContent = `${st.ai_provider} · ${st.ai_model} (AI connected)`;
      document.getElementById("setup-screen").classList.add("hidden");
      document.getElementById("workspace-body").classList.remove("hidden");
    } else {
      dot.className = "status-dot dot-err";
      txt.textContent = "AI disconnected";
      document.getElementById("setup-screen").classList.remove("hidden");
      document.getElementById("setup-reason").textContent = st.ai_error || "API key missing or invalid.";
      document.getElementById("workspace-body").classList.add("hidden");
    }

    const aiDet = document.getElementById("set-ai-details");
    if (aiDet) {
      aiDet.innerHTML =
        `<div>Main: <strong>${escapeHtml(st.ai_provider)}</strong> · <code>${escapeHtml(st.ai_model)}</code> (key configured: <strong>${st.key_configured ? "true" : "false"}</strong>)</div>` +
        `<div>Fast model: <code>${escapeHtml(st.ai_model_fast)}</code></div>` +
        `<div>Same-provider fallback: <code>${escapeHtml(st.fallback_model)}</code></div>` +
        `<div>Second provider: <strong>${escapeHtml(st.second_provider)}</strong> · <code>${escapeHtml(st.second_model)}</code> (key configured: <strong>${st.second_key_configured ? "true" : "false"}</strong>)</div>`;
    }
    const useDet = document.getElementById("set-usage-details");
    if (useDet) {
      useDet.innerHTML =
        `<div>Session tokens used: <strong>${(st.session_tokens_used || 0).toLocaleString()}</strong> / ${st.session_token_budget.toLocaleString()}</div>` +
        `<div>Last scan tokens: <strong>${(st.last_scan_tokens || 0).toLocaleString()}</strong> / ${st.scan_token_budget.toLocaleString()}</div>` +
        `<div>Max concurrency: <strong>${st.max_concurrency}</strong></div>`;
    }
    return st.ai_connected;
  } catch {
    return false;
  }
}

async function refreshScansList(selectScanId = null) {
  if (isServerlessMode) {
    const stored = getServerlessScans();
    sessionScans = stored.map((s) => ({
      scan_id: s.scan_id,
      created_at: s.created_at,
      target_label: s.target_label,
      score: s.score,
      grade: s.grade,
      mode: s.mode,
      verified_owner: s.verified_owner,
      findings_count: (s.findings || []).length,
      tokens_used: s.tokens_used || 0,
    }));
  } else {
    const resp = await fetch("/api/scans");
    if (!resp.ok) return;
    const data = await resp.json();
    sessionScans = data.scans || [];
  }

  document.getElementById("sidebar-reports-count").textContent = sessionScans.length;
  const sel = document.getElementById("active-target-select");
  if (!sessionScans.length) {
    sel.innerHTML = `<option value="">No scans yet</option>`;
    document.getElementById("topbar-mode-pill").classList.add("hidden");
    currentScan = null;
    renderOverviewEmpty();
    renderReportsTable();
    return;
  }

  sel.innerHTML = sessionScans
    .map((s) => `<option value="${escapeHtml(s.scan_id)}">${escapeHtml(s.target_label)} (${escapeHtml(s.grade)})</option>`)
    .join("");

  const targetId = selectScanId || (currentScan && sessionScans.some((s) => s.scan_id === currentScan.scan_id) ? currentScan.scan_id : sessionScans[0].scan_id);
  sel.value = targetId;
  await loadScanIntoState(targetId);
  renderReportsTable();
}

async function loadScanIntoState(scanId) {
  if (!scanId) return;
  if (isServerlessMode) {
    const found = getServerlessScans().find((s) => s.scan_id === scanId);
    if (!found) return;
    currentScan = found;
  } else {
    const resp = await fetch(`/api/scans/${scanId}`);
    if (!resp.ok) return;
    currentScan = await resp.json();
  }

  const pill = document.getElementById("topbar-mode-pill");
  pill.classList.remove("hidden");
  pill.textContent = currentScan.mode === "code" ? "Code only" : currentScan.verified_owner ? "Verified owner" : "Passive";

  renderOverviewPopulated(currentScan);
  renderResultsPage(currentScan);
  updateAnalystChips();
}

function renderOverviewEmpty() {
  document.getElementById("overview-subline").textContent = "No scans yet. Start your first scan below.";
  document.getElementById("overview-last-time").textContent = "";
  document.getElementById("overview-empty").classList.remove("hidden");
  document.getElementById("overview-populated").classList.add("hidden");
}

function renderOverviewPopulated(scan) {
  document.getElementById("overview-empty").classList.add("hidden");
  document.getElementById("overview-populated").classList.remove("hidden");
  const rel = formatRelativeTime(scan.created_at);
  document.getElementById("overview-subline").textContent = `Last scan: ${scan.target_label}, ${rel}`;
  document.getElementById("overview-last-time").textContent = new Date(scan.created_at).toLocaleString();

  // Gauge
  document.getElementById("ov-grade").textContent = scan.grade;
  document.getElementById("ov-score-sub").textContent = `${scan.score}/100`;
  const arc = document.getElementById("ov-gauge-arc");
  const circ = 289;
  arc.style.strokeDashoffset = String(circ - (circ * Math.max(0, Math.min(100, scan.score))) / 100);

  // Delta line ONLY when >=2 scans of the same target exist
  const sameTarget = sessionScans.filter((s) => s.target_label === scan.target_label);
  const deltaEl = document.getElementById("ov-delta-line");
  if (sameTarget.length >= 2) {
    const prev = sameTarget[1];
    const diff = scan.score - prev.score;
    deltaEl.textContent = `${diff >= 0 ? "+" : ""}${diff} points since last scan`;
    deltaEl.classList.remove("hidden");
  } else {
    deltaEl.classList.add("hidden");
  }

  document.getElementById("ov-summary-line").textContent =
    scan.ai_summary || scan.business_impact?.plain_summary || `${scan.findings.length} findings detected.`;

  // Donut
  const counts = scan.severity_counts || {};
  const labels = ["Critical", "High", "Medium", "Low"];
  const colors = ["#EF4444", "#F97316", "#F59E0B", "#38BDF8"];
  const vals = labels.map((l) => counts[l] || 0);
  document.getElementById("ov-donut-legend").innerHTML = labels
    .map((l, i) => `<div style="display:flex; justify-content:space-between; font-size:13px; margin-bottom:4px;"><span><span style="display:inline-block;width:9px;height:9px;border-radius:50%;background:${colors[i]};margin-right:6px;"></span>${l}</span><strong>${vals[i]}</strong></div>`)
    .join("");
  if (typeof Chart !== "undefined") {
    if (ovDonutChart) ovDonutChart.destroy();
    ovDonutChart = new Chart(document.getElementById("ov-donut"), {
      type: "doughnut",
      data: { labels, datasets: [{ data: vals, backgroundColor: colors, borderWidth: 0 }] },
      options: { plugins: { legend: { display: false } }, cutout: "68%" },
    });
  }

  // Six reviewer cards with clean inline SVG icons + clear skip reason
  const reviewerIcons = {
    ReconMapper: {
      color: "#38BDF8",
      bg: "rgba(56, 189, 248, 0.14)",
      svg: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="3"/><path d="M12 3v3M12 18v3M3 12h3M18 12h3"/></svg>',
    },
    TransportAndCookieAnalyst: {
      color: "#22D3EE",
      bg: "rgba(34, 211, 238, 0.14)",
      svg: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>',
    },
    CodeInspector: {
      color: "#EF4444",
      bg: "rgba(239, 68, 68, 0.14)",
      svg: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/></svg>',
    },
    SecretsAndSupplyChain: {
      color: "#F59E0B",
      bg: "rgba(245, 158, 11, 0.14)",
      svg: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="7.5" cy="15.5" r="4.5"/><path d="M10.8 12.2L20 3M16 7l3 3"/></svg>',
    },
    InfraAndThreatHunter: {
      color: "#10B981",
      bg: "rgba(16, 185, 129, 0.14)",
      svg: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><circle cx="7" cy="7.5" r="1"/><circle cx="7" cy="16.5" r="1"/></svg>',
    },
    AuthPrivacyCompliance: {
      color: "#818CF8",
      bg: "rgba(129, 140, 248, 0.14)",
      svg: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="8" r="4"/><path d="M4 20c0-4 4-6 8-6s8 2 8 6"/></svg>',
    },
  };

  const agents = scan.agents || [];
  const completed = agents.filter((a) => a.status === "completed").length;
  document.getElementById("ov-agents-status").textContent = `${completed} of ${agents.length} completed`;
  document.getElementById("ov-reviewers-grid").innerHTML = agents
    .map((a) => {
      const pct = a.status === "completed" ? 100 : a.status === "skipped" ? 0 : 50;
      const color = a.findings_count > 0 ? "var(--sev-high)" : "var(--sev-safe)";
      const ic = reviewerIcons[a.name] || reviewerIcons.CodeInspector;
      const statusBadge =
        a.status === "completed"
          ? '<span style="color:var(--sev-safe); font-size:12px;" title="Completed">✓</span>'
          : a.status === "skipped"
          ? '<span class="muted" style="font-size:12px;" title="Skipped">—</span>'
          : '<span style="color:var(--sev-critical); font-size:12px;" title="Failed">!</span>';
      const subText =
        a.status === "skipped"
          ? scan.mode === "code"
            ? "Skipped (website only)"
            : "Skipped"
          : `${a.findings_count} findings`;
      return `<div class="reviewer-card">
        <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:10px;">
          <span style="width:30px; height:30px; border-radius:7px; display:inline-flex; align-items:center; justify-content:center; color:${ic.color}; background:${ic.bg}; border:1px solid ${ic.color}33;">${ic.svg}</span>
          ${statusBadge}
        </div>
        <div style="font-weight:600; font-size:13px;">${escapeHtml(a.display_name)}</div>
        <div class="muted" style="font-size:12px; margin-top:4px;">${escapeHtml(subText)}</div>
        <div class="progress-track"><div class="progress-fill" style="width:${pct}%; background:${color};"></div></div>
      </div>`;
    })
    .join("");

  renderOverviewFindingsList(scan);
}

function renderOverviewFindingsList(scan) {
  const listEl = document.getElementById("ov-findings-list");
  const filtered = (scan.findings || []).filter((f) => ovSevFilter === "ALL" || f.severity === ovSevFilter).slice(0, 8);
  if (!filtered.length) {
    listEl.innerHTML = `<p class="muted">No findings in this severity filter.</p>`;
    return;
  }
  listEl.innerHTML = filtered
    .map(
      (f) => `<details class="finding-row">
        <summary>
          <span>${sevBadge(f.severity)} <strong>${escapeHtml(f.title)}</strong></span>
          <span class="muted mono" style="font-size:12px;">${escapeHtml(f.location)} · CVSS ${f.cvss}</span>
        </summary>
        <div style="padding-top:8px; font-size:13px;">
          <p>${escapeHtml(f.description)}</p>
          <p><strong>Fix:</strong> ${escapeHtml(f.remediation)}</p>
          ${f.fix_diff ? `<pre class="code-block">${escapeHtml(f.fix_diff)}</pre>` : ""}
          <div style="display:flex; gap:8px; margin-top:8px;">
            <button type="button" class="btn btn-sm btn-primary ov-ask-btn" data-id="${escapeHtml(f.id)}">Ask about this</button>
            ${f.fix_diff ? `<button type="button" class="btn btn-sm ov-copy-btn" data-diff="${escapeHtml(f.fix_diff)}">Copy the fix</button>` : ""}
          </div>
        </div>
      </details>`
    )
    .join("");

  listEl.querySelectorAll(".ov-ask-btn").forEach((b) => {
    b.addEventListener("click", () => {
      const f = scan.findings.find((x) => x.id === b.dataset.id);
      if (f) openAnalystWithFinding(f);
    });
  });
  listEl.querySelectorAll(".ov-copy-btn").forEach((b) => {
    b.addEventListener("click", () => {
      navigator.clipboard?.writeText(b.dataset.diff || "");
      showToast("Copied the fix");
    });
  });
}

function renderReportsTable() {
  const wrap = document.getElementById("reports-list-wrap");
  if (!sessionScans.length) {
    wrap.innerHTML = `<p class="muted">No scans in this session yet.</p><button type="button" class="btn btn-primary btn-sm" id="rep-empty-start">Start a scan</button>`;
    wrap.querySelector("#rep-empty-start")?.addEventListener("click", () => openScanModal());
    return;
  }
  wrap.innerHTML = `<div class="table-wrap"><table>
    <thead><tr><th>Target</th><th>Mode</th><th>Grade</th><th>Score</th><th>Findings</th><th>When</th><th>Actions</th></tr></thead>
    <tbody>
      ${sessionScans
        .map(
          (s) => `<tr>
          <td class="mono" style="font-size:13px;">${escapeHtml(s.target_label)}</td>
          <td>${escapeHtml(s.mode)}</td>
          <td><strong>${escapeHtml(s.grade)}</strong></td>
          <td>${s.score}/100</td>
          <td>${s.findings_count}</td>
          <td class="muted">${formatRelativeTime(s.created_at)}</td>
          <td style="display:flex; gap:6px; flex-wrap:wrap;">
            <button type="button" class="btn btn-sm btn-primary rep-open" data-id="${escapeHtml(s.scan_id)}">Open</button>
            <button type="button" class="btn btn-sm rep-rescan" data-id="${escapeHtml(s.scan_id)}">Re-scan</button>
            <button type="button" class="btn btn-sm rep-dl" data-id="${escapeHtml(s.scan_id)}">PDF</button>
            <button type="button" class="btn btn-sm rep-del" data-id="${escapeHtml(s.scan_id)}">Delete</button>
          </td>
        </tr>`
        )
        .join("")}
    </tbody>
  </table></div>`;

  wrap.querySelectorAll(".rep-open").forEach((b) =>
    b.addEventListener("click", async () => {
      await loadScanIntoState(b.dataset.id);
      switchPage("results");
    })
  );
  wrap.querySelectorAll(".rep-rescan").forEach((b) =>
    b.addEventListener("click", async () => {
      if (isServerlessMode) {
        const scanObj = getServerlessScans().find((s) => s.scan_id === b.dataset.id);
        if (!scanObj) return;
        const r = await fetch("/api/scan/rescan", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(scanObj),
        });
        if (r.ok) {
          saveServerlessScan(await r.json());
          await refreshScansList(b.dataset.id);
          showToast("Re-scan updated");
        }
        return;
      }
      const r = await fetch(`/api/scans/${b.dataset.id}/rescan`, { method: "POST" });
      if (r.ok) {
        await refreshScansList(b.dataset.id);
        showToast("Re-scan updated");
      }
    })
  );
  wrap.querySelectorAll(".rep-dl").forEach((b) =>
    b.addEventListener("click", () => {
      if (isServerlessMode) {
        const scanObj = getServerlessScans().find((s) => s.scan_id === b.dataset.id);
        if (scanObj) downloadStatelessExport(scanObj, "pdf-expert");
        return;
      }
      window.open(`/api/scan/${b.dataset.id}/export/pdf?variant=expert`, "_blank");
    })
  );
  wrap.querySelectorAll(".rep-del").forEach((b) =>
    b.addEventListener("click", async () => {
      if (isServerlessMode) {
        deleteServerlessScan(b.dataset.id);
        await refreshScansList();
        showToast("Scan deleted");
        return;
      }
      await fetch(`/api/scans/${b.dataset.id}`, { method: "DELETE" });
      await refreshScansList();
      showToast("Scan deleted");
    })
  );
}

function renderResultsPage(scan) {
  document.getElementById("res-grade").textContent = scan.grade;
  document.getElementById("res-score-sub").textContent = `${scan.score} / 100`;
  const arc = document.getElementById("res-gauge-arc");
  if (arc) {
    const circ = 289;
    arc.style.strokeDashoffset = String(circ - (circ * Math.max(0, Math.min(100, scan.score))) / 100);
  }
  document.getElementById("res-target-meta").textContent = `${scan.target_label} · Scan ${scan.scan_id} · ${formatRelativeTime(scan.created_at)}`;
  document.getElementById("res-exec-headline").textContent = scan.simple_report?.headline_en || "Security posture summary";
  document.getElementById("res-exec-body").textContent = scan.ai_summary || scan.simple_report?.what_this_means_en || "";
  document.getElementById("res-grade-breakdown").textContent = scan.grade_breakdown || "";

  const fixNowCnt = (scan.roadmap || []).filter((r) => r.bucket === "Fix Now").length;
  const weekCnt = (scan.roadmap || []).filter((r) => r.bucket === "This Week").length;
  document.getElementById("res-pill-fixnow").textContent = `${fixNowCnt} Fix now`;
  document.getElementById("res-pill-week").textContent = `${weekCnt} Fix this week`;

  const sameTarget = sessionScans.filter((s) => s.target_label === scan.target_label);
  const deltaPill = document.getElementById("res-pill-delta");
  if (sameTarget.length >= 2) {
    const diff = scan.score - sameTarget[1].score;
    deltaPill.textContent = `${diff >= 0 ? "+" : ""}${diff} points since last scan`;
    deltaPill.classList.remove("hidden");
  } else {
    deltaPill.classList.add("hidden");
  }

  document.getElementById("res-verdict").textContent = scan.grade === "A" || scan.grade === "B" ? "Strong" : scan.grade === "C" ? "Needs attention" : "Action needed";
  const fbText = scan.fallback_note ? ` · ${scan.fallback_note}` : "";
  document.getElementById("res-token-usage").textContent = `AI usage this scan: ${(scan.tokens_used || 0).toLocaleString()} tokens${fbText}`;

  const resCon = document.getElementById("res-console-body");
  if (resCon) {
    resCon.textContent = "";
    (scan.console_logs || []).forEach((entry) => appendConsoleLineTo(resCon, entry, false));
  }

  const errBox = document.getElementById("res-ai-error");
  if (scan.ai_error) {
    errBox.classList.remove("hidden");
    document.getElementById("res-ai-error-text").textContent = scan.ai_error;
  } else {
    errBox.classList.add("hidden");
  }

  renderSimpleTab(
    scan,
    localStorage.getItem("cph_lang") || "en",
    (fid) => {
      document.querySelector('[data-report-mode="expert"]')?.click();
      document.querySelector('[data-res-tab="expert"]')?.click();
      const f = scan.findings.find((x) => x.id === fid);
      if (f) openAnalystWithFinding(f);
    },
    () => {
      document.getElementById("analyst-panel").classList.remove("hidden");
      sendChat({
        message: "What is the fastest path to improve this grade?",
        logEl: document.getElementById("panel-messages"),
        stopBtn: document.getElementById("panel-stop-btn"),
        lang: document.getElementById("panel-lang").value,
      });
    }
  );
  renderExpertTab(
    scan,
    async (fid) => {
      if (isServerlessMode) {
        const r = await fetch(`/api/scan/findings/${fid}/toggle-fix`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(scan),
        });
        if (r.ok) {
          const updated = await r.json();
          saveServerlessScan(updated);
          await refreshScansList(updated.scan_id);
          showToast("Updated finding status");
        }
        return;
      }
      const r = await fetch(`/api/scan/${scan.scan_id}/findings/${fid}/toggle-fix`, { method: "POST" });
      if (r.ok) {
        await refreshScansList(scan.scan_id);
        showToast("Updated finding status");
      }
    },
    (f) => openAnalystWithFinding(f)
  );
  renderCookiesTab(scan);
  renderHeadersTab(scan);
  renderChainsTab(scan);
  renderReplayTab(scan);
  renderThreatModelTab(scan);
  renderComplianceTab(scan);
  renderRoadmapTab(scan);
  renderSbomTab(scan);
}

async function refreshNotifications() {
  const resp = await fetch("/api/notifications");
  if (!resp.ok) return;
  const data = await resp.json();
  const badge = document.getElementById("notif-unread-badge");
  if (data.unread_count > 0) {
    badge.textContent = String(data.unread_count);
    badge.classList.remove("hidden");
  } else {
    badge.classList.add("hidden");
  }
  const list = document.getElementById("notif-list");
  if (!data.items?.length) {
    list.textContent = "Nothing new.";
    return;
  }
  list.innerHTML = data.items
    .map(
      (n) => `<div style="padding:7px 0; border-bottom:1px solid var(--border); ${n.read ? "opacity:0.65;" : ""}">
        <div>${escapeHtml(n.message)}</div>
        <div class="muted" style="font-size:11px;">${formatRelativeTime(n.created_at)}</div>
      </div>`
    )
    .join("");
}

function openScanModal(triggerEl = null) {
  lastFocusedBeforeModal = triggerEl || document.activeElement;
  document.getElementById("scan-modal").classList.remove("hidden");
  validateModalForm();
  document.getElementById("modal-website-url")?.focus();
}

function closeScanModal() {
  document.getElementById("scan-modal").classList.add("hidden");
  if (lastFocusedBeforeModal && typeof lastFocusedBeforeModal.focus === "function") {
    lastFocusedBeforeModal.focus();
  }
}

function validateModalForm() {
  const consent = document.getElementById("modal-consent").checked;
  const btn = document.getElementById("modal-start-btn");
  const reason = document.getElementById("modal-inline-reason");
  let hasInput = false;
  if (modalTab === "website") hasInput = Boolean(document.getElementById("modal-website-url").value.trim());
  if (modalTab === "github") hasInput = Boolean(document.getElementById("modal-github-url").value.trim());
  if (modalTab === "upload") hasInput = Boolean(document.getElementById("modal-file-input").files.length);
  if (modalTab === "paste") hasInput = Boolean(document.getElementById("modal-paste-code").value.trim());

  btn.disabled = !(hasInput && consent);
  if (!hasInput) reason.textContent = "Enter a target URL, repository, file, or code snippet.";
  else if (!consent) reason.textContent = "Confirm permission using the checkbox above.";
  else reason.textContent = "Ready to start passive/static scan.";
}

function validateEmptyForm() {
  const consent = document.getElementById("empty-consent").checked;
  const hasUrl = Boolean(document.getElementById("empty-url-input").value.trim());
  const hasFile = Boolean(document.getElementById("empty-file-input").files.length);
  document.getElementById("empty-start-btn").disabled = !((hasUrl || hasFile) && consent);
}

function appendConsoleLineTo(container, entry, autoScroll = true) {
  if (!container) return;
  while (container.childElementCount >= 1000) {
    container.removeChild(container.firstChild);
  }
  const line = document.createElement("div");
  line.className = `console-line console-${entry.level || "progress"}`;

  const tsSpan = document.createElement("span");
  tsSpan.className = "console-ts";
  tsSpan.textContent = `[${entry.ts || "00:00.0"}]`;

  const revSpan = document.createElement("span");
  revSpan.className = "console-rev";
  revSpan.textContent = `${entry.reviewer || "system"}`;

  const msgSpan = document.createElement("span");
  msgSpan.textContent = entry.message || "";

  line.appendChild(tsSpan);
  line.appendChild(revSpan);
  line.appendChild(msgSpan);
  container.appendChild(line);

  if (autoScroll) {
    container.scrollTop = container.scrollHeight;
  }
}

function pushConsoleEvent(entry) {
  const plain = `[${entry.ts || "00:00.0"}] ${entry.reviewer || "system"}  ${entry.message || ""}`;
  consolePlainLines.push(plain);
  if (consolePlainLines.length > 1000) consolePlainLines.shift();

  const ovBody = document.getElementById("ov-console-body");
  appendConsoleLineTo(ovBody, entry, true);

  if (consolePaused) {
    consoleBuffer.push(entry);
    return;
  }
  const liveBody = document.getElementById("live-console-body");
  const autoScroll = document.getElementById("console-autoscroll")?.checked ?? true;
  appendConsoleLineTo(liveBody, entry, autoScroll);
}

function connectScanStream(scanId, targetLabel) {
  if (activeEventSource) activeEventSource.close();
  const qs = lastSseEventId > 0 ? `?last_event_id=${lastSseEventId}` : "";
  activeEventSource = new EventSource(`/api/scan/${scanId}/stream${qs}`);
  const feed = document.getElementById("live-findings-feed");
  let first = true;

  activeEventSource.addEventListener("console_line", (e) => {
    if (e.lastEventId) lastSseEventId = Math.max(lastSseEventId, Number(e.lastEventId));
    const payload = JSON.parse(e.data);
    pushConsoleEvent(payload.data);
  });

  activeEventSource.addEventListener("agent_update", (e) => {
    if (e.lastEventId) lastSseEventId = Math.max(lastSseEventId, Number(e.lastEventId));
    const d = JSON.parse(e.data).data;
    const msgEl = document.getElementById(`live-msg-${d.agent}`);
    const cntEl = document.getElementById(`live-cnt-${d.agent}`);
    if (msgEl) msgEl.textContent = d.message || "";
    if (cntEl) cntEl.textContent = d.status === "completed" ? `${d.findings_count} found` : d.status;
    if (d.sample_titles?.length) {
      if (first) {
        feed.innerHTML = "";
        first = false;
      }
      d.sample_titles.forEach((t) => {
        const div = document.createElement("div");
        div.style.cssText = "padding:6px 0; border-bottom:1px solid var(--border); font-size:13px;";
        div.textContent = `${d.display_name}: ${t}`;
        feed.appendChild(div);
      });
    }
  });

  activeEventSource.addEventListener("scan_complete", async (e) => {
    if (e.lastEventId) lastSseEventId = Math.max(lastSseEventId, Number(e.lastEventId));
    activeEventSource.close();
    document.getElementById("nav-live-btn").classList.add("hidden");
    document.getElementById("ov-console-bar").classList.add("hidden");
    await refreshScansList(scanId);
    await refreshNotifications();
    await refreshStatus();
    switchPage("results");
  });

  activeEventSource.onerror = () => {
    if (!activeEventSource || activeEventSource.readyState === EventSource.CLOSED) return;
    pushConsoleEvent({ ts: "--:--.-", reviewer: "stream", level: "warn", message: "Connection lost, reconnecting..." });
    activeEventSource.close();
    setTimeout(() => connectScanStream(scanId, targetLabel), 1500);
  };
}

function _initLiveScanView(targetLabel) {
  closeScanModal();
  consolePaused = false;
  consoleBuffer = [];
  consolePlainLines = [];
  lastSseEventId = 0;
  document.getElementById("live-console-body").textContent = "";
  document.getElementById("ov-console-body").textContent = "";
  document.getElementById("ov-console-bar").classList.remove("hidden");
  document.getElementById("ov-console-bar-label").textContent = `Scan console: scanning ${targetLabel}`;
  document.getElementById("nav-live-btn").classList.remove("hidden");
  document.getElementById("live-target-label").textContent = targetLabel;
  document.getElementById("live-findings-feed").innerHTML = "Waiting for reviewers...";
  document.getElementById("live-reviewers-list").innerHTML = REVIEWER_DEFS.map(
    (r) => `<div style="display:flex; justify-content:space-between; padding:10px 0; border-bottom:1px solid var(--border);" id="live-row-${r.name}">
      <div><strong>${escapeHtml(r.display)}</strong><div class="muted" id="live-msg-${r.name}" style="font-size:13px;">Waiting...</div></div>
      <span class="muted" id="live-cnt-${r.name}" style="font-size:12px;">Pending</span>
    </div>`
  ).join("");
  switchPage("live");
}

function _handleAgentUpdateEvent(d, feedState) {
  const feed = document.getElementById("live-findings-feed");
  const msgEl = document.getElementById(`live-msg-${d.agent}`);
  const cntEl = document.getElementById(`live-cnt-${d.agent}`);
  if (msgEl) msgEl.textContent = d.message || "";
  if (cntEl) cntEl.textContent = d.status === "completed" ? `${d.findings_count} found` : d.status;
  if (d.sample_titles?.length) {
    if (feedState.first) {
      feed.innerHTML = "";
      feedState.first = false;
    }
    d.sample_titles.forEach((t) => {
      const div = document.createElement("div");
      div.style.cssText = "padding:6px 0; border-bottom:1px solid var(--border); font-size:13px;";
      div.textContent = `${d.display_name}: ${t}`;
      feed.appendChild(div);
    });
  }
}

async function launchScan(formData, label) {
  const uploadedFile = formData.get("file");
  if (uploadedFile && typeof uploadedFile === "object" && uploadedFile.size > maxUploadMb * 1024 * 1024) {
    showToast(`File exceeds the ${maxUploadMb} MB upload limit.`);
    return;
  }

  if (isServerlessMode) {
    const resp = await fetch("/api/scan/stream", { method: "POST", body: formData });
    if (!resp.ok) {
      const err = await resp.json().catch(() => ({ detail: "Scan failed to start" }));
      showToast(err.detail);
      return;
    }
    _initLiveScanView(label);
    const feedState = { first: true };
    const reader = resp.body.getReader();
    const decoder = new TextDecoder();
    let buf = "";
    let evName = "message";
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        const lines = buf.split("\n");
        buf = lines.pop() || "";
        for (const line of lines) {
          if (line.startsWith("event: ")) evName = line.slice(7).trim();
          else if (line.startsWith("data: ")) {
            const payload = JSON.parse(line.slice(6));
            if (evName === "console_line") {
              pushConsoleEvent(payload.data);
            } else if (evName === "agent_update") {
              _handleAgentUpdateEvent(payload.data, feedState);
            } else if (evName === "result") {
              const scanResult = payload.data;
              saveServerlessScan(scanResult);
              document.getElementById("nav-live-btn").classList.add("hidden");
              document.getElementById("ov-console-bar").classList.add("hidden");
              await refreshScansList(scanResult.scan_id);
              await refreshStatus();
              switchPage("results");
            } else if (evName === "scan_error") {
              showToast(payload.data?.error || "Scan failed");
            }
          }
        }
      }
    } catch (err) {
      showToast(`Scan stream interrupted: ${err.message}`);
    }
    return;
  }

  const resp = await fetch("/api/scan/start", { method: "POST", body: formData });
  if (!resp.ok) {
    const err = await resp.json().catch(() => ({ detail: "Scan failed to start" }));
    showToast(err.detail);
    return;
  }
  const data = await resp.json();
  _initLiveScanView(data.target_label || label);
  connectScanStream(data.scan_id, data.target_label || label);
}

function runSample(sampleName) {
  const fd = new FormData();
  fd.append("consent", "true");
  fd.append("sample_target", sampleName);
  fd.append("mode", sampleName === "vulnerable_site" ? "website" : "code");
  launchScan(fd, sampleName);
}

function openAnalystWithFinding(finding) {
  attachedFinding = { id: finding.id, title: finding.title, location: finding.location };
  document.getElementById("analyst-panel").classList.remove("hidden");
  updateAnalystChips();
  sendChat({
    message: `How should I fix ${finding.title}?`,
    logEl: document.getElementById("panel-messages"),
    stopBtn: document.getElementById("panel-stop-btn"),
    lang: document.getElementById("panel-lang").value,
  });
}

function updateAnalystChips() {
  const ctxChip = document.getElementById("panel-context-chip");
  if (attachedFinding) {
    ctxChip.classList.remove("hidden");
    document.getElementById("panel-context-text").textContent = `Talking about: ${attachedFinding.title} (${attachedFinding.location})`;
  } else {
    ctxChip.classList.add("hidden");
  }
  const scopeText = currentScan ? `Scoped to: ${currentScan.target_label}` : "General security";
  document.getElementById("panel-scope-label").textContent = scopeText;
  document.getElementById("full-analyst-scope").textContent = scopeText;

  const chips = currentScan
    ? ["What should I fix first?", "Explain this to my manager", "Is my cookie setup safe?"]
    : ["Which scan mode should I choose?", "What makes a cookie unsafe?"];

  for (const [cid, logId, stopId, langId] of [
    ["panel-chips", "panel-messages", "panel-stop-btn", "panel-lang"],
    ["full-analyst-chips", "full-analyst-messages", "full-analyst-stop", "full-analyst-lang"],
  ]) {
    const el = document.getElementById(cid);
    if (!el) continue;
    el.innerHTML = chips.map((c) => `<button type="button" class="chip-btn" data-q="${escapeHtml(c)}">${escapeHtml(c)}</button>`).join("");
    el.querySelectorAll(".chip-btn").forEach((b) =>
      b.addEventListener("click", () =>
        sendChat({
          message: b.dataset.q,
          logEl: document.getElementById(logId),
          stopBtn: document.getElementById(stopId),
          lang: document.getElementById(langId).value,
        })
      )
    );
  }
}

async function sendChat({ message, logEl, stopBtn, lang = "en", explainSimple = false, scanIdOverride = undefined }) {
  const scanId = scanIdOverride !== undefined ? scanIdOverride : currentScan?.scan_id || null;
  const key = scanId || "general";
  chatHistories[key] = chatHistories[key] || [];

  const u = document.createElement("div");
  u.className = "msg msg-user";
  u.textContent = message;
  logEl.appendChild(u);

  const a = document.createElement("div");
  a.className = "msg msg-assistant";
  a.textContent = "Thinking...";
  logEl.appendChild(a);
  logEl.scrollTop = logEl.scrollHeight;

  if (activeStreamAbort) activeStreamAbort.abort();
  activeStreamAbort = new AbortController();
  if (stopBtn) stopBtn.classList.remove("hidden");

  let full = "";
  try {
    const resp = await fetch("/api/guide/chat/stream", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      signal: activeStreamAbort.signal,
      body: JSON.stringify({
        scan_id: scanId,
        scan_result: isServerlessMode && scanId ? currentScan : null,
        message,
        finding_id: attachedFinding?.id || null,
        language: lang,
        explain_simple: explainSimple,
        history: chatHistories[key].slice(-8),
      }),
    });
    if (!resp.ok) {
      const err = await resp.json().catch(() => ({ detail: "Request failed" }));
      a.textContent = err.detail;
      return;
    }
    const reader = resp.body.getReader();
    const decoder = new TextDecoder();
    let buf = "";
    let evName = "message";
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      const lines = buf.split("\n");
      buf = lines.pop() || "";
      for (const line of lines) {
        if (line.startsWith("event: ")) evName = line.slice(7).trim();
        else if (line.startsWith("data: ")) {
          const payload = JSON.parse(line.slice(6));
          if (evName === "token") {
            full += payload.text;
            a.innerHTML = renderMarkdownSafe(full);
            wireCodeCopyButtons(a);
            logEl.scrollTop = logEl.scrollHeight;
          } else if (evName === "error") {
            a.innerHTML = `<span style="color:var(--sev-critical);">${escapeHtml(payload.error)}</span>`;
          }
        }
      }
    }
    if (full) {
      chatHistories[key].push({ role: "user", content: message });
      chatHistories[key].push({ role: "assistant", content: full });
    }
    refreshStatus();
  } catch (err) {
    a.textContent = err.name === "AbortError" ? full || "(Stopped)" : `The AI explanation failed: ${err.message}. Retry`;
  } finally {
    if (stopBtn) stopBtn.classList.add("hidden");
    activeStreamAbort = null;
  }
}

document.addEventListener("DOMContentLoaded", async () => {
  applyTheme(localStorage.getItem("cph_theme") || "dark");
  if (localStorage.getItem("cph_text_size") === "large") {
    document.body.classList.add("text-large");
    document.getElementById("set-text-size").value = "large";
  }

  try {
    const hResp = await fetch("/api/health");
    if (hResp.ok) {
      const h = await hResp.json();
      isServerlessMode = Boolean(h.serverless);
      maxUploadMb = h.max_upload_mb || (isServerlessMode ? 4 : 10);
      const modalLbl = document.querySelector('label[for="modal-file-input"]');
      if (modalLbl) modalLbl.textContent = `Upload .zip archive or source file (max ${maxUploadMb} MB)`;
      const emptyLbl = document.querySelector('label[for="empty-file-input"]');
      if (emptyLbl) emptyLbl.textContent = `Or upload a .zip / code file (max ${maxUploadMb} MB)`;
    }
  } catch {
    // Keep defaults if health check fails
  }

  await refreshStatus();
  await refreshScansList();
  await refreshNotifications();

  // Sidebar & topbar navigation
  document.querySelectorAll(".nav-item[data-page]").forEach((b) =>
    b.addEventListener("click", () => switchPage(b.dataset.page))
  );
  document.getElementById("mobile-menu-btn")?.addEventListener("click", () => {
    document.getElementById("sidebar").classList.toggle("open");
  });
  document.getElementById("active-target-select")?.addEventListener("change", (e) => {
    if (e.target.value) loadScanIntoState(e.target.value);
  });

  document.getElementById("theme-toggle-btn")?.addEventListener("click", () => {
    const next = document.body.classList.contains("light-theme") ? "dark" : "light";
    applyTheme(next);
  });

  // Notifications popover
  document.getElementById("notif-bell-btn")?.addEventListener("click", () => {
    document.getElementById("notif-popover").classList.toggle("hidden");
  });
  document.getElementById("notif-mark-read")?.addEventListener("click", async () => {
    await fetch("/api/notifications/read", { method: "POST" });
    await refreshNotifications();
  });

  // Modals & Help drawer
  document.getElementById("nav-new-scan")?.addEventListener("click", (e) => openScanModal(e.currentTarget));
  document.getElementById("topbar-new-scan")?.addEventListener("click", (e) => openScanModal(e.currentTarget));
  document.getElementById("modal-close-btn")?.addEventListener("click", closeScanModal);
  document.getElementById("help-fab")?.addEventListener("click", () => document.getElementById("help-drawer").classList.toggle("hidden"));
  document.getElementById("help-close-btn")?.addEventListener("click", () => document.getElementById("help-drawer").classList.add("hidden"));
  document.getElementById("help-sec-link")?.addEventListener("click", () => {
    document.getElementById("help-drawer").classList.add("hidden");
    switchPage("security");
  });

  // Keyboard shortcuts: / focuses chat, N opens New scan, G then R goes to Reports, Esc closes
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      if (!document.getElementById("scan-modal").classList.contains("hidden")) closeScanModal();
      document.getElementById("help-drawer").classList.add("hidden");
      document.getElementById("notif-popover").classList.add("hidden");
      return;
    }
    if (["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement?.tagName)) return;
    if (e.key === "/") {
      e.preventDefault();
      document.getElementById("analyst-panel").classList.remove("hidden");
      document.getElementById("panel-input").focus();
    } else if (e.key.toLowerCase() === "n") {
      e.preventDefault();
      openScanModal();
    } else if (e.key.toLowerCase() === "g") {
      gKeyArmed = true;
      setTimeout(() => (gKeyArmed = false), 900);
    } else if (e.key.toLowerCase() === "r" && gKeyArmed) {
      gKeyArmed = false;
      switchPage("reports");
    }
  });

  // Modal tabs & validation
  document.querySelectorAll("[data-modal-tab]").forEach((btn) =>
    btn.addEventListener("click", () => {
      modalTab = btn.dataset.modalTab;
      document.querySelectorAll("[data-modal-tab]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      document.querySelectorAll(".modal-tab-panel").forEach((p) => p.classList.add("hidden"));
      document.getElementById(`modal-panel-${modalTab}`)?.classList.remove("hidden");
      validateModalForm();
    })
  );
  ["modal-website-url", "modal-github-url", "modal-file-input", "modal-paste-code", "modal-consent"].forEach((id) => {
    document.getElementById(id)?.addEventListener("input", validateModalForm);
    document.getElementById(id)?.addEventListener("change", validateModalForm);
  });
  document.getElementById("modal-scan-form")?.addEventListener("submit", (e) => {
    e.preventDefault();
    const fd = new FormData();
    fd.append("consent", document.getElementById("modal-consent").checked ? "true" : "false");
    if (modalTab === "website") {
      fd.append("mode", "website");
      fd.append("target_url", document.getElementById("modal-website-url").value);
      fd.append("verified_owner", document.getElementById("modal-verified-chk").checked ? "true" : "false");
    } else if (modalTab === "github") {
      fd.append("mode", "code");
      fd.append("github_url", document.getElementById("modal-github-url").value);
    } else if (modalTab === "upload") {
      fd.append("mode", "code");
      const f = document.getElementById("modal-file-input").files[0];
      if (f) fd.append("file", f);
    } else {
      fd.append("mode", "code");
      fd.append("pasted_filename", document.getElementById("modal-paste-filename").value);
      fd.append("pasted_code", document.getElementById("modal-paste-code").value);
    }
    launchScan(fd, "Assessment");
  });
  document.getElementById("modal-sample-app")?.addEventListener("click", () => runSample("vulnerable_app"));
  document.getElementById("modal-sample-site")?.addEventListener("click", () => runSample("vulnerable_site"));

  // Empty Overview scan box & preview chat
  ["empty-url-input", "empty-file-input", "empty-consent"].forEach((id) => {
    document.getElementById(id)?.addEventListener("input", validateEmptyForm);
    document.getElementById(id)?.addEventListener("change", validateEmptyForm);
  });
  document.getElementById("empty-scan-form")?.addEventListener("submit", (e) => {
    e.preventDefault();
    const fd = new FormData();
    fd.append("consent", document.getElementById("empty-consent").checked ? "true" : "false");
    const file = document.getElementById("empty-file-input").files[0];
    if (file) {
      fd.append("mode", "code");
      fd.append("file", file);
    } else {
      fd.append("mode", "website");
      fd.append("target_url", document.getElementById("empty-url-input").value);
    }
    launchScan(fd, "Target");
  });
  document.getElementById("empty-sample-app")?.addEventListener("click", () => runSample("vulnerable_app"));
  document.getElementById("empty-sample-site")?.addEventListener("click", () => runSample("vulnerable_site"));

  document.querySelectorAll("[data-preview-q]").forEach((b) =>
    b.addEventListener("click", () =>
      sendChat({ message: b.dataset.previewQ, logEl: document.getElementById("preview-chat-log"), scanIdOverride: null })
    )
  );
  document.getElementById("preview-chat-form")?.addEventListener("submit", (e) => {
    e.preventDefault();
    const inp = document.getElementById("preview-chat-input");
    const q = inp.value.trim();
    if (!q) return;
    inp.value = "";
    sendChat({ message: q, logEl: document.getElementById("preview-chat-log"), scanIdOverride: null });
  });

  // Populated Overview actions
  document.getElementById("ov-view-report")?.addEventListener("click", () => switchPage("results"));
  document.getElementById("ov-view-all-findings")?.addEventListener("click", () => {
    switchPage("results");
    document.querySelector('[data-res-tab="expert"]')?.click();
  });
  document.getElementById("ov-reach-grade-a")?.addEventListener("click", () => {
    document.getElementById("analyst-panel").classList.remove("hidden");
    sendChat({
      message: "What steps will bring this target to Grade A?",
      logEl: document.getElementById("panel-messages"),
      stopBtn: document.getElementById("panel-stop-btn"),
      lang: document.getElementById("panel-lang").value,
    });
  });
  document.querySelectorAll("[data-ov-sev]").forEach((b) =>
    b.addEventListener("click", () => {
      ovSevFilter = b.dataset.ovSev;
      if (currentScan) renderOverviewFindingsList(currentScan);
    })
  );

  // Report mode tabs (Simple report | Expert report | Session scans)
  document.querySelectorAll("[data-report-mode]").forEach((b) =>
    b.addEventListener("click", () => {
      const mode = b.dataset.reportMode;
      if (mode === "history") {
        document.querySelectorAll("main > section").forEach((s) => s.classList.add("hidden"));
        document.getElementById("page-reports")?.classList.remove("hidden");
        return;
      }
      document.querySelectorAll("[data-report-mode]").forEach((x) => x.classList.remove("active"));
      b.classList.add("active");
      document.getElementById("report-view-simple")?.classList.toggle("hidden", mode !== "simple");
      document.getElementById("report-view-expert")?.classList.toggle("hidden", mode !== "expert");
    })
  );
  document.getElementById("res-export-pdf-btn")?.addEventListener("click", () => {
    if (!currentScan) return;
    if (isServerlessMode) {
      downloadStatelessExport(currentScan, "pdf-simple");
      return;
    }
    window.open(`/api/scan/${currentScan.scan_id}/export/pdf?variant=simple`, "_blank");
  });
  document.getElementById("res-share-btn")?.addEventListener("click", () => {
    if (!currentScan) return;
    const summary = `CyberPowerHouse Report: ${currentScan.target_label} — Grade ${currentScan.grade} (${currentScan.score}/100)\n${currentScan.grade_breakdown}`;
    navigator.clipboard?.writeText(summary);
    showToast("Copied report summary to clipboard");
  });

  // Results tabs & exports
  document.querySelectorAll("[data-res-tab]").forEach((b) =>
    b.addEventListener("click", () => {
      document.querySelectorAll("[data-res-tab]").forEach((x) => x.classList.remove("active"));
      b.classList.add("active");
      document.querySelectorAll(".res-panel").forEach((p) => p.classList.add("hidden"));
      document.getElementById(`res-tab-${b.dataset.resTab}`)?.classList.remove("hidden");
    })
  );
  document.querySelectorAll("[data-export]").forEach((b) =>
    b.addEventListener("click", () => {
      if (!currentScan) return;
      if (isServerlessMode) {
        downloadStatelessExport(currentScan, b.dataset.export);
        return;
      }
      const id = currentScan.scan_id;
      const map = {
        "pdf-simple": `/api/scan/${id}/export/pdf?variant=simple`,
        "pdf-expert": `/api/scan/${id}/export/pdf?variant=expert`,
        json: `/api/scan/${id}/export/json`,
        sarif: `/api/scan/${id}/export/sarif`,
        markdown: `/api/scan/${id}/export/markdown`,
        sbom: `/api/scan/${id}/export/sbom`,
      };
      if (map[b.dataset.export]) window.open(map[b.dataset.export], "_blank");
    })
  );
  document.getElementById("res-copy-badge")?.addEventListener("click", async () => {
    if (!currentScan) return;
    if (isServerlessMode) {
      const r = await fetch("/api/scan/badge.svg", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(currentScan),
      });
      if (r.ok) {
        const svg = await r.text();
        navigator.clipboard?.writeText(svg);
        showToast("Copied badge SVG");
      }
      return;
    }
    navigator.clipboard?.writeText(`![CyberPowerHouse](${window.location.origin}/api/scan/${currentScan.scan_id}/badge.svg)`);
    showToast("Copied README badge");
  });
  document.getElementById("res-rescan-btn")?.addEventListener("click", async () => {
    if (!currentScan) return;
    if (isServerlessMode) {
      const r = await fetch("/api/scan/rescan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(currentScan),
      });
      if (r.ok) {
        const updated = await r.json();
        saveServerlessScan(updated);
        await refreshScansList(updated.scan_id);
        showToast("Re-scan updated");
      }
      return;
    }
    const r = await fetch(`/api/scans/${currentScan.scan_id}/rescan`, { method: "POST" });
    if (r.ok) {
      await refreshScansList(currentScan.scan_id);
      showToast("Re-scan updated");
    }
  });
  document.getElementById("res-retry-ai")?.addEventListener("click", async () => {
    if (!currentScan) return;
    if (isServerlessMode) {
      const r = await fetch("/api/scan/retry-ai", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(currentScan),
      });
      if (r.ok) {
        const updated = await r.json();
        saveServerlessScan(updated);
        await refreshScansList(updated.scan_id);
      }
      return;
    }
    const r = await fetch(`/api/scan/${currentScan.scan_id}/retry-ai`, { method: "POST" });
    if (r.ok) await refreshScansList(currentScan.scan_id);
  });

  // Panel & Full-page Ask the analyst
  document.getElementById("mobile-open-chat")?.addEventListener("click", () => document.getElementById("analyst-panel").classList.remove("hidden"));
  document.getElementById("panel-close-btn")?.addEventListener("click", () => document.getElementById("analyst-panel").classList.add("hidden"));
  document.getElementById("panel-clear-ctx")?.addEventListener("click", () => {
    attachedFinding = null;
    updateAnalystChips();
  });
  document.getElementById("panel-stop-btn")?.addEventListener("click", () => activeStreamAbort?.abort());
  document.getElementById("full-analyst-stop")?.addEventListener("click", () => activeStreamAbort?.abort());
  document.getElementById("panel-eli5-btn")?.addEventListener("click", () =>
    sendChat({
      message: "Explain the most urgent finding simply.",
      logEl: document.getElementById("panel-messages"),
      stopBtn: document.getElementById("panel-stop-btn"),
      lang: document.getElementById("panel-lang").value,
      explainSimple: true,
    })
  );
  document.getElementById("panel-form")?.addEventListener("submit", (e) => {
    e.preventDefault();
    const inp = document.getElementById("panel-input");
    const q = inp.value.trim();
    if (!q) return;
    inp.value = "";
    sendChat({
      message: q,
      logEl: document.getElementById("panel-messages"),
      stopBtn: document.getElementById("panel-stop-btn"),
      lang: document.getElementById("panel-lang").value,
    });
  });
  document.getElementById("full-analyst-form")?.addEventListener("submit", (e) => {
    e.preventDefault();
    const inp = document.getElementById("full-analyst-input");
    const q = inp.value.trim();
    if (!q) return;
    inp.value = "";
    sendChat({
      message: q,
      logEl: document.getElementById("full-analyst-messages"),
      stopBtn: document.getElementById("full-analyst-stop"),
      lang: document.getElementById("full-analyst-lang").value,
    });
  });

  // Settings
  document.getElementById("set-theme")?.addEventListener("change", (e) => applyTheme(e.target.value));
  document.getElementById("set-lang")?.addEventListener("change", (e) => {
    localStorage.setItem("cph_lang", e.target.value);
    document.getElementById("panel-lang").value = e.target.value;
    document.getElementById("full-analyst-lang").value = e.target.value;
  });
  document.getElementById("set-text-size")?.addEventListener("change", (e) => {
    document.body.classList.toggle("text-large", e.target.value === "large");
    localStorage.setItem("cph_text_size", e.target.value);
  });
  async function runTierTest(tier) {
    const out = document.getElementById("set-test-result");
    out.textContent = `Testing ${tier}...`;
    const fd = new FormData();
    fd.append("tier", tier);
    const resp = await fetch("/api/status/test-llm", { method: "POST", body: fd });
    const d = await resp.json();
    out.textContent = d.ok ? `Connected (${d.provider} / ${d.model})` : `Failed: ${d.error}`;
    out.style.color = d.ok ? "var(--sev-safe)" : "var(--sev-critical)";
    await refreshStatus();
  }
  document.getElementById("set-test-llm")?.addEventListener("click", () => runTierTest("main"));
  document.getElementById("set-test-fallback")?.addEventListener("click", () => runTierTest("fallback"));
  document.getElementById("set-test-second")?.addEventListener("click", () => runTierTest("second"));

  // Security & ethics print + TOC mobile select + active section highlight
  document.getElementById("sec-print-btn")?.addEventListener("click", () => window.print());
  document.getElementById("sec-toc-select")?.addEventListener("change", (e) => {
    const target = document.querySelector(e.target.value);
    if (target) target.scrollIntoView({ behavior: "smooth" });
  });
  const secLinks = [...document.querySelectorAll(".sec-toc a")];
  if (secLinks.length && "IntersectionObserver" in window) {
    const obs = new IntersectionObserver(
      (entries) => {
        entries.forEach((en) => {
          if (en.isIntersecting) {
            secLinks.forEach((a) => a.classList.toggle("active", a.getAttribute("href") === `#${en.target.id}`));
          }
        });
      },
      { rootMargin: "-20% 0px -65% 0px" }
    );
    document.querySelectorAll(".sec-doc-col section[id]").forEach((s) => obs.observe(s));
  }

  // Scan console controls
  document.getElementById("ov-console-toggle")?.addEventListener("click", (e) => {
    const exp = document.getElementById("ov-console-expanded");
    const hidden = exp.classList.toggle("hidden");
    e.target.textContent = hidden ? "Expand" : "Collapse";
  });
  document.getElementById("console-pause-btn")?.addEventListener("click", (e) => {
    consolePaused = !consolePaused;
    e.target.textContent = consolePaused ? "Resume" : "Pause";
    if (!consolePaused && consoleBuffer.length) {
      const liveBody = document.getElementById("live-console-body");
      const autoScroll = document.getElementById("console-autoscroll")?.checked ?? true;
      consoleBuffer.forEach((entry) => appendConsoleLineTo(liveBody, entry, autoScroll));
      consoleBuffer = [];
    }
  });
  document.getElementById("console-copy-btn")?.addEventListener("click", () => {
    navigator.clipboard?.writeText(consolePlainLines.join("\n"));
    showToast("Copied scan log");
  });
  document.getElementById("console-clear-btn")?.addEventListener("click", () => {
    document.getElementById("live-console-body").textContent = "";
    consolePlainLines = [];
  });
  const liveBodyEl = document.getElementById("live-console-body");
  liveBodyEl?.addEventListener("scroll", () => {
    const atBottom = liveBodyEl.scrollHeight - liveBodyEl.scrollTop - liveBodyEl.clientHeight < 24;
    const chk = document.getElementById("console-autoscroll");
    const jumpBtn = document.getElementById("console-jump-btn");
    if (!atBottom) {
      if (chk) chk.checked = false;
      jumpBtn?.classList.remove("hidden");
    } else {
      jumpBtn?.classList.add("hidden");
    }
  });
  document.getElementById("console-jump-btn")?.addEventListener("click", () => {
    if (liveBodyEl) liveBodyEl.scrollTop = liveBodyEl.scrollHeight;
    const chk = document.getElementById("console-autoscroll");
    if (chk) chk.checked = true;
    document.getElementById("console-jump-btn")?.classList.add("hidden");
  });
  document.getElementById("set-clear-history")?.addEventListener("click", async () => {
    if (!window.confirm("Clear all scans, notifications, and cached AI explanations for this session?")) return;
    if (isServerlessMode) {
      clearServerlessScans();
    } else {
      await fetch("/api/scans", { method: "DELETE" });
    }
    await refreshScansList();
    await refreshNotifications();
    showToast("Session history cleared");
  });

  const SpeechRec = window.SpeechRecognition || window.webkitSpeechRecognition;
  if (SpeechRec) {
    document.getElementById("set-voice-row")?.classList.remove("hidden");
    const vBtn = document.getElementById("panel-voice-btn");
    vBtn.classList.remove("hidden");
    vBtn.addEventListener("click", () => {
      if (!document.getElementById("set-voice-toggle").checked) return;
      const rec = new SpeechRec();
      rec.lang = document.getElementById("panel-lang").value === "ur" ? "ur-PK" : "en-US";
      rec.onresult = (ev) => {
        document.getElementById("panel-input").value = ev.results[0][0].transcript;
        document.getElementById("panel-input").focus();
      };
      rec.start();
    });
  }
});
