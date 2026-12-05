import { escapeHtml, sevBadge, showToast } from "./utils.js";

let donutChart = null;
let replayTimer = null;

export function renderSeverityDonut(counts) {
  const canvas = document.getElementById("severity-donut");
  const legend = document.getElementById("severity-legend");
  if (!canvas || !legend) return;

  const labels = ["Critical", "High", "Medium", "Low", "Info"];
  const colors = ["#B42318", "#C2410C", "#B7791F", "#2F6F9F", "#556070"];
  const values = labels.map((l) => counts[l] || 0);

  legend.innerHTML = labels
    .map(
      (l, i) =>
        `<div style="display:flex; justify-content:space-between; margin-bottom:4px; font-size:0.86rem;">
          <span><span style="display:inline-block;width:9px;height:9px;border-radius:2px;background:${colors[i]};margin-right:6px;"></span>${l}</span>
          <strong>${values[i]}</strong>
        </div>`
    )
    .join("");

  if (typeof Chart !== "undefined") {
    if (donutChart) donutChart.destroy();
    donutChart = new Chart(canvas, {
      type: "doughnut",
      data: { labels, datasets: [{ data: values, backgroundColor: colors, borderWidth: 0 }] },
      options: { plugins: { legend: { display: false } }, cutout: "64%" },
    });
  }
}

export function renderSimpleTab(scan, lang = "en", onOpenFinding = null, onAskNextGrade = null) {
  const el = document.getElementById("res-tab-simple");
  const sr = scan.simple_report || {};
  const bi = scan.business_impact || {};
  const isUr = lang === "ur";
  const actions = isUr ? sr.top_actions_ur || [] : sr.top_actions_en || [];
  const findings = (scan.findings || []).filter((f) => !f.fixed);

  // Compute real category health bars from active findings
  const categories = [
    { label: "Application code", match: (f) => ["Code Security", "AI/LLM Security", "Client-Side JS"].includes(f.category) },
    { label: "Secrets & dependencies", match: (f) => ["Secrets", "Supply Chain"].includes(f.category) },
    { label: "Transport & cookies", match: (f) => ["Transport Security", "Security Headers", "Cookies & Sessions", "CORS"].includes(f.category) },
    { label: "Infrastructure & auth", match: (f) => ["Infrastructure", "CI/CD", "API Security", "Threat Hunting", "Authentication", "Privacy & Logging", "Privacy & GDPR"].includes(f.category) },
  ].map((cat) => {
    const hits = findings.filter(cat.match);
    const penalty = hits.reduce((acc, f) => acc + (f.severity === "Critical" ? 28 : f.severity === "High" ? 14 : f.severity === "Medium" ? 6 : 2), 0);
    const catScore = Math.max(8, 100 - Math.min(92, penalty));
    const color = catScore >= 80 ? "var(--sev-safe)" : catScore >= 55 ? "var(--accent)" : catScore >= 35 ? "var(--sev-medium)" : "var(--sev-critical)";
    return { label: cat.label, score: catScore, color };
  });

  el.innerHTML = `
    <div class="grid-2" dir="${isUr ? "rtl" : "ltr"}">
      <div class="card">
        <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px; margin-bottom:12px;">
          <div>
            <div class="muted" style="font-size:12px; font-weight:600;">Recommended plan</div>
            <h3 style="margin:2px 0 0;">${isUr ? "فوری کرنے کے 3 اہم کام" : "Fix these first"}</h3>
          </div>
          <div style="display:flex; gap:6px;">
            <button class="btn btn-sm ${!isUr ? "btn-primary" : ""}" id="simple-lang-en" type="button">English</button>
            <button class="btn btn-sm ${isUr ? "btn-primary" : ""}" id="simple-lang-ur" type="button">اردو</button>
          </div>
        </div>
        ${
          actions.length === 0
            ? `<p class="muted">${isUr ? "کوئی فوری مسئلہ نہیں ملا!" : "No urgent issues found in this scan."}</p>`
            : actions
                .map((a) => {
                  const fObj = findings.find((x) => x.id === a.finding_id);
                  const sev = fObj ? fObj.severity : "High";
                  return `
                  <div style="padding:12px; border:1px solid var(--border); border-radius:8px; margin-bottom:10px; display:flex; justify-content:space-between; align-items:center; gap:10px;">
                    <div>
                      <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
                        <span class="muted" style="font-size:12px;">0${a.rank}</span>
                        ${sevBadge(sev)}
                        <strong>${escapeHtml(a.title)}</strong>
                      </div>
                      <div class="muted" style="font-size:13px; margin-top:4px;">${escapeHtml(a.what_to_do)}</div>
                    </div>
                    <button type="button" class="btn btn-sm simple-fix-open" data-id="${escapeHtml(a.finding_id || "")}" aria-label="Inspect finding">›</button>
                  </div>`;
                })
                .join("")
        }
        <div style="margin-top:10px; padding:10px 12px; border-radius:8px; background:var(--surface-2); font-size:13px;">
          <strong>${isUr ? "ممکنہ کاروباری اثر:" : "Rough business-impact estimate:"}</strong>
          <span style="color:var(--sev-high); font-weight:700;"> ${escapeHtml(bi.estimated_exposure_usd || "")}</span>
          <div class="muted" style="font-size:12px; margin-top:2px;">${escapeHtml(bi.disclaimer || "")}</div>
        </div>
      </div>

      <div class="card" style="display:flex; flex-direction:column; justify-content:space-between;">
        <div>
          <div class="muted" style="font-size:12px; font-weight:600;">Control areas</div>
          <h3 style="margin:2px 0 14px;">Security by category</h3>
          ${categories
            .map(
              (c) => `
            <div style="margin-bottom:14px;">
              <div style="display:flex; justify-content:space-between; font-size:13px; margin-bottom:5px;">
                <span>${escapeHtml(c.label)}</span>
                <strong style="color:${c.color};">${c.score}</strong>
              </div>
              <div class="progress-track"><div class="progress-fill" style="width:${c.score}%; background:${c.color};"></div></div>
            </div>`
            )
            .join("")}
        </div>
        <button type="button" class="btn" id="simple-next-grade-btn" style="width:100%; justify-content:flex-start; text-align:left; margin-top:8px;">
          <span>Fastest path to a higher grade — ask the analyst for step-by-step fixes</span>
        </button>
      </div>
    </div>
  `;

  el.querySelector("#simple-lang-en")?.addEventListener("click", () => renderSimpleTab(scan, "en", onOpenFinding, onAskNextGrade));
  el.querySelector("#simple-lang-ur")?.addEventListener("click", () => renderSimpleTab(scan, "ur", onOpenFinding, onAskNextGrade));
  el.querySelectorAll(".simple-fix-open").forEach((b) =>
    b.addEventListener("click", () => {
      if (onOpenFinding) onOpenFinding(b.dataset.id);
    })
  );
  el.querySelector("#simple-next-grade-btn")?.addEventListener("click", () => {
    if (onAskNextGrade) onAskNextGrade();
  });
}

export function renderExpertTab(scan, onToggleFix, onAskAbout) {
  const el = document.getElementById("res-tab-expert");
  const sevOrder = ["Critical", "High", "Medium", "Low", "Info"];

  el.innerHTML = `
    <div style="display:flex; gap:10px; flex-wrap:wrap; margin-bottom:16px;" class="no-print">
      <input type="text" id="exp-search" placeholder="Filter findings by title, file, or CWE..." style="flex:1; min-width:200px;" />
      <select id="exp-sev" style="width:auto;">
        <option value="ALL">All severities</option>
        ${sevOrder.map((s) => `<option value="${s}">${s}</option>`).join("")}
      </select>
    </div>
    <div id="exp-list"></div>
  `;

  const renderList = () => {
    const q = (el.querySelector("#exp-search").value || "").toLowerCase();
    const sevFilter = el.querySelector("#exp-sev").value;

    const filtered = scan.findings.filter((f) => {
      if (sevFilter !== "ALL" && f.severity !== sevFilter) return false;
      if (q && !`${f.title} ${f.location} ${f.cwe} ${f.description}`.toLowerCase().includes(q)) return false;
      return true;
    });

    const listEl = el.querySelector("#exp-list");
    if (!filtered.length) {
      listEl.innerHTML = `<p class="muted">No findings match your filter.</p>`;
      return;
    }

    // Group findings by severity as clean list rows
    listEl.innerHTML = sevOrder
      .map((sev) => {
        const group = filtered.filter((f) => f.severity === sev);
        if (!group.length) return "";
        return `
          <div class="finding-group">
            <div class="finding-group-head">${sev} (${group.length})</div>
            ${group
              .map(
                (f) => `
              <details class="finding-row" style="${f.fixed ? "opacity:0.55;" : ""}">
                <summary>
                  <span>${sevBadge(f.severity)} <strong>${escapeHtml(f.title)}</strong> ${f.fixed ? "<strong>(Fixed)</strong>" : ""}</span>
                  <span class="muted" style="font-size:0.84rem;">${escapeHtml(f.location)}</span>
                </summary>
                <div class="finding-body">
                  <p class="muted" style="font-size:0.84rem;">Reviewer: ${escapeHtml(f.agent)} | CVSS: ${f.cvss} | CWE: ${escapeHtml(f.cwe || "N/A")} | OWASP: ${escapeHtml(f.owasp || "N/A")}</p>
                  <p class="prose">${escapeHtml(f.description)}</p>
                  <p class="prose"><strong>Impact:</strong> ${escapeHtml(f.impact)}</p>
                  ${f.evidence ? `<p><strong>Masked evidence:</strong> <code>${escapeHtml(f.evidence)}</code></p>` : ""}
                  <p class="prose"><strong>How to fix:</strong> ${escapeHtml(f.remediation)}</p>
                  ${f.fix_diff ? `<pre class="code-block">${escapeHtml(f.fix_diff)}</pre>` : ""}
                  <div style="display:flex; gap:8px; flex-wrap:wrap; margin-top:10px;" class="no-print">
                    <button type="button" class="btn btn-sm btn-primary ask-about-btn" data-id="${escapeHtml(f.id)}">Ask about this</button>
                    ${f.fix_diff ? `<button type="button" class="btn btn-sm copy-diff-btn" data-diff="${escapeHtml(f.fix_diff)}">Copy the fix</button>` : ""}
                    <button type="button" class="btn btn-sm toggle-fix-btn" data-id="${escapeHtml(f.id)}">${f.fixed ? "Reopen" : "Mark fixed"}</button>
                  </div>
                </div>
              </details>`
              )
              .join("")}
          </div>`;
      })
      .join("");

    listEl.querySelectorAll(".copy-diff-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        navigator.clipboard?.writeText(btn.dataset.diff || "");
        showToast("Copied the fix to clipboard");
      });
    });
    listEl.querySelectorAll(".toggle-fix-btn").forEach((btn) => {
      btn.addEventListener("click", () => onToggleFix(btn.dataset.id));
    });
    listEl.querySelectorAll(".ask-about-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const found = scan.findings.find((x) => x.id === btn.dataset.id);
        if (found) onAskAbout(found);
      });
    });
  };

  el.querySelector("#exp-search").addEventListener("input", renderList);
  el.querySelector("#exp-sev").addEventListener("change", renderList);
  renderList();
}

export function renderCookiesTab(scan) {
  const el = document.getElementById("res-tab-cookies");
  const cookies = scan.cookies || [];
  el.innerHTML = `
    <h3>Cookie and JWT analysis</h3>
    ${
      !cookies.length
        ? `<p class="muted">No Set-Cookie headers were observed in this scan.</p>`
        : `<div class="table-wrap"><table>
            <thead><tr><th>Name</th><th>Type</th><th>Secure</th><th>HttpOnly</th><th>SameSite</th><th>Risk</th><th>Issues and fix</th></tr></thead>
            <tbody>
              ${cookies
                .map(
                  (c) => `<tr>
                  <td><strong>${escapeHtml(c.name)}</strong></td>
                  <td>${escapeHtml(c.classification)}</td>
                  <td>${c.secure ? "Yes" : "No"}</td>
                  <td>${c.httponly ? "Yes" : "No"}</td>
                  <td>${escapeHtml(c.samesite)}</td>
                  <td>${sevBadge(c.risk)}</td>
                  <td>
                    <div>${c.issues.map((i) => escapeHtml(i)).join("; ") || "No issues"}</div>
                    <pre class="code-block" style="margin-top:6px;">${escapeHtml(c.fix)}</pre>
                  </td>
                </tr>`
                )
                .join("")}
            </tbody>
          </table></div>`
    }
    <h3 style="margin-top:20px;">Recommended session cookie format</h3>
    <pre class="code-block">Set-Cookie: __Host-session=&lt;random-256bit-token&gt;; Path=/; Secure; HttpOnly; SameSite=Lax</pre>
  `;
}

export function renderHeadersTab(scan) {
  const el = document.getElementById("res-tab-headers");
  const items = scan.header_scorecard || [];
  el.innerHTML = `
    <div style="display:flex; justify-content:space-between; align-items:baseline; margin-bottom:10px;">
      <h3 style="margin:0;">HTTP security headers</h3>
      <strong>Overall grade: ${escapeHtml(scan.headers_grade || "N/A")}</strong>
    </div>
    ${
      !items.length
        ? `<p class="muted">No HTTP headers collected (run a Website or Code + Website scan).</p>`
        : `<div class="table-wrap"><table>
            <thead><tr><th>Header</th><th>Grade</th><th>Status</th><th>Explanation</th><th>Recommended value</th></tr></thead>
            <tbody>
              ${items
                .map(
                  (h) => `<tr>
                  <td><strong>${escapeHtml(h.name)}</strong></td>
                  <td><strong>${escapeHtml(h.grade)}</strong></td>
                  <td>${escapeHtml(h.status)}</td>
                  <td>${escapeHtml(h.explanation)}</td>
                  <td><code>${escapeHtml(h.recommendation || "—")}</code></td>
                </tr>`
                )
                .join("")}
            </tbody>
          </table></div>`
    }
  `;
}

export function renderChainsTab(scan) {
  const el = document.getElementById("res-tab-chains");
  const chains = scan.attack_chains || [];
  el.innerHTML = `
    <h3>Correlated attack chains</h3>
    ${
      !chains.length
        ? `<p class="muted">No multi-step attack chains correlated from current findings.</p>`
        : chains
            .map(
              (ch) => `
          <div style="padding:14px 0; border-bottom:1px solid var(--border);">
            <div style="display:flex; justify-content:space-between; align-items:center; gap:8px;">
              <strong>${escapeHtml(ch.title)}</strong>
              ${sevBadge(ch.severity)}
            </div>
            <p class="prose muted" style="margin:6px 0 10px;">${escapeHtml(ch.narrative)}</p>
            <ol style="padding-left:20px; margin:0;">
              ${ch.steps.map((s) => `<li><strong>${escapeHtml(s.phase)}:</strong> ${escapeHtml(s.title)} — ${escapeHtml(s.detail)}</li>`).join("")}
            </ol>
          </div>`
            )
            .join("")
    }
  `;
}

export function renderReplayTab(scan) {
  const el = document.getElementById("res-tab-replay");
  const chains = scan.attack_chains || [];
  if (replayTimer) {
    clearInterval(replayTimer);
    replayTimer = null;
  }
  if (!chains.length) {
    el.innerHTML = `<p class="muted">No attack chains available to simulate.</p>`;
    return;
  }

  const chain = chains[0];
  let currentStep = 0;

  el.innerHTML = `
    <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px;">
      <div>
        <h3 style="margin:0;">Attack simulation replay</h3>
        <p class="muted" style="margin:2px 0 0; font-size:0.86rem;">Visual walkthrough of how findings chain together. No live exploit traffic is sent.</p>
      </div>
      <div style="display:flex; gap:6px;">
        <button class="btn btn-sm btn-primary" id="rep-play" type="button">Play</button>
        <button class="btn btn-sm" id="rep-pause" type="button">Pause</button>
        <button class="btn btn-sm" id="rep-step" type="button">Next step</button>
        <button class="btn btn-sm" id="rep-reset" type="button">Reset</button>
      </div>
    </div>
    <div class="replay-stage">
      ${chain.steps
        .map(
          (s, i) => `
        <div class="replay-step" data-step-idx="${i}">
          <div class="muted" style="font-size:0.78rem;">Step ${s.step}: ${escapeHtml(s.phase)}</div>
          <div style="font-weight:700; margin:4px 0;">${escapeHtml(s.title)}</div>
          <div class="muted" style="font-size:0.84rem;">${escapeHtml(s.detail)}</div>
        </div>`
        )
        .join("")}
    </div>
    <p id="rep-caption" style="margin-top:12px; font-weight:600; color:var(--accent);"></p>
  `;

  const updateStage = () => {
    el.querySelectorAll(".replay-step").forEach((n, idx) => {
      n.classList.remove("active", "done");
      if (idx < currentStep) n.classList.add("done");
      if (idx === currentStep) n.classList.add("active");
    });
    const st = chain.steps[currentStep];
    el.querySelector("#rep-caption").textContent = st ? `${st.phase}: ${st.title} — ${st.detail}` : "";
  };

  updateStage();
  el.querySelector("#rep-step").addEventListener("click", () => {
    currentStep = (currentStep + 1) % chain.steps.length;
    updateStage();
  });
  el.querySelector("#rep-reset").addEventListener("click", () => {
    clearInterval(replayTimer);
    replayTimer = null;
    currentStep = 0;
    updateStage();
  });
  el.querySelector("#rep-pause").addEventListener("click", () => {
    clearInterval(replayTimer);
    replayTimer = null;
  });
  el.querySelector("#rep-play").addEventListener("click", () => {
    if (replayTimer) clearInterval(replayTimer);
    replayTimer = setInterval(() => {
      currentStep = (currentStep + 1) % chain.steps.length;
      updateStage();
    }, 1500);
  });
}

export function renderThreatModelTab(scan) {
  const el = document.getElementById("res-tab-threat");
  const tm = scan.threat_model || {};
  el.innerHTML = `
    <h3>STRIDE threat model</h3>
    <div class="table-wrap"><table>
      <thead><tr><th>Category</th><th>Threat</th><th>Affected assets</th><th>Mitigation</th><th>Risk</th></tr></thead>
      <tbody>
        ${(tm.stride || [])
          .map(
            (r) => `<tr>
            <td><strong>${escapeHtml(r.category)}</strong></td>
            <td>${escapeHtml(r.threat)}</td>
            <td class="muted">${escapeHtml(r.affected_assets)}</td>
            <td>${escapeHtml(r.mitigation)}</td>
            <td>${sevBadge(r.severity)}</td>
          </tr>`
          )
          .join("")}
      </tbody>
    </table></div>
    <h3 style="margin-top:20px;">Data flow and trust boundaries</h3>
    <pre class="code-block">${escapeHtml(tm.dfd_mermaid || "")}</pre>
    <ul>${(tm.trust_boundaries || []).map((b) => `<li>${escapeHtml(b)}</li>`).join("")}</ul>
  `;
}

export function renderComplianceTab(scan) {
  const el = document.getElementById("res-tab-compliance");
  const comp = scan.compliance_summary || {};
  const owasp = comp.owasp_breakdown || {};
  const cwe = comp.cwe_breakdown || {};
  const frameworks = comp.frameworks || {};

  el.innerHTML = `
    <h3>Compliance alignment</h3>
    <div class="table-wrap" style="margin-bottom:18px;"><table>
      <thead><tr><th>Framework</th><th>Status</th><th>Related findings</th><th>Notes</th></tr></thead>
      <tbody>
        ${Object.entries(frameworks)
          .map(
            ([name, info]) => `<tr>
            <td><strong>${escapeHtml(name)}</strong></td>
            <td>${escapeHtml(info.status)}</td>
            <td>${info.related_count}</td>
            <td class="muted">${escapeHtml(info.note)}</td>
          </tr>`
          )
          .join("")}
      </tbody>
    </table></div>
    <h3>OWASP and CWE breakdown</h3>
    <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(240px, 1fr)); gap:16px;">
      <div>
        <strong>OWASP categories</strong>
        <ul>${Object.entries(owasp).map(([k, v]) => `<li>${escapeHtml(k)}: <strong>${v}</strong></li>`).join("") || "<li>None</li>"}</ul>
      </div>
      <div>
        <strong>CWE identifiers</strong>
        <ul>${Object.entries(cwe).map(([k, v]) => `<li><code>${escapeHtml(k)}</code>: <strong>${v}</strong></li>`).join("") || "<li>None</li>"}</ul>
      </div>
    </div>
  `;
}

export function renderRoadmapTab(scan) {
  const el = document.getElementById("res-tab-roadmap");
  const buckets = ["Fix Now", "This Week", "Later"];
  el.innerHTML = buckets
    .map((b) => {
      const items = (scan.roadmap || []).filter((r) => r.bucket === b);
      return `
        <div style="margin-bottom:18px;">
          <h3 style="border-bottom:1px solid var(--border); padding-bottom:6px;">${escapeHtml(b)} (${items.length})</h3>
          ${
            items
              .map(
                (i) => `<div style="padding:8px 0; border-bottom:1px solid var(--border); display:flex; justify-content:space-between; gap:10px; flex-wrap:wrap;">
                  <span>${sevBadge(i.severity)} <strong>${escapeHtml(i.title)}</strong></span>
                  <span class="muted" style="font-size:0.84rem;">Est. effort: ${escapeHtml(i.effort)}</span>
                </div>`
              )
              .join("") || `<p class="muted">Nothing in this bucket.</p>`
          }
        </div>`;
    })
    .join("");
}

export function renderSbomTab(scan) {
  const el = document.getElementById("res-tab-sbom");
  const comps = (scan.sbom && scan.sbom.components) || [];
  el.innerHTML = `
    <h3>CycloneDX 1.5 bill of materials (${comps.length} packages)</h3>
    ${
      !comps.length
        ? `<p class="muted">No package manifests were found in this target.</p>`
        : `<div class="table-wrap"><table>
            <thead><tr><th>Package</th><th>Version</th><th>Package URL</th></tr></thead>
            <tbody>${comps.map((c) => `<tr><td>${escapeHtml(c.name)}</td><td>${escapeHtml(c.version)}</td><td><code>${escapeHtml(c.purl)}</code></td></tr>`).join("")}</tbody>
          </table></div>`
    }
  `;
}
