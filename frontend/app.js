const TAB_META = {
  scanner: ["Live Email Threat Scanner", "Compare Heuristic Rules, Multilingual TF-IDF, and PhishGuard Hybrid locally in real time."],
  quarantine: ["Quarantine & Anonymized Audit Log", "Human-in-the-loop review queue backed by local SQLite storage with PII masking."],
  benchmarks: ["Scientific Benchmarks & Visual Annex", "5-fold stratified cross-validation across N = 180 trilingual emails with SPF/DMARC shortcut neutralization."],
  training: ["Employee & Student Security Training", "Interactive Romanian / Russian / English spear-phishing recognition trainer."],
  roi: ["Economic Benefit & ROI Analysis (30 pts)", "Live TCO comparison against commercial per-seat cloud email security gateways."],
};

let samples = [];
let trainingItems = [];
let trainIdx = 0;

function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

async function api(url, opts = {}) {
  const resp = await fetch(url, {
    headers: { "Content-Type": "application/json" },
    ...opts,
  });
  if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
  return resp.json();
}

// Navigation
document.querySelectorAll(".nav-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    const tab = btn.dataset.tab;
    document.querySelectorAll(".nav-btn").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById(`tab-${tab}`).classList.add("active");
    document.getElementById("pageTitle").textContent = TAB_META[tab][0];
    document.getElementById("pageSub").textContent = TAB_META[tab][1];
    if (tab === "quarantine") loadQuarantineAndHistory();
    if (tab === "benchmarks") loadBenchmarks();
    if (tab === "training" && trainingItems.length === 0) loadTraining();
    if (tab === "roi") runRoi();
  });
});

async function loadHealthAndStats() {
  try {
    const health = await api("/api/health");
    const dot = document.getElementById("ollamaDot");
    const lbl = document.getElementById("ollamaLabel");
    if (health.ollama?.available) {
      dot.className = "dot dot-green";
      lbl.textContent = `Ollama Ready (${health.ollama.models.length} model${health.ollama.models.length === 1 ? "" : "s"})`;
    } else {
      dot.className = "dot dot-amber";
      lbl.textContent = "Ollama Offline (Edge Mode)";
    }
  } catch { /* ignore */ }

  try {
    const st = await api("/api/stats");
    document.getElementById("kpiTotal").textContent = st.total_scans;
    document.getElementById("kpiFlagged").textContent = st.phishing_detected;
    document.getElementById("kpiQuarantine").textContent = st.quarantine_pending;
    document.getElementById("kpiLatency").textContent = `${st.avg_latency_ms} ms`;
  } catch { /* ignore */ }
}

async function loadSamples() {
  const data = await api("/api/samples");
  samples = data.items || [];
  const bar = document.getElementById("sampleBar");
  bar.innerHTML = samples
    .map(
      (s, i) => `
      <button class="sample-chip ${s.label === 1 ? "phish" : "safe"}" data-idx="${i}">
        <strong>${s.language.toUpperCase()}</strong>
        <span>${s.id} · ${esc(s.category.replace(/_/g, " "))}</span>
      </button>`
    )
    .join("");
  bar.querySelectorAll(".sample-chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      const s = samples[Number(chip.dataset.idx)];
      document.getElementById("inSender").value = s.sender;
      document.getElementById("inReplyTo").value = s.reply_to;
      document.getElementById("inSpf").value = s.headers?.spf || "unknown";
      document.getElementById("inDmarc").value = s.headers?.dmarc || "unknown";
      document.getElementById("inAttach").value = (s.headers?.attachments || []).join(", ");
      document.getElementById("inSubject").value = s.subject;
      document.getElementById("inBody").value = s.body;
      runScan();
    });
  });
}

async function runScan(ev) {
  if (ev) ev.preventDefault();
  const payload = {
    sender: document.getElementById("inSender").value.trim(),
    reply_to: document.getElementById("inReplyTo").value.trim(),
    subject: document.getElementById("inSubject").value.trim(),
    body: document.getElementById("inBody").value.trim(),
    headers: {
      spf: document.getElementById("inSpf").value,
      dmarc: document.getElementById("inDmarc").value,
      attachments: document.getElementById("inAttach").value.split(",").map((x) => x.trim()).filter(Boolean),
    },
    use_ollama: document.getElementById("inOllama").checked,
  };
  const res = await api("/api/scan", { method: "POST", body: JSON.stringify(payload) });
  renderScanResult(res);
  loadHealthAndStats();
}

function renderScanResult(res) {
  document.getElementById("scanEmpty").classList.add("hidden");
  const el = document.getElementById("scanResult");
  el.classList.remove("hidden");

  const isPhish = res.verdict === "PHISHING";
  const barColor = res.risk_score >= 70 ? "#ef4444" : res.risk_score >= 40 ? "#f59e0b" : "#10b981";
  const cmp = res.comparison || {};
  const urls = res.features?.urls || [];

  const engineCards = [
    ["A. Heuristic Rules", cmp.baseline_heuristic],
    ["B. TF-IDF + LogReg", cmp.baseline_tfidf],
    ["C. PhishGuard Hybrid", cmp.phishguard_hybrid],
  ]
    .filter(([, x]) => x)
    .map(
      ([label, x]) => `
      <div class="engine-box">
        <strong>${label}</strong>
        <span class="badge ${x.verdict === "PHISHING" ? "badge-red" : "badge-green"}">${x.verdict}</span>
        <div style="margin-top:4px;font-weight:700;">Risk: ${x.risk_score}/100</div>
        <div class="muted" style="font-size:11px;">${x.latency_ms} ms</div>
      </div>`
    )
    .join("");

  const reasonsHtml = (res.reasons || []).length
    ? res.reasons
        .map(
          (r) => `
          <div class="reason-card ${esc(r.severity)}">
            <span>${esc(r.detail)}</span>
            <strong>${r.delta >= 0 ? "+" : ""}${r.delta}</strong>
          </div>`
        )
        .join("")
    : `<div class="reason-card safe"><span>No suspicious structural or semantic indicators found.</span><strong>0</strong></div>`;

  const urlTable = urls.length
    ? `
      <div class="table-wrap">
        <table>
          <thead><tr><th>Host</th><th>Entropy (Full / Host)</th><th>Flags</th><th>Risk</th></tr></thead>
          <tbody>
            ${urls
              .map((u) => {
                const flags = [
                  u.is_punycode ? "punycode" : "",
                  u.is_ip ? "raw-ip" : "",
                  u.is_shortener ? "shortener" : "",
                  u.is_suspicious_tld ? `tld:.${u.tld}` : "",
                  ...(u.brand_flags || []),
                ].filter(Boolean);
                return `<tr>
                  <td><code>${esc(u.host)}</code></td>
                  <td>${u.entropy_full.toFixed(2)} / ${u.entropy_host.toFixed(2)} bits</td>
                  <td>${esc(flags.join(", ") || "clean")}</td>
                  <td><strong>${Math.round(u.risk_score * 100)}%</strong></td>
                </tr>`;
              })
              .join("")}
          </tbody>
        </table>
      </div>`
    : `<div class="muted small">No URLs present in message.</div>`;

  el.innerHTML = `
    <div class="verdict-banner ${isPhish ? "phish" : "safe"}">
      <div>
        <div class="verdict-big">${isPhish ? "⚠ PHISHING DETECTED" : "✓ MESSAGE SAFE"}</div>
        <div class="small muted">
          Action: <strong>${esc(res.recommended_action)}</strong> · Lang: <strong>${res.language.toUpperCase()}</strong> · Mode: <code>${esc(res.engine_mode)}</code> · ${res.latency_ms} ms
        </div>
      </div>
      <div class="score-pill" style="color:${barColor}">${res.risk_score}/100</div>
    </div>
    <div class="meter"><div style="width:${res.risk_score}%;background:${barColor}"></div></div>

    <div class="small" style="font-weight:700;margin-bottom:4px;">3-Architecture Live Comparison</div>
    <div class="engine-grid">${engineCards}</div>

    <div class="small" style="font-weight:700;margin:10px 0 6px;">Explainable Evidence Cards</div>
    ${reasonsHtml}

    <div class="small" style="font-weight:700;margin:12px 0 4px;">URL Shannon Entropy Inspection</div>
    ${urlTable}

    <div class="callout">
      <strong>Privacy Audit Preview (PII Redacted):</strong> ${esc(res.anonymized_preview)}<br/>
      <span class="small">${esc(res.privacy_guarantee)}</span>
    </div>
  `;
}

document.getElementById("scanForm").addEventListener("submit", runScan);

// Quarantine & History
async function loadQuarantineAndHistory() {
  const [qData, hData] = await Promise.all([api("/api/quarantine"), api("/api/history?limit=40")]);
  const qEl = document.getElementById("quarantineList");
  const qItems = qData.items || [];
  if (!qItems.length) {
    qEl.innerHTML = `<div class="empty-state">Quarantine queue is empty. Scan a phishing email to test human-in-the-loop review.</div>`;
  } else {
    qEl.innerHTML = `
      <table>
        <thead><tr><th>ID</th><th>Domain</th><th>Lang</th><th>Subject Preview</th><th>Risk</th><th>Human Review</th></tr></thead>
        <tbody>
          ${qItems
            .map(
              (r) => `
              <tr>
                <td>#${r.id}</td>
                <td><code>${esc(r.sender_domain)}</code></td>
                <td>${esc(r.language).toUpperCase()}</td>
                <td>${esc(r.subject_preview)}</td>
                <td><span class="badge badge-red">${r.risk_score}/100</span></td>
                <td class="btn-group">
                  <button class="btn btn-safe" onclick="reviewScan(${r.id}, 'release')">✓ Release</button>
                  <button class="btn btn-danger" onclick="reviewScan(${r.id}, 'confirm_phishing')">⛔ Block</button>
                </td>
              </tr>`
            )
            .join("")}
        </tbody>
      </table>`;
  }

  const hEl = document.getElementById("historyList");
  const hItems = hData.items || [];
  hEl.innerHTML = `
    <table>
      <thead><tr><th>ID</th><th>Sender Domain</th><th>Subject (Redacted)</th><th>Verdict</th><th>Risk</th><th>Latency</th><th>Status</th></tr></thead>
      <tbody>
        ${hItems
          .map(
            (r) => `
            <tr>
              <td>#${r.id}</td>
              <td><code>${esc(r.sender_domain)}</code></td>
              <td>${esc(r.subject_preview)}</td>
              <td><span class="badge ${r.verdict === "PHISHING" ? "badge-red" : "badge-green"}">${r.verdict}</span></td>
              <td>${r.risk_score}</td>
              <td>${r.latency_ms} ms</td>
              <td>${esc(r.status)}${r.human_label ? ` (${esc(r.human_label)})` : ""}</td>
            </tr>`
          )
          .join("")}
      </tbody>
    </table>`;
}

window.reviewScan = async function (id, action) {
  await api(`/api/quarantine/${id}/action`, { method: "POST", body: JSON.stringify({ action }) });
  await loadQuarantineAndHistory();
  await loadHealthAndStats();
};
document.getElementById("refreshQuarantine").addEventListener("click", loadQuarantineAndHistory);

// Benchmarks
async function loadBenchmarks() {
  const data = await api("/api/benchmark");
  document.getElementById("benchProtocol").textContent =
    `${data.protocol} · Dataset: ${data.dataset_size} emails (${data.phishing_count} phishing, ${data.ham_count} legitimate, ${data.hard_case_count} hard cases).`;

  const rows = [
    ["A. Heuristic Rules (SpamAssassin-style)", data.models.baseline_heuristic],
    ["B. Multilingual TF-IDF + LogReg", data.models.baseline_tfidf],
    ["C. PhishGuard Hybrid (Proposed)", data.models.phishguard_hybrid],
  ];
  document.getElementById("benchTable").innerHTML = `
    <table>
      <thead><tr><th>Architecture</th><th>Accuracy</th><th>Precision</th><th>Recall</th><th>F1-Score</th><th>Hard F1</th><th>TP/FP/TN/FN</th><th>Mean / p95</th><th>Peak Mem</th></tr></thead>
      <tbody>
        ${rows
          .map(([name, m]) => {
            const ov = m.overall;
            const cm = ov.confusion_matrix;
            const lt = m.latency_300_runs;
            return `<tr>
              <td><strong>${esc(name)}</strong></td>
              <td>${(ov.accuracy * 100).toFixed(1)}%</td>
              <td>${(ov.precision * 100).toFixed(1)}%</td>
              <td>${(ov.recall * 100).toFixed(1)}%</td>
              <td><span class="badge ${ov.f1 >= 0.9 ? "badge-green" : "badge-blue"}">${(ov.f1 * 100).toFixed(1)}%</span></td>
              <td>${(m.hard_cases.f1 * 100).toFixed(1)}%</td>
              <td><code>${cm.tp}/${cm.fp}/${cm.tn}/${cm.fn}</code></td>
              <td>${lt.mean.toFixed(3)} / ${lt.p95.toFixed(3)} ms</td>
              <td>${m.peak_trace_memory_kb} KB</td>
            </tr>`;
          })
          .join("")}
      </tbody>
    </table>`;

  const slm = data.ollama_qlora_status;
  document.getElementById("ollamaStatusNote").innerHTML =
    `<strong>QLoRA 1B–3B SLM Status:</strong> ${esc(slm.reason)} ${esc(slm.note)}`;
}

// Training Quiz
async function loadTraining() {
  const lang = document.getElementById("trainLang").value;
  const data = await api(`/api/training/scenarios?language=${lang}`);
  trainingItems = data.items || [];
  trainIdx = 0;
  updateTrainScore(data.summary);
  renderTrainingCard();
}

function updateTrainScore(summary) {
  if (!summary) return;
  document.getElementById("trainScore").textContent =
    `Score: ${summary.correct}/${summary.total_attempts} (${summary.accuracy_pct}%)`;
}

function renderTrainingCard() {
  const box = document.getElementById("trainingCard");
  if (!trainingItems.length) {
    box.innerHTML = `<div class="muted">No scenarios available.</div>`;
    return;
  }
  const s = trainingItems[trainIdx % trainingItems.length];
  box.innerHTML = `
    <div class="card-head">
      <div><strong>Scenario ${(trainIdx % trainingItems.length) + 1} / ${trainingItems.length}</strong> · <span class="badge badge-blue">${s.language.toUpperCase()}</span> <span class="badge badge-amber">${esc(s.difficulty)}</span></div>
      <span class="muted small">Inspect domain, Reply-To, SPF/DMARC &amp; content</span>
    </div>
    <div class="email-preview">
      <div><strong>From:</strong> <code>${esc(s.sender)}</code></div>
      <div><strong>Reply-To:</strong> <code>${esc(s.reply_to)}</code></div>
      <div><strong>SPF / DMARC:</strong> <code>${esc(s.headers?.spf)}</code> / <code>${esc(s.headers?.dmarc)}</code> &nbsp; <strong>Attachments:</strong> ${esc((s.headers?.attachments || []).join(", ") || "None")}</div>
      <div style="margin-top:8px;"><strong>Subject:</strong> ${esc(s.subject)}</div>
      <p style="margin:6px 0 0;color:#cbd5e1;">${esc(s.body)}</p>
    </div>
    <div class="btn-group">
      <button class="btn btn-danger" onclick="submitTrain('${s.id}', 'PHISHING')">⚠ Report Phishing</button>
      <button class="btn btn-safe" onclick="submitTrain('${s.id}', 'SAFE')">✓ Mark Safe</button>
      <button class="btn btn-ghost" onclick="nextTrain()">Next Scenario →</button>
    </div>
    <div id="trainFeedback" style="margin-top:12px;"></div>
  `;
}

window.submitTrain = async function (id, choice) {
  const res = await api("/api/training/submit", {
    method: "POST",
    body: JSON.stringify({ scenario_id: id, choice }),
  });
  updateTrainScore(res.summary);
  document.getElementById("trainFeedback").innerHTML = `
    <div class="callout" style="border-color:${res.is_correct ? "rgba(16,185,129,.5)" : "rgba(239,68,68,.5)"};color:#e2e8f0;">
      <strong>${res.is_correct ? "✓ Correct!" : "✗ Incorrect."}</strong> Answer: <strong>${res.correct_verdict}</strong><br/>
      <span class="small">${esc(res.learning_tip)}</span>
    </div>`;
};
window.nextTrain = function () {
  trainIdx += 1;
  renderTrainingCard();
};
document.getElementById("trainLang").addEventListener("change", loadTraining);

// ROI Calculator
async function runRoi(ev) {
  if (ev) ev.preventDefault();
  const payload = {
    seats: Number(document.getElementById("roiSeats").value),
    years: Number(document.getElementById("roiYears").value),
    cloud_price_eur_mo: Number(document.getElementById("roiCloud").value),
    local_hardware_eur: Number(document.getElementById("roiHw").value),
    setup_labor_eur: Number(document.getElementById("roiSetup").value),
    local_power_eur_yr: Number(document.getElementById("roiPower").value),
  };
  const r = await api("/api/roi/calculate", { method: "POST", body: JSON.stringify(payload) });
  document.getElementById("roiOutput").innerHTML = `
    <div class="roi-grid">
      <div class="roi-stat red"><div class="val">€${r.cloud_total_eur.toLocaleString()}</div><div class="lbl">${r.inputs.years}-yr Commercial Cloud Cost</div></div>
      <div class="roi-stat"><div class="val">€${r.local_total_eur.toLocaleString()}</div><div class="lbl">${r.inputs.years}-yr PhishGuard Local TCO</div></div>
      <div class="roi-stat"><div class="val">€${r.direct_savings_eur.toLocaleString()} (${r.direct_savings_pct}%)</div><div class="lbl">Direct Cash Savings</div></div>
      <div class="roi-stat"><div class="val">${r.roi_pct}% · ${r.payback_months} mo</div><div class="lbl">ROI &amp; Hardware Payback</div></div>
    </div>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Year</th><th>Cloud Cumulative</th><th>PhishGuard Cumulative</th><th>Net Saved</th></tr></thead>
        <tbody>
          ${r.year_by_year
            .map(
              (y) => `<tr>
                <td>Year ${y.year}</td>
                <td>€${y.cloud_cumulative_eur.toLocaleString()}</td>
                <td>€${y.local_cumulative_eur.toLocaleString()}</td>
                <td><strong style="color:#6ee7b7">€${(y.cloud_cumulative_eur - y.local_cumulative_eur).toLocaleString()}</strong></td>
              </tr>`
            )
            .join("")}
        </tbody>
      </table>
    </div>`;
}
document.getElementById("roiForm").addEventListener("submit", runRoi);
document.querySelectorAll("[data-preset]").forEach((b) => {
  b.addEventListener("click", () => {
    document.getElementById("roiSeats").value = b.dataset.preset;
    runRoi();
  });
});

// Boot
loadHealthAndStats();
loadSamples();
