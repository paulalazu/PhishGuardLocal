const API_URL = "http://127.0.0.1:8765/api/scan";

const senderEl = document.getElementById("sender");
const subjectEl = document.getElementById("subject");
const bodyEl = document.getElementById("body");
const resultEl = document.getElementById("result");

document.getElementById("extractBtn").addEventListener("click", async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.id) return;
  try {
    const data = await chrome.tabs.sendMessage(tab.id, { type: "EXTRACT_EMAIL" });
    if (data) {
      senderEl.value = data.sender || "";
      subjectEl.value = data.subject || "";
      bodyEl.value = data.body || "";
    }
  } catch {
    resultEl.classList.remove("hidden");
    resultEl.textContent = "Open Gmail/Outlook or paste the email text directly.";
  }
});

document.getElementById("scanBtn").addEventListener("click", async () => {
  resultEl.classList.remove("hidden");
  resultEl.textContent = "Scanning strictly locally...";
  try {
    const resp = await fetch(API_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        sender: senderEl.value.trim(),
        reply_to: senderEl.value.trim(),
        subject: subjectEl.value.trim(),
        body: bodyEl.value.trim(),
      }),
    });
    const data = await resp.json();
    const cls = data.verdict === "PHISHING" ? "verdict-phish" : "verdict-safe";
    const items = (data.reasons || [])
      .slice(0, 4)
      .map((r) => `<li>${r.detail}</li>`)
      .join("");
    resultEl.innerHTML = `
      <div class="${cls}">${data.verdict} · Risk ${data.risk_score}/100 (${data.recommended_action})</div>
      <div style="font-size:11px;color:#94a3b8;margin-top:3px;">
        Lang: ${data.language.toUpperCase()} · Latency: ${data.latency_ms} ms · ${data.privacy_guarantee}
      </div>
      <ul class="reason-list">${items || "<li>No high-risk signals detected.</li>"}</ul>
    `;
  } catch {
    resultEl.textContent = "Local PhishGuard server not running on http://127.0.0.1:8765.";
  }
});
