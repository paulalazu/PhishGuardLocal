const API_URL = "http://127.0.0.1:8765/api/scan";

const senderEl = document.getElementById("sender");
const replyEl = document.getElementById("reply");
const filesEl = document.getElementById("files");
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
      replyEl.value = data.reply_to || "";
      filesEl.value = (data.attachments || []).join("\n");
      resultEl.classList.remove("hidden");
      resultEl.textContent = "Check fields before scanning. Expand message details or fill missing headers manually.";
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
        reply_to: replyEl.value.trim() || senderEl.value.trim(),
        headers: {attachments: filesEl.value.split(/\r?\n/).map(x => x.trim()).filter(Boolean)},
        persist: false,
        subject: subjectEl.value.trim(),
        body: bodyEl.value.trim(),
      }),
    });
    const data = await resp.json();
    if (!resp.ok || !["SAFE", "PHISHING"].includes(data.verdict)) {
      resultEl.textContent = "Could not scan. Check the subject and body.";
      return;
    }
    const heading = document.createElement("strong");
    heading.className = data.verdict === "PHISHING" ? "verdict-phish" : "verdict-safe";
    heading.textContent = [data.verdict === "SAFE" ? "No alert" : "Phishing suspected",
      "Risk " + data.risk_score + "/100", data.recommended_action].join(" · ");
    const meta = document.createElement("div");
    meta.textContent = [String(data.language).toUpperCase(), data.latency_ms + " ms", data.privacy_guarantee].join(" · ");
    const list = document.createElement("ul");
    list.className = "reason-list";
    for (const r of (data.reasons || []).slice(0, 4)) {
      const item = document.createElement("li");
      item.textContent = String(r.detail);
      list.append(item);
    }
    resultEl.replaceChildren(heading, meta, list);
  } catch {
    resultEl.textContent = "Local PhishGuard server not running on http://127.0.0.1:8765.";
  }
});
