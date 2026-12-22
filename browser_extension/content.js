// Read a single open message on explicit request. Do not read an entire mailbox.
chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg?.type !== "EXTRACT_EMAIL") return;
  const selected = window.getSelection();
  const bodies = [...document.querySelectorAll(".a3s, [data-testid='message-body'], [aria-label='Message body'], article")]
    .filter(el => el.getClientRects().length);
  const body = bodies.find(el => el.contains(selected?.anchorNode)) || bodies.at(-1);
  const root = body?.closest(".adn, [data-message-id], [data-testid='message-container'], article");
  const field = selector => [...(root?.querySelectorAll(selector) || [])]
    .find(el => !body?.contains(el) && el.getClientRects().length);
  const address = el => el?.getAttribute("email") || el?.getAttribute("data-email") ||
    el?.getAttribute("data-reply-to") || el?.innerText?.trim() || "";
  const files = [...(root?.querySelectorAll(".aV3, [data-attachment-name], [data-testid='attachment-name']") || [])]
    .filter(el => !body?.contains(el) && el.getClientRects().length)
    .map(el => el.getAttribute("data-attachment-name") || el.innerText.trim()).filter(Boolean);
  const reply = field("[data-reply-to], [data-testid='reply-to'], [aria-label^='Reply-To' i]");
  const label = [...(root?.querySelectorAll("tr") || [])].find(row =>
    !body?.contains(row) && row.getClientRects().length && /^reply-to\s*:/i.test(row.innerText.trim()));
  sendResponse({
    sender: address(field(".gD, [data-testid='sender'], [email]")),
    reply_to: address(reply) || address(label?.querySelector("[email]")) ||
      label?.innerText.replace(/^reply-to\s*:/i, "").trim() || "",
    attachments: [...new Set(files)],
    subject: document.querySelector("h2.hP, [data-testid='message-subject'], [role='main'] h1")?.innerText?.trim() || "",
    body: (selected?.toString().trim() || body?.innerText || "").slice(0, 4000)
  });
});
