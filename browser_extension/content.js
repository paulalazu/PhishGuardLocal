// Content script strictly extracts visible email text locally on request.
// Zero network calls leave the browser.
chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg?.type === "EXTRACT_EMAIL") {
    const selection = window.getSelection()?.toString()?.trim() || "";
    const subjectEl = document.querySelector("h2.hP, [role='heading'], h1");
    const senderEl = document.querySelector(".gD, [email]");
    const bodyEl = document.querySelector(".a3s, [role='main'], article");
    sendResponse({
      sender: senderEl?.getAttribute("email") || senderEl?.textContent?.trim() || "",
      subject: subjectEl?.textContent?.trim() || document.title || "",
      body: (selection || bodyEl?.innerText || "").slice(0, 4000),
    });
  }
  return true;
});
