// Content script — injected into every page
// 1. Listens for warning messages from the popup/background
// 2. Shows a warning overlay banner for HIGH/CRITICAL threats

chrome.runtime.onMessage.addListener((message) => {
  if (message.type === "SHOW_WARNING" && message.report) {
    showWarningBanner(message.report);
  }
});

function showWarningBanner(report) {
  // Avoid duplicate banners
  if (document.getElementById("aiss-warning-banner")) return;

  const colors = {
    HIGH: { bg: "#450a0a", border: "#ef4444", text: "#fca5a5" },
    CRITICAL: { bg: "#2e1065", border: "#a855f7", text: "#d8b4fe" },
  };
  const c = colors[report.threat_level] || colors.HIGH;

  const banner = document.createElement("div");
  banner.id = "aiss-warning-banner";
  banner.style.cssText = `
    position: fixed;
    top: 0; left: 0; right: 0;
    z-index: 2147483647;
    background: ${c.bg};
    border-bottom: 2px solid ${c.border};
    color: ${c.text};
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    font-size: 14px;
    padding: 10px 16px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
  `;

  banner.innerHTML = `
    <div style="display:flex;align-items:center;gap:10px">
      <span style="font-size:18px">🛡️</span>
      <div>
        <strong>AI Scam Shield — ${report.threat_level} THREAT (${report.confidence_score}/100)</strong>
        <div style="font-size:12px;opacity:0.85;margin-top:2px">${report.summary}</div>
      </div>
    </div>
    <button id="aiss-dismiss" style="
      background:transparent;border:1px solid ${c.border};color:${c.text};
      border-radius:6px;padding:4px 10px;cursor:pointer;font-size:12px;white-space:nowrap
    ">Dismiss</button>
  `;

  document.body.prepend(banner);
  document.getElementById("aiss-dismiss").addEventListener("click", () => banner.remove());
}
