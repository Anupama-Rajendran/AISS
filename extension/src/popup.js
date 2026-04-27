const API_BASE  = "http://localhost:8000";
const APP_BASE  = "http://localhost:3000";

const scanBtn   = document.getElementById("scan-btn");
const loadingEl = document.getElementById("loading");
const resultEl  = document.getElementById("result");
const idleEl    = document.getElementById("idle");

let currentTabUrl = null;

// On open: check cache, or show scanning state if background is already working on it
chrome.tabs.query({ active: true, currentWindow: true }, ([tab]) => {
  if (!tab?.url) return;
  currentTabUrl = tab.url;

  chrome.storage.local.get(["aiss_url_cache", "aiss_pending"], (data) => {
    const cache   = data.aiss_url_cache || {};
    const pending = data.aiss_pending   || {};
    const entry   = cache[tab.url];

    if (entry) {
      // Result already in cache — show immediately, no wait
      showResult(entry.report, tab.url);
    } else if (pending[tab.url]) {
      // Background scan is in progress — show live spinner
      showScanning();
    }
    // else: show default idle text
  });
});

// Auto-update popup the moment background writes a result — no refresh needed
chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== "local" || !currentTabUrl) return;

  // Background finished a scan for our tab
  if (changes.aiss_url_cache) {
    const newCache = changes.aiss_url_cache.newValue || {};
    const entry    = newCache[currentTabUrl];
    if (entry) {
      setLoading(false);
      showResult(entry.report, currentTabUrl);
    }
  }

  // Background started a scan for our tab (show spinner if no result yet)
  if (changes.aiss_pending) {
    const pending = changes.aiss_pending.newValue || {};
    if (pending[currentTabUrl]) {
      chrome.storage.local.get(["aiss_url_cache"], (data) => {
        const cache = data.aiss_url_cache || {};
        if (!cache[currentTabUrl]) showScanning();
      });
    }
  }
});

scanBtn.addEventListener("click", async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.url || tab.url.startsWith("chrome://")) {
    showError("Cannot scan browser internal pages.");
    return;
  }

  setLoading(true);

  try {
    const token   = await getToken();
    const headers = { "Content-Type": "application/json" };
    if (token) headers["Authorization"] = `Bearer ${token}`;

    const response = await fetch(`${API_BASE}/api/scan/`, {
      method: "POST",
      headers,
      body: JSON.stringify({ content: tab.url, input_type: "url" }),
    });

    if (!response.ok) throw new Error(`Server error ${response.status}`);
    const report = await response.json();
    showResult(report, tab.url);

    // Notify content script to show overlay if HIGH/CRITICAL
    if (["HIGH", "CRITICAL"].includes(report.threat_level)) {
      chrome.tabs.sendMessage(tab.id, { type: "SHOW_WARNING", report }).catch(() => {});
    }
  } catch (err) {
    showError(err.message || "Scan failed. Is the backend running?");
  } finally {
    setLoading(false);
  }
});

function setLoading(on) {
  scanBtn.disabled = on;
  loadingEl.classList.toggle("hidden", !on);
  idleEl.classList.add("hidden");
  resultEl.classList.add("hidden");
}

function showScanning() {
  // Show spinner + message — popup will auto-update via storage listener when done
  scanBtn.disabled = true;
  loadingEl.classList.remove("hidden");
  idleEl.classList.add("hidden");
  resultEl.classList.add("hidden");
  // Update the loading text to clarify it's a background scan
  const loadingText = loadingEl.querySelector("p");
  if (loadingText) loadingText.textContent = "Scanning in background\u2026";
}

function showResult(report, url) {
  scanBtn.disabled = false;
  const scanId   = report.scan_id;
  const deepLink = scanId ? `${APP_BASE}/report/${scanId}` : null;

  resultEl.innerHTML = `
    <div class="result-card ${report.threat_level}">
      <div style="display:flex;justify-content:space-between;align-items:center">
        <span class="result-level">${report.threat_level}</span>
        <span class="result-score">${report.confidence_score}/100</span>
      </div>
      <p class="result-summary">${escHtml(report.summary)}</p>
      <p class="result-action">${escHtml(report.recommended_action)}</p>
    </div>
    ${deepLink ? `
    <a href="${deepLink}" target="_blank"
       style="display:block;text-align:center;font-size:12px;color:#3b82f6;margin-top:6px;text-decoration:none">
      View full report \u2192
    </a>` : ""}
  `;
  resultEl.classList.remove("hidden");
  idleEl.classList.add("hidden");
  loadingEl.classList.add("hidden");
}

function showError(msg) {
  resultEl.innerHTML = `<p style="color:#f87171;font-size:13px;text-align:center">${escHtml(msg)}</p>`;
  resultEl.classList.remove("hidden");
  idleEl.classList.add("hidden");
}

function escHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

async function getToken() {
  return new Promise((resolve) => {
    chrome.storage.local.get(["aiss_token"], (d) => resolve(d.aiss_token || null));
  });
}
