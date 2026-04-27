// Background service worker — Manifest V3
const API_BASE = "http://localhost:8000";
const MAX_HISTORY = 10;

// Badge colour map
const BADGE_COLORS = {
  SAFE:     "#22c55e",
  LOW:      "#84cc16",
  MEDIUM:   "#f59e0b",
  HIGH:     "#f97316",
  CRITICAL: "#ef4444",
};

chrome.runtime.onInstalled.addListener(() => {
  console.log("AI Scam Shield installed.");
  chrome.action.setBadgeText({ text: "" });
});

// Auto-scan when a tab finishes loading
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status !== "complete") return;
  if (!tab.url || tab.url.startsWith("chrome://") || tab.url.startsWith("about:")) return;

  // Check if URL was scanned recently (within 5 min) to avoid hammering the API
  chrome.storage.local.get(["aiss_url_cache"], (data) => {
    const cache = data.aiss_url_cache || {};
    const entry = cache[tab.url];
    const stale = !entry || Date.now() - entry.ts > 5 * 60 * 1000;
    if (!stale) {
      applyBadge(tabId, entry.report);
      return;
    }
    // Signal to popup that a scan is in progress for this URL
    setPending(tab.url, true);
    scanUrl(tab.url).then((report) => {
      setPending(tab.url, false);
      if (!report) return;
      applyBadge(tabId, report);
      cacheResult(tab.url, report);
      if (["HIGH", "CRITICAL"].includes(report.threat_level)) {
        chrome.tabs.sendMessage(tabId, { type: "SHOW_WARNING", report }).catch(() => {});
      }
    });
  });
});

// Listen for explicit scan requests from popup
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === "SCAN_URL") {
    scanUrl(message.url).then((report) => {
      if (report) cacheResult(message.url, report);
      sendResponse(report);
    });
    return true; // keep channel open
  }
  if (message.type === "GET_HISTORY") {
    chrome.storage.local.get(["aiss_scan_history"], (data) => {
      sendResponse(data.aiss_scan_history || []);
    });
    return true;
  }
});

async function scanUrl(url) {
  try {
    const token = await getToken();
    const headers = { "Content-Type": "application/json" };
    if (token) headers["Authorization"] = `Bearer ${token}`;

    const res = await fetch(`${API_BASE}/api/scan/`, {
      method: "POST",
      headers,
      body: JSON.stringify({ content: url, input_type: "url" }),
    });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  }
}

function applyBadge(tabId, report) {
  const level = report.threat_level || "SAFE";
  const abbr  = level === "CRITICAL" ? "!!" : level[0];
  chrome.action.setBadgeText({ text: abbr, tabId });
  chrome.action.setBadgeBackgroundColor({ color: BADGE_COLORS[level] || "#6b7280", tabId });
}

function cacheResult(url, report) {
  chrome.storage.local.get(["aiss_url_cache", "aiss_scan_history"], (data) => {
    // URL cache (dedup within 5 min)
    const cache = data.aiss_url_cache || {};
    cache[url] = { ts: Date.now(), report };
    // Keep cache from growing unbounded — evict entries older than 1 hour
    const hour = 60 * 60 * 1000;
    for (const key of Object.keys(cache)) {
      if (Date.now() - cache[key].ts > hour) delete cache[key];
    }

    // Scan history (last MAX_HISTORY entries)
    const history = data.aiss_scan_history || [];
    history.unshift({ url, ts: Date.now(), report });
    if (history.length > MAX_HISTORY) history.length = MAX_HISTORY;

    chrome.storage.local.set({ aiss_url_cache: cache, aiss_scan_history: history });
  });
}

function setPending(url, isPending) {
  chrome.storage.local.get(["aiss_pending"], (data) => {
    const pending = data.aiss_pending || {};
    if (isPending) {
      pending[url] = true;
    } else {
      delete pending[url];
    }
    chrome.storage.local.set({ aiss_pending: pending });
  });
}

async function getToken() {
  return new Promise((resolve) => {
    chrome.storage.local.get(["aiss_token"], (data) => resolve(data.aiss_token || null));
  });
}
