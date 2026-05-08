// ================================================================
// background.js  –  AI Phishing Detector  |  Service Worker (MV3)
//
// Why fetch happens here and NOT in content.js:
//   Chrome MV3 blocks http:// fetches from content scripts running
//   on https:// pages (mixed-content policy). The service worker
//   has no such restriction and can freely reach http://localhost.
// ================================================================

const BACKEND_URL = "http://localhost:5000/analyze";

// In-memory store: { [tabId]: analysisResult }
const tabResults = {};

// ── Message Router ────────────────────────────────────────────
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {

  // content.js → background: fetch backend and return result
  if (message.type === "ANALYZE") {
    fetch(BACKEND_URL, {
      method:  "POST",
      headers: { "Content-Type": "application/json" },
      body:    JSON.stringify(message.data),
    })
      .then((res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return res.json();
      })
      .then((result) => {
        // Cache result for popup
        if (sender.tab?.id) tabResults[sender.tab.id] = result;
        sendResponse(result);
      })
      .catch((err) => {
        console.error("[BG] Fetch error:", err.message);
        sendResponse({ error: err.message });
      });

    return true; // Keep message channel open for async sendResponse
  }

  // content.js → background: store result (sent after banner injected)
  if (message.type === "ANALYSIS_RESULT" && sender.tab?.id) {
    tabResults[sender.tab.id] = message.data;
    return;
  }

  // popup.js → background: return cached result for active tab
  if (message.type === "GET_RESULT") {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      sendResponse(tabResults[tabs[0]?.id] ?? null);
    });
    return true;
  }
});

// ── Tab Cleanup ───────────────────────────────────────────────
chrome.tabs.onRemoved.addListener((tabId) => {
  delete tabResults[tabId];
});

console.log("[PhishingDetector] Background service worker started.");
