// ================================================================
// popup.js  –  AI Phishing Detector  |  Popup UI Controller
//
// On open, asks background.js for the latest analysis result
// for the active tab and updates the status card accordingly.
// ================================================================

// ── Label → UI mapping ────────────────────────────────────────
const UI_MAP = {
  Safe:       { icon: "✅", cssClass: "safe",       defaultConf: "No threats detected"       },
  Suspicious: { icon: "⚠️", cssClass: "suspicious", defaultConf: "Review this email carefully" },
  Phishing:   { icon: "🚨", cssClass: "phishing",   defaultConf: "Do NOT click any links!"    },
  Error:      { icon: "⚙️", cssClass: "",          defaultConf: "Backend unavailable"         },
};

// ── DOM refs ──────────────────────────────────────────────────
const card      = document.getElementById("status-card");
const iconEl    = document.getElementById("status-icon");
const labelEl   = document.getElementById("status-label");
const confEl    = document.getElementById("status-conf");
const confBar   = document.getElementById("conf-bar");

// ── Update UI with a result object ───────────────────────────
function updateUI(result) {
  if (!result) {
    // No analysis yet for this tab
    iconEl.textContent  = "📧";
    labelEl.textContent = "No Analysis Yet";
    confEl.textContent  = "Open an email in Gmail to analyze";
    confBar.style.width = "0%";
    card.className      = "";
    return;
  }

  const { label, confidence } = result;
  const ui  = UI_MAP[label] ?? UI_MAP.Safe;
  const pct = (confidence * 100).toFixed(1);

  iconEl.textContent  = ui.icon;
  labelEl.textContent = label;
  confEl.textContent  = `Confidence: ${pct}%`;
  confBar.style.width = `${pct}%`;
  card.className      = ui.cssClass;

  console.log(`[Popup] Displaying result: ${label} @ ${pct}%`);
}

// ── Request latest result from background.js ─────────────────
chrome.runtime.sendMessage({ type: "GET_RESULT" }, (response) => {
  updateUI(response ?? null);
});
