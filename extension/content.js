// ================================================================
// content.js  –  AI Phishing Detector  |  Gmail Content Script
//
// Responsibilities:
//   1. Watch Gmail DOM for email-open events (MutationObserver)
//   2. Extract subject, sender, body, and URLs from the open email
//   3. POST data to the Python backend at localhost:5000/analyze
//   4. Inject a color-coded label banner into the Gmail UI
//   5. Notify background.js so the popup can show the result
// ================================================================

const LABEL_ID = "phishing-detector-label";

// Track the last analyzed email subject to prevent duplicate calls
let lastSubject = null;

// ── 1. URL Extractor ─────────────────────────────────────────
/**
 * Pulls every http/https URL out of a raw HTML or text string.
 * De-duplicates results before returning.
 */
function extractURLs(text) {
  const pattern = /https?:\/\/[^\s"'<>\]]+/gi;
  return [...new Set(text.match(pattern) || [])];
}

// ── 2. Email Data Extractor ───────────────────────────────────
/**
 * Reads the currently open Gmail email and returns a plain object
 * with subject, sender, body text, and all embedded URLs.
 * Returns null if no email is open.
 */
function extractEmailData() {
  // Gmail renders the subject in an <h2 class="hP"> element
  const subjectEl = document.querySelector("h2.hP");
  const subject   = subjectEl?.innerText?.trim() ?? "";

  // Sender address lives in a <span class="gD"> with an "email" attribute
  const senderEl = document.querySelector("span.gD");
  const sender   = senderEl?.getAttribute("email") ?? senderEl?.innerText?.trim() ?? "";

  // The email body is inside div.a3s.aiL
  const bodyEl   = document.querySelector("div.a3s.aiL");
  const body     = bodyEl?.innerText?.trim() ?? "";
  const bodyHTML = bodyEl?.innerHTML ?? "";

  if (!body && !subject) return null; // Nothing open yet

  const urls = extractURLs(bodyHTML + " " + body);

  return { subject, sender, body, urls };
}

// ── 3. Label Banner Injector ──────────────────────────────────
/**
 * Builds a styled banner and inserts it DIRECTLY BELOW the subject
 * line inside the open Gmail email.
 *
 * Gmail DOM structure (simplified):
 *
 *   div.ha   ← email header block
 *     h2.hP  ← subject text   ← we insert AFTER this
 *     div.gE ← sender/meta row
 *   div.a3s.aiL ← email body
 *
 * Insertion priority:
 *   1. After h2.hP (subject)  — most accurate
 *   2. Before div.gE (sender row) inside the header
 *   3. Before the first div.gs (message body wrapper)
 *   4. Before div.a3s.aiL (raw body) as last resort
 *
 * @param {string} label      - "Safe" | "Suspicious" | "Phishing"
 * @param {number} confidence - float 0–1
 */
function injectLabel(label, confidence) {
  // Remove any stale banner first
  document.getElementById(LABEL_ID)?.remove();

  const themes = {
    Safe:       { bg: "#e6f4ea", border: "#34a853", color: "#1e7e34", icon: "✅" },
    Suspicious: { bg: "#fff8e1", border: "#fbbc04", color: "#856404", icon: "⚠️" },
    Phishing:   { bg: "#fce8e6", border: "#ea4335", color: "#c5221f", icon: "🚨" },
    Error:      { bg: "#f1f3f4", border: "#9aa0a6", color: "#5f6368", icon: "⚙️" },
  };

  const theme = themes[label] ?? themes.Safe;
  const pct   = (confidence * 100).toFixed(1);
  const confText = label === "Error"
    ? "Backend unavailable — start the Python server"
    : `Confidence: ${pct}%`;

  // Build banner element
  const banner = document.createElement("div");
  banner.id = LABEL_ID;
  banner.innerHTML = `
    <span class="pd-icon">${theme.icon}</span>
    <span class="pd-title">AI Phishing Detector:</span>
    <span class="pd-label">${label}</span>
    <span class="pd-conf">${confText}</span>
    <button class="pd-close" title="Dismiss">✕</button>
  `;
  Object.assign(banner.style, {
    background: theme.bg,
    border:     `1px solid ${theme.border}`,
    color:      theme.color,
  });

  // ── Insertion: directly below the subject line ────────────
  //
  // Priority 1: h2.hP is the subject element — insert the banner
  // as the next sibling so it sits immediately below the subject.
  const subjectEl = document.querySelector("h2.hP");
  if (subjectEl && subjectEl.parentNode) {
    subjectEl.parentNode.insertBefore(banner, subjectEl.nextSibling);
    console.log("[PhishingDetector] Inserted after h2.hP (subject line)");

  // Priority 2: div.ha is the header container — prepend inside it
  // so the banner appears right below the subject heading.
  } else {
    const headerBlock =
      document.querySelector("div.ha")  ??
      document.querySelector("div.hP")  ??
      document.querySelector("div.adn.ads");

    if (headerBlock) {
      // Insert after the first child (which is usually the subject)
      const firstChild = headerBlock.firstElementChild;
      if (firstChild) {
        headerBlock.insertBefore(banner, firstChild.nextSibling);
      } else {
        headerBlock.prepend(banner);
      }
      console.log("[PhishingDetector] Inserted inside header block");

    // Priority 3: before the message body wrapper
    } else {
      const bodyEl =
        document.querySelector("div.a3s.aiL") ??
        document.querySelector("div.gs");

      if (bodyEl && bodyEl.parentNode) {
        bodyEl.parentNode.insertBefore(banner, bodyEl);
        console.log("[PhishingDetector] Inserted before email body (fallback)");
      } else {
        // Last resort — append to the document body so it's always visible
        document.body.prepend(banner);
        console.log("[PhishingDetector] Inserted at document top (last resort)");
      }
    }
  }

  // Dismiss button
  banner.querySelector(".pd-close")?.addEventListener("click", () => banner.remove());

  console.log(`[PhishingDetector] Label: ${label} (${pct}%)`);
}

// ── 4. Backend API Call ───────────────────────────────────────
// In Chrome MV3, content scripts on https:// pages cannot directly
// fetch http://localhost (mixed-content block). We send the data to
// background.js which makes the fetch and returns the result.
async function analyzeEmail(data) {
  console.log(`[PhishingDetector] Analyzing: "${data.subject}" | URLs: ${data.urls.length}`);

  chrome.runtime.sendMessage({ type: "ANALYZE", data }, (response) => {
    if (chrome.runtime.lastError) {
      console.error("[PhishingDetector] Runtime error:", chrome.runtime.lastError.message);
      injectLabel("Error", 0);
      return;
    }
    if (!response || response.error) {
      console.error("[PhishingDetector] Backend error:", response?.error ?? "No response");
      injectLabel("Error", 0);
      return;
    }
    console.log("[PhishingDetector] API response:", response);
    injectLabel(response.label, response.confidence);
    chrome.runtime.sendMessage({ type: "ANALYSIS_RESULT", data: response });
  });
}

// ── 5. Main Check ─────────────────────────────────────────────
/**
 * Called on every DOM mutation. Extracts email data only when a
 * new email is open (subject changed) to avoid redundant API calls.
 */
function checkAndAnalyze() {
  const data = extractEmailData();
  if (!data) return;
  if (data.subject === lastSubject) return; // Same email — skip

  lastSubject = data.subject;
  analyzeEmail(data);
}

// ── 6. MutationObserver ───────────────────────────────────────
// Gmail is a SPA — we watch the entire body for DOM changes that
// indicate the user has opened or switched to a different email.
const observer = new MutationObserver(checkAndAnalyze);

observer.observe(document.body, { childList: true, subtree: true });

// Run once immediately in case an email is already open on load
checkAndAnalyze();

console.log("[PhishingDetector] Content script active on Gmail.");
