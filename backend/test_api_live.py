# ================================================================
# test_api_live.py  -  AI Phishing Detector
# Sends real HTTP requests to the running FastAPI server.
# Run AFTER starting the server with start_backend.bat
#
# Usage:  py -3.14 test_api_live.py
# ================================================================

import json
import urllib.request
import urllib.error

BASE = "http://localhost:5000"

def post(path, payload):
    data = json.dumps(payload).encode()
    req  = urllib.request.Request(
        BASE + path,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read())

def get(path):
    with urllib.request.urlopen(BASE + path, timeout=10) as r:
        return json.loads(r.read())

PASS = "[PASS]"
FAIL = "[FAIL]"
errors = []

def check(label, condition, detail=""):
    if condition:
        print(f"  {PASS}  {label}")
    else:
        print(f"  {FAIL}  {label}  {detail}")
        errors.append(label)

print("\n--- Live API Tests (server must be running) ---\n")

# ── Health check ─────────────────────────────────────────────
try:
    r = get("/")
    check("GET / returns status ok", r.get("status") == "ok", str(r))
except Exception as e:
    print(f"  [FAIL]  Cannot reach server: {e}")
    print("  Make sure the backend is running: start_backend.bat")
    raise SystemExit(1)

# ── Safe email ───────────────────────────────────────────────
r = post("/analyze", {
    "subject": "Team lunch tomorrow",
    "sender":  "alice@company.com",
    "body":    "Hi everyone, lunch is at noon in the cafeteria. See you there!",
    "urls":    ["https://calendar.google.com/event/123"]
})
print(f"  Safe email   -> {r['label']} ({r['confidence']*100:.1f}%)  nlp={r['nlp_score']}  url={r['url_score']}")
check("Safe email returns valid label", r["label"] in ("Safe", "Suspicious", "Phishing"))
check("Safe email has confidence field", isinstance(r["confidence"], float))

# ── Phishing email ───────────────────────────────────────────
r = post("/analyze", {
    "subject": "URGENT: Your account has been suspended!",
    "sender":  "security@paypal.com.evil.xyz",
    "body":    "Dear customer, your PayPal account has been suspended due to unusual activity. Verify your account immediately or lose access. Click here to confirm your identity and update your payment details.",
    "urls":    [
        "http://paypal.com.verify-account.xyz/login?token=abc123",
        "http://192.168.1.1/phish/confirm",
    ]
})
print(f"  Phishing email -> {r['label']} ({r['confidence']*100:.1f}%)  nlp={r['nlp_score']}  url={r['url_score']}  sender={r.get('sender_score', 'n/a')}")
check("Phishing email detected as Phishing or Suspicious", r["label"] in ("Phishing", "Suspicious"))
check("Phishing confidence > 0.3", r["confidence"] > 0.3)

# ── Suspicious email ─────────────────────────────────────────
r = post("/analyze", {
    "subject": "You have been selected! Confirm now",
    "sender":  "promo@deals.top",
    "body":    "Congratulations! You have been selected for a limited time offer. Click the link to verify and claim your prize.",
    "urls":    ["http://deals.top/claim?id=winner123"]
})
print(f"  Suspicious email -> {r['label']} ({r['confidence']*100:.1f}%)  nlp={r['nlp_score']}  url={r['url_score']}")
check("Suspicious email detected", r["label"] in ("Suspicious", "Phishing"))

# ── Empty body error ─────────────────────────────────────────
try:
    post("/analyze", {"subject": "", "sender": "", "body": "", "urls": []})
    check("Empty email returns 422", False, "Expected HTTPException")
except urllib.error.HTTPError as e:
    check("Empty email returns 422", e.code == 422, f"got {e.code}")

# ── Summary ──────────────────────────────────────────────────
print()
if errors:
    print(f"RESULT: {len(errors)} test(s) FAILED: {errors}")
else:
    print("RESULT: All live API tests PASSED.")
