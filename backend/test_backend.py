# ================================================================
# test_backend.py  -  AI Phishing Detector  |  Validation Suite
# Run:  py -3.14 test_backend.py
# ================================================================
import sys, os, ast
sys.path.insert(0, os.path.dirname(__file__))

PASS = "[PASS]"
FAIL = "[FAIL]"
errors = []

def check(label, condition, detail=""):
    if condition:
        print(f"  {PASS}  {label}")
    else:
        print(f"  {FAIL}  {label}  {detail}")
        errors.append(label)

# ── 1. Syntax checks ──────────────────────────────────────────
print("\n--- Syntax Checks ---")
for fname in ["utils.py", "model.py", "main.py"]:
    try:
        with open(fname, encoding="utf-8") as f:
            ast.parse(f.read())
        check(f"{fname} syntax", True)
    except SyntaxError as e:
        check(f"{fname} syntax", False, str(e))

# ── 2. Domain utility tests ───────────────────────────────────
print("\n--- Domain Utility Tests ---")
from utils import get_root_domain, is_trusted_domain, get_impersonated_brand

check("amazon.com root",          get_root_domain("amazon.com") == "amazon.com")
check("amazon.co.uk root",        get_root_domain("amazon.co.uk") == "amazon.co.uk")
check("secure.amazon.co.uk root", get_root_domain("secure.amazon.co.uk") == "amazon.co.uk")
check("paypal.com.evil.xyz root", get_root_domain("paypal.com.evil.xyz") == "evil.xyz")
check("login.amazon.com root",    get_root_domain("login.amazon.com") == "amazon.com")

check("amazon.com trusted",       is_trusted_domain("amazon.com"))
check("amazon.co.uk trusted",     is_trusted_domain("amazon.co.uk"))
check("flipkart.com trusted",     is_trusted_domain("flipkart.com"))
check("google.com trusted",       is_trusted_domain("google.com"))
check("evil.xyz NOT trusted",     not is_trusted_domain("evil.xyz"))
check("amazon.evil.xyz NOT trusted", not is_trusted_domain("amazon.evil.xyz"))

check("real amazon.com → no impersonation",
      get_impersonated_brand("amazon.com", "https://amazon.com/orders") is None)
check("real amazon.co.uk → no impersonation",
      get_impersonated_brand("amazon.co.uk", "https://amazon.co.uk/orders") is None)
check("amazon.com.evil.xyz → impersonation",
      get_impersonated_brand("amazon.com.evil.xyz", "https://amazon.com.evil.xyz/login") == "amazon")
check("secure-amazon-login.tk → impersonation",
      get_impersonated_brand("secure-amazon-login.tk", "https://secure-amazon-login.tk") == "amazon")
check("flipkart.com.phish.ru → impersonation",
      get_impersonated_brand("flipkart.com.phish.ru", "https://flipkart.com.phish.ru") == "flipkart")

# ── 3. URL scoring tests ──────────────────────────────────────
print("\n--- URL Scoring Tests ---")
from utils import score_single_url, score_urls

s = score_single_url("https://amazon.com/orders/123")
check("Real amazon.com URL scores < 0.10", s < 0.10, f"got {s:.3f}")

s = score_single_url("https://www.amazon.co.uk/gp/orders")
check("Real amazon.co.uk URL scores < 0.10", s < 0.10, f"got {s:.3f}")

s = score_single_url("https://flipkart.com/track/order123")
check("Real flipkart.com URL scores < 0.10", s < 0.10, f"got {s:.3f}")

s = score_single_url("http://amazon.com.verify-login.xyz/account")
check("Fake amazon URL scores >= 0.60", s >= 0.60, f"got {s:.3f}")

s = score_single_url("http://flipkart.com.phish.ru/login")
check("Fake flipkart URL scores >= 0.60", s >= 0.60, f"got {s:.3f}")

s = score_single_url("http://paypal.com.evil.xyz/login?verify=1")
check("Fake paypal URL scores >= 0.60", s >= 0.60, f"got {s:.3f}")

s = score_single_url("https://google.com/search?q=test")
check("Real google.com URL scores < 0.10", s < 0.10, f"got {s:.3f}")

check("Empty URL list = 0.0", score_urls([]) == 0.0)

# ── 4. Sender scoring tests ───────────────────────────────────
print("\n--- Sender Scoring Tests ---")
from utils import score_sender

s = score_sender("no-reply@amazon.com")
check("Real Amazon sender scores 0.0", s == 0.0, f"got {s:.3f}")

s = score_sender("order-update@flipkart.com")
check("Real Flipkart sender scores 0.0", s == 0.0, f"got {s:.3f}")

s = score_sender("support@amazon.com.evil.xyz")
check("Fake Amazon sender scores >= 0.70", s >= 0.70, f"got {s:.3f}")

s = score_sender("noreply@flipkart.com.phish.ru")
check("Fake Flipkart sender scores >= 0.70", s >= 0.70, f"got {s:.3f}")

s = score_sender("security@paypal.com.verify.tk")
check("Fake PayPal sender scores >= 0.70", s >= 0.70, f"got {s:.3f}")

# ── 5. Heuristic scorer tests ─────────────────────────────────
print("\n--- Heuristic Scorer Tests ---")
from model import _heuristic_score

# Legitimate Amazon order confirmation
amazon_legit = (
    "Your Amazon order has been placed. Order #112-3456789. "
    "Your order has shipped. Estimated delivery: Tomorrow. "
    "Track your package. View your order. Order total: $29.99."
)
s = _heuristic_score(amazon_legit, sender="no-reply@amazon.com", sender_trusted=True)
check("Legit Amazon order email heuristic < 0.25", s < 0.25, f"got {s:.3f}")

# Legitimate Flipkart order confirmation
flipkart_legit = (
    "Your Flipkart order has been confirmed. Order #FK-987654. "
    "Items ordered: 2. Order total: ₹1,499. "
    "Track your order. Expected delivery in 3-5 days."
)
s = _heuristic_score(flipkart_legit, sender="noreply@flipkartmail.com", sender_trusted=True)
check("Legit Flipkart order email heuristic < 0.25", s < 0.25, f"got {s:.3f}")

# Phishing email impersonating Amazon
amazon_phish = (
    "URGENT: Your Amazon account has been suspended due to unusual activity. "
    "Verify your account immediately or your account will be closed. "
    "Click here immediately to confirm your identity and update your payment method. "
    "Failure to verify within 24 hours will result in permanent suspension."
)
s = _heuristic_score(amazon_phish, sender="security@amazon.com.evil.xyz", sender_trusted=False)
check("Fake Amazon phishing heuristic >= 0.40", s >= 0.40, f"got {s:.3f}")

# Generic phishing
phish = "URGENT: Verify your account immediately! Click here to confirm your identity or your account will be suspended."
safe  = "Hi, just checking in about the meeting tomorrow. Let me know if 3pm works."
ph = _heuristic_score(phish)
sf = _heuristic_score(safe)
check("Phishing text scores higher than safe text", ph > sf, f"phish={ph:.3f} safe={sf:.3f}")
check("Phishing text score >= 0.30", ph >= 0.30, f"got {ph:.3f}")
check("Safe text score < 0.25",      sf < 0.25,  f"got {sf:.3f}")

# ── 6. Decision engine tests ──────────────────────────────────
print("\n--- Decision Engine Tests ---")
from utils import combine_scores

label, conf = combine_scores(0.85, 0.90, 0.80, False)
check("High scores → Phishing", label == "Phishing", f"got {label}")

label, conf = combine_scores(0.40, 0.30, 0.10, False)
check("Medium scores → Suspicious", label == "Suspicious", f"got {label}")

label, conf = combine_scores(0.05, 0.02, 0.00, True)
check("Low scores + trusted → Safe", label == "Safe", f"got {label}")

# Trusted sender with medium NLP (legit marketing email) → max Suspicious
label, conf = combine_scores(0.65, 0.02, 0.00, True)
check("Trusted sender + medium NLP → not Phishing", label != "Phishing", f"got {label}")

# Fake sender → escalate even with low NLP
label, conf = combine_scores(0.10, 0.02, 0.80, False)
check("Fake sender (0.80) → at least Suspicious", label in ("Suspicious", "Phishing"), f"got {label}")

# ── 7. FastAPI schema tests ───────────────────────────────────
print("\n--- FastAPI Schema Tests ---")
from main import EmailRequest, AnalysisResponse

req = EmailRequest(subject="Test", sender="a@b.com", body="Hello", urls=["http://x.com"])
check("EmailRequest parses correctly", req.subject == "Test")

resp = AnalysisResponse(
    label="Phishing", confidence=0.87, nlp_score=0.9,
    url_score=0.8, sender_score=0.5, sender_trusted=False, url_count=2
)
check("AnalysisResponse builds correctly", resp.label == "Phishing")

# ── 8. End-to-end tests ───────────────────────────────────────
print("\n--- End-to-End Tests ---")
from model import classifier
from utils import score_urls, extract_urls

# E2E: Fake Amazon phishing email
phish_body = "Dear customer, your Amazon account has been suspended. Verify now: http://amazon.com.evil.xyz/login?verify=1"
nlp  = classifier.predict(phish_body, sender="security@amazon.com.evil.xyz", sender_trusted=False)
urls = extract_urls(phish_body)
uscr = score_urls(urls)
sscr = score_sender("security@amazon.com.evil.xyz")
lbl, conf = combine_scores(nlp, uscr, sscr, False)
check("Fake Amazon phishing detected", lbl in ("Phishing", "Suspicious"),
      f"got {lbl} nlp={nlp:.3f} url={uscr:.3f} sender={sscr:.3f}")
print(f"  Fake Amazon: {lbl} confidence={conf:.4f}  nlp={nlp:.4f}  url={uscr:.4f}  sender={sscr:.4f}")

# E2E: Real Amazon order confirmation
legit_body = (
    "Your Amazon order #112-3456789 has been placed. "
    "Your order has shipped. Estimated delivery: Tomorrow. "
    "Track your package at amazon.com/orders. Order total: $29.99."
)
nlp2  = classifier.predict(legit_body, sender="no-reply@amazon.com", sender_trusted=True)
urls2 = extract_urls(legit_body)
uscr2 = score_urls(urls2)
sscr2 = score_sender("no-reply@amazon.com")
lbl2, conf2 = combine_scores(nlp2, uscr2, sscr2, True)
check("Real Amazon order email not Phishing", lbl2 != "Phishing",
      f"got {lbl2} nlp={nlp2:.3f} url={uscr2:.3f} sender={sscr2:.3f}")
print(f"  Real Amazon: {lbl2} confidence={conf2:.4f}  nlp={nlp2:.4f}  url={uscr2:.4f}  sender={sscr2:.4f}")

# ── Summary ───────────────────────────────────────────────────
print()
if errors:
    print(f"RESULT: {len(errors)} test(s) FAILED: {errors}")
    sys.exit(1)
else:
    print(f"RESULT: All tests PASSED.")
