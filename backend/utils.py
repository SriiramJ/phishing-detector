# ================================================================
# utils.py  –  AI Phishing Detector  |  Utility Functions
# ================================================================

import re
import logging
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

# ── 1. URL Extraction ──────────────────────────────────────────

URL_PATTERN = re.compile(r"https?://[^\s\"'<>\]]+", re.IGNORECASE)

def extract_urls(text: str) -> list[str]:
    return list(set(URL_PATTERN.findall(text)))


# ── 2. Trusted Brand Registry ─────────────────────────────────
#
# Maps every known brand to its COMPLETE set of legitimate sending
# domains (including regional variants, subdomains, CDNs).
# A sender/URL that matches one of these is TRUSTED — not phishing.

BRAND_REGISTRY: dict[str, set[str]] = {
    "amazon": {
        "amazon.com", "amazon.in", "amazon.co.uk", "amazon.de",
        "amazon.fr", "amazon.co.jp", "amazon.ca", "amazon.com.au",
        "amazon.com.br", "amazon.com.mx", "amazon.es", "amazon.it",
        "amazon.nl", "amazon.pl", "amazon.se", "amazon.sg",
        "amazon.ae", "amazon.sa", "amazon.com.tr",
        "amazonses.com",        # Amazon SES (transactional email)
        "amazonaws.com",        # AWS infrastructure
        "amazon-adsystem.com",  # Amazon ads
        "images-amazon.com",    # Amazon CDN
        "ssl-images-amazon.com",
        "media-amazon.com",
        "primevideo.com",
        "audible.com",
        "goodreads.com",
        "zappos.com",
        "wholefoodsmarket.com",
    },
    "flipkart": {
        "flipkart.com", "flipkartmail.com", "fkimg.com",
        "flipkart.net", "myntra.com", "jabong.com",
        "cleartrip.com",        # Flipkart subsidiary
    },
    "google": {
        "google.com", "google.co.in", "google.co.uk", "google.de",
        "google.fr", "google.co.jp", "google.ca", "google.com.au",
        "google.es", "google.it", "google.com.br", "google.com.mx",
        "gmail.com", "googlemail.com", "youtube.com",
        "googleapis.com", "googleusercontent.com",
        "googlevideo.com", "gstatic.com", "ggpht.com",
        "google-analytics.com", "googletagmanager.com",
        "googleadservices.com", "doubleclick.net",
        "chromium.org", "android.com",
    },
    "microsoft": {
        "microsoft.com", "outlook.com", "hotmail.com", "live.com",
        "msn.com", "bing.com", "azure.com", "office.com",
        "office365.com", "sharepoint.com", "onedrive.com",
        "skype.com", "teams.microsoft.com", "xbox.com",
        "microsoftonline.com", "windows.com", "windowsupdate.com",
        "visualstudio.com", "github.com",
    },
    "apple": {
        "apple.com", "icloud.com", "me.com", "mac.com",
        "itunes.com", "icloud-content.com", "mzstatic.com",
        "apple-cloudkit.com",
    },
    "paypal": {
        "paypal.com", "paypal.co.uk", "paypal.de", "paypal.fr",
        "paypal.com.au", "paypal.ca", "paypal.in",
        "paypalobjects.com",    # PayPal CDN/assets
    },
    "facebook": {
        "facebook.com", "fb.com", "fbcdn.net", "instagram.com",
        "whatsapp.com", "messenger.com", "oculus.com",
        "meta.com", "workplace.com",
    },
    "netflix": {
        "netflix.com", "nflximg.com", "nflxvideo.net",
        "nflxext.com", "nflxso.net",
    },
    "ebay": {
        "ebay.com", "ebay.co.uk", "ebay.de", "ebay.fr",
        "ebay.com.au", "ebay.ca", "ebay.in",
        "ebaystatic.com", "ebayimg.com",
    },
    "twitter": {
        "twitter.com", "x.com", "t.co", "twimg.com",
    },
    "linkedin": {
        "linkedin.com", "licdn.com",
    },
    "dropbox": {
        "dropbox.com", "dropboxstatic.com", "dropboxusercontent.com",
    },
    "zoom": {
        "zoom.us", "zoom.com", "zoomgov.com",
    },
    "slack": {
        "slack.com", "slack-edge.com", "slack-imgs.com",
    },
    "shopify": {
        "shopify.com", "myshopify.com", "shopifycdn.com",
    },
    "stripe": {
        "stripe.com", "stripe.network",
    },
    "github": {
        "github.com", "githubusercontent.com", "githubassets.com",
    },
    "adobe": {
        "adobe.com", "adobecc.com", "adobelogin.com",
    },
    "chase": {
        "chase.com", "jpmorganchase.com",
    },
    "wellsfargo": {
        "wellsfargo.com", "wf.com",
    },
    "citibank": {
        "citibank.com", "citi.com",
    },
    "irs": {
        "irs.gov",
    },
}

# Flat set of ALL trusted domains for O(1) lookup
ALL_TRUSTED_DOMAINS: set[str] = set()
for _domains in BRAND_REGISTRY.values():
    ALL_TRUSTED_DOMAINS.update(_domains)

# Map: brand_name → set of trusted domains (for impersonation check)
BRAND_TO_TRUSTED: dict[str, set[str]] = {
    brand: domains for brand, domains in BRAND_REGISTRY.items()
}


# ── 3. Domain Utilities ────────────────────────────────────────

# Multi-part TLDs that need 3 parts to get the real root domain
MULTI_PART_TLDS = {
    "co.uk", "co.in", "co.jp", "co.au", "co.nz", "co.za",
    "co.kr", "co.id", "co.th", "co.il", "co.br",
    "com.au", "com.br", "com.mx", "com.ar", "com.co",
    "com.sg", "com.hk", "com.tw", "com.tr", "com.sa",
    "com.eg", "com.ng", "com.pk", "com.bd",
    "org.uk", "net.au", "gov.uk", "gov.in", "gov.au",
    "ac.uk", "edu.au",
}

def get_root_domain(hostname: str) -> str:
    """
    Extract the registrable root domain, handling multi-part TLDs.
    Examples:
      secure.paypal.com        → paypal.com
      login.amazon.co.uk       → amazon.co.uk
      paypal.com.evil.xyz      → evil.xyz   ← correctly NOT paypal.com
      accounts.google.com      → google.com
    """
    hostname = hostname.lower().strip(".")
    parts = hostname.split(".")
    if len(parts) < 2:
        return hostname

    # Check for multi-part TLD (e.g. co.uk, com.au)
    if len(parts) >= 3:
        two_part_tld = ".".join(parts[-2:])
        if two_part_tld in MULTI_PART_TLDS:
            return ".".join(parts[-3:])  # e.g. amazon.co.uk

    return ".".join(parts[-2:])  # e.g. paypal.com


def is_trusted_domain(hostname: str) -> bool:
    """Return True if hostname belongs to a known legitimate domain."""
    root = get_root_domain(hostname)
    return root in ALL_TRUSTED_DOMAINS or hostname in ALL_TRUSTED_DOMAINS


def get_impersonated_brand(hostname: str, full_url: str) -> str | None:
    """
    Detect brand impersonation: brand name appears in the URL
    but the actual domain is NOT the brand's real domain.

    Returns the impersonated brand name, or None if legitimate.

    Examples:
      amazon.com/orders          → None  (real Amazon)
      amazon.co.uk/orders        → None  (real Amazon UK)
      amazon.com.evil.xyz/login  → "amazon"  (fake!)
      secure-amazon-login.tk     → "amazon"  (fake!)
      amazon-support.com         → "amazon"  (fake!)
    """
    root = get_root_domain(hostname)
    full_lower = full_url.lower()

    for brand, trusted_domains in BRAND_TO_TRUSTED.items():
        # Brand name must appear somewhere in the URL
        if brand not in full_lower:
            continue
        # If the root domain IS a trusted domain → legitimate
        if root in trusted_domains:
            return None
        # Brand appears but root domain is NOT trusted → impersonation
        return brand

    return None


# ── 4. URL Risk Scoring ────────────────────────────────────────

SUSPICIOUS_TLDS = {
    ".xyz", ".ru", ".tk", ".ml", ".ga", ".cf", ".gq",
    ".top", ".click", ".link", ".work", ".loan", ".win",
    ".download", ".stream", ".gdn", ".racing", ".review",
    ".country", ".kim", ".science", ".party", ".trade",
    ".pw", ".cc", ".mobi", ".name",
    ".online", ".site", ".website", ".space",
}

SUSPICIOUS_URL_PATTERNS = [
    re.compile(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"),          # Raw IP address
    re.compile(r"@"),                                              # Credential trick
    re.compile(r"(redirect|returnurl|goto|url=https?)", re.I),    # Open redirect
    re.compile(r"[a-z0-9\-]{35,}"),                               # Very long random token
    re.compile(r"\.php\?.*=|\.asp\?.*=", re.I),                   # Script with params
]


def score_single_url(url: str) -> float:
    """Score one URL for phishing risk. Returns float in [0.0, 1.0]."""
    risk = 0.0
    try:
        parsed   = urlparse(url)
        hostname = (parsed.hostname or "").lower()
        full_url = url.lower()
        root     = get_root_domain(hostname)

        # ── Trusted domain → near-zero risk ───────────────────
        if is_trusted_domain(hostname):
            return 0.02

        # ── Brand impersonation (highest signal) ───────────────
        impersonated = get_impersonated_brand(hostname, full_url)
        if impersonated:
            risk += 0.70
            logger.info(f"Brand impersonation detected: '{impersonated}' in {hostname}")

        # ── HTTP (not HTTPS) ──────────────────────────────────
        if url.startswith("http://"):
            risk += 0.15

        # ── Suspicious TLD ────────────────────────────────────
        for tld in SUSPICIOUS_TLDS:
            if hostname.endswith(tld):
                risk += 0.35
                break

        # ── URL length ────────────────────────────────────────
        if len(url) > 100:
            risk += 0.15
        elif len(url) > 75:
            risk += 0.08

        # ── Subdomain depth ───────────────────────────────────
        dot_count = hostname.count(".")
        if dot_count >= 4:
            risk += 0.20
        elif dot_count == 3:
            risk += 0.10

        # ── Suspicious URL patterns ───────────────────────────
        for pattern in SUSPICIOUS_URL_PATTERNS:
            if pattern.search(full_url):
                risk += 0.12
                break

        # ── Numeric-heavy hostname ────────────────────────────
        if hostname:
            digit_ratio = sum(c.isdigit() for c in hostname) / len(hostname)
            if digit_ratio > 0.4:
                risk += 0.20

        # ── Hyphen-heavy domain ───────────────────────────────
        if hostname.count("-") >= 3:
            risk += 0.15

    except Exception:
        risk += 0.10

    return min(risk, 1.0)


def score_urls(urls: list[str]) -> float:
    if not urls:
        return 0.0
    scores = [score_single_url(u) for u in urls]
    max_score = max(scores)
    high_risk_count = sum(1 for s in scores if s >= 0.35)
    bonus = min(high_risk_count * 0.05, 0.15)
    return min(max_score + bonus, 1.0)


# ── 5. Sender Domain Scoring ───────────────────────────────────

def score_sender(sender: str) -> float:
    """
    Analyze sender email address for spoofing/impersonation.
    Returns risk score in [0.0, 1.0].

    Legitimate senders like no-reply@amazon.com score 0.
    Fake senders like support@amazon.com.evil.xyz score high.
    """
    if not sender or "@" not in sender:
        return 0.0

    sender_lower = sender.lower().strip()
    try:
        local, domain = sender_lower.rsplit("@", 1)
        root = get_root_domain(domain)

        # ── Trusted sender domain → zero risk ─────────────────
        if is_trusted_domain(domain):
            return 0.0

        risk = 0.0

        # ── Brand impersonation in sender domain ───────────────
        impersonated = get_impersonated_brand(domain, f"http://{domain}")
        if impersonated:
            risk += 0.80
            logger.info(f"Sender impersonation: '{impersonated}' in {domain}")
            return min(risk, 1.0)

        # ── Suspicious TLD in sender domain ───────────────────
        for tld in SUSPICIOUS_TLDS:
            if domain.endswith(tld):
                risk += 0.40
                break

        # ── Many subdomains in sender ──────────────────────────
        if domain.count(".") >= 3:
            risk += 0.20

        # ── Numeric-heavy local part ───────────────────────────
        if sum(c.isdigit() for c in local) >= 5:
            risk += 0.15

        # ── Very long random-looking local part ───────────────
        if len(local) > 20 and re.search(r"[0-9]", local):
            risk += 0.10

    except Exception:
        pass

    return min(risk, 1.0)


# ── 6. Text Preprocessing ─────────────────────────────────────

def clean_text(text: str, max_chars: int = 1024) -> str:
    text = re.sub(r"[^\x20-\x7E\n]", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:max_chars]


# ── 7. Decision Engine ─────────────────────────────────────────

def combine_scores(
    nlp_score: float,
    url_score: float,
    sender_score: float = 0.0,
    sender_trusted: bool = False,
) -> tuple[str, float]:
    """
    Fuse NLP + URL + sender scores into a final verdict.

    Weights:  NLP 50% | URL 35% | Sender 15%

    Thresholds:
      >= 0.58  → Phishing
      >= 0.30  → Suspicious
      <  0.30  → Safe

    Trust override:
      If sender_trusted=True (real Amazon, Google, etc.) AND
      url_score is low, cap the verdict at Suspicious max —
      prevents flagging legitimate marketing emails as Phishing.

    Hard escalation:
      If url_score >= 0.65 or sender_score >= 0.60 → at least Suspicious.
    """
    weighted = (nlp_score * 0.50) + (url_score * 0.35) + (sender_score * 0.15)

    # Hard escalation: strong individual signal
    if url_score >= 0.65 and weighted < 0.30:
        weighted = max(weighted, 0.30)
    if sender_score >= 0.60 and weighted < 0.30:
        weighted = max(weighted, 0.30)

    # Trust dampening: verified sender + clean URLs → reduce false positives
    if sender_trusted and url_score < 0.30:
        weighted = min(weighted, 0.54)  # Cap just below Phishing threshold

    if weighted >= 0.58:
        label = "Phishing"
    elif weighted >= 0.30:
        label = "Suspicious"
    else:
        label = "Safe"

    logger.info(
        f"Scores — NLP:{nlp_score:.3f} URL:{url_score:.3f} "
        f"Sender:{sender_score:.3f} Trusted:{sender_trusted} "
        f"Weighted:{weighted:.3f} → {label}"
    )
    return label, round(float(weighted), 4)
