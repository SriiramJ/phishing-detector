# ================================================================
# model.py  –  AI Phishing Detector  |  NLP Classification Model
#
# PRIMARY  : ealvaradob/bert-finetuned-phishing  (HuggingFace)
# FALLBACK : Context-aware keyword + heuristic scorer
# ================================================================

import re
import logging
from utils import clean_text, is_trusted_domain, get_root_domain

logger = logging.getLogger(__name__)

# ── Phishing keyword lists ─────────────────────────────────────

# These phrases are STRONG phishing signals regardless of context
HIGH_RISK_KEYWORDS = [
    "verify your account", "confirm your identity",
    "account has been suspended", "account has been locked",
    "account will be closed", "account will be suspended",
    "unusual activity detected", "suspicious activity on your account",
    "sign in to restore", "restore your account",
    "update your payment method", "update your billing information",
    "enter your password", "confirm your password",
    "your password has expired", "reset your password immediately",
    "security alert", "security warning",
    "limited access", "access has been restricted",
    "act now", "act immediately", "immediate action required",
    "urgent action required", "respond immediately",
    "click here immediately", "click the link below to verify",
    "failure to respond", "failure to verify",
    "wire transfer", "bank transfer", "transfer funds",
    "bitcoin", "cryptocurrency payment", "gift card",
    "itunes card", "google play card", "steam card",
    "send money", "western union", "money gram",
    "inheritance", "next of kin", "million dollars",
    "lottery winner", "you have won", "claim your prize",
    "free money", "unclaimed funds",
    "irs notice", "tax refund pending", "social security suspended",
    "medicare suspended", "government grant",
    "dear account holder", "dear valued customer",
    "your personal information", "confirm your details",
    "verify your details", "update your information",
    "your account information has been compromised",
    "we have detected", "we noticed unusual",
    "your account will be terminated",
    "failure to update", "failure to confirm",
]

# These phrases are medium risk — common in phishing but also in
# legitimate emails. Weight is lower and context is checked.
MEDIUM_RISK_KEYWORDS = [
    "click here", "click below",
    "verify", "validate", "authenticate",
    "credential", "login required",
    "credit card", "debit card", "ssn",
    "limited time offer", "expires soon", "last chance",
    "congratulations", "you have been selected", "winner",
    "prize", "reward",
    "invoice attached", "payment overdue", "past due",
    "delivery failed", "package held", "shipment problem",
    "do not ignore", "do not delete this email",
    "within 24 hours", "within 48 hours",
]

# These phrases indicate a LEGITIMATE transactional email.
# Their presence REDUCES the phishing score.
SAFE_CONTEXT_KEYWORDS = [
    # Order confirmations
    "order confirmation", "order #", "order number",
    "your order has been", "your order was placed",
    "your order has shipped", "your order is on its way",
    "estimated delivery", "track your package",
    "track your order", "view your order",
    "items in your order", "order summary",
    "order total", "items ordered",
    # Shipping / delivery
    "shipped via", "tracking number", "tracking id",
    "out for delivery", "delivered to",
    "expected delivery", "delivery date",
    # Account management (legitimate)
    "welcome to", "thanks for signing up",
    "your subscription", "subscription renewal",
    "receipt for your purchase", "payment received",
    "invoice for your records",
    # Newsletter / marketing (low risk)
    "unsubscribe", "manage preferences", "view in browser",
    "you are receiving this",
    # Password reset (legitimate — user-initiated)
    "you requested a password reset", "password reset link",
    "if you did not request",
]


def _heuristic_score(text: str, sender: str = "", sender_trusted: bool = False) -> float:
    """
    Context-aware keyword heuristic scorer.

    Key improvement over naive keyword matching:
    - Counts SAFE context keywords and uses them to dampen the score.
    - A real Amazon order email has many safe-context phrases that
      cancel out the medium-risk keywords it also contains.
    - A phishing email has high-risk phrases but NO safe-context phrases.
    """
    lower = text.lower()
    score = 0.0

    # ── High-risk keyword hits ─────────────────────────────────
    high_hits = sum(1 for kw in HIGH_RISK_KEYWORDS if kw in lower)
    score += high_hits * 0.14

    # ── Medium-risk keyword hits ───────────────────────────────
    medium_hits = sum(1 for kw in MEDIUM_RISK_KEYWORDS if kw in lower)
    score += medium_hits * 0.05

    # ── Safe context keywords (reduce score) ───────────────────
    safe_hits = sum(1 for kw in SAFE_CONTEXT_KEYWORDS if kw in lower)
    # Each safe-context phrase reduces score — legitimate emails
    # have many of these; phishing emails have none.
    score -= safe_hits * 0.08

    # ── Urgency markers ────────────────────────────────────────
    if text.count("!") >= 4:
        score += 0.10
    if text.count("!") >= 7:
        score += 0.10

    # ── ALL CAPS ratio ─────────────────────────────────────────
    alpha = [c for c in text if c.isalpha()]
    if alpha and sum(1 for c in alpha if c.isupper()) / len(alpha) > 0.40:
        score += 0.12

    # ── Trusted sender dampening ───────────────────────────────
    # If the sender is a verified brand domain, reduce heuristic score
    # because legitimate marketing emails use the same words as phishing.
    if sender_trusted:
        score -= 0.20

    # ── Brand mismatch in text vs sender ──────────────────────
    # Email mentions a brand but sender is NOT from that brand.
    if not sender_trusted:
        brands = [
            "amazon", "flipkart", "paypal", "apple", "microsoft",
            "google", "facebook", "netflix", "ebay", "instagram",
        ]
        sender_lower = sender.lower()
        for brand in brands:
            if brand in lower and brand not in sender_lower:
                score += 0.18
                break

    return max(0.0, min(score, 1.0))


# ── Transformer Model ──────────────────────────────────────────

class PhishingClassifier:
    """
    Fine-tuned BERT phishing classifier with context-aware heuristic fallback.
    """

    MODEL_NAME = "ealvaradob/bert-finetuned-phishing"

    def __init__(self):
        self.pipeline = None
        self._load_model()

    def _load_model(self):
        try:
            from transformers import pipeline
            logger.info(f"Loading phishing model: {self.MODEL_NAME} ...")
            self.pipeline = pipeline(
                task="text-classification",
                model=self.MODEL_NAME,
                top_k=None,
                truncation=True,
                max_length=512,
            )
            logger.info("Phishing model loaded successfully.")
        except Exception as exc:
            logger.warning(f"Model load failed ({exc}). Using heuristic classifier.")
            self.pipeline = None

    def predict(self, text: str, sender: str = "", sender_trusted: bool = False) -> float:
        """
        Returns phishing probability in [0.0, 1.0].

        sender_trusted=True means the sender domain is a verified brand
        (e.g. @amazon.com) — this dampens both the model and heuristic
        scores to prevent false positives on legitimate marketing emails.
        """
        cleaned   = clean_text(text)
        heuristic = _heuristic_score(cleaned, sender, sender_trusted)

        if self.pipeline is not None:
            try:
                results = self.pipeline(cleaned)[0]

                phishing_score = next(
                    (r["score"] for r in results if r["label"] == "LABEL_1"), None
                )
                if phishing_score is None:
                    phishing_score = next(
                        (r["score"] for r in results
                         if r["label"].lower() in ("phishing", "spam", "malicious")),
                        0.5,
                    )

                # Trusted sender: dampen the model score too
                if sender_trusted:
                    phishing_score = phishing_score * 0.55

                # Blend: 65% model + 35% heuristic
                blended = phishing_score * 0.65 + heuristic * 0.35
                logger.info(
                    f"NLP model={phishing_score:.4f}  heuristic={heuristic:.4f}  "
                    f"blended={blended:.4f}  trusted={sender_trusted}"
                )
                return round(max(0.0, blended), 4)

            except Exception as exc:
                logger.error(f"Inference error: {exc}. Using heuristic fallback.")

        logger.info(f"Heuristic score: {heuristic:.4f}")
        return round(max(0.0, heuristic), 4)


# ── Singleton ──────────────────────────────────────────────────
classifier = PhishingClassifier()
