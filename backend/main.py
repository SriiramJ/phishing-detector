# ================================================================
# main.py  –  AI Phishing Detector  |  FastAPI Backend
# ================================================================

import logging
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, ConfigDict

from model import classifier
from utils import (
    score_urls, score_sender, combine_scores,
    extract_urls, is_trusted_domain, get_root_domain,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger(__name__)

app = FastAPI(title="AI Phishing Detector API", version="2.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
    allow_credentials=False,
)


class EmailRequest(BaseModel):
    subject: str = ""
    sender:  str = ""
    body:    str = ""
    urls:    list[str] = []
    model_config = ConfigDict(extra="ignore")


class AnalysisResponse(BaseModel):
    label:          str
    confidence:     float
    nlp_score:      float
    url_score:      float
    sender_score:   float
    sender_trusted: bool
    url_count:      int


@app.get("/")
def health_check():
    return {"status": "ok", "message": "AI Phishing Detector API is running."}


@app.post("/analyze", response_model=AnalysisResponse)
def analyze_email(request: EmailRequest):
    full_text = " ".join(filter(None, [
        request.subject,
        request.subject,   # subject weighted double — high signal
        request.sender,
        request.body,
    ])).strip()

    if not full_text:
        raise HTTPException(status_code=422, detail="Email content is empty.")

    # ── Determine if sender is a verified trusted brand ────────
    sender_trusted = False
    if request.sender and "@" in request.sender:
        try:
            domain = request.sender.lower().rsplit("@", 1)[1]
            sender_trusted = is_trusted_domain(domain)
        except Exception:
            pass

    logger.info(
        f"Analyzing | subject='{request.subject[:60]}' | "
        f"sender='{request.sender}' | trusted={sender_trusted} | "
        f"urls={len(request.urls)}"
    )

    # ── NLP inference ──────────────────────────────────────────
    nlp_score = classifier.predict(
        full_text,
        sender=request.sender,
        sender_trusted=sender_trusted,
    )
    logger.info(f"NLP score: {nlp_score:.4f}")

    # ── URL scoring ────────────────────────────────────────────
    inline_urls = extract_urls(request.body)
    all_urls    = list(set(request.urls + inline_urls))
    url_score   = score_urls(all_urls)
    logger.info(f"URL score: {url_score:.4f}  ({len(all_urls)} URLs)")

    # ── Sender domain scoring ──────────────────────────────────
    sender_score = score_sender(request.sender)
    logger.info(f"Sender score: {sender_score:.4f}")

    # ── Decision engine ────────────────────────────────────────
    label, confidence = combine_scores(
        nlp_score, url_score, sender_score, sender_trusted
    )
    logger.info(f"Decision: {label}  confidence={confidence:.4f}")

    return AnalysisResponse(
        label=label,
        confidence=confidence,
        nlp_score=round(nlp_score, 4),
        url_score=round(url_score, 4),
        sender_score=round(sender_score, 4),
        sender_trusted=sender_trusted,
        url_count=len(all_urls),
    )
