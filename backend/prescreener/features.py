"""
Feature engineering for the pre-screener classifier.
Combines TF-IDF text features with hand-crafted structural features
so the model works well even on very short inputs (URLs, SMS).
"""
from __future__ import annotations
import re
import numpy as np
from urllib.parse import urlparse


# ── Structural feature extractors (input-type-aware) ──────────────────────────

_URL_RE = re.compile(r"https?://[^\s\"'<>]+|www\.[^\s\"'<>]+", re.I)
_IP_RE  = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")

SUSPICIOUS_TLDS = {".xyz",".tk",".ml",".ga",".cf",".gq",".top",".click",
                   ".loan",".work",".date",".racing",".win",".download",".zip"}
SHORTENERS      = {"bit.ly","tinyurl.com","t.co","goo.gl","ow.ly","is.gd",
                   "buff.ly","adf.ly","bc.vc","shorte.st","rb.gy","cutt.ly"}

URGENCY_RE = re.compile(
    r"\b(urgent|act now|immediately|suspended|locked|verify|expire|click here"
    r"|account will be|limited time|final notice|response required)\b", re.I)
PRIZE_RE   = re.compile(
    r"\b(won|winner|prize|lottery|congratulations|claim|reward|selected)\b", re.I)
PAYMENT_RE = re.compile(
    r"\b(pay|payment|fee|invoice|overdue|card details|bank account|wire transfer)\b", re.I)
CRED_RE    = re.compile(
    r"\b(password|otp|pin|cvv|credit card|social security|ssn|date of birth)\b", re.I)


def structural_features(text: str, input_type: str) -> np.ndarray:
    """
    Returns a 1-D float array of 15 hand-crafted features.
    These complement TF-IDF which misses URL structure.
    """
    t = text.lower()
    urls = _URL_RE.findall(text)

    # URL-specific signals
    has_http       = int(text.startswith("http://") or "http://" in text)
    has_https      = int("https://" in text.lower())
    has_shortener  = int(any(s in t for s in SHORTENERS))
    has_ip_host    = 0
    has_sus_tld    = 0
    url_count      = len(urls)
    has_at_trick   = int("@" in text and "http" in t)

    for url in urls[:3]:
        try:
            p = urlparse(url if "://" in url else "http://" + url)
            host = p.hostname or ""
            if _IP_RE.match(host):
                has_ip_host = 1
            tld = "." + host.split(".")[-1] if "." in host else ""
            if tld in SUSPICIOUS_TLDS:
                has_sus_tld = 1
        except Exception:
            pass

    # Linguistic signals (work for email + SMS)
    has_urgency  = int(bool(URGENCY_RE.search(text)))
    has_prize    = int(bool(PRIZE_RE.search(text)))
    has_payment  = int(bool(PAYMENT_RE.search(text)))
    has_cred_req = int(bool(CRED_RE.search(text)))
    char_count   = min(len(text) / 500.0, 1.0)   # normalised 0-1
    exclamation  = min(text.count("!") / 5.0, 1.0)
    all_caps_ratio = sum(1 for c in text if c.isupper()) / max(len(text), 1)

    return np.array([
        has_http, has_https, has_shortener, has_ip_host, has_sus_tld,
        min(url_count / 3.0, 1.0), has_at_trick,
        has_urgency, has_prize, has_payment, has_cred_req,
        char_count, exclamation, all_caps_ratio,
        1.0 if input_type == "url" else 0.0,
    ], dtype=np.float32)


FEATURE_DIM = 15
