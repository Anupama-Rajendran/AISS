"""
SMS Feature Extractor
Rule-based heuristics for SMS/text message analysis.
"""
import re
from agents.extractors.brands import KNOWN_BRANDS, URL_SHORTENERS
from agents.extractors.url_extractor import extract_url_features

URL_RE = re.compile(r"https?://[^\s]+|www\.[^\s]+", re.IGNORECASE)

# Impersonated senders common in SMS scams
SMS_IMPERSONATION_KEYWORDS = {
    # Delivery
    "usps", "ups", "fedex", "dhl", "royal mail", "parcel", "package", "delivery",
    "shipment", "courier", "tracking",
    # Banks
    "bank", "banking", "chase", "wells fargo", "barclays", "hsbc", "citibank",
    "paypal", "venmo", "cashapp", "zelle",
    # Government
    "irs", "hmrc", "tax", "refund", "government", "social security", "medicare",
    "unemployment", "stimulus",
    # Telecom
    "att", "verizon", "t-mobile", "tmobile", "vodafone", "o2", "ee",
    # Tech
    "apple", "microsoft", "google", "amazon", "netflix",
}

URGENCY_TRIGGERS = [
    "act now", "urgent", "immediately", "asap", "right away",
    "expires in", "within 24 hours", "within 48 hours", "today only",
    "last chance", "final notice", "account suspended", "account locked",
    "account will be closed", "limited time", "respond now",
    "your account", "verify now", "confirm now", "click now",
    "failure to", "if you do not", "will be charged", "avoid",
]

PRIZE_SCAM_PHRASES = [
    "you have won", "you've won", "winner", "prize", "lottery",
    "selected", "congratulations", "claim your", "free gift",
    "reward", "£1000", "$1000", "cash prize", "voucher",
]

OTP_THEFT_PHRASES = [
    "otp", "one time password", "verification code", "security code",
    "share the code", "do not share", "never share", "enter the code",
    "6-digit", "4-digit",
]

PAYMENT_REQUEST_PHRASES = [
    "pay now", "payment due", "overdue", "invoice", "fee",
    "customs fee", "delivery fee", "release fee", "processing fee",
    "small fee", "card details", "credit card", "debit card",
    "bank details", "account number", "sort code",
]


def _find_phrases(text: str, phrase_list: list[str]) -> list[str]:
    text_lower = text.lower()
    return [p for p in phrase_list if p in text_lower]


def _detect_impersonation(text: str) -> list[str]:
    text_lower = text.lower()
    return [kw for kw in SMS_IMPERSONATION_KEYWORDS if kw in text_lower]


def extract_sms_features(sms_text: str) -> dict:
    """
    Extract structured features from an SMS message.
    """
    features = {
        "raw_text": sms_text,
        "char_count": len(sms_text),
        "embedded_urls": [],
        "url_features": [],
        "has_url_shortener": False,
        "urgency_triggers": [],
        "prize_scam_phrases": [],
        "otp_theft_phrases": [],
        "payment_request_phrases": [],
        "impersonation_keywords": [],
        "has_credential_request": False,
        "has_payment_request": False,
        "has_prize_claim": False,
        "has_urgency": False,
        "red_flags": [],
    }

    text = sms_text

    # Extract URLs
    urls = URL_RE.findall(text)
    # Normalize www. links
    normalized_urls = [u if u.startswith("http") else "http://" + u for u in urls]
    features["embedded_urls"] = normalized_urls[:5]

    for url in normalized_urls[:3]:
        url_feat = extract_url_features(url)
        features["url_features"].append(url_feat)
        # Flag shorteners in SMS specifically — very common pattern
        parsed_host = url_feat.get("hostname", "")
        if parsed_host in URL_SHORTENERS or any(parsed_host.endswith("." + s) for s in URL_SHORTENERS):
            features["has_url_shortener"] = True
        features["red_flags"].extend(
            [f"[URL] {flag}" for flag in url_feat.get("red_flags", [])]
        )

    if features["has_url_shortener"]:
        features["red_flags"].insert(0, "URL shortener in SMS — destination is hidden, common in smishing attacks")

    # Impersonation
    impersonated = _detect_impersonation(text)
    features["impersonation_keywords"] = impersonated
    if impersonated:
        features["red_flags"].append(
            f"SMS references known brand/service: {', '.join(impersonated[:3])} — possible impersonation"
        )

    # Urgency
    urgency = _find_phrases(text, URGENCY_TRIGGERS)
    features["urgency_triggers"] = urgency
    if urgency:
        features["has_urgency"] = True
        features["red_flags"].append(f"Urgency trigger(s) found: {', '.join(urgency[:3])}")

    # Prize/lottery scam
    prize = _find_phrases(text, PRIZE_SCAM_PHRASES)
    features["prize_scam_phrases"] = prize
    if prize:
        features["has_prize_claim"] = True
        features["red_flags"].append(f"Lottery/prize language detected: {', '.join(prize[:3])}")

    # OTP theft
    otp = _find_phrases(text, OTP_THEFT_PHRASES)
    features["otp_theft_phrases"] = otp
    if otp:
        features["has_credential_request"] = True
        features["red_flags"].append(f"OTP/verification code referenced: {', '.join(otp[:3])} — possible OTP theft attempt")

    # Payment request
    payment = _find_phrases(text, PAYMENT_REQUEST_PHRASES)
    features["payment_request_phrases"] = payment
    if payment:
        features["has_payment_request"] = True
        features["red_flags"].append(f"Payment/fee request found: {', '.join(payment[:3])}")

    # Suspicious: SMS asking to call back a number (callback scam)
    callback_re = re.search(r"call\s+(back\s+)?(\+?[\d\s\-\(\)]{7,})", text, re.IGNORECASE)
    if callback_re:
        features["red_flags"].append(f"SMS requests callback to phone number — possible callback scam")

    # Very short SMS with just a link — high smishing signal
    if normalized_urls and len(text.strip()) < 80:
        features["red_flags"].append("Very short SMS containing only a link — common smishing pattern")

    return features
