"""
Email Feature Extractor
Rule-based heuristics for email body analysis.
"""
import re
from agents.extractors.brands import KNOWN_BRANDS
from agents.extractors.url_extractor import extract_url_features

# Regex patterns
EMAIL_ADDR_RE = re.compile(r"[\w.+-]+@([\w.-]+\.\w+)")
URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
DISPLAY_NAME_RE = re.compile(r'"?([^"<]+)"?\s*<([^>]+)>')

URGENCY_PHRASES = [
    "act now", "immediate action", "account suspended", "account will be closed",
    "verify immediately", "click here now", "limited time", "expires today",
    "expires in 24 hours", "urgent", "your account has been compromised",
    "unusual sign-in", "unusual activity", "login attempt", "security alert",
    "confirm your identity", "update your information", "we noticed",
    "your account will be", "action required", "final notice", "last chance",
    "response required", "failure to respond", "your password",
    "suspend", "suspended", "deactivated", "locked",
]

FINANCIAL_REQUEST_PHRASES = [
    "wire transfer", "bank transfer", "send money", "gift card",
    "itunes card", "google play card", "bitcoin", "crypto",
    "western union", "moneygram", "pay now", "payment required",
    "invoice attached", "overdue payment", "tax refund", "claim your refund",
]

PERSONAL_INFO_REQUESTS = [
    "social security", "ssn", "date of birth", "mother's maiden",
    "credit card", "card number", "cvv", "bank account",
    "routing number", "password", "pin number", "verify your identity",
    "confirm your details", "update your details",
]

FREE_MONEY_PHRASES = [
    "you have won", "you've won", "congratulations", "selected winner",
    "lottery", "prize", "inheritance", "million dollar", "claim your prize",
    "free gift", "reward waiting", "unclaimed funds",
]


def _extract_sender_domain(from_header: str) -> tuple[str | None, str | None]:
    """
    Parse the From header. Returns (display_name, sender_domain).
    Handles both 'Name <email@domain.com>' and plain 'email@domain.com'.
    """
    if not from_header:
        return None, None
    match = DISPLAY_NAME_RE.search(from_header)
    if match:
        display_name = match.group(1).strip()
        email_addr = match.group(2).strip()
        domain_match = EMAIL_ADDR_RE.search(email_addr)
        return display_name, domain_match.group(1).lower() if domain_match else None
    domain_match = EMAIL_ADDR_RE.search(from_header)
    return None, domain_match.group(1).lower() if domain_match else None


def _check_sender_brand_mismatch(display_name: str | None, sender_domain: str | None) -> str | None:
    """
    If display name mentions a known brand but sender domain doesn't match, flag it.
    e.g. display='PayPal Security' but sender_domain='randomdomain.xyz'
    """
    if not display_name or not sender_domain:
        return None
    name_lower = display_name.lower()
    for canonical_domain, brand_name in KNOWN_BRANDS.items():
        brand_root = brand_name.lower()
        canonical_root = canonical_domain.split(".")[0]
        if brand_root in name_lower or canonical_root in name_lower:
            if not (sender_domain == canonical_domain or sender_domain.endswith("." + canonical_domain)):
                return brand_name
    return None


def _find_phrases(text: str, phrase_list: list[str]) -> list[str]:
    text_lower = text.lower()
    return [p for p in phrase_list if p in text_lower]


def extract_email_features(raw_email: str, from_header: str = "") -> dict:
    """
    Extract structured features from an email body + optional From header.
    """
    features = {
        "from_header": from_header,
        "display_name": None,
        "sender_domain": None,
        "sender_brand_mismatch": None,
        "embedded_urls": [],
        "url_features": [],         # url_extractor results for each link
        "urgency_phrases": [],
        "financial_request_phrases": [],
        "personal_info_requests": [],
        "free_money_phrases": [],
        "has_credential_request": False,
        "has_financial_request": False,
        "has_free_money_claim": False,
        "grammar_error_signals": False,
        "suspicious_attachments_mentioned": False,
        "red_flags": [],
    }

    display_name, sender_domain = _extract_sender_domain(from_header)
    features["display_name"] = display_name
    features["sender_domain"] = sender_domain

    # Sender mismatch
    mismatch_brand = _check_sender_brand_mismatch(display_name, sender_domain)
    if mismatch_brand:
        features["sender_brand_mismatch"] = mismatch_brand
        features["red_flags"].append(
            f"Sender display name references '{mismatch_brand}' but email domain '{sender_domain}' does not match"
        )

    # Extract embedded URLs
    urls = URL_RE.findall(raw_email)
    features["embedded_urls"] = urls[:10]  # cap at 10
    for url in urls[:5]:  # analyze top 5
        url_feat = extract_url_features(url)
        features["url_features"].append(url_feat)
        features["red_flags"].extend(
            [f"[Link: {url[:60]}] {flag}" for flag in url_feat.get("red_flags", [])]
        )

    # Urgency
    urgency = _find_phrases(raw_email, URGENCY_PHRASES)
    features["urgency_phrases"] = urgency
    if urgency:
        features["red_flags"].append(f"Urgency language detected: {', '.join(urgency[:3])}")

    # Financial requests
    financial = _find_phrases(raw_email, FINANCIAL_REQUEST_PHRASES)
    features["financial_request_phrases"] = financial
    if financial:
        features["has_financial_request"] = True
        features["red_flags"].append(f"Financial request detected: {', '.join(financial[:3])}")

    # Personal info requests
    personal = _find_phrases(raw_email, PERSONAL_INFO_REQUESTS)
    features["personal_info_requests"] = personal
    if personal:
        features["has_credential_request"] = True
        features["red_flags"].append(f"Personal/credential information requested: {', '.join(personal[:3])}")

    # Free money / prize claims
    free_money = _find_phrases(raw_email, FREE_MONEY_PHRASES)
    features["free_money_phrases"] = free_money
    if free_money:
        features["has_free_money_claim"] = True
        features["red_flags"].append(f"Lottery/prize/free money claim: {', '.join(free_money[:3])}")

    # Grammar error signals — look for common patterns in scam emails
    grammar_signals = [
        r"\bkindly\b",                    # "Kindly click" — very common in scam emails
        r"\bdear (customer|user|friend|sir|madam)\b",
        r"we (has|have) (detect|notice|found) (a |an )?unusual",
        r"your (account|id) (has been|have been) (suspend|block|lock|comprom)",
        r"click (the )?below link",
        r"revert back",
        r"do the needful",
    ]
    for pattern in grammar_signals:
        if re.search(pattern, raw_email, re.IGNORECASE):
            features["grammar_error_signals"] = True
            features["red_flags"].append("Grammar/phrasing pattern typical of scam emails detected")
            break

    # Suspicious attachment mentions
    attach_keywords = ["attachment", ".exe", ".zip password", "open the file", "download and run"]
    if any(k in raw_email.lower() for k in attach_keywords):
        features["suspicious_attachments_mentioned"] = True
        features["red_flags"].append("Suspicious attachment or file download mentioned")

    return features
