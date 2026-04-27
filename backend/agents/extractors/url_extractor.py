"""
URL Feature Extractor
Rule-based heuristics that run before Claude to provide grounded features.
"""
import re
from urllib.parse import urlparse, unquote
from difflib import SequenceMatcher

from agents.extractors.brands import KNOWN_BRANDS, SUSPICIOUS_TLDS, URL_SHORTENERS


# Regex: detect IP address as host (e.g. http://192.168.1.1/login)
IP_HOST_RE = re.compile(
    r"^(\d{1,3}\.){3}\d{1,3}$"
)

# Regex: detect hex/unicode encoded characters in URL (obfuscation)
OBFUSCATION_RE = re.compile(r"%[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}")

# Credential-related path keywords
CREDENTIAL_PATHS = {
    "login", "signin", "sign-in", "account", "verify", "secure",
    "update", "confirm", "auth", "password", "credential", "wallet",
    "banking", "payment", "checkout", "billing",
}

# Suspicious keywords in domain or path
SUSPICIOUS_KEYWORDS = {
    "free", "prize", "winner", "claim", "gift", "reward", "lucky",
    "urgent", "limited", "expire", "suspend", "alert", "warning",
    "unusual", "activity", "locked", "unusual-activity",
}


def _get_root_domain(hostname: str) -> tuple[str, str]:
    """Return (root_domain, tld) from a hostname like 'sub.paypa1.com'."""
    parts = hostname.lower().split(".")
    if len(parts) >= 2:
        tld = "." + parts[-1]
        root = parts[-2]
        return root, tld
    return hostname, ""


def _typosquatting_check(hostname: str) -> tuple[str | None, float]:
    """
    Compare the root domain against all known brand domains.
    Returns (brand_name, similarity_score) for the closest match if suspicious.
    Returns (None, 0.0) if no lookalike found.
    """
    root, _ = _get_root_domain(hostname)
    best_brand = None
    best_score = 0.0

    for canonical_domain, brand_name in KNOWN_BRANDS.items():
        canonical_root = canonical_domain.split(".")[0]
        score = SequenceMatcher(None, root, canonical_root).ratio()
        # Exact match on canonical domain = legitimate, skip
        if hostname == canonical_domain or hostname.endswith("." + canonical_domain):
            return None, 0.0
        if score > best_score:
            best_score = score
            best_brand = brand_name

    # Only flag if very close but not exact (0.75–0.99 range = likely lookalike)
    if 0.75 <= best_score < 1.0:
        return best_brand, best_score
    return None, 0.0


def _check_brand_in_subdomain(hostname: str) -> str | None:
    """Check if a known brand name appears in a subdomain (e.g. paypal.scam.com)."""
    for canonical_domain, brand_name in KNOWN_BRANDS.items():
        brand_root = canonical_domain.split(".")[0]
        # If brand root is in subdomain but the actual domain is different
        if brand_root in hostname and not (
            hostname == canonical_domain or hostname.endswith("." + canonical_domain)
        ):
            return brand_name
    return None


def extract_url_features(url: str) -> dict:
    """
    Extract structured features from a URL using rule-based heuristics.
    Returns a dict that gets passed to the Analyzer Agent prompt.
    """
    features = {
        "raw_url": url,
        "has_ssl": False,
        "hostname": None,
        "root_domain": None,
        "tld": None,
        "is_ip_host": False,
        "is_url_shortener": False,
        "suspicious_tld": False,
        "typosquatting_brand": None,
        "typosquatting_score": 0.0,
        "brand_in_subdomain": None,
        "credential_path_keywords": [],
        "suspicious_domain_keywords": [],
        "has_obfuscation": False,
        "excessive_subdomains": False,
        "path_depth": 0,
        "has_at_symbol": False,       # e.g. http://paypal.com@evil.com
        "has_double_slash_redirect": False,
        "red_flags": [],
    }

    try:
        parsed = urlparse(url if "://" in url else "http://" + url)
        hostname = parsed.hostname or ""
        path = parsed.path or ""

        features["has_ssl"] = parsed.scheme == "https"
        features["hostname"] = hostname
        features["path_depth"] = len([p for p in path.split("/") if p])

        root, tld = _get_root_domain(hostname)
        features["root_domain"] = root
        features["tld"] = tld

        # IP host
        if IP_HOST_RE.match(hostname):
            features["is_ip_host"] = True
            features["red_flags"].append("URL uses raw IP address instead of domain name")

        # URL shortener
        if hostname in URL_SHORTENERS or any(hostname.endswith("." + s) for s in URL_SHORTENERS):
            features["is_url_shortener"] = True
            features["red_flags"].append(f"URL shortener detected ({hostname}) — true destination hidden")

        # Suspicious TLD
        if tld in SUSPICIOUS_TLDS:
            features["suspicious_tld"] = True
            features["red_flags"].append(f"Suspicious TLD '{tld}' commonly used in scam domains")

        # Typosquatting
        brand, score = _typosquatting_check(hostname)
        if brand:
            features["typosquatting_brand"] = brand
            features["typosquatting_score"] = round(score, 2)
            features["red_flags"].append(
                f"Domain '{hostname}' is a likely lookalike of {brand} (similarity {score:.0%})"
            )

        # Brand name in subdomain
        subdomain_brand = _check_brand_in_subdomain(hostname)
        if subdomain_brand and not brand:  # don't double-report
            features["brand_in_subdomain"] = subdomain_brand
            features["red_flags"].append(
                f"Brand '{subdomain_brand}' appears in subdomain of unrelated domain"
            )

        # No SSL
        if not features["has_ssl"]:
            features["red_flags"].append("No SSL (HTTP not HTTPS) — connection is unencrypted")

        # Credential path keywords
        path_lower = (path + "?" + (parsed.query or "")).lower()
        found_cred = [k for k in CREDENTIAL_PATHS if k in path_lower]
        features["credential_path_keywords"] = found_cred
        if found_cred:
            features["red_flags"].append(
                f"Path contains credential-related keyword(s): {', '.join(found_cred)}"
            )

        # Suspicious keywords in domain
        full_domain = hostname.lower()
        found_sus = [k for k in SUSPICIOUS_KEYWORDS if k in full_domain]
        features["suspicious_domain_keywords"] = found_sus
        if found_sus:
            features["red_flags"].append(
                f"Domain contains suspicious keyword(s): {', '.join(found_sus)}"
            )

        # Obfuscation
        if OBFUSCATION_RE.search(url):
            features["has_obfuscation"] = True
            features["red_flags"].append("URL contains encoded/obfuscated characters")

        # Excessive subdomains (more than 3 dots in hostname)
        if hostname.count(".") > 3:
            features["excessive_subdomains"] = True
            features["red_flags"].append("Excessive subdomain nesting — common in phishing URLs")

        # @ symbol trick
        if "@" in parsed.netloc:
            features["has_at_symbol"] = True
            features["red_flags"].append("@ symbol in URL — browser ignores everything before @ (spoofing trick)")

        # Double-slash redirect
        if "//" in path:
            features["has_double_slash_redirect"] = True
            features["red_flags"].append("Double-slash redirect pattern detected in path")

    except Exception as e:
        features["red_flags"].append(f"URL parsing error: {str(e)}")

    return features
