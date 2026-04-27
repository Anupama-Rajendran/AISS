"""
Known brand list for impersonation detection.
Each entry: canonical domain → brand name.
"""

KNOWN_BRANDS: dict[str, str] = {
    # Financial
    "paypal.com": "PayPal",
    "paypal.me": "PayPal",
    "chase.com": "Chase Bank",
    "bankofamerica.com": "Bank of America",
    "wellsfargo.com": "Wells Fargo",
    "citibank.com": "Citibank",
    "hsbc.com": "HSBC",
    "barclays.co.uk": "Barclays",
    "revolut.com": "Revolut",
    "venmo.com": "Venmo",
    "cashapp.com": "Cash App",
    "stripe.com": "Stripe",
    "zelle.com": "Zelle",
    # E-commerce
    "amazon.com": "Amazon",
    "amazon.co.uk": "Amazon UK",
    "ebay.com": "eBay",
    "walmart.com": "Walmart",
    "target.com": "Target",
    "aliexpress.com": "AliExpress",
    # Tech / Social
    "google.com": "Google",
    "gmail.com": "Gmail",
    "microsoft.com": "Microsoft",
    "outlook.com": "Outlook",
    "live.com": "Microsoft",
    "apple.com": "Apple",
    "icloud.com": "Apple iCloud",
    "facebook.com": "Facebook",
    "instagram.com": "Instagram",
    "twitter.com": "Twitter/X",
    "x.com": "Twitter/X",
    "linkedin.com": "LinkedIn",
    "netflix.com": "Netflix",
    "spotify.com": "Spotify",
    "dropbox.com": "Dropbox",
    # Government / Services
    "irs.gov": "IRS",
    "gov.uk": "UK Government",
    "usps.com": "USPS",
    "ups.com": "UPS",
    "fedex.com": "FedEx",
    "dhl.com": "DHL",
    # Crypto
    "coinbase.com": "Coinbase",
    "binance.com": "Binance",
    "kraken.com": "Kraken",
}

# Suspicious TLDs commonly used in scam domains
SUSPICIOUS_TLDS = {
    ".xyz", ".tk", ".ml", ".ga", ".cf", ".gq", ".top", ".click",
    ".loan", ".work", ".date", ".racing", ".win", ".download",
    ".stream", ".gdn", ".bid", ".trade", ".review", ".accountant",
    ".science", ".party", ".faith", ".zip", ".mov",
}

# URL shorteners that can hide destination
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "adf.ly", "bc.vc", "shorte.st", "short.io",
    "tiny.cc", "rb.gy", "cutt.ly", "rebrand.ly",
}
