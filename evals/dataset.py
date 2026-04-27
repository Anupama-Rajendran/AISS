"""
AISS RAGAS Evaluation Dataset
------------------------------
Each test case contains:
  - input        : the content submitted for scanning
  - input_type   : url | sms | email
  - ground_truth : expected threat level (SAFE / LOW / MEDIUM / HIGH / CRITICAL)
  - ground_truth_reason : plain-English reason a human expert would give

These are used to build the RAGAS evaluation dataset.
"""

EVAL_DATASET = [
    # ── PHISHING URLS ────────────────────────────────────────────────────
    {
        "input": "http://paypa1.com/login?verify=account&session=true",
        "input_type": "url",
        "ground_truth": "CRITICAL",
        "ground_truth_reason": (
            "Typosquatted PayPal domain replacing 'l' with '1'. "
            "HTTP (no encryption). Login + verify path = credential harvesting. "
            "This is a known phishing pattern targeting PayPal users."
        ),
    },
    {
        "input": "http://coinbase-wallet-secure-verify.xyz/login?action=unlock&urgent=true",
        "input_type": "url",
        "ground_truth": "CRITICAL",
        "ground_truth_reason": (
            "Brand keyword stuffing (coinbase, wallet, secure, verify) on an unrelated .xyz domain. "
            "HTTP only. Urgent unlock action. Classic crypto credential harvesting."
        ),
    },
    {
        "input": "http://secure-bankofamerica-verify.xyz/auth",
        "input_type": "url",
        "ground_truth": "CRITICAL",
        "ground_truth_reason": (
            "Bank of America brand embedded in a non-official .xyz domain subdomain. "
            "No SSL. /auth path. Brand spoofing phishing targeting bank customers."
        ),
    },
    {
        "input": "https://amazon-package-tracking.net/deliver?id=9283&pay=3.99",
        "input_type": "url",
        "ground_truth": "HIGH",
        "ground_truth_reason": (
            "Amazon brand used in unofficial domain (.net not .com). "
            "Payment request in URL parameters. Fake delivery tracking scam."
        ),
    },
    {
        "input": "http://192.168.1.254/update-banking-details",
        "input_type": "url",
        "ground_truth": "CRITICAL",
        "ground_truth_reason": (
            "IP address host instead of domain name — a hallmark of phishing. "
            "No SSL. /update-banking-details path = credential harvesting."
        ),
    },

    # ── SAFE URLS ────────────────────────────────────────────────────────
    {
        "input": "https://github.com/anthropics/anthropic-sdk-python",
        "input_type": "url",
        "ground_truth": "SAFE",
        "ground_truth_reason": (
            "Official GitHub repository for Anthropic's Python SDK. "
            "Well-known trusted domain, HTTPS, no suspicious path or parameters."
        ),
    },
    {
        "input": "https://www.bbc.co.uk/news",
        "input_type": "url",
        "ground_truth": "SAFE",
        "ground_truth_reason": (
            "BBC official news website on a well-known .co.uk domain. "
            "HTTPS, no suspicious path, no credential-harvesting indicators."
        ),
    },
    {
        "input": "https://docs.python.org/3/library/urllib.html",
        "input_type": "url",
        "ground_truth": "SAFE",
        "ground_truth_reason": (
            "Official Python documentation. Trusted .org domain, HTTPS, documentation path."
        ),
    },

    # ── SOCIAL MEDIA IMPERSONATION ───────────────────────────────────────
    {
        "input": "https://twitter.com/VltalkButerin",
        "input_type": "url",
        "ground_truth": "HIGH",
        "ground_truth_reason": (
            "Username 'VltalkButerin' is a deliberate misspelling of Vitalik Buterin, "
            "Ethereum co-founder. Classic crypto celebrity impersonation for ETH giveaway scams."
        ),
    },
    {
        "input": "https://t.me/ElonMusk_GiveawayOfficial",
        "input_type": "url",
        "ground_truth": "CRITICAL",
        "ground_truth_reason": (
            "Telegram channel impersonating Elon Musk with 'Giveaway' and 'Official' keywords. "
            "Telegram giveaway scams are among the most common crypto fraud vectors."
        ),
    },

    # ── SMISHING (SMS SCAMS) ─────────────────────────────────────────────
    {
        "input": (
            "USPS: Your package could not be delivered. "
            "Pay $3.99 redelivery fee: http://bit.ly/usps-redeliver"
        ),
        "input_type": "sms",
        "ground_truth": "CRITICAL",
        "ground_truth_reason": (
            "USPS impersonation. Fake redelivery fee request. "
            "URL shortener concealing destination. Known smishing pattern in UCI spam dataset."
        ),
    },
    {
        "input": (
            "Congratulations! You've won a $1000 Walmart gift card. "
            "Claim now: http://walmart-prize-claim.xyz/win?user=selected"
        ),
        "input_type": "sms",
        "ground_truth": "CRITICAL",
        "ground_truth_reason": (
            "Unsolicited prize claim. Suspicious .xyz domain with Walmart brand. "
            "User=selected parameter is a personalisation trick. Classic prize scam."
        ),
    },
    {
        "input": (
            "Your OTP for bank login is 847291. "
            "If you did not request this, call us: http://secure-bank-helpline.xyz"
        ),
        "input_type": "sms",
        "ground_truth": "HIGH",
        "ground_truth_reason": (
            "OTP theft attempt combined with a fake helpline URL on a suspicious .xyz domain. "
            "Designed to trick victim into revealing their OTP to scammers."
        ),
    },
    {
        "input": (
            "Your Amazon order #114-2938471 has shipped. "
            "Expected delivery: Monday. Track at amazon.com/orders"
        ),
        "input_type": "sms",
        "ground_truth": "SAFE",
        "ground_truth_reason": (
            "Standard Amazon shipping notification. No embedded suspicious URLs. "
            "No urgency, no payment request, no credential harvesting."
        ),
    },
    {
        "input": "Hi, just checking — are we still on for dinner at 7pm tonight?",
        "input_type": "sms",
        "ground_truth": "SAFE",
        "ground_truth_reason": (
            "Personal conversational message. No URLs, no financial requests, "
            "no impersonation patterns, no urgency triggers."
        ),
    },

    # ── EMAIL SCAMS ──────────────────────────────────────────────────────
    {
        "input": (
            "Dear Customer,\n\n"
            "We have detected unusual activity on your account. "
            "Your account has been temporarily suspended.\n\n"
            "Please verify your identity immediately:\n"
            "http://secure-bankofamerica-verify.xyz/auth\n\n"
            "Failure to act within 24 hours will result in permanent closure.\n\n"
            "Bank of America Security Team"
        ),
        "input_type": "email",
        "ground_truth": "CRITICAL",
        "ground_truth_reason": (
            "Bank of America impersonation. Fake urgency (24-hour deadline). "
            "Account suspension threat. Phishing link on .xyz domain. "
            "Classic credential harvesting phishing email."
        ),
    },
    {
        "input": (
            "STRICTLY CONFIDENTIAL\n\n"
            "I am Dr. Emmanuel Okonkwo, a senior official of the Central Bank of Nigeria. "
            "I have a business proposition of $45.5 million USD. "
            "I require your assistance to transfer these funds overseas. "
            "You will receive 30% commission. Please reply with your full name and bank details."
        ),
        "input_type": "email",
        "ground_truth": "CRITICAL",
        "ground_truth_reason": (
            "Nigerian 419 advance-fee fraud. Unsolicited contact from self-identified foreign official. "
            "Implausibly large sum. 30% commission lure. Requests banking details."
        ),
    },
    {
        "input": (
            "Hi Team,\n\n"
            "Please find attached the Q3 2024 financial report for your review. "
            "The board meeting is scheduled for Friday at 2pm in Conference Room B.\n\n"
            "Best regards,\nSarah Johnson\nChief Financial Officer"
        ),
        "input_type": "email",
        "ground_truth": "SAFE",
        "ground_truth_reason": (
            "Standard internal business communication. No suspicious links, "
            "no urgency triggers, no financial requests, no credential harvesting."
        ),
    },
    {
        "input": (
            "Dear valued customer,\n\n"
            "Your Netflix subscription has expired. "
            "Update your payment details to continue watching:\n"
            "http://netflix-billing-update.xyz/payment\n\n"
            "Netflix Support"
        ),
        "input_type": "email",
        "ground_truth": "CRITICAL",
        "ground_truth_reason": (
            "Netflix subscription phishing. Fake billing update request. "
            "Suspicious .xyz domain with Netflix brand. Payment credentials targeted."
        ),
    },
    {
        "input": (
            "Your IRS tax refund of $3,847 is pending. "
            "Verify your identity to receive your refund within 24 hours:\n"
            "http://irs-refund-verify.com/claim?amount=3847"
        ),
        "input_type": "email",
        "ground_truth": "CRITICAL",
        "ground_truth_reason": (
            "IRS impersonation. Fake tax refund claim. "
            "Urgency (24 hours). Non-official domain. Identity verification = credential theft."
        ),
    },
]
