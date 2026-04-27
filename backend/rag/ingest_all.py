"""
Master RAG Ingestion Script
----------------------------
Run this once (or nightly via cron) to populate / refresh ChromaDB collections.

Usage:
    python -m rag.ingest_all                    # ingest all available datasets
    python -m rag.ingest_all --source phishtank # ingest only PhishTank
    python -m rag.ingest_all --live             # prefer live APIs over local files
    python -m rag.ingest_all --limit 500        # limit records per source (for dev)
    python -m rag.ingest_all --seed-samples     # seed built-in sample data only

After ingestion, prints a collection summary.
"""
import argparse
import logging
import sys
import os

# Allow running as: python -m rag.ingest_all from backend/
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from pathlib import Path

logging.basicConfig(level=logging.INFO, format="%(levelname)s | %(name)s | %(message)s")
logger = logging.getLogger("ingest_all")

DATA_DIR = Path(__file__).parent.parent.parent / "data" / "raw"
SAMPLES_DIR = Path(__file__).parent.parent.parent / "data" / "samples"


def ingest_phishtank(live: bool, limit: int | None) -> int:
    from rag.ingest.phishtank import ingest_phishtank, ingest_phishtank_via_api
    from core.config import settings

    if live and settings.PHISHTANK_API_KEY:
        logger.info("PhishTank: using live API")
        return ingest_phishtank_via_api(settings.PHISHTANK_API_KEY, limit=limit or 2000)

    json_path = DATA_DIR / "phishtank.json"
    logger.info(f"PhishTank: loading from {json_path}")
    return ingest_phishtank(json_path, limit=limit)


def ingest_urlhaus(live: bool, limit: int | None) -> int:
    from rag.ingest.urlhaus import ingest_urlhaus_api, ingest_urlhaus_csv

    if live:
        logger.info("URLhaus: using live API (no key required)")
        return ingest_urlhaus_api(limit=limit or 1000)

    csv_path = DATA_DIR / "urlhaus.csv"
    logger.info(f"URLhaus: loading from {csv_path}")
    return ingest_urlhaus_csv(csv_path, limit=limit)


def ingest_uci_sms(limit: int | None) -> int:
    from rag.ingest.uci_sms import ingest_uci_sms

    csv_path = DATA_DIR / "uci_sms_spam.csv"
    logger.info(f"UCI SMS: loading from {csv_path}")
    return ingest_uci_sms(csv_path, limit=limit)


def ingest_spamassassin(limit: int | None) -> int:
    from rag.ingest.spamassassin import ingest_spamassassin

    spam_dir = DATA_DIR / "spamassassin" / "spam"
    logger.info(f"SpamAssassin: loading from {spam_dir}")
    return ingest_spamassassin(spam_dir, limit=limit)


def seed_samples() -> dict[str, int]:
    """
    Seed built-in sample data so the pipeline works without downloading datasets.
    Covers representative phishing URLs, spam SMS, and spam email patterns.
    """
    from rag.chroma_client import get_or_create_collection
    from core.config import settings

    logger.info("Seeding sample data...")
    counts = {}

    # --- Phishing URLs sample ---
    url_collection = get_or_create_collection(settings.CHROMA_COLLECTION_PHISHING)
    phishing_samples = [
        # PayPal typosquatting — 'l' replaced with '1', credential harvesting
        ("Phishing URL targeting PayPal. URL: http://paypa1.com/login. Typosquatted domain replacing letter l with digit 1. Confirmed credential harvesting phishing site impersonating PayPal. No HTTPS.", {"source": "PhishTank #SAMPLE-001", "url": "http://paypa1.com/login", "target_brand": "PayPal", "type": "phishing_url"}),
        # Amazon phishing — secure-verify on unofficial domain
        ("Phishing URL targeting Amazon. URL: http://amazon-secure-verify.xyz/account. Brand keyword stuffing on unregistered .xyz domain. Confirmed phishing site impersonating Amazon. Credential harvesting.", {"source": "PhishTank #SAMPLE-002", "url": "http://amazon-secure-verify.xyz/account", "target_brand": "Amazon", "type": "phishing_url"}),
        # Apple iCloud phishing
        ("Phishing URL targeting Apple iCloud. URL: http://icloud-verify.tk/signin. Confirmed credential harvesting page impersonating Apple. Suspicious .tk free domain.", {"source": "PhishTank #SAMPLE-003", "url": "http://icloud-verify.tk/signin", "target_brand": "Apple", "type": "phishing_url"}),
        # Chase Bank phishing
        ("Phishing URL targeting Chase Bank. URL: http://chase-secure-login.xyz/auth. Confirmed bank credential phishing on .xyz domain. No SSL. /auth path harvests banking credentials.", {"source": "PhishTank #SAMPLE-004", "url": "http://chase-secure-login.xyz/auth", "target_brand": "Chase", "type": "phishing_url"}),
        # IP address host — malware / credential harvesting
        ("Malware and phishing URL using raw IP address host. URL: http://192.168.1.100/payload.exe. Threat type: malware. IP address used instead of domain name to evade detection. Tags: trojan, downloader, credential-harvest.", {"source": "URLhaus (abuse.ch)", "url": "http://192.168.1.100/payload.exe", "threat_type": "malware", "type": "malware_url"}),
        # IP address credential harvesting — banking path
        ("Phishing URL using raw IP address host instead of domain name. URL: http://192.0.2.1/update-banking-details. IP address hosting is a known phishing evasion technique. Path /update-banking-details targets financial credentials. No SSL encryption.", {"source": "URLhaus (abuse.ch)", "url": "http://192.0.2.1/update-banking-details", "threat_type": "phishing", "type": "malware_url"}),
        # Netflix billing phishing
        ("Phishing URL targeting Netflix. URL: http://netflix-billing-update.xyz/payment. Credential and payment phishing on suspicious .xyz domain. Confirmed Netflix subscription scam harvesting payment card details.", {"source": "PhishTank #SAMPLE-005", "url": "http://netflix-billing-update.xyz/payment", "target_brand": "Netflix", "type": "phishing_url"}),
        # Microsoft phishing
        ("Phishing URL targeting Microsoft. URL: http://microsoft-account-verify.xyz/login. Office 365 credential harvesting phishing site on .xyz domain.", {"source": "PhishTank #SAMPLE-006", "url": "http://microsoft-account-verify.xyz/login", "target_brand": "Microsoft", "type": "phishing_url"}),
        # IRS tax refund phishing
        ("Phishing URL targeting IRS. URL: http://irs-tax-refund-verify.com/claim. Tax refund scam site impersonating IRS. Urgency tactic with 24-hour deadline. Identity verification used to steal Social Security numbers and bank details.", {"source": "PhishTank #SAMPLE-007", "url": "http://irs-tax-refund-verify.com/claim", "target_brand": "IRS", "type": "phishing_url"}),
        # Coinbase crypto phishing
        ("Phishing URL targeting Coinbase. URL: http://coinbase-wallet-secure-verify.xyz/login. Brand keyword stuffing: coinbase, wallet, secure, verify on unrelated .xyz domain. Confirmed crypto wallet credential phishing. Urgent unlock action.", {"source": "PhishTank #SAMPLE-008", "url": "http://coinbase-wallet-secure-verify.xyz/login", "target_brand": "Coinbase", "type": "phishing_url"}),
        # URL shortener concealing phishing destination
        ("Phishing URL using URL shortener to conceal destination. URL: http://bit.ly/malware-payload. Shortened URLs are commonly used in phishing to hide the true malicious destination from victims. Threat type: phishing. Tags: phishing, credential-harvest.", {"source": "URLhaus (abuse.ch)", "url": "http://bit.ly/malware-payload", "threat_type": "phishing", "type": "malware_url"}),
        # Bank of America phishing — brand embedded in .xyz subdomain
        ("Phishing URL targeting Bank of America. URL: http://secure-bankofamerica-verify.xyz/auth. Bank of America brand name embedded in unofficial .xyz domain. No SSL. /auth path harvests bank credentials. Classic bank impersonation phishing.", {"source": "PhishTank #SAMPLE-009", "url": "http://secure-bankofamerica-verify.xyz/auth", "target_brand": "Bank of America", "type": "phishing_url"}),
        # Amazon delivery scam with payment in URL
        ("Phishing URL targeting Amazon. URL: https://amazon-package-tracking.net/deliver. Fake Amazon delivery tracking page on unofficial .net domain. Payment amount embedded in URL parameters (pay=3.99). Confirmed fake delivery fee scam impersonating Amazon logistics.", {"source": "PhishTank #SAMPLE-010", "url": "https://amazon-package-tracking.net/deliver", "target_brand": "Amazon", "type": "phishing_url"}),
        # Social media celebrity impersonation — crypto giveaway
        ("Social media phishing via celebrity impersonation. URL: https://twitter.com/VltalkButerin. Username VltalkButerin is a deliberate misspelling of Ethereum co-founder Vitalik Buterin. Celebrity impersonation on Twitter/X used to promote fake crypto giveaway scams.", {"source": "PhishTank #SAMPLE-011", "url": "https://twitter.com/VltalkButerin", "target_brand": "Vitalik Buterin / Ethereum", "type": "social_impersonation"}),
        # Telegram giveaway scam — Elon Musk impersonation
        ("Social media phishing via celebrity impersonation. URL: https://t.me/ElonMusk_GiveawayOfficial. Telegram channel using Elon Musk name with Giveaway and Official keywords. Telegram crypto giveaway scams are among the most common and destructive crypto fraud vectors.", {"source": "PhishTank #SAMPLE-012", "url": "https://t.me/ElonMusk_GiveawayOfficial", "target_brand": "Elon Musk / Tesla", "type": "social_impersonation"}),
        # Generic crypto giveaway scam
        ("Crypto giveaway scam. Fake celebrity endorsement used to promote send-to-receive crypto fraud. Victim sends cryptocurrency to receive double back — funds are stolen. Common on Twitter, Telegram, and YouTube.", {"source": "PhishTank #SAMPLE-013", "url": "", "target_brand": "Crypto / Celebrity", "type": "crypto_scam"}),
    ]
    docs, ids, metas = zip(*[(d, f"sample_url_{i}", m) for i, (d, m) in enumerate(phishing_samples)])
    url_collection.upsert(documents=list(docs), ids=list(ids), metadatas=list(metas))
    counts["phishing_urls"] = len(phishing_samples)

    # --- Spam SMS sample ---
    sms_collection = get_or_create_collection(settings.CHROMA_COLLECTION_SPAM_SMS)
    sms_samples = [
        # USPS smishing — fake redelivery fee with shortened URL
        ("Spam SMS message: USPS: Your package could not be delivered. Pay $3.99 redelivery fee: http://bit.ly/usps-redeliver. USPS impersonation smishing. URL shortener concealing malicious destination. Known delivery fee scam pattern.", {"source": "UCI SMS Spam #SAMPLE-001", "type": "spam_sms", "label": "spam"}),
        # Tesco gift card prize scam
        ("Spam SMS message: Congratulations! You have won a £500 Tesco gift card. Claim now: http://win-prizes.tk/claim. Unsolicited prize claim. Suspicious .tk free domain with Tesco brand. Classic prize scam harvesting personal details.", {"source": "UCI SMS Spam #SAMPLE-002", "type": "spam_sms", "label": "spam"}),
        # Bank account suspension threat
        ("Spam SMS message: URGENT: Your bank account has been suspended. Verify immediately: http://secure-bank.xyz/verify. Urgency trigger with account suspension threat. Suspicious .xyz domain. Bank impersonation smishing for credential theft.", {"source": "UCI SMS Spam #SAMPLE-003", "type": "spam_sms", "label": "spam"}),
        # Competition text scam
        ("Spam SMS message: Free entry in 2 a weekly comp to win FA Cup final tkts 21st May 2005. Text FA to 87121. Premium rate SMS competition scam.", {"source": "UCI SMS Spam #SAMPLE-004", "type": "spam_sms", "label": "spam"}),
        # DHL fake customs fee smishing
        ("Spam SMS message: DHL: Your shipment is on hold. Pay customs fee of $2.99: http://dhl-delivery.xyz/pay. DHL impersonation smishing. Fake customs fee request. Suspicious .xyz domain impersonating DHL logistics.", {"source": "UCI SMS Spam #SAMPLE-005", "type": "spam_sms", "label": "spam"}),
        # Generic prize winner scam
        ("Spam SMS message: You have been selected as a winner. Reply YES to claim your $1000 reward now. Unsolicited cash prize claim via SMS. No contest entry required — advance fee or personal data harvesting scam.", {"source": "UCI SMS Spam #SAMPLE-006", "type": "spam_sms", "label": "spam"}),
        # Apple ID lock smishing
        ("Spam SMS message: Your Apple ID has been locked. Verify your identity: http://apple-id-verify.com/unlock. Apple ID impersonation smishing. Credential harvesting via fake identity verification link.", {"source": "UCI SMS Spam #SAMPLE-007", "type": "spam_sms", "label": "spam"}),
        # IRS tax threat smishing
        ("Spam SMS message: IRS: You owe back taxes. Call 1-800-555-0199 or face legal action within 24 hours. IRS impersonation smishing. Legal threat urgency tactic. 24-hour deadline pressure. Targets Social Security and payment details.", {"source": "UCI SMS Spam #SAMPLE-008", "type": "spam_sms", "label": "spam"}),
        # Netflix billing smishing
        ("Spam SMS message: Your Netflix account will be suspended. Update payment: http://netflix-billing.xyz. Netflix impersonation smishing. Fake billing update request. Suspicious .xyz domain. Payment card credential harvesting.", {"source": "UCI SMS Spam #SAMPLE-009", "type": "spam_sms", "label": "spam"}),
        # Ringtone premium rate scam
        ("Spam SMS message: Txt STOP to 89555 to get 4 free ringtons! 3 per wk. FREE NOKIA PHONE with every subscription! Premium rate subscription scam using free gift lure.", {"source": "UCI SMS Spam #SAMPLE-010", "type": "spam_sms", "label": "spam"}),
        # Walmart gift card prize smishing
        ("Spam SMS message: Congratulations! You have won a $1000 Walmart gift card. Claim now: http://walmart-prize-claim.xyz/win?user=selected. Unsolicited Walmart prize claim. Suspicious .xyz domain with Walmart brand. Personalisation trick (user=selected). Classic gift card prize scam.", {"source": "UCI SMS Spam #SAMPLE-011", "type": "spam_sms", "label": "spam"}),
        # OTP theft — fake helpline combined with one-time password
        ("Spam SMS message: Your OTP for bank login is 847291. If you did not request this, call us: http://secure-bank-helpline.xyz. OTP theft smishing attack. Combines real-looking one-time password with fake bank helpline URL on suspicious .xyz domain. Designed to trick victim into revealing OTP to scammers.", {"source": "UCI SMS Spam #SAMPLE-012", "type": "spam_sms", "label": "spam"}),
        # FedEx fake delivery fee
        ("Spam SMS message: FedEx: Package held at customs. Pay $4.50 release fee: http://fedex-customs.xyz/pay. FedEx impersonation smishing. Fake customs release fee. Confirmed delivery fee scam targeting payment card details.", {"source": "UCI SMS Spam #SAMPLE-013", "type": "spam_sms", "label": "spam"}),
        # Crypto investment SMS scam
        ("Spam SMS message: Earn $500 daily with our crypto trading bot. Limited spots. Sign up: http://cryptobot-profit.xyz. Cryptocurrency investment scam via SMS. Unrealistic return promises. Suspicious domain. Advance fee or credential harvesting.", {"source": "UCI SMS Spam #SAMPLE-014", "type": "spam_sms", "label": "spam"}),
    ]
    docs, ids, metas = zip(*[(d, f"sample_sms_{i}", m) for i, (d, m) in enumerate(sms_samples)])
    sms_collection.upsert(documents=list(docs), ids=list(ids), metadatas=list(metas))
    counts["spam_sms"] = len(sms_samples)

    # --- Spam email sample ---
    email_collection = get_or_create_collection(settings.CHROMA_COLLECTION_SPAM_EMAIL)
    email_samples = [
        # PayPal account verification phishing
        ("Spam email. Subject: Verify your PayPal account immediately. From: security@paypa1-alerts.xyz. Body: Dear Customer, unusual activity detected. Click to verify: http://paypa1-secure.xyz/verify. PayPal impersonation phishing email. Spoofed sender domain. Credential harvesting via fake verification link.", {"source": "SpamAssassin #SAMPLE-001", "type": "spam_email", "label": "spam"}),
        # Lottery scam
        ("Spam email. Subject: You have won $1,000,000 in the International Lottery. From: lottery@win-now.tk. Body: Congratulations! You have been selected. Send your bank details to claim your prize. International lottery prize scam. Requests bank details. No contest was entered.", {"source": "SpamAssassin #SAMPLE-002", "type": "spam_email", "label": "spam"}),
        # Amazon account closure phishing
        ("Spam email. Subject: Action Required: Your account will be closed. From: support@amazon-alerts.xyz. Body: Kindly verify your account to avoid suspension. Click here now. Amazon account suspension phishing. Urgency tactic. Suspicious sender domain impersonating Amazon.", {"source": "SpamAssassin #SAMPLE-003", "type": "spam_email", "label": "spam"}),
        # Nigerian 419 advance-fee fraud
        ("Spam email. Subject: Inheritance funds URGENT STRICTLY CONFIDENTIAL. From: barrister.james@yahoo.com. Body: I am a senior official of the Central Bank of Nigeria with $45.5 million USD in unclaimed funds. I require your assistance to transfer funds overseas. You will receive 30 percent commission. Please reply with your full name and bank details. Nigerian 419 advance-fee fraud. Unsolicited contact from self-identified foreign official. Implausibly large sum. Commission lure. Requests banking details.", {"source": "SpamAssassin #SAMPLE-004", "type": "spam_email", "label": "spam"}),
        # Microsoft password expiry phishing
        ("Spam email. Subject: Your Microsoft account password expires today. From: noreply@microsoft-secure.xyz. Body: Update your password immediately or lose access. Act now. Microsoft account phishing. Fake expiry urgency. Suspicious sender domain on .xyz TLD.", {"source": "SpamAssassin #SAMPLE-005", "type": "spam_email", "label": "spam"}),
        # Bank of America account suspension phishing
        ("Spam email. Subject: Your Bank of America account has been suspended. From: security@bankofamerica-secure.xyz. Body: We detected unusual activity on your account. Verify your identity immediately at http://secure-bankofamerica-verify.xyz/auth or your account will be permanently closed within 24 hours. Bank of America Security Team. Bank of America impersonation phishing email. Fake account suspension. 24-hour deadline urgency. Phishing link on .xyz domain. Classic credential harvesting attack.", {"source": "SpamAssassin #SAMPLE-006", "type": "spam_email", "label": "spam"}),
        # Netflix subscription expired phishing
        ("Spam email. Subject: Your Netflix subscription has expired. From: support@netflix-billing-update.xyz. Body: Update your payment details to continue watching: http://netflix-billing-update.xyz/payment. Netflix Support. Netflix subscription phishing email. Fake billing update request. Suspicious .xyz domain with Netflix brand. Payment card credentials targeted.", {"source": "SpamAssassin #SAMPLE-007", "type": "spam_email", "label": "spam"}),
        # IRS tax refund phishing
        ("Spam email. Subject: IRS Tax Refund Pending Verification. Body: Your IRS tax refund of $3,847 is pending. Verify your identity to receive your refund within 24 hours: http://irs-refund-verify.com/claim?amount=3847. IRS impersonation phishing email. Fake tax refund with specific dollar amount. Identity verification is credential theft. Non-official domain. 24-hour urgency.", {"source": "SpamAssassin #SAMPLE-008", "type": "spam_email", "label": "spam"}),
        # CEO fraud / business email compromise
        ("Spam email. Subject: Urgent wire transfer request. From: ceo@company-secure.xyz. Body: Hi, I need you to process an urgent wire transfer of $50,000 to a new vendor. Keep this confidential. CEO fraud business email compromise (BEC) scam. Impersonates company executive. Urgency and secrecy tactics. Requests wire transfer.", {"source": "SpamAssassin #SAMPLE-009", "type": "spam_email", "label": "spam"}),
        # Crypto investment email scam
        ("Spam email. Subject: Double your Bitcoin in 24 hours. From: invest@crypto-profit-bot.xyz. Body: Our AI trading bot guarantees 200 percent returns. Invest $500 today. Limited offer. Cryptocurrency investment fraud email. Unrealistic guaranteed returns. Advance fee scam targeting crypto investors.", {"source": "SpamAssassin #SAMPLE-010", "type": "spam_email", "label": "spam"}),
    ]
    docs, ids, metas = zip(*[(d, f"sample_email_{i}", m) for i, (d, m) in enumerate(email_samples)])
    email_collection.upsert(documents=list(docs), ids=list(ids), metadatas=list(metas))
    counts["spam_email"] = len(email_samples)

    logger.info(f"Sample seeding complete: {counts}")
    return counts


def print_collection_stats():
    from rag.chroma_client import get_or_create_collection
    from core.config import settings

    print("\n" + "="*50)
    print("ChromaDB Collection Summary")
    print("="*50)
    for name in [
        settings.CHROMA_COLLECTION_PHISHING,
        settings.CHROMA_COLLECTION_SPAM_SMS,
        settings.CHROMA_COLLECTION_SPAM_EMAIL,
    ]:
        try:
            col = get_or_create_collection(name)
            count = col.count()
            print(f"  {name:30s}  {count:>6} documents")
        except Exception as e:
            print(f"  {name:30s}  ERROR: {e}")
    print("="*50 + "\n")


def main():
    parser = argparse.ArgumentParser(description="AISS RAG Ingestion")
    parser.add_argument("--source", choices=["phishtank", "urlhaus", "uci_sms", "spamassassin", "all"], default="all")
    parser.add_argument("--live", action="store_true", help="Use live APIs instead of local files")
    parser.add_argument("--limit", type=int, default=None, help="Max records per source")
    parser.add_argument("--seed-samples", action="store_true", help="Seed built-in sample data")
    args = parser.parse_args()

    totals = {}

    if args.seed_samples:
        totals = seed_samples()
    elif args.source == "all":
        totals["phishtank"] = ingest_phishtank(args.live, args.limit)
        totals["urlhaus"] = ingest_urlhaus(args.live, args.limit)
        totals["uci_sms"] = ingest_uci_sms(args.limit)
        totals["spamassassin"] = ingest_spamassassin(args.limit)
    elif args.source == "phishtank":
        totals["phishtank"] = ingest_phishtank(args.live, args.limit)
    elif args.source == "urlhaus":
        totals["urlhaus"] = ingest_urlhaus(args.live, args.limit)
    elif args.source == "uci_sms":
        totals["uci_sms"] = ingest_uci_sms(args.limit)
    elif args.source == "spamassassin":
        totals["spamassassin"] = ingest_spamassassin(args.limit)

    logger.info(f"Ingestion totals: {totals}")
    print_collection_stats()


if __name__ == "__main__":
    main()
