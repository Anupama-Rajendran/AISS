"""
PreScreener Training Script
----------------------------
Trains a TF-IDF + structural features + LogisticRegression classifier.

Data used (in priority order):
  1. UCI SMS Spam CSV  (data/raw/uci_sms_spam.csv)
  2. SpamAssassin emails (data/raw/spamassassin/spam/)
  3. PhishTank URLs (data/raw/phishtank.json)
  4. Built-in seed examples (always available — ensures model always trains)

Usage:
    python -m prescreener.train              # train on all available data
    python -m prescreener.train --eval       # train + print evaluation metrics
    python -m prescreener.train --seed-only  # train on built-in seed data only

Output: backend/prescreener/model/prescreener.joblib
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
import os
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).parent.parent))
logging.basicConfig(level=logging.INFO, format="%(levelname)s | %(message)s")
logger = logging.getLogger("prescreener.train")

# Import from stable module so the joblib pickle resolves correctly at load time
from prescreener.model_def import CombinedPipeline  # noqa: E402

DATA_DIR    = Path(__file__).parent.parent.parent / "data" / "raw"
MODEL_DIR   = Path(__file__).parent / "model"
MODEL_PATH  = MODEL_DIR / "prescreener.joblib"


# ── Built-in seed corpus (always available) ───────────────────────────────────

SEED_SAFE = [
    "https://google.com",
    "https://github.com/anthropics/anthropic-sdk-python",
    "Your Amazon order #123-456 has shipped. Expected delivery: Tomorrow.",
    "Hi, are you free for lunch on Friday?",
    "Meeting rescheduled to 3pm. See you there.",
    "https://stackoverflow.com/questions/12345",
    "Your pull request has been merged.",
    "Thanks for your purchase. Your receipt is attached.",
    "Reminder: dentist appointment at 2pm tomorrow.",
    "https://wikipedia.org/wiki/Machine_learning",
    "The weather today is sunny with a high of 72F.",
    "Your package has been delivered to the front door.",
    "New comment on your post: Great article!",
    "Invoice #1234 for $150.00 has been paid.",
    "Welcome to our newsletter. Unsubscribe at any time.",
    "https://docs.python.org/3/library/re.html",
    "Your flight AA123 departs at 9:45am from Gate B12.",
    "Password changed successfully. If this was not you, contact support.",
    "Your monthly statement is ready to view.",
    "Meeting notes from today attached.",
]

SEED_SCAM_SMS = [
    "USPS: Your package could not be delivered. Pay $3.99 fee: http://bit.ly/usps-redeliver",
    "Congratulations! You have won a £500 prize. Claim: http://win-prizes.tk/claim",
    "URGENT: Your bank account has been suspended. Verify: http://secure-bank.xyz/verify",
    "Your Apple ID is locked. Verify identity: http://apple-id-verify.com/unlock",
    "IRS: You owe back taxes. Call now or face legal action.",
    "Free entry! Win FA Cup final tickets! Text FA to 87121 to enter.",
    "Your Netflix account will be suspended. Update payment: http://netflix-billing.xyz",
    "DHL: Pay £1.99 customs fee to release your parcel: http://dhl-pay.tk",
    "WINNER! You have been selected for a $1000 Walmart gift card. Click: http://bit.ly/claim",
    "Your account is compromised. Verify immediately at http://paypa1.com/secure",
    "Txt STOP to 89555 to get 4 free ringtones! 3 per week £3/week",
    "You have a secret admirer! Find out who: http://bit.ly/secret-crush",
]

SEED_SCAM_URL = [
    "http://paypa1.com/login",
    "http://amazon-secure-verify.xyz/account",
    "http://icloud-verify.tk/signin",
    "http://chase-secure-login.xyz/auth",
    "http://microsoft-account-verify.xyz/login",
    "http://irs-tax-refund-2026.com/claim",
    "http://coinbase-wallet-secure.xyz/verify",
    "http://192.168.1.100/login.php",
    "http://netflix-billing-update.com/payment",
    "http://bit.ly/free-prize-claim",
    "http://paypal-security-alert.tk/verify",
    "http://apple.account-verify.xyz/signin",
]

SEED_SCAM_EMAIL = [
    "Dear Customer, unusual activity detected on your PayPal account. Verify immediately: http://paypa1-secure.xyz",
    "Congratulations! You have won $1,000,000 in the International Lottery. Send your bank details to claim.",
    "Kindly click the link below to confirm your identity and avoid account suspension.",
    "FINAL NOTICE: Your account will be closed unless you respond within 24 hours.",
    "I am a barrister with unclaimed inheritance of $4.5 million. I need your assistance to transfer funds.",
    "Your Microsoft account password expires today. Update immediately or lose access.",
    "We detected unusual sign-in activity. Verify your identity: http://microsoft-secure.xyz",
]


def build_dataset(seed_only: bool = False) -> tuple[list[str], list[int], list[str]]:
    """
    Returns (texts, labels, input_types).
    label: 0 = safe, 1 = scam
    """
    texts: list[str]      = []
    labels: list[int]     = []
    input_types: list[str]= []

    # Always include seed data
    for t in SEED_SAFE:
        texts.append(t)
        labels.append(0)
        input_types.append("url" if t.startswith("http") else "sms")

    for t in SEED_SCAM_SMS + SEED_SCAM_EMAIL:
        texts.append(t)
        labels.append(1)
        input_types.append("sms")

    for t in SEED_SCAM_URL:
        texts.append(t)
        labels.append(1)
        input_types.append("url")

    if seed_only:
        logger.info(f"Using seed-only corpus: {len(texts)} examples")
        return texts, labels, input_types

    # ── UCI SMS Spam ──────────────────────────────────────────────────────────
    uci_path = DATA_DIR / "uci_sms_spam.csv"
    if uci_path.exists():
        import csv
        loaded = 0
        for delim in ["\t", ","]:
            try:
                with open(uci_path, encoding="latin-1") as f:
                    rows = list(csv.reader(f, delimiter=delim))
                start = 1 if rows and rows[0][0].lower() in ("label", "v1") else 0
                for row in rows[start:]:
                    if len(row) < 2:
                        continue
                    label_str, msg = row[0].strip().lower(), row[1].strip()
                    if label_str in ("ham", "0"):
                        texts.append(msg); labels.append(0); input_types.append("sms")
                    elif label_str in ("spam", "1"):
                        texts.append(msg); labels.append(1); input_types.append("sms")
                    loaded += 1
                if loaded > 0:
                    break
            except Exception:
                continue
        logger.info(f"UCI SMS: loaded {loaded} examples")

    # ── PhishTank URLs ────────────────────────────────────────────────────────
    phish_path = DATA_DIR / "phishtank.json"
    if phish_path.exists():
        try:
            with open(phish_path, encoding="utf-8") as f:
                entries = json.load(f)
            count = 0
            for entry in entries[:5000]:
                url = entry.get("url", "").strip()
                if url:
                    texts.append(url); labels.append(1); input_types.append("url")
                    count += 1
            logger.info(f"PhishTank: loaded {count} phishing URLs")
        except Exception as e:
            logger.warning(f"PhishTank load failed: {e}")

    # ── Safe URLs from a simple heuristic list ────────────────────────────────
    # Add safe HTTPS domains to balance the URL class
    safe_domains = [
        "https://google.com", "https://github.com", "https://wikipedia.org",
        "https://stackoverflow.com", "https://reddit.com", "https://bbc.co.uk",
        "https://nytimes.com", "https://amazon.com/orders", "https://apple.com",
        "https://microsoft.com", "https://linkedin.com", "https://twitter.com",
    ]
    for d in safe_domains * 10:  # repeat to balance
        texts.append(d); labels.append(0); input_types.append("url")

    logger.info(f"Total dataset: {len(texts)} examples | "
                f"safe={labels.count(0)} scam={labels.count(1)}")
    return texts, labels, input_types


def train(seed_only: bool = False, eval_mode: bool = False):
    from sklearn.pipeline import Pipeline
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.preprocessing import StandardScaler
    from sklearn.model_selection import train_test_split, cross_val_score
    from sklearn.metrics import classification_report, roc_auc_score
    import joblib

    from prescreener.features import structural_features

    texts, labels, input_types = build_dataset(seed_only=seed_only)

    # ── Build feature matrices ────────────────────────────────────────────────
    logger.info("Extracting structural features...")
    struct_X = np.vstack([
        structural_features(t, it) for t, it in zip(texts, input_types)
    ])
    y = np.array(labels)

    # ── Train/val split ───────────────────────────────────────────────────────
    idx = np.arange(len(texts))
    if len(texts) >= 20:
        train_idx, val_idx = train_test_split(idx, test_size=0.15, random_state=42, stratify=y)
    else:
        train_idx, val_idx = idx, idx

    texts_train  = [texts[i]      for i in train_idx]
    texts_val    = [texts[i]      for i in val_idx]
    struct_train = struct_X[train_idx]
    struct_val   = struct_X[val_idx]
    y_train      = y[train_idx]
    y_val        = y[val_idx]

    # ── TF-IDF pipeline ───────────────────────────────────────────────────────
    logger.info("Training TF-IDF + LR (text)...")
    tfidf_pipeline = Pipeline([
        ("tfidf", TfidfVectorizer(
            analyzer="char_wb",
            ngram_range=(2, 4),
            max_features=30000,
            sublinear_tf=True,
        )),
        ("lr", LogisticRegression(C=5.0, max_iter=500, class_weight="balanced")),
    ])
    tfidf_pipeline.fit(texts_train, y_train)

    # ── Structural LR ─────────────────────────────────────────────────────────
    logger.info("Training structural feature LR...")
    struct_pipeline = Pipeline([
        ("scaler", StandardScaler()),
        ("lr", LogisticRegression(C=1.0, max_iter=200, class_weight="balanced")),
    ])
    struct_pipeline.fit(struct_train, y_train)

    # ── Meta-learner ──────────────────────────────────────────────────────────
    logger.info("Training meta-learner (stacking)...")
    p_text_train   = tfidf_pipeline.predict_proba(texts_train)
    p_struct_train = struct_pipeline.predict_proba(struct_train)
    meta_train     = np.hstack([p_text_train, p_struct_train])

    meta_lr = LogisticRegression(C=2.0, max_iter=200)
    meta_lr.fit(meta_train, y_train)

    combined = CombinedPipeline(tfidf_pipeline, struct_pipeline, meta_lr)

    # ── Evaluation ────────────────────────────────────────────────────────────
    if eval_mode and len(val_idx) > 1:
        p_text_val   = tfidf_pipeline.predict_proba(texts_val)
        p_struct_val = struct_pipeline.predict_proba(struct_val)
        meta_val     = np.hstack([p_text_val, p_struct_val])
        y_pred       = meta_lr.predict(meta_val)
        y_prob       = meta_lr.predict_proba(meta_val)[:, 1]

        print("\n" + "="*55)
        print("PreScreener Evaluation")
        print("="*55)
        print(classification_report(y_val, y_pred, target_names=["safe", "scam"]))
        try:
            print(f"ROC-AUC: {roc_auc_score(y_val, y_prob):.4f}")
        except Exception:
            pass
        print("="*55 + "\n")

    # ── Save ──────────────────────────────────────────────────────────────────
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(combined, MODEL_PATH)
    logger.info(f"Model saved to {MODEL_PATH}")
    return combined


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train AISS PreScreener")
    parser.add_argument("--eval",      action="store_true", help="Print evaluation metrics")
    parser.add_argument("--seed-only", action="store_true", help="Use built-in seed data only")
    args = parser.parse_args()
    train(seed_only=args.seed_only, eval_mode=args.eval)
