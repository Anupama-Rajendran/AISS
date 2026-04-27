"""
Dataset Download Helper
-----------------------
Downloads public scam datasets to data/raw/ for RAG ingestion.

Usage:
    python scripts/download_datasets.py                  # download all
    python scripts/download_datasets.py --source urlhaus # download one source
    python scripts/download_datasets.py --check          # check what's already downloaded

Sources:
  urlhaus     — No account required. Downloads latest malicious URL CSV from abuse.ch.
  phishtank   — Requires free PhishTank account & API key in .env (PHISHTANK_API_KEY).
  uci_sms     — Download manually from Kaggle (instructions printed).
  spamassassin— Download manually from Apache (instructions printed).
"""
import argparse
import logging
import sys
import os
from pathlib import Path

logging.basicConfig(level=logging.INFO, format="%(levelname)s | %(message)s")
logger = logging.getLogger("download_datasets")

# Project root → data/raw/
DATA_DIR = Path(__file__).parent.parent / "data" / "raw"
DATA_DIR.mkdir(parents=True, exist_ok=True)


def download_urlhaus():
    """Download URLhaus CSV dump — no auth required."""
    import httpx

    url = "https://urlhaus.abuse.ch/downloads/csv/"
    dest = DATA_DIR / "urlhaus.csv"
    logger.info(f"Downloading URLhaus CSV from {url} ...")
    try:
        with httpx.stream("GET", url, timeout=60, follow_redirects=True) as r:
            r.raise_for_status()
            with open(dest, "wb") as f:
                for chunk in r.iter_bytes():
                    f.write(chunk)
        size_kb = dest.stat().st_size // 1024
        logger.info(f"URLhaus: saved to {dest} ({size_kb} KB)")
        return True
    except Exception as e:
        logger.error(f"URLhaus download failed: {e}")
        return False


def download_phishtank():
    """Download PhishTank JSON — requires API key."""
    api_key = os.getenv("PHISHTANK_API_KEY", "")
    if not api_key:
        logger.warning(
            "PHISHTANK_API_KEY not set in .env — skipping PhishTank download.\n"
            "  To get a free key: https://www.phishtank.com/api_register.php\n"
            "  Then add PHISHTANK_API_KEY=your_key to your .env file."
        )
        return False

    import httpx

    dest = DATA_DIR / "phishtank.json"
    url = "https://data.phishtank.com/data/online-valid.json"
    logger.info("Downloading PhishTank dataset (this may be large)...")
    try:
        with httpx.stream("POST", url, data={"api_key": api_key}, timeout=120) as r:
            r.raise_for_status()
            with open(dest, "wb") as f:
                for chunk in r.iter_bytes():
                    f.write(chunk)
        size_kb = dest.stat().st_size // 1024
        logger.info(f"PhishTank: saved to {dest} ({size_kb} KB)")
        return True
    except Exception as e:
        logger.error(f"PhishTank download failed: {e}")
        return False


def instructions_uci_sms():
    print("""
UCI SMS Spam Dataset — Manual Download Required
================================================
1. Go to: https://www.kaggle.com/datasets/uciml/sms-spam-collection-dataset
2. Click "Download" (requires free Kaggle account)
3. Extract and place the file at:
     data/raw/uci_sms_spam.csv

   The file should be tab-separated with columns: label (ham/spam), message
   Alternatively, download from UCI directly:
     https://archive.ics.uci.edu/dataset/228/sms+spam+collection
""")


def instructions_spamassassin():
    print("""
SpamAssassin Email Corpus — Manual Download Required
=====================================================
1. Go to: https://spamassassin.apache.org/old/publiccorpus/
2. Download the spam tarballs (e.g. 20021010_spam.tar.bz2, 20030228_spam.tar.bz2)
3. Extract spam emails to:
     data/raw/spamassassin/spam/
   Each file should be a raw RFC 2822 email.

   Quick command:
     mkdir -p data/raw/spamassassin/spam
     cd data/raw/spamassassin/spam
     wget https://spamassassin.apache.org/old/publiccorpus/20021010_spam.tar.bz2
     tar xjf 20021010_spam.tar.bz2 --strip-components=1
""")


def check_datasets():
    print("\nDataset Status:")
    print("-" * 50)

    checks = [
        ("PhishTank JSON",    DATA_DIR / "phishtank.json"),
        ("URLhaus CSV",       DATA_DIR / "urlhaus.csv"),
        ("UCI SMS Spam CSV",  DATA_DIR / "uci_sms_spam.csv"),
        ("SpamAssassin spam", DATA_DIR / "spamassassin" / "spam"),
    ]
    for label, path in checks:
        if path.exists():
            if path.is_dir():
                count = len(list(path.rglob("*")))
                print(f"  ✓ {label:30s} {count} files")
            else:
                size_kb = path.stat().st_size // 1024
                print(f"  ✓ {label:30s} {size_kb} KB")
        else:
            print(f"  ✗ {label:30s} NOT FOUND")
    print()


def main():
    parser = argparse.ArgumentParser(description="Download AISS scam datasets")
    parser.add_argument("--source", choices=["urlhaus", "phishtank", "uci_sms", "spamassassin", "all"], default="all")
    parser.add_argument("--check", action="store_true", help="Check download status only")
    args = parser.parse_args()

    if args.check:
        check_datasets()
        return

    if args.source in ("urlhaus", "all"):
        download_urlhaus()

    if args.source in ("phishtank", "all"):
        download_phishtank()

    if args.source in ("uci_sms", "all"):
        instructions_uci_sms()

    if args.source in ("spamassassin", "all"):
        instructions_spamassassin()

    check_datasets()


if __name__ == "__main__":
    main()
