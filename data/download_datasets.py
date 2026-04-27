"""
AISS Dataset Downloader
-----------------------
Downloads the three public datasets used by the AISS RAG knowledge base.

Datasets fetched:
  1. UCI SMS Spam Collection  — 5,574 messages (747 spam)
     Source: archive.ics.uci.edu
  2. SpamAssassin Spam Corpus — ~2,400 spam emails
     Source: spamassassin.apache.org
  3. URLhaus malware/phishing URLs — up to 1,000 recent URLs
     Source: urlhaus-api.abuse.ch (live API, no key required)

Usage:
    cd data/
    python download_datasets.py            # download all three
    python download_datasets.py --skip-sa  # skip SpamAssassin (large)

After downloading, run inside Docker to ingest:
    docker compose exec backend python -m rag.ingest_all
"""
from __future__ import annotations

import argparse
import io
import os
import tarfile
import zipfile
import sys
from pathlib import Path

try:
    import httpx
except ImportError:
    import subprocess
    subprocess.check_call([sys.executable, "-m", "pip", "install", "httpx"])
    import httpx

RAW_DIR = Path(__file__).parent / "raw"
RAW_DIR.mkdir(parents=True, exist_ok=True)

# ── 1. UCI SMS Spam ───────────────────────────────────────────────────────────

UCI_URL = "https://archive.ics.uci.edu/static/public/228/sms+spam+collection.zip"
UCI_DEST = RAW_DIR / "uci_sms_spam.csv"

def download_uci_sms():
    if UCI_DEST.exists():
        print(f"  [SKIP] UCI SMS already at {UCI_DEST}")
        return

    print("  Downloading UCI SMS Spam Collection (~500 KB)...")
    try:
        r = httpx.get(UCI_URL, timeout=60, follow_redirects=True)
        r.raise_for_status()
    except Exception as e:
        print(f"  [FAIL] UCI SMS download failed: {e}")
        print(f"  Manual download: {UCI_URL}")
        print(f"  Extract 'SMSSpamCollection' to: {UCI_DEST}")
        return

    # The zip contains a file called "SMSSpamCollection" (tab-separated, no extension)
    with zipfile.ZipFile(io.BytesIO(r.content)) as zf:
        # Find the spam collection file (may vary by zip version)
        target = None
        for name in zf.namelist():
            if "SMSSpamCollection" in name and not name.endswith("/"):
                target = name
                break
        if target is None:
            print(f"  [FAIL] Could not find SMSSpamCollection inside zip. Contents: {zf.namelist()}")
            return

        raw_bytes = zf.read(target)

    # Write as-is — tab-separated, columns: label<TAB>message
    UCI_DEST.write_bytes(raw_bytes)
    lines = raw_bytes.decode("latin-1").strip().splitlines()
    spam_count = sum(1 for l in lines if l.startswith("spam"))
    print(f"  [OK] UCI SMS saved: {len(lines)} messages ({spam_count} spam) -> {UCI_DEST}")


# ── 2. SpamAssassin Spam Corpus ───────────────────────────────────────────────

# Two spam tarballs — together ~2,400 emails, ~3 MB compressed
SA_FILES = [
    ("https://spamassassin.apache.org/old/publiccorpus/20021010_spam.tar.bz2", "20021010_spam.tar.bz2"),
    ("https://spamassassin.apache.org/old/publiccorpus/20030228_spam.tar.bz2", "20030228_spam.tar.bz2"),
]
SA_OUT_DIR = RAW_DIR / "spamassassin" / "spam"

def download_spamassassin():
    SA_OUT_DIR.mkdir(parents=True, exist_ok=True)
    existing = list(SA_OUT_DIR.glob("*"))
    if len(existing) > 50:
        print(f"  [SKIP] SpamAssassin already has {len(existing)} files at {SA_OUT_DIR}")
        return

    total_extracted = 0
    for url, filename in SA_FILES:
        print(f"  Downloading {filename} (~1 MB)...")
        try:
            r = httpx.get(url, timeout=120, follow_redirects=True)
            r.raise_for_status()
        except Exception as e:
            print(f"  [FAIL] {filename}: {e}")
            continue

        try:
            with tarfile.open(fileobj=io.BytesIO(r.content), mode="r:bz2") as tf:
                count = 0
                for member in tf.getmembers():
                    if member.isfile():
                        # Flatten: strip directory prefix, save directly into SA_OUT_DIR
                        fname = Path(member.name).name
                        dest_path = SA_OUT_DIR / fname
                        file_data = tf.extractfile(member)
                        if file_data:
                            dest_path.write_bytes(file_data.read())
                            count += 1
                total_extracted += count
                print(f"  [OK] {filename}: extracted {count} email files")
        except Exception as e:
            print(f"  [FAIL] extracting {filename}: {e}")

    print(f"  SpamAssassin total: {total_extracted} email files -> {SA_OUT_DIR}")


# ── 3. URLhaus CSV download ───────────────────────────────────────────────────

# URLhaus publishes a full CSV of all URLs (updated regularly, no auth required)
URLHAUS_CSV_URL = "https://urlhaus.abuse.ch/downloads/csv/"
URLHAUS_DEST = RAW_DIR / "urlhaus.csv"

def download_urlhaus():
    if URLHAUS_DEST.exists() and URLHAUS_DEST.stat().st_size > 100_000:
        print(f"  [SKIP] URLhaus CSV already at {URLHAUS_DEST}")
        return

    print("  Downloading URLhaus CSV (~5-15 MB, may take a moment)...")
    try:
        r = httpx.get(URLHAUS_CSV_URL, timeout=120, follow_redirects=True)
        r.raise_for_status()
    except Exception as e:
        print(f"  [FAIL] URLhaus CSV download failed: {e}")
        print(f"  Manual download: {URLHAUS_CSV_URL}")
        print(f"  Save as: {URLHAUS_DEST}")
        return

    content_type = r.headers.get("content-type", "")
    raw_bytes = r.content

    # URLhaus sometimes returns a zip archive
    if "zip" in content_type or raw_bytes[:2] == b"PK":
        try:
            with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
                csv_name = next((n for n in zf.namelist() if n.endswith(".csv")), zf.namelist()[0])
                raw_bytes = zf.read(csv_name)
                print(f"  Extracted {csv_name} from zip")
        except Exception as e:
            print(f"  [WARN] Could not unzip URLhaus response: {e}. Saving raw.")

    URLHAUS_DEST.write_bytes(raw_bytes)
    lines = len(raw_bytes.splitlines())
    print(f"  [OK] URLhaus CSV saved: ~{lines:,} lines -> {URLHAUS_DEST}")


# ── Entry point ───────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="AISS Dataset Downloader")
    parser.add_argument("--skip-sa", action="store_true", help="Skip SpamAssassin download")
    parser.add_argument("--skip-uci", action="store_true", help="Skip UCI SMS download")
    args = parser.parse_args()

    print("\nAISS Dataset Downloader")
    print("=" * 50)

    print("\n[1/3] UCI SMS Spam Collection")
    if args.skip_uci:
        print("  [SKIP] --skip-uci flag set")
    else:
        download_uci_sms()

    print("\n[2/3] SpamAssassin Spam Corpus")
    if args.skip_sa:
        print("  [SKIP] --skip-sa flag set")
    else:
        download_spamassassin()

    print("\n[3/3] URLhaus CSV (abuse.ch)")
    download_urlhaus()

    print("\n" + "=" * 50)
    print("Download complete. Now run inside Docker to ingest all datasets:")
    print()
    print("  docker compose exec backend python -m rag.ingest_all")
    print()


if __name__ == "__main__":
    main()
