"""
SpamAssassin Email Ingester
---------------------------
Ingests spam emails from the Apache SpamAssassin public corpus into 'spam_email' collection.

Data source:
  - Download: https://spamassassin.apache.org/old/publiccorpus/
  - Files needed (spam only): 20021010_spam.tar.bz2, 20030228_spam.tar.bz2, etc.
  - Extract to: data/raw/spamassassin/spam/
  - Each file is a raw email (RFC 2822 format)

Only spam emails are ingested. Ham (legitimate) emails are excluded.
"""
import hashlib
import logging
import email
from pathlib import Path

from rag.chroma_client import get_or_create_collection
from core.config import settings

logger = logging.getLogger(__name__)

COLLECTION_NAME = settings.CHROMA_COLLECTION_SPAM_EMAIL
BATCH_SIZE = 100


def _parse_email_file(filepath: Path) -> tuple[str, str, str]:
    """
    Parse a raw email file. Returns (subject, from_addr, body_snippet).
    """
    try:
        raw = filepath.read_bytes()
        msg = email.message_from_bytes(raw)

        subject = msg.get("Subject", "") or ""
        from_addr = msg.get("From", "") or ""

        body = ""
        if msg.is_multipart():
            for part in msg.walk():
                if part.get_content_type() == "text/plain":
                    try:
                        body = part.get_payload(decode=True).decode("utf-8", errors="ignore")
                        break
                    except Exception:
                        continue
        else:
            try:
                body = msg.get_payload(decode=True).decode("utf-8", errors="ignore")
            except Exception:
                body = str(msg.get_payload())

        return subject[:200], from_addr[:200], body[:500]
    except Exception as e:
        return "", "", ""


def _email_to_document(subject: str, from_addr: str, body: str, filename: str) -> tuple[str, dict]:
    doc_text = (
        f"Spam email. "
        f"Subject: {subject}. "
        f"From: {from_addr}. "
        f"Body: {body}"
    )
    metadata = {
        "source": f"SpamAssassin corpus ({filename})",
        "subject": subject[:100],
        "from_addr": from_addr[:100],
        "type": "spam_email",
        "label": "spam",
    }
    return doc_text, metadata


def _stable_id(filename: str) -> str:
    return "sa_" + hashlib.md5(filename.encode()).hexdigest()


def ingest_spamassassin(spam_dir: str | Path, limit: int | None = None) -> int:
    """
    Ingest SpamAssassin spam emails from a directory of raw email files.
    Returns number of documents ingested.
    """
    spam_dir = Path(spam_dir)
    if not spam_dir.exists() or not spam_dir.is_dir():
        logger.warning(f"SpamAssassin directory not found: {spam_dir}. Skipping.")
        return 0

    collection = get_or_create_collection(COLLECTION_NAME)

    # Collect all email files
    email_files = [f for f in spam_dir.rglob("*") if f.is_file() and not f.name.endswith(".py")]
    if limit:
        email_files = email_files[:limit]

    logger.info(f"SpamAssassin: found {len(email_files)} spam email files")

    total = 0
    batch_docs, batch_ids, batch_metas = [], [], []

    for filepath in email_files:
        subject, from_addr, body = _parse_email_file(filepath)
        if not body and not subject:
            continue

        doc_text, metadata = _email_to_document(subject, from_addr, body, filepath.name)
        batch_docs.append(doc_text)
        batch_ids.append(_stable_id(str(filepath)))
        batch_metas.append(metadata)

        if len(batch_docs) >= BATCH_SIZE:
            collection.upsert(documents=batch_docs, ids=batch_ids, metadatas=batch_metas)
            total += len(batch_docs)
            logger.info(f"SpamAssassin: ingested {total} entries so far...")
            batch_docs, batch_ids, batch_metas = [], [], []

    if batch_docs:
        collection.upsert(documents=batch_docs, ids=batch_ids, metadatas=batch_metas)
        total += len(batch_docs)

    logger.info(f"SpamAssassin ingestion complete: {total} emails into '{COLLECTION_NAME}'")
    return total
