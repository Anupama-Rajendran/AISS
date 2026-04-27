"""
UCI SMS Spam Ingester
---------------------
Ingests the UCI SMS Spam Collection into the 'spam_sms' ChromaDB collection.

Data source:
  - Dataset: https://archive.ics.uci.edu/dataset/228/sms+spam+collection
  - Or Kaggle: https://www.kaggle.com/datasets/uciml/sms-spam-collection-dataset
  - Place the file at: data/raw/uci_sms_spam.csv
  - File format: tab-separated, columns: label (ham/spam), message

Only 'spam' labelled messages are ingested (ham messages are not scam evidence).
"""
import csv
import hashlib
import logging
from pathlib import Path

from rag.chroma_client import get_or_create_collection
from core.config import settings

logger = logging.getLogger(__name__)

COLLECTION_NAME = settings.CHROMA_COLLECTION_SPAM_SMS
BATCH_SIZE = 200


def _sms_to_document(message: str, idx: int) -> tuple[str, dict]:
    """Convert a spam SMS to (document_text, metadata)."""
    # Enrich with context so semantic search matches better
    doc_text = f"Spam SMS message: {message}"
    metadata = {
        "source": f"UCI SMS Spam Dataset #{idx}",
        "label": "spam",
        "type": "spam_sms",
        "message_preview": message[:100],
    }
    return doc_text, metadata


def _stable_id(message: str, idx: int) -> str:
    return "uci_" + hashlib.md5(f"{idx}:{message}".encode()).hexdigest()


def ingest_uci_sms(csv_path: str | Path, limit: int | None = None) -> int:
    """
    Ingest UCI SMS Spam dataset from CSV.
    Returns number of spam documents ingested.
    """
    csv_path = Path(csv_path)
    if not csv_path.exists():
        logger.warning(f"UCI SMS file not found: {csv_path}. Skipping.")
        return 0

    collection = get_or_create_collection(COLLECTION_NAME)

    spam_messages = []
    # Try both tab-separated and comma-separated formats
    for delimiter in ["\t", ","]:
        try:
            with open(csv_path, encoding="latin-1") as f:
                reader = csv.reader(f, delimiter=delimiter)
                rows = list(reader)
            # Detect format: first column should be 'ham'/'spam' label
            if rows and rows[0][0].strip().lower() in ("ham", "spam", "label", "v1"):
                # Skip header if present
                start = 1 if rows[0][0].strip().lower() in ("label", "v1") else 0
                spam_messages = [
                    row[1] for row in rows[start:]
                    if len(row) >= 2 and row[0].strip().lower() == "spam"
                ]
                if spam_messages:
                    break
        except Exception:
            continue

    if not spam_messages:
        logger.error(f"Could not parse UCI SMS file: {csv_path}")
        return 0

    if limit:
        spam_messages = spam_messages[:limit]

    total = 0
    batch_docs, batch_ids, batch_metas = [], [], []

    for idx, message in enumerate(spam_messages):
        message = message.strip()
        if not message:
            continue

        doc_text, metadata = _sms_to_document(message, idx)
        batch_docs.append(doc_text)
        batch_ids.append(_stable_id(message, idx))
        batch_metas.append(metadata)

        if len(batch_docs) >= BATCH_SIZE:
            collection.upsert(documents=batch_docs, ids=batch_ids, metadatas=batch_metas)
            total += len(batch_docs)
            logger.info(f"UCI SMS: ingested {total} entries so far...")
            batch_docs, batch_ids, batch_metas = [], [], []

    if batch_docs:
        collection.upsert(documents=batch_docs, ids=batch_ids, metadatas=batch_metas)
        total += len(batch_docs)

    logger.info(f"UCI SMS ingestion complete: {total} spam messages into '{COLLECTION_NAME}'")
    return total
