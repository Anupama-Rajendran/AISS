"""
PhishTank Ingester
------------------
Ingests phishing URLs from PhishTank into the 'phishing_urls' ChromaDB collection.

Data source:
  - Download: https://data.phishtank.com/data/online-valid.json.gz  (free, requires free account)
  - Or use the PhishTank API directly (PHISHTANK_API_KEY in .env)
  - Place the downloaded JSON at: data/raw/phishtank.json

Each document stored = the URL itself + contextual text for semantic embedding.
Metadata captures structured fields for filtering.
"""
import json
import hashlib
import logging
from pathlib import Path
from datetime import datetime

from rag.chroma_client import get_or_create_collection
from core.config import settings

logger = logging.getLogger(__name__)

COLLECTION_NAME = settings.CHROMA_COLLECTION_PHISHING
BATCH_SIZE = 500


def _url_to_document(entry: dict) -> tuple[str, dict]:
    """
    Convert a PhishTank entry to (document_text, metadata).
    document_text is what gets embedded — we include context for better semantic matching.
    """
    url = entry.get("url", "")
    target = entry.get("target", "Unknown")
    submission_time = entry.get("submission_time", "")
    phish_id = str(entry.get("phish_id", ""))

    # Rich text for embedding — helps semantic search match similar phishing patterns
    doc_text = (
        f"Phishing URL targeting {target}. "
        f"URL: {url}. "
        f"This is a confirmed phishing site impersonating {target}."
    )

    metadata = {
        "source": f"PhishTank #{phish_id}",
        "url": url[:500],           # ChromaDB metadata values have length limits
        "target_brand": target,
        "submission_time": submission_time,
        "type": "phishing_url",
    }

    return doc_text, metadata


def _stable_id(url: str) -> str:
    """Generate a stable document ID from the URL."""
    return "pt_" + hashlib.md5(url.encode()).hexdigest()


def ingest_phishtank(json_path: str | Path, limit: int | None = None) -> int:
    """
    Ingest PhishTank data from a local JSON file.
    Returns number of documents ingested.
    """
    json_path = Path(json_path)
    if not json_path.exists():
        logger.warning(f"PhishTank file not found: {json_path}. Skipping.")
        return 0

    collection = get_or_create_collection(COLLECTION_NAME)

    with open(json_path, encoding="utf-8") as f:
        data = json.load(f)

    if limit:
        data = data[:limit]

    total = 0
    batch_docs, batch_ids, batch_metas = [], [], []

    for entry in data:
        url = entry.get("url", "").strip()
        if not url:
            continue

        doc_text, metadata = _url_to_document(entry)
        doc_id = _stable_id(url)

        batch_docs.append(doc_text)
        batch_ids.append(doc_id)
        batch_metas.append(metadata)

        if len(batch_docs) >= BATCH_SIZE:
            collection.upsert(documents=batch_docs, ids=batch_ids, metadatas=batch_metas)
            total += len(batch_docs)
            logger.info(f"PhishTank: ingested {total} entries so far...")
            batch_docs, batch_ids, batch_metas = [], [], []

    if batch_docs:
        collection.upsert(documents=batch_docs, ids=batch_ids, metadatas=batch_metas)
        total += len(batch_docs)

    logger.info(f"PhishTank ingestion complete: {total} URLs loaded into '{COLLECTION_NAME}'")
    return total


def ingest_phishtank_via_api(api_key: str, limit: int = 2000) -> int:
    """
    Fetch live phishing URLs from PhishTank API and ingest directly.
    Falls back gracefully if API is unavailable.
    """
    import httpx

    collection = get_or_create_collection(COLLECTION_NAME)

    try:
        resp = httpx.post(
            "https://data.phishtank.com/data/online-valid.json",
            data={"api_key": api_key, "format": "json"},
            timeout=30,
        )
        resp.raise_for_status()
        data = resp.json()[:limit]
    except Exception as e:
        logger.error(f"PhishTank API call failed: {e}")
        return 0

    total = 0
    batch_docs, batch_ids, batch_metas = [], [], []

    for entry in data:
        url = entry.get("url", "").strip()
        if not url:
            continue
        doc_text, metadata = _url_to_document(entry)
        batch_docs.append(doc_text)
        batch_ids.append(_stable_id(url))
        batch_metas.append(metadata)

        if len(batch_docs) >= BATCH_SIZE:
            collection.upsert(documents=batch_docs, ids=batch_ids, metadatas=batch_metas)
            total += len(batch_docs)
            batch_docs, batch_ids, batch_metas = [], [], []

    if batch_docs:
        collection.upsert(documents=batch_docs, ids=batch_ids, metadatas=batch_metas)
        total += len(batch_docs)

    logger.info(f"PhishTank API ingestion complete: {total} URLs")
    return total
