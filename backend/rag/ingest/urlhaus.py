"""
URLhaus Ingester (abuse.ch)
---------------------------
Ingests malware/phishing URLs from URLhaus into the 'phishing_urls' ChromaDB collection.

Data source:
  - API: https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/
  - Or download CSV: https://urlhaus.abuse.ch/downloads/csv/
  - Place CSV at: data/raw/urlhaus.csv

URLhaus entries are co-ingested into the phishing_urls collection alongside PhishTank.
"""
import csv
import hashlib
import logging
import io
from pathlib import Path

import httpx

from rag.chroma_client import get_or_create_collection
from core.config import settings

logger = logging.getLogger(__name__)

COLLECTION_NAME = settings.CHROMA_COLLECTION_PHISHING
BATCH_SIZE = 500
URLHAUS_RECENT_API = "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/"


def _entry_to_document(url: str, threat: str, tags: str, date_added: str) -> tuple[str, dict]:
    tag_str = tags if tags else "malware"
    doc_text = (
        f"Malware URL reported to URLhaus. "
        f"URL: {url}. "
        f"Threat type: {threat}. "
        f"Tags: {tag_str}. "
        f"This URL was confirmed as malicious/phishing by URLhaus (abuse.ch)."
    )
    metadata = {
        "source": "URLhaus (abuse.ch)",
        "url": url[:500],
        "threat_type": threat,
        "tags": tag_str,
        "date_added": date_added,
        "type": "malware_url",
    }
    return doc_text, metadata


def _stable_id(url: str) -> str:
    return "uh_" + hashlib.md5(url.encode()).hexdigest()


def ingest_urlhaus_csv(csv_path: str | Path, limit: int | None = None) -> int:
    """
    Ingest URLhaus CSV dump.
    URLhaus CSV format has a comment header (lines starting with #), then:
    id, dateadded, url, url_status, last_online, threat, tags, urlhaus_link, reporter
    """
    csv_path = Path(csv_path)
    if not csv_path.exists():
        logger.warning(f"URLhaus CSV not found: {csv_path}. Skipping.")
        return 0

    collection = get_or_create_collection(COLLECTION_NAME)

    total = 0
    batch_docs, batch_ids, batch_metas = [], [], []

    header_line = None
    data_lines = []
    with open(csv_path, encoding="utf-8") as f:
        for line in f:
            if line.startswith("#"):
                # The header is embedded as a comment: "# id,dateadded,url,..."
                stripped = line.lstrip("# ").strip()
                if stripped.startswith("id,") or stripped.startswith('"id"'):
                    header_line = stripped
            else:
                data_lines.append(line)

    if header_line is None:
        # Fallback: use positional columns if header not found
        logger.warning("URLhaus: header not found in CSV, using positional column names")
        header_line = "id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter"

    reader = csv.DictReader(io.StringIO(header_line + "\n" + "".join(data_lines)))
    entries = list(reader)
    if limit:
        entries = entries[:limit]

    for entry in entries:
        url = (entry.get("url") or entry.get('"url"') or "").strip().strip('"')
        if not url:
            continue
        threat = (entry.get("threat") or "unknown").strip().strip('"')
        tags = (entry.get("tags") or "").strip().strip('"')
        date_added = (entry.get("dateadded") or "").strip().strip('"')

        doc_text, metadata = _entry_to_document(url, threat, tags, date_added)
        batch_docs.append(doc_text)
        batch_ids.append(_stable_id(url))
        batch_metas.append(metadata)

        if len(batch_docs) >= BATCH_SIZE:
            collection.upsert(documents=batch_docs, ids=batch_ids, metadatas=batch_metas)
            total += len(batch_docs)
            logger.info(f"URLhaus: ingested {total} entries so far...")
            batch_docs, batch_ids, batch_metas = [], [], []

    if batch_docs:
        collection.upsert(documents=batch_docs, ids=batch_ids, metadatas=batch_metas)
        total += len(batch_docs)

    logger.info(f"URLhaus CSV ingestion complete: {total} URLs into '{COLLECTION_NAME}'")
    return total


def ingest_urlhaus_api(limit: int = 1000) -> int:
    """
    Fetch recent malicious URLs from URLhaus API and ingest.
    No API key required.
    """
    collection = get_or_create_collection(COLLECTION_NAME)

    try:
        resp = httpx.post(URLHAUS_RECENT_API, timeout=30)
        resp.raise_for_status()
        data = resp.json()
    except Exception as e:
        logger.error(f"URLhaus API failed: {e}")
        return 0

    urls = data.get("urls", [])[:limit]
    total = 0
    batch_docs, batch_ids, batch_metas = [], [], []

    for entry in urls:
        url = entry.get("url", "").strip()
        if not url:
            continue
        threat = entry.get("threat", "unknown")
        tags = ", ".join(entry.get("tags", [])) if entry.get("tags") else ""
        date_added = entry.get("date_added", "")

        doc_text, metadata = _entry_to_document(url, threat, tags, date_added)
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

    logger.info(f"URLhaus API ingestion complete: {total} malware URLs")
    return total
