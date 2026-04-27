"""
RAG Retriever
-------------
Performs semantic similarity search against ChromaDB collections.

Distance thresholds (cosine distance, lower = more similar):
  < 0.30  →  Very strong match (nearly identical phrasing)
  < 0.50  →  Good match (semantically similar scam pattern)
  < 0.70  →  Weak match (some overlap but uncertain)
  >= 0.70 →  Not relevant — excluded from results

The retriever returns structured evidence dicts consumed by RAGVerificationAgent.
"""
import logging
from models.schemas import InputType
from core.config import settings

logger = logging.getLogger(__name__)

# Only return results with cosine distance below this threshold
RELEVANCE_THRESHOLD = 0.65

# Per input-type collection mapping
INPUT_TYPE_COLLECTIONS = {
    InputType.URL:   [settings.CHROMA_COLLECTION_PHISHING],
    InputType.SMS:   [settings.CHROMA_COLLECTION_SPAM_SMS, settings.CHROMA_COLLECTION_PHISHING],
    InputType.EMAIL: [settings.CHROMA_COLLECTION_SPAM_EMAIL, settings.CHROMA_COLLECTION_PHISHING],
}


class RAGRetriever:
    def __init__(self):
        self._collections: dict = {}
        self._ready = False
        self._try_init()

    def _try_init(self):
        try:
            from rag.chroma_client import get_or_create_collection
            for name in [
                settings.CHROMA_COLLECTION_PHISHING,
                settings.CHROMA_COLLECTION_SPAM_SMS,
                settings.CHROMA_COLLECTION_SPAM_EMAIL,
            ]:
                col = get_or_create_collection(name)
                self._collections[name] = col
            self._ready = True
            logger.info("RAGRetriever: ChromaDB collections loaded")
        except Exception as e:
            logger.warning(f"RAGRetriever: ChromaDB unavailable — {e}. Pipeline will run without RAG.")
            self._ready = False

    def retrieve(
        self,
        query: str,
        input_type: InputType,
        red_flags: list[str],
        top_k: int = 5,
    ) -> list[dict]:
        """
        Query relevant ChromaDB collections and return filtered, formatted evidence.

        Returns a list of evidence dicts:
        {
            "text": <document text>,
            "source": <database citation>,
            "distance": <cosine distance 0.0–1.0>,
            "relevance_score": <0–100 relevance score>,
            "collection": <collection name>,
        }
        """
        if not self._ready:
            return []

        collection_names = INPUT_TYPE_COLLECTIONS.get(input_type, [settings.CHROMA_COLLECTION_PHISHING])

        # Enrich query with red flags for better recall
        enriched_query = self._build_query(query, input_type, red_flags)

        all_results = []
        for col_name in collection_names:
            col = self._collections.get(col_name)
            if col is None or col.count() == 0:
                continue

            n = min(top_k, col.count())
            try:
                results = col.query(
                    query_texts=[enriched_query],
                    n_results=n,
                    include=["documents", "metadatas", "distances"],
                )
            except Exception as e:
                logger.error(f"ChromaDB query failed for {col_name}: {e}")
                continue

            docs = results["documents"][0]
            metas = results["metadatas"][0]
            distances = results["distances"][0]

            for doc, meta, dist in zip(docs, metas, distances):
                if dist >= RELEVANCE_THRESHOLD:
                    continue  # Not relevant enough

                relevance_score = self._distance_to_score(dist)
                all_results.append({
                    "text": doc,
                    "source": meta.get("source", "Unknown"),
                    "distance": round(dist, 4),
                    "relevance_score": relevance_score,
                    "collection": col_name,
                    "metadata": meta,
                })

        # Sort by distance (most similar first) and deduplicate by source
        all_results.sort(key=lambda x: x["distance"])
        seen_sources = set()
        deduped = []
        for r in all_results:
            src = r["source"]
            if src not in seen_sources:
                seen_sources.add(src)
                deduped.append(r)

        return deduped[:top_k]

    def _build_query(self, content: str, input_type: InputType, red_flags: list[str]) -> str:
        """
        Build an enriched query string that helps semantic search find better matches.
        """
        if input_type == InputType.URL:
            prefix = "Phishing URL malware scam"
        elif input_type == InputType.SMS:
            prefix = "Spam SMS smishing scam text message"
        else:
            prefix = "Spam phishing email scam"

        flag_context = ". ".join(red_flags[:3]) if red_flags else ""
        return f"{prefix}. {content[:300]}. {flag_context}".strip()

    @staticmethod
    def _distance_to_score(distance: float) -> int:
        """Convert cosine distance (0=identical, 1=opposite) to 0-100 relevance score."""
        # distance 0.0 → score 100, distance 0.65 → score 0
        score = max(0, int((1 - distance / RELEVANCE_THRESHOLD) * 100))
        return min(100, score)

    def collection_stats(self) -> dict[str, int]:
        """Return document counts per collection."""
        if not self._ready:
            return {}
        return {name: col.count() for name, col in self._collections.items()}
