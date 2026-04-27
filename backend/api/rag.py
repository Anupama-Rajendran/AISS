from fastapi import APIRouter
from pydantic import BaseModel
from rag.retriever import RAGRetriever
from prescreener.prescreener import PreScreener
from models.schemas import InputType
from core.config import settings

router = APIRouter(prefix="/api/rag", tags=["RAG"])

_retriever: RAGRetriever | None = None
_prescreener: PreScreener | None = None


def get_retriever() -> RAGRetriever:
    global _retriever
    if _retriever is None:
        _retriever = RAGRetriever()
    return _retriever


@router.get("/stats", summary="ChromaDB collection document counts")
async def rag_stats():
    retriever = get_retriever()
    stats = retriever.collection_stats()
    total = sum(stats.values())
    return {
        "ready": retriever._ready,
        "total_documents": total,
        "collections": {
            settings.CHROMA_COLLECTION_PHISHING: stats.get(settings.CHROMA_COLLECTION_PHISHING, 0),
            settings.CHROMA_COLLECTION_SPAM_SMS: stats.get(settings.CHROMA_COLLECTION_SPAM_SMS, 0),
            settings.CHROMA_COLLECTION_SPAM_EMAIL: stats.get(settings.CHROMA_COLLECTION_SPAM_EMAIL, 0),
        },
        "ingest_command": "python -m rag.ingest_all --seed-samples",
    }


class RAGQueryRequest(BaseModel):
    query: str
    input_type: str = "url"
    top_k: int = 5


@router.post("/query", summary="Retrieve raw RAG context documents (used by RAGAS evals)")
async def rag_query(body: RAGQueryRequest):
    """
    Returns the top-k most similar documents from ChromaDB for a given query.
    Used by the RAGAS evaluation framework to measure context precision/recall.
    """
    retriever = get_retriever()
    try:
        input_type = InputType(body.input_type)
    except ValueError:
        input_type = InputType.URL

    results = retriever.retrieve(
        query=body.query,
        input_type=input_type,
        red_flags=[],
    )

    return {
        "query": body.query[:80],
        "input_type": body.input_type,
        "results": [
            {
                "document": r.get("text", r.get("document", "")),   # retriever uses "text" key
                "similarity_score": r.get("relevance_score", r.get("similarity_score", 0)),
                "metadata": r.get("metadata", {}),
            }
            for r in results[: body.top_k]
        ],
    }


@router.get("/prescreener", summary="PreScreener model status")
async def prescreener_status():
    global _prescreener
    if _prescreener is None:
        _prescreener = PreScreener()
    return {
        "ready": _prescreener.is_ready,
        "model_path": str(_prescreener._pipeline is not None),
        "safe_skip_threshold": 0.95,
        "train_command": "python -m prescreener.train --seed-only --eval",
        "description": (
            "Fast local classifier (TF-IDF + LogisticRegression) that gates "
            "the Claude pipeline. SAFE predictions with p>=0.90 skip Claude entirely."
        ),
    }
