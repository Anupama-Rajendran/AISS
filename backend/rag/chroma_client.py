"""
Shared ChromaDB client factory — ensures a single PersistentClient is reused.
Compatible with chromadb 0.5.x (PersistentClient API).
"""
from __future__ import annotations
from typing import Optional
import chromadb
from chromadb.utils import embedding_functions
from core.config import settings

_client: Optional[object] = None


def get_chroma_client():
    global _client
    if _client is None:
        _client = chromadb.PersistentClient(path=settings.CHROMA_PERSIST_DIR)
    return _client


def get_embedding_function():
    """
    Use sentence-transformers all-MiniLM-L6-v2 — small, fast, good quality.
    Downloads on first use (~80MB), then cached locally.
    """
    return embedding_functions.SentenceTransformerEmbeddingFunction(
        model_name="all-MiniLM-L6-v2"
    )


def get_or_create_collection(name: str):
    client = get_chroma_client()
    ef = get_embedding_function()
    return client.get_or_create_collection(
        name=name,
        embedding_function=ef,
        metadata={"hnsw:space": "cosine"},
    )
