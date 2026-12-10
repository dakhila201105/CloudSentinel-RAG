"""Local Chroma vector store containing only curated OWASP documentation."""
from __future__ import annotations
import os
from pathlib import Path
from typing import Iterable
import chromadb
from sentence_transformers import SentenceTransformer
from .ingest import Chunk

class OwaspStore:
    def __init__(self, persist_dir: str = "instance/owasp_chroma",
                 model_name: str = "sentence-transformers/all-MiniLM-L6-v2"):
        path = Path(persist_dir)
        path.mkdir(parents=True, exist_ok=True)
        self.client = chromadb.PersistentClient(path=str(path))
        self.collection = self.client.get_or_create_collection(
            name="owasp_reference_docs_v1",
            metadata={"hnsw:space": "cosine", "content_scope": "public_owasp_docs_only"},
        )
        self.model = SentenceTransformer(model_name)

    def upsert(self, chunks: Iterable[Chunk]) -> int:
        chunks = list(chunks)
        if not chunks:
            return 0
        self.collection.upsert(
            ids=[c.chunk_id for c in chunks],
            documents=[c.text for c in chunks],
            metadatas=[{
                "source_url": c.source_url, "title": c.title, "section": c.section,
                "source_type": "owasp_public_guidance",
            } for c in chunks],
            embeddings=self.model.encode([c.text for c in chunks], normalize_embeddings=True).tolist(),
        )
        return len(chunks)

    def search(self, query: str, top_k: int = 5) -> list[dict]:
        query = query[:1000]
        if not query.strip() or self.collection.count() == 0:
            return []
        vector = self.model.encode([query], normalize_embeddings=True).tolist()
        result = self.collection.query(
            query_embeddings=vector, n_results=max(1, min(int(top_k), 8)),
            where={"source_type": "owasp_public_guidance"},
            include=["documents", "metadatas", "distances"],
        )
        rows = []
        for i, doc in enumerate(result.get("documents", [[]])[0]):
            meta = result["metadatas"][0][i]
            rows.append({
                "id": result["ids"][0][i], "text": doc,
                "source_url": meta["source_url"], "title": meta["title"],
                "section": meta["section"], "distance": result["distances"][0][i],
            })
        return rows
