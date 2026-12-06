"""RAG knowledge base with hybrid search for security knowledge."""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Optional

import chromadb
from chromadb.config import Settings as ChromaSettings
from sentence_transformers import SentenceTransformer

from codesage.config import settings

logger = logging.getLogger(__name__)


class Embedder:
    """Embedding model wrapper supporting local and API-based embeddings."""

    def __init__(self, backend: str = None, model_name: str = None):
        self.backend = backend or settings.embedding_backend
        self.model_name = model_name or settings.local_embedding_model
        self._local_model: Optional[SentenceTransformer] = None
        self._dimension = 384  # default for all-MiniLM-L6-v2
        self._use_fallback = False

        if self.backend == "local":
            self._init_local()

    def _init_local(self):
        logger.info("Loading local embedding model: %s", self.model_name)

        # Resolve local snapshot path so we never touch the network.
        local_path = self._find_local_model_path()
        if local_path is None:
            raise FileNotFoundError(
                f"Model '{self.model_name}' not found in local cache. "
                f"Download it first on a machine with internet, then copy to "
                f"~/.cache/huggingface/hub/models--sentence-transformers--{self.model_name}/"
            )

        logger.info("Loading from local path: %s", local_path)
        self._local_model = SentenceTransformer(local_path)
        self._dimension = self._local_model.get_embedding_dimension()
        logger.info("Embedding model loaded. Dimension: %d", self._dimension)

    @staticmethod
    def _find_local_model_path() -> Optional[str]:
        """Locate the cached snapshot directory for the model."""
        import glob
        # Search multiple possible cache locations
        hf_home = os.environ.get("HF_HOME", "")
        search_dirs = []
        if hf_home:
            search_dirs.append(hf_home)
        search_dirs.extend([
            os.path.expanduser("~/.cache/huggingface/hub"),
            os.path.expanduser("~/.cache/huggingface"),
        ])
        # Also search common data directories
        for base in ["/data", "/data2", "/data3"]:
            search_dirs.append(os.path.join(base, os.environ.get("USER", ""), ".cache/huggingface/hub"))
            search_dirs.append(os.path.join(base, os.environ.get("USER", ""), ".cache/huggingface"))

        model_dir = "models--sentence-transformers--all-MiniLM-L6-v2"
        for search_dir in search_dirs:
            pattern = os.path.join(search_dir, model_dir, "snapshots", "*")
            candidates = sorted(glob.glob(pattern))
            if candidates:
                logger.info("Found model at: %s", candidates[-1])
                return candidates[-1]
        return None

    def _fallback_embed(self, texts: list[str]) -> list[list[float]]:
        """Simple hash-based fallback embeddings when model is unavailable."""
        import hashlib
        embeddings = []
        for text in texts:
            # Generate a pseudo-embedding from text hash
            h = hashlib.sha256(text.encode()).digest()
            vec = []
            for i in range(0, 384, 4):
                val = int.from_bytes(h[i:i+4], 'big') / 0xFFFFFFFF
                vec.append(val * 2.0 - 1.0)
            # Normalize
            norm = sum(v * v for v in vec) ** 0.5
            vec = [v / max(norm, 1e-8) for v in vec]
            embeddings.append(vec)
        return embeddings

    def embed(self, texts: list[str]) -> list[list[float]]:
        if self.backend == "local":
            if self._local_model:
                return self._local_model.encode(
                    texts, normalize_embeddings=True, show_progress_bar=False
                ).tolist()
            elif self._use_fallback:
                return self._fallback_embed(texts)
        elif self.backend == "openai":
            from openai import OpenAI
            client = OpenAI(api_key=settings.openai_api_key)
            resp = client.embeddings.create(model="text-embedding-3-small", input=texts)
            return [d.embedding for d in resp.data]
        raise ValueError(f"Unsupported embedding backend: {self.backend}")

    def embed_query(self, text: str) -> list[float]:
        return self.embed([text])[0]

    @property
    def dimension(self) -> int:
        return self._dimension


class HybridRetriever:
    """Hybrid search: dense (vector) + sparse (BM25) with RRF fusion."""

    def __init__(self, collection_name: str = "security_knowledge",
                 persist_dir: str = None):
        self.persist_dir = persist_dir or settings.chroma_persist_dir
        self.collection_name = collection_name
        self.embedder = Embedder()

        self._client = chromadb.PersistentClient(
            path=self.persist_dir,
            settings=ChromaSettings(anonymized_telemetry=False),
        )
        self._collection = self._client.get_or_create_collection(
            name=collection_name,
            metadata={"hnsw:space": "cosine"},
        )

        # For BM25 sparse retrieval
        self._documents: list[str] = []
        self._doc_metadata: list[dict] = []
        self._bm25 = None

        self._init_bm25()

    def _init_bm25(self):
        """Load existing documents into BM25 index."""
        try:
            results = self._collection.get()
            if results and results["documents"]:
                self._documents = results["documents"] or []
                self._doc_metadata = results["metadatas"] or []
                if self._documents:
                    from rank_bm25 import BM25Okapi
                    tokenized = [doc.lower().split() for doc in self._documents]
                    self._bm25 = BM25Okapi(tokenized)
        except Exception:
            pass

    def add_documents(self, documents: list[str],
                      metadatas: list[dict] = None,
                      ids: list[str] = None):
        """Add documents to the knowledge base."""
        if not documents:
            return

        embeddings = self.embedder.embed(documents)

        if ids is None:
            base_id = len(self._documents)
            ids = [f"doc_{base_id + i}" for i in range(len(documents))]

        if metadatas is None:
            metadatas = [{}] * len(documents)

        # Add to ChromaDB
        self._collection.add(
            documents=documents,
            embeddings=embeddings,
            metadatas=metadatas,
            ids=ids,
        )

        # Add to BM25
        self._documents.extend(documents)
        self._doc_metadata.extend(metadatas)

        from rank_bm25 import BM25Okapi
        tokenized = [doc.lower().split() for doc in self._documents]
        self._bm25 = BM25Okapi(tokenized)

    def retrieve(self, query: str, top_k: int = 5,
                 use_hybrid: bool = True) -> list[dict]:
        """Retrieve relevant documents."""
        results = []

        if use_hybrid and self._bm25 is not None and len(self._documents) > 0:
            # Dense retrieval
            query_embedding = self.embedder.embed_query(query)
            dense_results = self._collection.query(
                query_embeddings=[query_embedding], n_results=min(top_k * 3, 60),
            )

            # Sparse retrieval (BM25)
            tokenized_query = query.lower().split()
            sparse_scores = self._bm25.get_scores(tokenized_query)
            sparse_indices = sorted(
                range(len(sparse_scores)),
                key=lambda i: sparse_scores[i], reverse=True
            )[:top_k * 3]

            # RRF fusion
            fused = self._rrf_fusion(
                dense_results, sparse_indices,
                k=60, top_k=top_k
            )
            results = fused
        else:
            # Dense only
            query_embedding = self.embedder.embed_query(query)
            dense_results = self._collection.query(
                query_embeddings=[query_embedding], n_results=top_k,
            )
            for i, doc_id in enumerate(dense_results["ids"][0]):
                results.append({
                    "id": doc_id,
                    "content": dense_results["documents"][0][i],
                    "metadata": dense_results["metadatas"][0][i] if dense_results["metadatas"] else {},
                    "score": 1.0 - (dense_results["distances"][0][i] if dense_results["distances"] else 0),
                })

        return results[:top_k]

    def _rrf_fusion(self, dense_results, sparse_indices,
                    k: int = 60, top_k: int = 5) -> list[dict]:
        """Reciprocal Rank Fusion."""
        scores = {}

        # Dense scores
        for rank, (doc_id, content, meta, dist) in enumerate(zip(
            dense_results["ids"][0],
            dense_results["documents"][0],
            dense_results["metadatas"][0] if dense_results["metadatas"] else [{}] * len(dense_results["ids"][0]),
            dense_results["distances"][0] if dense_results["distances"] else [0] * len(dense_results["ids"][0]),
        )):
            scores[doc_id] = {
                "id": doc_id, "content": content, "metadata": meta,
                "score": 1.0 / (k + rank + 1),
                "dense_rank": rank,
            }

        # Sparse scores
        for rank, idx in enumerate(sparse_indices[:60]):
            doc_id = f"doc_{idx}"
            if doc_id in scores:
                scores[doc_id]["score"] += 1.0 / (k + rank + 1)
            elif idx < len(self._documents):
                scores[doc_id] = {
                    "id": doc_id,
                    "content": self._documents[idx],
                    "metadata": self._doc_metadata[idx] if idx < len(self._doc_metadata) else {},
                    "score": 1.0 / (k + rank + 1),
                }

        sorted_results = sorted(scores.values(),
                                key=lambda x: x["score"], reverse=True)
        return sorted_results[:top_k]

    def query_by_cwe(self, cwe_id: str, top_k: int = 5) -> list[dict]:
        """Search for documents related to a specific CWE ID."""
        query = f"CWE-{cwe_id.replace('CWE-', '')} vulnerability description mitigation"
        return self.retrieve(query, top_k=top_k)

    def query_by_cve(self, cve_id: str, top_k: int = 5) -> list[dict]:
        """Search for documents related to a specific CVE."""
        return self.retrieve(cve_id, top_k=top_k)

    def count(self) -> int:
        return len(self._documents)


# Singleton
_retriever: Optional[HybridRetriever] = None


def get_retriever() -> HybridRetriever:
    global _retriever
    if _retriever is None:
        _retriever = HybridRetriever()
    return _retriever
