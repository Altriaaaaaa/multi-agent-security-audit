"""Optional RAG extension (disabled by default; requires `pip install .[rag]`)."""

from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Any

import requests

from vuln_audit.utils.logger import setup_logger

logger = setup_logger()

_STORE_CACHE: dict[tuple[str, str], "VectorStore"] = {}


def get_vector_store(
    collection_name: str = "vuln_knowledge",
    db_path: str | Path = "./data/vector_db",
) -> "VectorStore | None":
    """Lazily return a cached VectorStore instance, or None if chromadb is not installed."""
    key = (str(Path(db_path).resolve()), collection_name)
    if key in _STORE_CACHE:
        return _STORE_CACHE[key]
    try:
        store = VectorStore(collection_name=collection_name, db_path=str(db_path))
        _STORE_CACHE[key] = store
        return store
    except ImportError:
        logger.info("RAG extension unavailable (install optional extra: pip install -e '.[rag]')")
        return None
    except Exception as exc:
        logger.warning("Failed to initialize optional VectorStore: %s", exc)
        return None


class VectorStore:
    """Optional ChromaDB wrapper using cosine space and SiliconFlow/ONNX embeddings."""

    SF_API_URL = "https://api.siliconflow.cn/v1/embeddings"
    SF_MODEL = "BAAI/bge-m3"

    def __init__(
        self,
        collection_name: str = "vuln_knowledge",
        db_path: str = "./data/vector_db",
    ) -> None:
        from chromadb import PersistentClient

        self.db_path = Path(db_path)
        self.db_path.mkdir(parents=True, exist_ok=True)
        self.client = PersistentClient(path=str(self.db_path))
        self.embedding_fn = self._create_embedding_fn()
        self.collection = self.client.get_or_create_collection(
            name=collection_name,
            embedding_function=self.embedding_fn,
            metadata={"hnsw:space": "cosine"},
        )

    def _create_embedding_fn(self):
        sf_key = os.environ.get("SILICONFLOW_API_KEY", "").strip()
        if sf_key:
            from chromadb.api.types import Documents, EmbeddingFunction, Embeddings

            api_url = self.SF_API_URL
            model = self.SF_MODEL

            class _SFEmbed(EmbeddingFunction):
                def __call__(self, inputs: Documents) -> Embeddings:
                    out: list[list[float]] = []
                    for i in range(0, len(inputs), 32):
                        batch = list(inputs[i : i + 32])
                        for attempt in range(1, 4):
                            try:
                                resp = requests.post(
                                    api_url,
                                    headers={
                                        "Authorization": f"Bearer {sf_key}",
                                        "Content-Type": "application/json",
                                    },
                                    json={"model": model, "input": batch},
                                    timeout=60,
                                )
                                if resp.status_code == 429:
                                    time.sleep(min(2**attempt, 20))
                                    continue
                                resp.raise_for_status()
                                items = sorted(
                                    resp.json().get("data", []),
                                    key=lambda x: x.get("index", 0),
                                )
                                out.extend([x.get("embedding", []) for x in items])
                                break
                            except Exception:
                                if attempt == 3:
                                    out.extend([[] for _ in batch])
                                else:
                                    time.sleep(1)
                    return out

            return _SFEmbed()

        from chromadb.utils.embedding_functions import ONNXMiniLM_L6_V2

        return ONNXMiniLM_L6_V2(preferred_providers=["CPUExecutionProvider"])

    def count(self) -> int:
        try:
            return int(self.collection.count())
        except Exception:
            return 0

    def query(
        self,
        query_text: str,
        top_k: int = 3,
        similarity_threshold: float = 0.35,
    ) -> list[dict[str, Any]]:
        total = self.count()
        if total == 0:
            return []
        try:
            res = self.collection.query(query_texts=[query_text], n_results=min(top_k, total))
        except Exception as exc:
            logger.warning("RAG vector query failed: %s", exc)
            return []

        output: list[dict[str, Any]] = []
        ids = res.get("ids", [[]])[0]
        docs = res.get("documents", [[]])[0]
        metas = res.get("metadatas", [[]])[0]
        dists = res.get("distances", [[]])[0]

        for i, doc_id in enumerate(ids):
            sim = 1.0 - float(dists[i]) if i < len(dists) else 0.0
            if sim < similarity_threshold:
                continue
            output.append(
                {
                    "id": doc_id,
                    "document": docs[i] if i < len(docs) else "",
                    "metadata": metas[i] if i < len(metas) else {},
                    "similarity": round(sim, 4),
                }
            )
        return output
