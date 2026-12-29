"""Retrieval: PostgreSQL full-text search, plus pgvector similarity when an embedding model is configured."""

import hashlib
import logging
import re
from datetime import datetime
from typing import Any

from sqlalchemy import text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.ai.gateway import ai_settings, embed_texts, model_for
from app.ai.providers import AiError
from app.models import INTEL_MODELS, IntelEmbedding

log = logging.getLogger("citradar.rag")
SEARCHABLE = ("vulnerability", "advisory", "incident", "news", "actor", "campaign", "malware", "ransomware_group",
              "victim", "phishing", "ioc")  # fmt: skip
EMBEDDED = ("vulnerability", "news", "actor", "campaign", "incident", "ransomware_group")


# Indonesian function words. The English text-search configuration would treat them as search terms.
_FILLER = re.compile(
    r"\b(yang|dan|untuk|dengan|apa|analisis|analisa|laporan|buatkan|buat|jelaskan|tolong|bagaimana|terbaru|dalam|ini|itu|"
    r"ringkas|bandingkan|siapa|cek|dari|ke|di|pada|adalah|atau|saja|semua|ada|hari|minggu|bulan|terakhir|lalu|format|"
    r"\w+nya)\b", re.I)  # fmt: skip


def embedding_configured(db: Session) -> bool:
    return ai_settings(db)["rag_enabled"] and model_for(db, "embedding") is not None


def embed_pending(db: Session, batch: int = 32, rounds: int = 20) -> dict[str, Any]:
    """Embed new or changed records, newest first, in bounded batches."""
    done, model = 0, model_for(db, "embedding")
    if model is None:
        return {"embedded": 0}
    for etype in EMBEDDED:
        table = INTEL_MODELS[etype].__tablename__
        for _ in range(rounds):
            rows = db.execute(text(
                f"SELECT x.id, left(x.search_text, 1500) AS body FROM {table} x LEFT JOIN intel_embeddings e "
                "ON e.entity_type = :t AND e.entity_id = x.id AND e.model = :m "
                "WHERE x.search_text <> '' AND x.observed_at > now() - interval '120 days' "
                "AND (e.entity_id IS NULL OR e.updated_at < x.updated_at) ORDER BY x.observed_at DESC LIMIT :n"),
                {"t": etype, "m": model.name, "n": batch}).all()  # fmt: skip
            if not rows:
                break
            vectors, _model = embed_texts(db, [r.body for r in rows])
            stmt = insert(IntelEmbedding).values([
                {"entity_type": etype, "entity_id": r.id, "model": model.name, "embedding": v,
                 "content_hash": hashlib.sha256(r.body.encode()).hexdigest()}
                for r, v in zip(rows, vectors, strict=True)])  # fmt: skip
            db.execute(stmt.on_conflict_do_update(
                index_elements=["entity_type", "entity_id", "model"],
                set_={"embedding": stmt.excluded.embedding, "content_hash": stmt.excluded.content_hash,
                      "updated_at": text("now()")}))  # fmt: skip
            db.commit()
            done += len(rows)
    return {"embedded": done, "model": model.name}


def search(
    db: Session, query: str, types: tuple[str, ...] = SEARCHABLE, limit: int = 8, since: datetime | None = None
) -> list[tuple[str, int, float]]:
    """Reciprocal-rank fusion of full-text and vector results: (type, id, score)."""
    scores: dict[tuple[str, int], float] = {}
    query = _FILLER.sub(" ", query)
    types = tuple(t for t in types if t in SEARCHABLE)
    clause = "AND observed_at > :since" if since else ""
    params: dict[str, Any] = {"q": query[:400], "n": limit * 2} | ({"since": since} if since else {})
    ranked: list[tuple[float, str, int]] = []
    for etype in types:
        table = INTEL_MODELS[etype].__tablename__
        # OR semantics: a question shares only some words with the record it is about.
        rows = db.execute(text(
            "WITH q AS (SELECT replace(plainto_tsquery('english', :q)::text, '&', '|')::tsquery AS ts) "
            f"SELECT id, ts_rank_cd(to_tsvector('english', search_text), q.ts, 1) AS r FROM {table}, q "
            f"WHERE numnode(q.ts) > 0 AND to_tsvector('english', search_text) @@ q.ts {clause} "
            "ORDER BY r DESC, observed_at DESC LIMIT :n"), params)  # fmt: skip
        ranked += [(r.r, etype, r.id) for r in rows]
    for pos, (_, etype, ident) in enumerate(sorted(ranked, reverse=True)[: limit * 3]):
        scores[(etype, ident)] = 1 / (60 + pos)
    vector_types = [t for t in types if t in EMBEDDED]
    if vector_types and embedding_configured(db):
        try:
            (vector,), model = embed_texts(db, [query[:1500]])
            rows = db.execute(text(
                "SELECT entity_type, entity_id FROM intel_embeddings WHERE model = :m AND entity_type = ANY(:t) "
                "AND vector_dims(embedding) = :d ORDER BY embedding <=> CAST(:v AS vector) LIMIT :n"),
                {"m": model.name, "t": vector_types, "d": len(vector), "v": str(vector), "n": limit * 3})  # fmt: skip
            for pos, r in enumerate(rows):
                key = (r.entity_type, r.entity_id)
                scores[key] = scores.get(key, 0) + 1 / (60 + pos)
        except AiError as exc:
            log.warning("vector search skipped", extra={"error": str(exc)})
    best = sorted(scores.items(), key=lambda kv: kv[1], reverse=True)[:limit]
    return [(t, i, s) for (t, i), s in best]
