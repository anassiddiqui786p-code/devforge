"""
DEVFORGE Phase K8 — Persistent SQLite WAL + FTS5 Knowledge Store

Stores retrieved technical documentation, repository excerpts, web sources,
and verified claims with full provenance, deduplication, authority/freshness
ranking, and contradiction preservation.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import json
import re
from typing import Any, Dict, List, Optional
import uuid

from ceicle.experience_memory import ExperienceMemoryStore


SOURCE_TYPES = frozenset({
    "official_docs",
    "repository_code",
    "technical_article",
    "community_discussion",
    "local_docs",
    "unverified_claim",
})

FRESHNESS_STATUSES = frozenset({
    "Current",
    "Possibly outdated",
    "Superseded",
    "Unverified",
    "Archived",
})

_SOURCE_AUTHORITY_BONUS: Dict[str, float] = {
    "official_docs": 100.0,
    "local_docs": 80.0,
    "repository_code": 65.0,
    "technical_article": 40.0,
    "community_discussion": 20.0,
    "unverified_claim": 0.0,
}

_FRESHNESS_BONUS: Dict[str, float] = {
    "Current": 30.0,
    "Possibly outdated": 5.0,
    "Unverified": 0.0,
    "Superseded": -20.0,
    "Archived": -30.0,
}


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256_text(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8")).hexdigest()


def _redact(text: Optional[str]) -> str:
    if not text:
        return ""
    from redactor import EventRedactor
    s, _ = EventRedactor.redact_text(str(text))
    return s


def _canonicalize_url(url: str) -> str:
    clean = (url or "").strip()
    if "#" in clean:
        clean = clean.split("#", 1)[0]
    return clean.rstrip("/")


def _fts_query(query: str) -> str:
    _reserved = {"AND", "OR", "NOT", "NEAR"}
    tokens = re.findall(r'"[^"]+"|[A-Za-z0-9_]+', _redact(query))
    parts: List[str] = []
    for tok in tokens:
        if tok.startswith('"') and tok.endswith('"') and len(tok) > 2:
            inner = re.sub(r'["\x00-\x1f]', " ", tok[1:-1]).strip()
            if inner:
                parts.append(f'"{inner}"')
        else:
            safe = re.sub(r"[^A-Za-z0-9_]", "", tok)
            if not safe or safe.upper() in _reserved:
                continue
            if len(safe) >= 2:
                parts.append(f'"{safe}"*')
            else:
                parts.append(f'"{safe}"')
    return " OR ".join(parts)


@dataclass(frozen=True)
class KnowledgeDocumentRecord:
    document_id: str
    canonical_url: str
    title: str
    source_url: str
    source_type: str
    domain: str
    publisher: str
    publication_date: Optional[str]
    retrieval_date: str
    source_version: str
    content_hash: str
    trust_level: str
    freshness_status: str
    created_at: str
    updated_at: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class KnowledgeChunkRecord:
    chunk_id: str
    document_id: str
    section_title: str
    content: str
    chunk_index: int
    content_hash: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class KnowledgeSearchResult:
    document: KnowledgeDocumentRecord
    chunk: KnowledgeChunkRecord
    score: float
    retrieval_metadata: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "document": self.document.to_dict(),
            "chunk": self.chunk.to_dict(),
            "score": self.score,
            "retrieval_metadata": dict(self.retrieval_metadata),
        }


class PersistentKnowledgeStore:
    """SQLite WAL + FTS5 knowledge base sharing `ceicle_memory.db`."""

    def __init__(self, memory_store: ExperienceMemoryStore) -> None:
        self.memory = memory_store
        if not getattr(self.memory, "read_only", False):
            self._init_schema()

    def _init_schema(self) -> None:
        with self.memory.lock, self.memory.connection:
            conn = self.memory.connection
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS knowledge_documents (
                    document_id TEXT PRIMARY KEY,
                    canonical_url TEXT NOT NULL,
                    title TEXT NOT NULL,
                    source_url TEXT NOT NULL,
                    source_type TEXT NOT NULL,
                    domain TEXT NOT NULL DEFAULT '',
                    publisher TEXT NOT NULL DEFAULT '',
                    publication_date TEXT,
                    retrieval_date TEXT NOT NULL,
                    source_version TEXT NOT NULL DEFAULT '',
                    content_hash TEXT NOT NULL,
                    trust_level TEXT NOT NULL DEFAULT 'medium',
                    freshness_status TEXT NOT NULL DEFAULT 'Current',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_kdoc_url_hash ON knowledge_documents(canonical_url, content_hash)"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS knowledge_chunks (
                    chunk_id TEXT PRIMARY KEY,
                    document_id TEXT NOT NULL REFERENCES knowledge_documents(document_id) ON DELETE CASCADE,
                    section_title TEXT NOT NULL DEFAULT '',
                    content TEXT NOT NULL,
                    chunk_index INTEGER NOT NULL,
                    content_hash TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS knowledge_claims (
                    claim_id TEXT PRIMARY KEY,
                    chunk_id TEXT NOT NULL REFERENCES knowledge_chunks(chunk_id) ON DELETE CASCADE,
                    claim_text TEXT NOT NULL,
                    verification_status TEXT NOT NULL DEFAULT 'UNVERIFIED',
                    confidence REAL NOT NULL DEFAULT 0.5,
                    evidence_reference TEXT NOT NULL DEFAULT ''
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS knowledge_tags (
                    document_id TEXT NOT NULL REFERENCES knowledge_documents(document_id) ON DELETE CASCADE,
                    tag TEXT NOT NULL,
                    tag_type TEXT NOT NULL DEFAULT 'general',
                    PRIMARY KEY (document_id, tag, tag_type)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS knowledge_relations (
                    source_entity TEXT NOT NULL,
                    target_entity TEXT NOT NULL,
                    relation_type TEXT NOT NULL,
                    PRIMARY KEY (source_entity, target_entity, relation_type)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS research_history (
                    research_id TEXT PRIMARY KEY,
                    question TEXT NOT NULL,
                    intent TEXT NOT NULL,
                    sources_used_json TEXT NOT NULL,
                    findings_summary TEXT NOT NULL,
                    contradictions_json TEXT NOT NULL DEFAULT '[]',
                    linked_experience_id TEXT,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE VIRTUAL TABLE IF NOT EXISTS knowledge_chunks_fts USING fts5(
                    chunk_id UNINDEXED,
                    document_id UNINDEXED,
                    title,
                    section_title,
                    content,
                    domain,
                    source_type,
                    tags
                )
                """
            )

    def upsert_document(
        self,
        *,
        title: str,
        source_url: str,
        content: str,
        source_type: str = "technical_article",
        domain: str = "",
        publisher: str = "",
        publication_date: Optional[str] = None,
        source_version: str = "",
        trust_level: str = "medium",
        freshness_status: str = "Current",
        tags: Optional[List[str]] = None,
    ) -> KnowledgeDocumentRecord:
        stype = source_type if source_type in SOURCE_TYPES else "unverified_claim"
        fresh = freshness_status if freshness_status in FRESHNESS_STATUSES else "Unverified"
        canon = _canonicalize_url(source_url)
        clean_content = _redact(content)
        c_hash = _sha256_text(clean_content)
        now_iso = _utc_now_iso()

        with self.memory.lock, self.memory.connection:
            conn = self.memory.connection
            existing = conn.execute(
                "SELECT * FROM knowledge_documents WHERE canonical_url = ? AND content_hash = ? LIMIT 1",
                (canon, c_hash),
            ).fetchone()
            if existing is not None:
                return KnowledgeDocumentRecord(**dict(existing))

            # If same canonical_url exists with different content_hash, mark older version Superseded
            # while preserving it (versioned documentation).
            conn.execute(
                """
                UPDATE knowledge_documents
                SET freshness_status = 'Superseded', updated_at = ?
                WHERE canonical_url = ? AND content_hash != ? AND freshness_status = 'Current'
                """,
                (now_iso, canon, c_hash),
            )

            doc_id = f"kdoc_{uuid.uuid4().hex[:12]}"
            conn.execute(
                """
                INSERT INTO knowledge_documents (
                    document_id, canonical_url, title, source_url, source_type, domain,
                    publisher, publication_date, retrieval_date, source_version, content_hash,
                    trust_level, freshness_status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    doc_id,
                    canon,
                    _redact(title),
                    _redact(source_url),
                    stype,
                    _redact(domain),
                    _redact(publisher),
                    publication_date,
                    now_iso,
                    _redact(source_version),
                    c_hash,
                    trust_level,
                    fresh,
                    now_iso,
                    now_iso,
                ),
            )

            tag_list = [_redact(t).strip() for t in (tags or []) if t and t.strip()]
            for tag in tag_list:
                conn.execute(
                    "INSERT OR IGNORE INTO knowledge_tags (document_id, tag, tag_type) VALUES (?, ?, 'general')",
                    (doc_id, tag),
                )
            tags_txt = " ".join(tag_list)

            # Chunk content cleanly (~1200 chars per chunk)
            paragraphs = [p.strip() for p in clean_content.split("\n\n") if p.strip()]
            if not paragraphs:
                paragraphs = [clean_content]
            chunks: List[str] = []
            buf = ""
            for p in paragraphs:
                if len(buf) + len(p) > 1200 and buf:
                    chunks.append(buf)
                    buf = p
                else:
                    buf = (buf + "\n\n" + p).strip() if buf else p
            if buf:
                chunks.append(buf)

            for idx, ch_txt in enumerate(chunks):
                ch_id = f"kchk_{uuid.uuid4().hex[:12]}"
                ch_hash = _sha256_text(ch_txt)
                conn.execute(
                    """
                    INSERT INTO knowledge_chunks (
                        chunk_id, document_id, section_title, content, chunk_index, content_hash
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (ch_id, doc_id, _redact(title), ch_txt, idx, ch_hash),
                )
                conn.execute(
                    """
                    INSERT INTO knowledge_chunks_fts (
                        chunk_id, document_id, title, section_title, content, domain, source_type, tags
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (ch_id, doc_id, _redact(title), _redact(title), ch_txt, _redact(domain), stype, tags_txt),
                )

            row = conn.execute("SELECT * FROM knowledge_documents WHERE document_id = ?", (doc_id,)).fetchone()
            assert row is not None
            return KnowledgeDocumentRecord(**dict(row))

    def search(
        self,
        query: str = "",
        *,
        source_type: Optional[str] = None,
        domain: Optional[str] = None,
        limit: int = 8,
    ) -> List[KnowledgeSearchResult]:
        fts_expr = _fts_query(query)
        clauses: List[str] = []
        params: List[Any] = []
        if source_type:
            clauses.append("d.source_type = ?")
            params.append(source_type)
        if domain:
            clauses.append("LOWER(d.domain) = LOWER(?)")
            params.append(domain)
        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""

        with self.memory.lock:
            conn = self.memory.connection
            has_kdocs = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='knowledge_documents'"
            ).fetchone()
            if not has_kdocs:
                return []
            if fts_expr:
                sql = f"""
                    SELECT c.*, d.*, bm25(knowledge_chunks_fts) AS bm25_rank
                    FROM knowledge_chunks_fts f
                    JOIN knowledge_chunks c ON c.chunk_id = f.chunk_id
                    JOIN knowledge_documents d ON d.document_id = c.document_id
                    {where_sql + (" AND " if where_sql else "WHERE ")} knowledge_chunks_fts MATCH ?
                    LIMIT ?
                """
                try:
                    rows = conn.execute(sql, (*params, fts_expr, max(1, int(limit)) * 3)).fetchall()
                except Exception:
                    rows = []
            else:
                sql = f"""
                    SELECT c.*, d.*, 0.0 AS bm25_rank
                    FROM knowledge_chunks c
                    JOIN knowledge_documents d ON d.document_id = c.document_id
                    {where_sql}
                    ORDER BY d.retrieval_date DESC
                    LIMIT ?
                """
                rows = conn.execute(sql, (*params, max(1, int(limit)) * 3)).fetchall()

            results: List[KnowledgeSearchResult] = []
            for r in rows:
                doc = KnowledgeDocumentRecord(
                    document_id=r["document_id"],
                    canonical_url=r["canonical_url"],
                    title=r["title"],
                    source_url=r["source_url"],
                    source_type=r["source_type"],
                    domain=r["domain"],
                    publisher=r["publisher"],
                    publication_date=r["publication_date"],
                    retrieval_date=r["retrieval_date"],
                    source_version=r["source_version"],
                    content_hash=r["content_hash"],
                    trust_level=r["trust_level"],
                    freshness_status=r["freshness_status"],
                    created_at=r["created_at"],
                    updated_at=r["updated_at"],
                )
                chk = KnowledgeChunkRecord(
                    chunk_id=r["chunk_id"],
                    document_id=r["document_id"],
                    section_title=r["section_title"],
                    content=r["content"],
                    chunk_index=int(r["chunk_index"]),
                    content_hash=r["content_hash"],
                )
                bm25_raw = float(r["bm25_rank"] or 0.0)
                text_rel = max(0.0, -bm25_raw) if bm25_raw < 0 else (1.0 if fts_expr else 0.0)
                auth_bonus = _SOURCE_AUTHORITY_BONUS.get(doc.source_type, 0.0)
                fresh_bonus = _FRESHNESS_BONUS.get(doc.freshness_status, 0.0)
                score = round(auth_bonus + fresh_bonus + text_rel * 10.0, 4)
                results.append(
                    KnowledgeSearchResult(
                        document=doc,
                        chunk=chk,
                        score=score,
                        retrieval_metadata={
                            "source_type": doc.source_type,
                            "freshness_status": doc.freshness_status,
                            "authority_bonus": auth_bonus,
                            "freshness_bonus": fresh_bonus,
                            "text_relevance": round(text_rel, 4),
                        },
                    )
                )

        results.sort(key=lambda item: (item.score, item.document.retrieval_date), reverse=True)
        return results[: max(1, int(limit))]

    def set_freshness(self, document_id: str, freshness_status: str) -> None:
        if freshness_status not in FRESHNESS_STATUSES:
            raise ValueError(f"Invalid freshness_status: {freshness_status!r}")
        with self.memory.lock, self.memory.connection:
            self.memory.connection.execute(
                "UPDATE knowledge_documents SET freshness_status = ?, updated_at = ? WHERE document_id = ?",
                (freshness_status, _utc_now_iso(), document_id),
            )

    def record_research_history(
        self,
        *,
        question: str,
        intent: str,
        sources_used: List[Dict[str, Any]],
        findings_summary: str,
        contradictions: Optional[List[str]] = None,
        linked_experience_id: Optional[str] = None,
    ) -> str:
        rid = f"res_{uuid.uuid4().hex[:10]}"
        with self.memory.lock, self.memory.connection:
            self.memory.connection.execute(
                """
                INSERT INTO research_history (
                    research_id, question, intent, sources_used_json,
                    findings_summary, contradictions_json, linked_experience_id, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rid,
                    _redact(question),
                    intent,
                    json.dumps(sources_used),
                    _redact(findings_summary),
                    json.dumps(contradictions or []),
                    linked_experience_id,
                    _utc_now_iso(),
                ),
            )
        return rid

    def list_documents(self, limit: int = 30) -> List[KnowledgeDocumentRecord]:
        with self.memory.lock:
            rows = self.memory.connection.execute(
                "SELECT * FROM knowledge_documents ORDER BY retrieval_date DESC LIMIT ?", (max(1, int(limit)),)
            ).fetchall()
            return [KnowledgeDocumentRecord(**dict(r)) for r in rows]

    def list_research_history(self, limit: int = 20) -> List[Dict[str, Any]]:
        with self.memory.lock:
            rows = self.memory.connection.execute(
                "SELECT * FROM research_history ORDER BY created_at DESC LIMIT ?", (max(1, int(limit)),)
            ).fetchall()
            return [dict(r) for r in rows]
