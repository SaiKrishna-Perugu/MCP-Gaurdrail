# ADR 004: Hybrid Vector + Lexical RRF Runbook Retrieval with PostgreSQL/pgvector and SQLite Parity

- **Status:** Accepted
- **Date:** 2026-12-14
- **Owners:** Knowledge & Data Engineering

## Context

`runbooks-server` provides SRE incident-remediation retrieval (`runbooks__search_runbooks`) combining semantic similarity (handling paraphrased symptom descriptions) and exact keyword matching (handling error codes like `QueuePool`, `OOM`, `ImmatureSignatureError`, or HTTP status codes). At the same time, local unit/integration tests and the offline evaluation harness must run deterministically without requiring an external PostgreSQL server or remote embedding API calls.

## Decision

1. **Cross-Dialect SQLAlchemy 2.0 `TypeDecorator` Parity (`apps/shared/db/types.py`):**
   - `EmbeddingVector(384)` resolves to `pgvector.sqlalchemy.Vector(384)` on `postgresql` and `sa.JSON()` on `sqlite`.
   - `JSONBType` resolves to `postgresql.JSONB` on `postgresql` and `sa.JSON()` on `sqlite`.
   - `TSVectorType` resolves to `postgresql.TSVECTOR()` on `postgresql` and `sa.Text()` on `sqlite`.
   - `UTCDateTime` normalizes timezone-aware UTC datetimes on PostgreSQL (`DateTime(timezone=True)`) and naive-UTC storage with UTC re-attachment on SQLite.

2. **PostgreSQL 16 HNSW + GIN `tsvector` Hybrid RRF CTE (`RunbookRepo._hybrid_search_postgres` in `apps/shared/db/repositories.py`):**
   - Migration `0001_initial_schema.py` enables `CREATE EXTENSION IF NOT EXISTS vector` and creates:
     - `ix_runbook_chunks_embedding_hnsw` (`USING hnsw (embedding vector_cosine_ops)`)
     - `ix_runbook_chunks_content_tsv_gin` (`USING gin (content_tsv)`)
   - `RunbookRepo.upsert_chunks` updates `content_tsv = to_tsvector('english', coalesce(title, '') || ' ' || content)`.
   - `_hybrid_search_postgres` executes a single CTE combining top `cand_limit = max(top_k * 4, 20)` cosine-distance (`<=>`) vector ranks and `websearch_to_tsquery('english', :query)` `ts_rank_cd` lexical ranks via **Reciprocal Rank Fusion (RRF)**:
     $$\text{rrf\_score} = \text{COALESCE}\!\left(\frac{1}{60 + r_{\text{vec}}}, 0\right) + \text{COALESCE}\!\left(\frac{1}{60 + r_{\text{lex}}}, 0\right)$$

3. **Offline SQLite Fallback (`RunbookRepo._hybrid_search_sqlite`):**
   - On SQLite, `RunbookRepo.hybrid_search` computes exact cosine similarity over stored JSON vectors paired with an in-memory BM25 (`k1=1.5`, `b=0.75`) lexical ranking, fusing both with the identical `1 / (60 + rank)` RRF formula.

4. **Deterministic 384-d Feature-Hashed Embedder (`apps/shared/embeddings.py`):**
   - `embed_text(text, dim=384)` computes L2-normalized 384-dimensional signed feature-hashed embeddings over unigrams and bigrams using `blake2b`. Zero network calls or model weights are required in CI or offline tests.

## Consequences

### Positive
- Seamless development and CI parity: unit/integration tests and simulator benchmarks run fast against in-memory/file SQLite, while staging/production and CI's `pgvector/pgvector:pg16` service execute native HNSW + GIN RRF SQL.
- Tenant isolation (`WHERE tenant_id = :tenant_id`) is enforced directly inside both CTE branches and the SQLite query.

### Negative / Trade-offs
- Feature-hashed unigram/bigram embeddings capture lexical overlap and phrase locality rather than deep cross-lingual synonymy; if semantic generalization beyond lexical/bigram similarity is needed later, `embed_text` can be swapped for a 384-d sentence-transformer model (e.g., `all-MiniLM-L6-v2`) without changing the schema or RRF SQL.
- SQLite `hybrid_search` scans tenant rows in Python and is intended only for local dev/testing, not large production corpora.
