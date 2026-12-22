"""Pluggable 384-dimensional text embedders (local semantic, hash, and Gemini/Vertex)."""

import hashlib
import math
import re
from collections.abc import Sequence
from typing import Any, Protocol, runtime_checkable

from apps.shared.config import GatewaySettings, get_settings

DEFAULT_EMBEDDING_DIM = 384

_TOKEN_RE = re.compile(r"[a-z0-9_]+")

_SRE_CONCEPT_CLUSTERS: dict[str, tuple[str, ...]] = {
    "database": (
        "db",
        "database",
        "postgres",
        "postgresql",
        "pg",
        "sql",
        "sqlalchemy",
        "pg_stat_activity",
        "idle in transaction",
        "query",
    ),
    "conn_pool": (
        "pool",
        "connection",
        "connections",
        "conn",
        "queuepool",
        "pool_size",
        "max_overflow",
        "pool_pre_ping",
        "socket",
        "backend",
        "backends",
    ),
    "exhaustion": (
        "exhaust",
        "exhausted",
        "exhaustion",
        "saturate",
        "saturated",
        "saturation",
        "limit",
        "ran out",
        "out of",
        "deplete",
        "depleted",
        "full",
        "reached",
        "timeout",
        "timed out",
        "spike",
        "spikes",
    ),
    "cache_oom": (
        "redis",
        "cache",
        "oom",
        "out of memory",
        "maxmemory",
        "evict",
        "eviction",
        "evictions",
        "memory",
        "ttl",
        "volatile-lru",
        "cart",
        "key",
        "keys",
    ),
    "auth_jwt": (
        "auth",
        "jwt",
        "jwks",
        "token",
        "tokens",
        "401",
        "unauthorized",
        "clock skew",
        "leeway",
        "kid",
        "rotation",
        "signature",
        "immaturesignatureerror",
        "iat",
    ),
    "webhook_502": (
        "webhook",
        "webhooks",
        "502",
        "bad gateway",
        "readtimeout",
        "dlq",
        "dead-letter",
        "dead letter",
        "merchant",
        "backoff",
        "billing",
        "invoice",
        "stripe",
    ),
    "rollback": (
        "rollback",
        "roll back",
        "revert",
        "hotfix",
        "emergency",
        "deploy",
        "deployment",
        "canary",
        "pr",
        "pull request",
        "regression",
    ),
}


@runtime_checkable
class AsyncEmbedder(Protocol):
    """Protocol for asynchronous fixed-dimension text embedders."""

    async def embed(self, text: str, dim: int = DEFAULT_EMBEDDING_DIM) -> list[float]:
        """Return an L2-normalized embedding vector of length ``dim``."""
        ...


def cosine_similarity(a: Sequence[float], b: Sequence[float]) -> float:
    """Compute cosine similarity between two equal-length float vectors."""
    if len(a) != len(b):
        raise ValueError(f"Vector dimension mismatch: {len(a)} != {len(b)}")
    if not a:
        return 0.0
    dot = 0.0
    norm_a = 0.0
    norm_b = 0.0
    for x, y in zip(a, b, strict=True):
        dot += x * y
        norm_a += x * x
        norm_b += y * y
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return dot / (math.sqrt(norm_a) * math.sqrt(norm_b))


def _l2_normalize(vec: list[float]) -> list[float]:
    norm = math.sqrt(sum(val * val for val in vec))
    if norm == 0.0:
        return vec
    return [val / norm for val in vec]


def _hash_feature_into(vec: list[float], feature: str, weight: float = 1.0) -> None:
    dim = len(vec)
    digest = hashlib.blake2b(feature.encode("utf-8"), digest_size=8).digest()
    bucket = int.from_bytes(digest[:4], "little") % dim
    sign = 1.0 if (digest[4] & 1) == 0 else -1.0
    vec[bucket] += sign * weight


def _stem_token(tok: str) -> str:
    if len(tok) <= 4:
        return tok
    for suffix in ("ation", "tions", "exhausted", "exhaustion", "ing", "ed", "es", "s"):
        if tok.endswith(suffix) and len(tok) - len(suffix) >= 3:
            if suffix in ("exhausted", "exhaustion"):
                return "exhaust"
            return tok[: -len(suffix)]
    return tok


class HashEmbedder:
    """Deterministic blake2b unigram + bigram feature-hashing embedder."""

    def embed_sync(self, text: str, dim: int = DEFAULT_EMBEDDING_DIM) -> list[float]:
        """Synchronously compute an L2-normalized feature-hashed embedding."""
        if dim <= 0:
            raise ValueError("dim must be positive")

        tokens = _TOKEN_RE.findall(text.lower())
        if not tokens:
            return [0.0] * dim

        features: list[str] = list(tokens)
        for idx in range(len(tokens) - 1):
            features.append(f"{tokens[idx]}_{tokens[idx + 1]}")

        vec = [0.0] * dim
        for feat in features:
            _hash_feature_into(vec, feat, 1.0)
        return _l2_normalize(vec)

    async def embed(self, text: str, dim: int = DEFAULT_EMBEDDING_DIM) -> list[float]:
        """Asynchronously compute an L2-normalized feature-hashed embedding."""
        return self.embed_sync(text, dim=dim)


def _build_concept_index() -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    phrase_map: dict[str, set[str]] = {}
    stem_map: dict[str, set[str]] = {}
    for concept, terms in _SRE_CONCEPT_CLUSTERS.items():
        for term in terms:
            lowered = term.lower()
            if " " in lowered or "-" in lowered:
                phrase_map.setdefault(lowered, set()).add(concept)
            for tok in _TOKEN_RE.findall(lowered):
                stem_map.setdefault(_stem_token(tok), set()).add(concept)
                stem_map.setdefault(tok, set()).add(concept)
    return phrase_map, stem_map


_CONCEPT_PHRASES, _CONCEPT_STEMS = _build_concept_index()


class SemanticLocalEmbedder:
    """Deterministic SRE-domain semantic + lexical hybrid local embedder."""

    def embed_sync(self, text: str, dim: int = DEFAULT_EMBEDDING_DIM) -> list[float]:
        """Synchronously compute a blended lexical + SRE-concept 384-d unit vector."""
        if dim <= 0:
            raise ValueError("dim must be positive")

        lowered = text.lower()
        tokens = _TOKEN_RE.findall(lowered)
        if not tokens:
            return [0.0] * dim

        lex_vec = [0.0] * dim
        for idx, tok in enumerate(tokens):
            _hash_feature_into(lex_vec, tok, 1.0)
            stemmed = _stem_token(tok)
            if stemmed != tok:
                _hash_feature_into(lex_vec, f"stem:{stemmed}", 0.5)
            if idx < len(tokens) - 1:
                _hash_feature_into(lex_vec, f"{tok}_{tokens[idx + 1]}", 1.0)

        concept_counts: dict[str, float] = {}
        for phrase, concepts in _CONCEPT_PHRASES.items():
            if phrase in lowered:
                for concept in concepts:
                    concept_counts[concept] = concept_counts.get(concept, 0.0) + 1.5

        for tok in tokens:
            matched = _CONCEPT_STEMS.get(tok) or _CONCEPT_STEMS.get(_stem_token(tok))
            if matched:
                for concept in matched:
                    concept_counts[concept] = concept_counts.get(concept, 0.0) + 1.0

        lex_normed = _l2_normalize(lex_vec)
        if not concept_counts:
            return lex_normed

        concept_vec = [0.0] * dim
        for concept, weight in concept_counts.items():
            capped = min(2.0, weight)
            for probe in range(4):
                _hash_feature_into(concept_vec, f"concept:{concept}:{probe}", capped)
        concept_normed = _l2_normalize(concept_vec)

        if any(v != 0.0 for v in lex_normed) and any(v != 0.0 for v in concept_normed):
            blended = [
                0.45 * lx + 0.55 * cx for lx, cx in zip(lex_normed, concept_normed, strict=True)
            ]
            return _l2_normalize(blended)
        if any(v != 0.0 for v in concept_normed):
            return concept_normed
        return lex_normed

    async def embed(self, text: str, dim: int = DEFAULT_EMBEDDING_DIM) -> list[float]:
        """Asynchronously compute a blended lexical + SRE-concept 384-d unit vector."""
        return self.embed_sync(text, dim=dim)


class GeminiSemanticEmbedder:
    """Async Google Gemini / Vertex AI embedding client producing L2-normalized vectors."""

    def __init__(
        self,
        api_key: str | None = None,
        model: str = "gemini-embedding-001",
        *,
        use_vertexai: bool = False,
        use_adc: bool = False,
        project: str | None = None,
        location: str = "us-central1",
        client: Any | None = None,
    ) -> None:
        normalized_api_key = (api_key or "").strip() or None
        normalized_project = (project or "").strip() or None
        self.model_name = model
        if client is not None:
            self._client = client
        else:
            from google import genai

            if use_vertexai and use_adc:
                if not normalized_project:
                    raise ValueError(
                        "VERTEX_PROJECT (or GOOGLE_CLOUD_PROJECT) must be configured "
                        "when GEMINI_USE_ADC=true"
                    )
                self._client = genai.Client(
                    vertexai=True,
                    project=normalized_project,
                    location=location,
                )
            elif use_vertexai and normalized_api_key:
                self._client = genai.Client(vertexai=True, api_key=normalized_api_key)
            elif use_vertexai and normalized_project:
                self._client = genai.Client(
                    vertexai=True,
                    project=normalized_project,
                    location=location,
                )
            else:
                self._client = genai.Client(api_key=normalized_api_key)

    async def embed(self, text: str, dim: int = DEFAULT_EMBEDDING_DIM) -> list[float]:
        """Embed text via Gemini/Vertex AI and return an L2-normalized vector of length ``dim``."""
        if dim <= 0:
            raise ValueError("dim must be positive")
        if not text.strip():
            return [0.0] * dim

        from google.genai import types as gtypes

        resp = await self._client.aio.models.embed_content(
            model=self.model_name,
            contents=text,
            config=gtypes.EmbedContentConfig(output_dimensionality=dim),
        )
        embeddings = getattr(resp, "embeddings", None) or []
        if not embeddings:
            raise ValueError("Gemini embed_content returned empty embeddings list")
        values = [float(x) for x in (getattr(embeddings[0], "values", None) or [])]
        if len(values) != dim:
            raise ValueError(
                f"Expected {dim}-d embedding from {self.model_name}, got {len(values)}"
            )
        return _l2_normalize(values)


def build_embedder(settings: GatewaySettings) -> AsyncEmbedder:
    """Construct the configured AsyncEmbedder from GatewaySettings."""
    backend = settings.EMBEDDING_BACKEND.strip().lower()
    if backend == "semantic_local":
        return SemanticLocalEmbedder()
    if backend == "hash":
        return HashEmbedder()
    if backend in {"gemini", "vertex"}:
        return GeminiSemanticEmbedder(
            api_key=settings.GEMINI_API_KEY,
            model=settings.EMBEDDING_MODEL,
            use_vertexai=(backend == "vertex") or settings.GEMINI_USE_VERTEXAI,
            use_adc=settings.GEMINI_USE_ADC,
            project=settings.VERTEX_PROJECT,
            location=settings.VERTEX_LOCATION,
        )
    raise ValueError(f"Unsupported EMBEDDING_BACKEND: {settings.EMBEDDING_BACKEND!r}")


def embed_text(
    text: str,
    dim: int = DEFAULT_EMBEDDING_DIM,
    *,
    backend: str | None = None,
) -> list[float]:
    """Synchronously compute a fixed-dimension L2-normalized embedding for local backends."""
    resolved = (backend or "semantic_local").strip().lower()
    if resolved in {"gemini", "vertex"}:
        raise ValueError(
            f"Embedding backend {resolved!r} is async-only; use aembed_text(...) instead"
        )
    if resolved == "hash":
        return HashEmbedder().embed_sync(text, dim=dim)
    if resolved == "semantic_local":
        return SemanticLocalEmbedder().embed_sync(text, dim=dim)
    raise ValueError(f"Unsupported embedding backend: {resolved!r}")


async def aembed_text(
    text: str,
    dim: int = DEFAULT_EMBEDDING_DIM,
    *,
    settings: GatewaySettings | None = None,
    embedder: AsyncEmbedder | None = None,
) -> list[float]:
    """Asynchronously compute a fixed-dimension L2-normalized embedding."""
    if embedder is not None:
        return await embedder.embed(text, dim=dim)
    cfg = settings if settings is not None else get_settings()
    active_embedder = build_embedder(cfg)
    return await active_embedder.embed(text, dim=dim)
