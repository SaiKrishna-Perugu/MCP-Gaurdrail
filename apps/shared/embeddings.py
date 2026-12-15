"""Deterministic 384-dimensional feature-hashed text embedder."""

import hashlib
import math
import re

_TOKEN_RE = re.compile(r"[a-z0-9_]+")


def embed_text(text: str, dim: int = 384) -> list[float]:
    """Compute an L2-normalized 384-d feature-hashed embedding over unigrams and bigrams."""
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
        digest = hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest()
        bucket = int.from_bytes(digest[:4], "little") % dim
        sign = 1.0 if (digest[4] & 1) == 0 else -1.0
        vec[bucket] += sign

    norm = math.sqrt(sum(val * val for val in vec))
    if norm == 0.0:
        return vec
    return [val / norm for val in vec]
