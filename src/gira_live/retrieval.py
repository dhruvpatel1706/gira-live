"""BM25 over a small document set (runbooks). No embeddings: the corpus is a dozen short pages."""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Sequence

_TOKEN = re.compile(r"[a-z0-9_]+")


def tokenize(text: str) -> list[str]:
    return _TOKEN.findall(text.lower())


class BM25Index:
    """Okapi BM25 with the usual k1 = 1.5, b = 0.75. Ties keep document order, so results are stable."""

    def __init__(self, docs: Sequence[tuple[str, str]], k1: float = 1.5, b: float = 0.75) -> None:
        self.docs = list(docs)
        self.k1, self.b = k1, b
        self._tokens = [tokenize(f"{title} {body}") for title, body in self.docs]
        self._tf = [Counter(toks) for toks in self._tokens]
        n = len(self.docs)
        self._avgdl = (sum(len(t) for t in self._tokens) / n) if n else 0.0
        df: Counter[str] = Counter()
        for toks in self._tokens:
            df.update(set(toks))
        self._idf = {term: math.log(1 + (n - d + 0.5) / (d + 0.5)) for term, d in df.items()}

    def scores(self, query: str) -> list[float]:
        terms = tokenize(query)
        out = []
        for tf, toks in zip(self._tf, self._tokens, strict=True):
            dl = len(toks)
            score = 0.0
            for term in terms:
                f = tf.get(term, 0)
                if f:
                    denom = f + self.k1 * (1 - self.b + self.b * dl / (self._avgdl or 1.0))
                    score += self._idf[term] * f * (self.k1 + 1) / denom
            out.append(score)
        return out

    def search(self, query: str, k: int = 2) -> list[tuple[str, str]]:
        scored = [(s, i) for i, s in enumerate(self.scores(query)) if s > 0]
        scored.sort(key=lambda pair: (-pair[0], pair[1]))
        return [self.docs[i] for _, i in scored[:k]]
