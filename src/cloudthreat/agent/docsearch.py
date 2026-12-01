"""Keyword search (BM25) over paragraphs of a local azure-docs clone (articles/**/*.md), read
as data. Gives the judge Microsoft's own explanation of a service instead of its memory."""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from pathlib import Path

WORD = re.compile(r"[a-z]{3,}")
MIN_LEN, MAX_LEN = 80, 2000  # characters of a kept paragraph
# generic words added to every query: what lets a principal act as an identity; nothing here
# names a benchmark service or operation
GENERIC = "managed identity token run execute code command script"


def _words(text: str) -> list[str]:
    return WORD.findall(text.lower())


class DocSearch:
    def __init__(self, paragraphs: list[str], k1: float = 1.5, b: float = 0.75) -> None:
        self.paragraphs = paragraphs
        self.k1, self.b = k1, b
        self.postings: dict[str, list[tuple[int, int]]] = defaultdict(list)
        self.lengths: list[int] = []
        for i, p in enumerate(paragraphs):
            counts = Counter(_words(p))
            self.lengths.append(sum(counts.values()))
            for w, n in counts.items():
                self.postings[w].append((i, n))
        self.avg = sum(self.lengths) / max(len(self.lengths), 1)

    @classmethod
    def from_dir(cls, articles: Path) -> DocSearch:
        paragraphs = []
        for f in sorted(articles.rglob("*.md")):
            text = f.read_text(encoding="utf-8", errors="replace")
            text = re.sub(r"\A---\n.*?\n---\n", "", text, flags=re.S)  # front matter
            text = re.sub(r"```.*?```", "", text, flags=re.S)  # code blocks
            for p in re.split(r"\n\s*\n", text):
                p = " ".join(p.split())
                if MIN_LEN <= len(p) <= MAX_LEN and not p.startswith(("|", "!", "<", "[!")):
                    paragraphs.append(p)
        return cls(paragraphs)

    def search(self, query: str, k: int = 3) -> list[str]:
        n = len(self.paragraphs)
        scores: defaultdict[int, float] = defaultdict(float)
        for w in set(_words(query)):
            docs = self.postings.get(w, [])
            if not docs:
                continue
            idf = math.log(1 + (n - len(docs) + 0.5) / (len(docs) + 0.5))
            for i, tf in docs:
                norm = tf + self.k1 * (1 - self.b + self.b * self.lengths[i] / self.avg)
                scores[i] += idf * tf * (self.k1 + 1) / norm
        best = sorted(scores, key=lambda i: -scores[i])[:k]
        return [self.paragraphs[i] for i in best]

    def about(self, rtype: str, k: int = 3) -> list[str]:
        """Paragraphs about an azurerm resource type and how it runs things."""
        name = rtype.removeprefix("azurerm_").replace("_", " ")
        return self.search(f"{name} {name} {GENERIC}", k)
