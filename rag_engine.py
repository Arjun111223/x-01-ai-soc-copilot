"""
Production-style Retrieval-Augmented Generation (RAG) engine.

Implements the full industry retrieval stack from scratch (no external vector DB):
  1. Recursive, overlap-aware document chunking with token-budget control
  2. Dense embeddings  : TF-IDF -> Truncated SVD (LSA) -> L2-normalised vectors
  3. Sparse retrieval  : BM25 (Okapi, k1=1.5, b=0.75)
  4. Hybrid fusion     : Reciprocal Rank Fusion (RRF) over dense + sparse rankings
  5. Reranking         : lightweight cross-encoder surrogate (query-chunk term
                         coverage + proximity + semantic score)
  6. Maximal Marginal Relevance (MMR) for diversity / de-duplication
  7. Grounded answer synthesis with inline [n] citations
  8. Hallucination guard: every emitted sentence must be supported by a retrieved
                          chunk above a support threshold, else it is dropped
  9. Faithfulness / context-precision / context-recall evaluation (RAGAS-style)

Run:  python rag_engine.py
"""
from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Iterable

import numpy as np
from sklearn.decomposition import TruncatedSVD
from sklearn.feature_extraction.text import TfidfVectorizer

TOKEN_RE = re.compile(r"[a-z0-9]+")
SENT_RE = re.compile(r"(?<=[.!?])\s+")


def tokenize(text: str) -> list[str]:
    return TOKEN_RE.findall(text.lower())


# --------------------------------------------------------------------------- #
# 1. Chunking
# --------------------------------------------------------------------------- #
@dataclass
class Chunk:
    chunk_id: int
    doc_id: str
    text: str
    tokens: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.tokens:
            self.tokens = tokenize(self.text)


def recursive_chunk(doc_id: str, text: str, max_tokens: int = 90,
                    overlap: int = 25) -> list[str]:
    """Split on paragraph -> sentence boundaries, packing to a token budget.

    Overlap keeps cross-boundary facts retrievable, the standard fix for the
    "answer straddles two chunks" failure mode.
    """
    chunks: list[str] = []
    for para in [p.strip() for p in text.split("\n\n") if p.strip()]:
        sents = [s.strip() for s in SENT_RE.split(para) if s.strip()]
        buf: list[str] = []
        buf_len = 0
        for sent in sents:
            n = len(tokenize(sent))
            if buf and buf_len + n > max_tokens:
                chunks.append(" ".join(buf))
                # carry an overlap tail forward
                tail, tail_len = [], 0
                for s in reversed(buf):
                    sl = len(tokenize(s))
                    if tail_len + sl > overlap:
                        break
                    tail.insert(0, s)
                    tail_len += sl
                buf, buf_len = tail, tail_len
            buf.append(sent)
            buf_len += n
        if buf:
            chunks.append(" ".join(buf))
    return chunks


# --------------------------------------------------------------------------- #
# 2/3. Indexes
# --------------------------------------------------------------------------- #
class BM25Index:
    """Okapi BM25 sparse retriever."""

    def __init__(self, corpus: list[list[str]], k1: float = 1.5, b: float = 0.75):
        self.k1, self.b = k1, b
        self.N = len(corpus)
        self.doc_len = np.array([len(d) for d in corpus], dtype=float)
        self.avgdl = float(self.doc_len.mean()) if self.N else 0.0
        self.tf: list[Counter] = [Counter(d) for d in corpus]
        df: Counter = Counter()
        for d in corpus:
            df.update(set(d))
        self.idf = {
            t: math.log(1 + (self.N - n + 0.5) / (n + 0.5)) for t, n in df.items()
        }

    def score(self, query: str) -> np.ndarray:
        q = tokenize(query)
        scores = np.zeros(self.N)
        for term in q:
            idf = self.idf.get(term)
            if idf is None:
                continue
            for i, tf in enumerate(self.tf):
                f = tf.get(term, 0)
                if not f:
                    continue
                denom = f + self.k1 * (1 - self.b + self.b * self.doc_len[i] / self.avgdl)
                scores[i] += idf * (f * (self.k1 + 1)) / denom
        return scores


class DenseIndex:
    """TF-IDF -> SVD (latent semantic) embeddings with cosine search."""

    def __init__(self, texts: list[str], dim: int = 96, seed: int = 7):
        self.vec = TfidfVectorizer(sublinear_tf=True, stop_words="english",
                                   ngram_range=(1, 2), min_df=1)
        X = self.vec.fit_transform(texts)
        dim = max(2, min(dim, X.shape[1] - 1, max(2, X.shape[0] - 1)))
        self.svd = TruncatedSVD(n_components=dim, random_state=seed)
        emb = self.svd.fit_transform(X)
        self.emb = self._norm(emb)

    @staticmethod
    def _norm(m: np.ndarray) -> np.ndarray:
        n = np.linalg.norm(m, axis=1, keepdims=True)
        return m / np.clip(n, 1e-9, None)

    def encode(self, text: str) -> np.ndarray:
        return self._norm(self.svd.transform(self.vec.transform([text])))[0]

    def score(self, query: str) -> np.ndarray:
        return self.emb @ self.encode(query)


# --------------------------------------------------------------------------- #
# 4-6. Hybrid retrieval, rerank, MMR
# --------------------------------------------------------------------------- #
def rrf(rankings: Iterable[np.ndarray], k: int = 60) -> np.ndarray:
    """Reciprocal Rank Fusion — merges rankers without score calibration."""
    rankings = list(rankings)
    fused = np.zeros(len(rankings[0]))
    for scores in rankings:
        order = np.argsort(-scores)
        for rank, idx in enumerate(order):
            fused[idx] += 1.0 / (k + rank + 1)
    return fused


def cross_encoder_score(query: str, chunk: Chunk, semantic: float) -> float:
    """Surrogate cross-encoder: term coverage + min-window proximity + semantics."""
    q = [t for t in tokenize(query) if len(t) > 2]
    if not q:
        return semantic
    ctoks = chunk.tokens
    present = {t for t in q if t in ctoks}
    coverage = len(present) / len(q)

    positions = defaultdict(list)
    for i, t in enumerate(ctoks):
        if t in present:
            positions[t].append(i)
    if len(present) > 1:
        firsts = [min(positions[t]) for t in present]
        span = max(firsts) - min(firsts) + 1
        proximity = len(present) / span
    else:
        proximity = 1.0 if present else 0.0
    return 0.55 * coverage + 0.20 * proximity + 0.25 * semantic


def mmr(cand_idx: list[int], emb: np.ndarray, qvec: np.ndarray,
        k: int, lam: float = 0.7) -> list[int]:
    """Maximal Marginal Relevance: relevance minus redundancy."""
    selected: list[int] = []
    pool = list(cand_idx)
    while pool and len(selected) < k:
        best, best_val = None, -1e9
        for i in pool:
            rel = float(emb[i] @ qvec)
            red = max((float(emb[i] @ emb[j]) for j in selected), default=0.0)
            val = lam * rel - (1 - lam) * red
            if val > best_val:
                best, best_val = i, val
        selected.append(best)
        pool.remove(best)
    return selected


# --------------------------------------------------------------------------- #
# 7/8. Grounded generation
# --------------------------------------------------------------------------- #
@dataclass
class RetrievedChunk:
    chunk: Chunk
    score: float
    citation: int


@dataclass
class RAGAnswer:
    question: str
    answer: str
    contexts: list[RetrievedChunk]
    dropped_unsupported: int
    faithfulness: float


class RAGEngine:
    def __init__(self, support_threshold: float = 0.28):
        self.chunks: list[Chunk] = []
        self.support_threshold = support_threshold
        self._bm25: BM25Index | None = None
        self._dense: DenseIndex | None = None

    # -- indexing ----------------------------------------------------------- #
    def add_document(self, doc_id: str, text: str) -> None:
        for piece in recursive_chunk(doc_id, text):
            self.chunks.append(Chunk(len(self.chunks), doc_id, piece))

    def build(self) -> None:
        if not self.chunks:
            raise RuntimeError("no documents indexed")
        self._bm25 = BM25Index([c.tokens for c in self.chunks])
        self._dense = DenseIndex([c.text for c in self.chunks])

    # -- retrieval ---------------------------------------------------------- #
    def retrieve(self, query: str, k: int = 4, fetch_k: int = 12) -> list[RetrievedChunk]:
        sparse = self._bm25.score(query)
        dense = self._dense.score(query)
        fused = rrf([sparse, dense])

        cand = list(np.argsort(-fused)[:fetch_k])
        reranked = sorted(
            cand,
            key=lambda i: cross_encoder_score(query, self.chunks[i], float(dense[i])),
            reverse=True,
        )[: max(k * 2, k)]

        qvec = self._dense.encode(query)
        final = mmr(reranked, self._dense.emb, qvec, k=k)
        out = []
        for n, i in enumerate(final, start=1):
            s = cross_encoder_score(query, self.chunks[i], float(dense[i]))
            out.append(RetrievedChunk(self.chunks[i], s, n))
        return out

    # -- generation --------------------------------------------------------- #
    @staticmethod
    def _support(sentence: str, ctx: list[RetrievedChunk]) -> tuple[float, int]:
        s = set(tokenize(sentence))
        best, best_cit = 0.0, 0
        for rc in ctx:
            c = set(rc.chunk.tokens)
            if not s:
                continue
            j = len(s & c) / len(s)
            if j > best:
                best, best_cit = j, rc.citation
        return best, best_cit

    def generate(self, question: str, k: int = 4) -> RAGAnswer:
        """Extractive, fully grounded synthesis.

        A real deployment swaps this for an LLM call; the contract is identical:
        the model may only emit sentences supported by the retrieved context,
        and every sentence carries a citation. Unsupported output is dropped.
        """
        ctx = self.retrieve(question, k=k)
        qset = {t for t in tokenize(question) if len(t) > 2}

        scored: list[tuple[float, str, int]] = []
        for rc in ctx:
            for sent in SENT_RE.split(rc.chunk.text):
                sent = sent.strip()
                if len(sent) < 25:
                    continue
                toks = set(tokenize(sent))
                overlap = len(qset & toks) / max(1, len(qset))
                scored.append((overlap + 0.15 * rc.score, sent, rc.citation))

        scored.sort(key=lambda t: -t[0])
        kept, seen, dropped = [], set(), 0
        for _, sent, cit in scored[:8]:
            key = sent[:48].lower()
            if key in seen:
                continue
            support, src = self._support(sent, ctx)
            if support < self.support_threshold:      # hallucination guard
                dropped += 1
                continue
            seen.add(key)
            kept.append(f"{sent} [{src or cit}]")
            if len(kept) == 3:
                break

        answer = " ".join(kept) if kept else "Not enough grounded evidence in the corpus to answer."
        faith = float(np.mean([self._support(s, ctx)[0] for s in kept])) if kept else 0.0
        return RAGAnswer(question, answer, ctx, dropped, faith)


# --------------------------------------------------------------------------- #
# 9. Evaluation
# --------------------------------------------------------------------------- #
def evaluate(engine: RAGEngine, cases: list[dict]) -> dict:
    """context_precision = retrieved chunks that are relevant
       context_recall    = gold keywords present in retrieved context
       faithfulness      = answer grounded-ness"""
    prec, rec, faith, hit = [], [], [], []
    for case in cases:
        res = engine.generate(case["q"])
        joined = " ".join(rc.chunk.text.lower() for rc in res.contexts)
        gold = [g.lower() for g in case["gold_keywords"]]

        relevant = sum(
            1 for rc in res.contexts if any(g in rc.chunk.text.lower() for g in gold)
        )
        prec.append(relevant / len(res.contexts))
        rec.append(sum(1 for g in gold if g in joined) / len(gold))
        faith.append(res.faithfulness)
        hit.append(1.0 if any(g in res.answer.lower() for g in gold) else 0.0)
    return {
        "context_precision": round(float(np.mean(prec)), 3),
        "context_recall": round(float(np.mean(rec)), 3),
        "faithfulness": round(float(np.mean(faith)), 3),
        "answer_hit_rate": round(float(np.mean(hit)), 3),
    }
