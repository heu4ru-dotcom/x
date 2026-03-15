"""
PostFilter module: simple ML + heuristic post-filter to reduce false positives
and score findings. Uses sentence-transformers embeddings + rule heuristics.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional
import os
import json
import logging

logger = logging.getLogger(__name__)

try:
    from sentence_transformers import SentenceTransformer, util
except Exception:
    SentenceTransformer = None
    util = None


@dataclass
class PostFilter:
    model_name: str = "all-MiniLM-L6-v2"
    threshold: float = 0.80
    model: Optional[Any] = field(init=False, default=None)
    fp_embeddings: List = field(init=False, default_factory=list)

    def __post_init__(self):
        if SentenceTransformer is None:
            logger.warning("sentence-transformers not available; PostFilter will run heuristics only")
            self.model = None
            return
        try:
            self.model = SentenceTransformer(self.model_name)
        except Exception as e:
            logger.exception("Failed to load sentence-transformers model: %s", e)
            self.model = None

    def _embed(self, texts: List[str]):
        if self.model is None:
            return None
        return self.model.encode(texts, convert_to_tensor=True)

    def add_false_positive_examples(self, examples: List[str]):
        """Store embeddings of known false positives for similarity checks."""
        if self.model is None:
            return
        emb = self._embed(examples)
        self.fp_embeddings.append(emb)

    def _similarity_to_known_fp(self, text: str) -> float:
        if self.model is None or not self.fp_embeddings:
            return 0.0
        q = self._embed([text])
        best = 0.0
        for e in self.fp_embeddings:
            sim = util.cos_sim(q, e).max().item()
            if sim > best:
                best = sim
        return float(best)

    def filter_findings(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Return findings annotated with `post_filter` keys:
        - `likely_false_positive` (bool)
        - `fp_score` (0..1)
        - `final_score` (0..1) combining original confidence and heuristics
        """
        out = []
        for f in findings:
            text = f.get("evidence_snippet") or f.get("title") or ""
            confidence = float(f.get("confidence", 0.5))

            # heuristic rules
            rules_score = 0.0
            # low confidence -> penalize
            if confidence < 0.4:
                rules_score -= 0.3
            # missing raw tool evidence increases FP risk
            if f.get("evidence_source_type") != "tool_generated":
                rules_score -= 0.2
            # if severity is info -> likely FP
            sev = f.get("severity", "info").lower()
            if sev in ("info", "low"):
                rules_score -= 0.15

            sim_fp = self._similarity_to_known_fp(text)

            # composite score
            final_score = max(0.0, min(1.0, confidence + rules_score * 0.5 - sim_fp * 0.5))

            likely_fp = False
            fp_score = 0.0
            if sim_fp >= self.threshold:
                likely_fp = True
                fp_score = sim_fp
            elif final_score < 0.35:
                likely_fp = True
                fp_score = 1.0 - final_score

            f_out = dict(f)
            f_out.update({
                "post_filter": {
                    "likely_false_positive": bool(likely_fp),
                    "fp_score": float(fp_score),
                    "final_score": float(final_score),
                }
            })
            out.append(f_out)
        return out

    def save_state(self, path: str):
        data = {
            "model_name": self.model_name,
            "threshold": self.threshold,
            # embeddings are tensors; we won't serialize them here in this minimal impl
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)


if __name__ == "__main__":
    print("PostFilter module - no direct run")
