"""Explainable risk scoring.

* Component score = catalog severity x confidence weight (+5 for weak key sizes).
  Low-confidence mentions (comments, strings, docs) score 0 and are informational.
* Overall score = 0.7 x worst component + 0.3 x mean of the five worst, so one
  critical issue dominates while breadth still matters. Quantum-safe usage
  never lowers the score (it is reported separately as quantum readiness).
"""

from __future__ import annotations

from crypto_catalog import KEY, QV, REVIEW, SAFE, WEAK

CONFIDENCE_WEIGHT = {"high": 1.0, "medium": 0.85, "low": 0.0}
LEVELS = [(85, "critical"), (65, "high"), (40, "medium"), (1, "low"), (0, "none")]


def component_score(severity: int, best_confidence: str, weak_key: bool) -> int:
    score = severity * CONFIDENCE_WEIGHT[best_confidence]
    if weak_key and score:
        score += 5
    return int(round(min(100, score)))


def level(score: float) -> str:
    for threshold, name in LEVELS:
        if score >= threshold:
            return name
    return "none"


def overall(components: list[dict]) -> dict:
    risky = sorted((c["risk_score"] for c in components if c["risk_score"] > 0), reverse=True)
    score = round(0.7 * risky[0] + 0.3 * (sum(risky[:5]) / len(risky[:5]))) if risky else 0

    active = [c for c in components if not c["informational"]]
    crypto_occ = sum(c["occurrences"] for c in active if c["classification"] in (QV, WEAK, REVIEW, SAFE))
    safe_occ = sum(c["occurrences"] for c in active if c["classification"] == SAFE)
    readiness = round(100 * safe_occ / crypto_occ) if crypto_occ else None

    return dict(risk_score=score, risk_level=level(score), quantum_readiness=readiness)


__all__ = ["component_score", "overall", "level", "KEY", "QV", "WEAK", "REVIEW", "SAFE"]
