"""Weighted posture scoring and risk grading."""

from __future__ import annotations

from collections import Counter
from typing import Any, Iterable


def calculate_posture(findings: Iterable[dict[str, Any]]) -> dict[str, Any]:
    rows = list(findings)
    total = sum(float(row.get("weight", 0)) for row in rows)
    earned = sum(float(row.get("weight", 0)) for row in rows if row.get("status") == "RESOLVED")
    score = round((earned / total) * 100) if total else 100
    open_rows = [row for row in rows if row.get("status") == "OPEN"]
    breakdown = Counter(row.get("severity", "Unknown") for row in open_rows)
    return {"score": score, "grade": risk_grade(score), "total_weight": total, "earned_weight": earned, "open_count": len(open_rows), "breakdown": dict(breakdown)}


def risk_grade(score: int | float) -> str:
    if score >= 90:
        return "A — Strong"
    if score >= 75:
        return "B — Acceptable"
    if score >= 60:
        return "C — Needs Attention"
    if score >= 40:
        return "D — High Risk"
    return "F — Critical Exposure"
