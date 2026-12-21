"""Transparent weighted scoring.

Each scored control has a fixed weight (see controls.py, weights sum to 100).
pass = full weight, warn = half weight, fail = no weight. ``unknown`` controls
are excluded from both numerator and denominator, and the share of weight that
could actually be assessed is reported as ``coverage_percent`` so a high score
built on very little evidence is visible rather than hidden.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .controls import CONTROLS, SCORED_CONTROLS, STATUS_POINTS


@dataclass
class ControlScore:
    key: str
    title: str
    status: str
    weight: int
    points: float  # weighted points earned (0..weight)


@dataclass
class ScoreResult:
    score: float  # 0..100, one decimal
    grade: str  # A..F
    coverage_percent: float  # share of total weight that was assessable
    controls: list[ControlScore] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": self.score,
            "grade": self.grade,
            "coverage_percent": self.coverage_percent,
            "controls": [
                {
                    "key": c.key,
                    "title": c.title,
                    "status": c.status,
                    "weight": c.weight,
                    "points": round(c.points, 2),
                }
                for c in self.controls
            ],
        }


def grade_for(score: float) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 55:
        return "D"
    return "F"


def score_audit(audit: dict[str, Any]) -> ScoreResult:
    controls_in = audit.get("controls", {})
    earned = 0.0
    assessable_weight = 0
    per_control: list[ControlScore] = []

    for control in SCORED_CONTROLS:
        entry = controls_in.get(control.key, {})
        status = entry.get("status", "unknown")
        if status == "unknown":
            per_control.append(ControlScore(control.key, control.title, status, control.weight, 0.0))
            continue
        points = control.weight * STATUS_POINTS[status]
        earned += points
        assessable_weight += control.weight
        per_control.append(ControlScore(control.key, control.title, status, control.weight, points))

    # Keep informational controls visible in the breakdown too.
    for key, control in CONTROLS.items():
        if control.weight == 0:
            status = controls_in.get(key, {}).get("status", "unknown")
            per_control.insert(0, ControlScore(key, control.title, status, 0, 0.0))

    score = round(100.0 * earned / assessable_weight, 1) if assessable_weight else 0.0
    coverage = round(100.0 * assessable_weight / 100.0, 1)
    return ScoreResult(score=score, grade=grade_for(score), coverage_percent=coverage, controls=per_control)
