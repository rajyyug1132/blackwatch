"""Deterministic corroboration scoring (fix #1).

Not a probability. It answers "how much of the kill chain do we actually see,
and has harm landed?" Bands per match level never overlap, so a posture-only
alert can never tie with an active multi-stage breach.
"""
from __future__ import annotations

from . import knowledge as kb
from .models import Incident

LEVEL_RANK = {"posture": 0, "single_signal": 1, "multi_stage": 2, "confirmed_impact": 3}


def score(inc: Incident) -> dict:
    expected = kb.DETECTOR_STAGES.get(inc.playbook, sorted(set(inc.stages)))
    matched = sorted(set(inc.stages) & set(expected), key=expected.index)
    runtime = [s for s in matched if s not in kb.POSTURE_STAGES]
    if not runtime:
        level = "posture"
    elif set(runtime) & kb.IMPACT_STAGES:
        level = "confirmed_impact"
    elif len(runtime) >= 2:
        level = "multi_stage"
    else:
        level = "single_signal"
    coverage = round(len(matched) / len(expected), 2) if expected else 0.0
    lo, hi = kb.LEVEL_BANDS[level]
    return {
        "stages_matched": len(matched),
        "total_stages": len(expected),
        "matched_stages": matched,
        "missing_stages": [s for s in expected if s not in matched],
        "stage_coverage": coverage,
        "rule_match_level": level,
        "level_rank": LEVEL_RANK[level],
        "corroboration": round(lo + (hi - lo) * coverage, 2),
        "verdict": kb.LEVEL_VERDICT[level],
    }
