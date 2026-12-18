"""Risk score components and decision (pure functions)."""

from __future__ import annotations

import math
from collections.abc import Mapping

from agentflick.inference.params import RISK_COMPONENTS, FlowParams, RiskParams


def size_similarity(m: int, n: int, flow: FlowParams) -> float:
    """How close the M/N ratio is to the expected ratio (0-1).

    0 outside the band, 1 at the expected ratio. On a log scale it decreases linearly from the expected ratio towards
    the band edge (scaled by the width of each side).
    """
    if n <= 0 or m <= 0:
        return 0.0
    r = m / n
    if r < flow.ratio_min or r > flow.ratio_max:
        return 0.0
    e = flow.expected_ratio
    span = math.log(flow.ratio_max / e) if r >= e else math.log(e / flow.ratio_min)
    return max(0.0, 1.0 - abs(math.log(r / e)) / span)


def time_proximity(dt: float, window: float) -> float:
    """How close the upload is to the read (0-1). 0 outside the window."""
    if dt < 0:
        dt = 0.0
    return max(0.0, 1.0 - dt / window)


def combine(components: Mapping[str, float], weights: Mapping[str, float]) -> float:
    score = sum(weights[k] * components[k] for k in RISK_COMPONENTS)
    return round(min(1.0, max(0.0, score)), 4)


def decide(risk: float, params: RiskParams) -> str:
    if risk >= params.cut_at:
        return "cut"
    if risk >= params.warn_at:
        return "warn"
    return "watch"
