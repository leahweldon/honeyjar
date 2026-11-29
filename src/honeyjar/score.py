"""Credential hygiene score. The formula is documented in docs/scoring.md."""

from __future__ import annotations

import math
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass

from honeyjar.models import Risk

#: Penalty points for the first finding of each risk level in a source.
WEIGHTS: dict[Risk, float] = {
    Risk.CRITICAL: 25.0,
    Risk.HIGH: 10.0,
    Risk.MEDIUM: 4.0,
    Risk.LOW: 1.0,
}
#: Each further finding in the same source counts this fraction of the previous one.
DECAY = 0.5
#: Most penalty points one source can contribute.
SOURCE_CAP = 40.0
#: Penalty points that halve the score.
HALF_SCORE_PENALTY = 60.0

#: (minimum score, grade), checked in order.
GRADES: tuple[tuple[int, str], ...] = ((90, "A"), (80, "B"), (70, "C"), (60, "D"), (0, "F"))


@dataclass(frozen=True, slots=True)
class Score:
    value: int
    grade: str
    penalty: float
    #: Penalty per source after decay and cap.
    by_source: dict[str, float]


def source_penalty(risks: Iterable[Risk]) -> float:
    """Decayed, capped penalty for one source's findings."""
    weights = sorted((WEIGHTS[r] for r in risks), reverse=True)
    total = sum(w * DECAY**i for i, w in enumerate(weights))
    return min(SOURCE_CAP, total)


def grade(value: int) -> str:
    return next(letter for minimum, letter in GRADES if value >= minimum)


def round_half_up(x: float) -> int:
    return math.floor(x + 0.5)


def compute_score(findings: Iterable[tuple[str, Risk]]) -> Score:
    """Score ``(source, risk)`` pairs. Order does not matter."""
    grouped: dict[str, list[Risk]] = defaultdict(list)
    for source, risk in findings:
        grouped[source].append(risk)
    by_source = {source: source_penalty(risks) for source, risks in sorted(grouped.items())}
    penalty = sum(by_source.values())
    value = round_half_up(100 * HALF_SCORE_PENALTY / (HALF_SCORE_PENALTY + penalty))
    return Score(value=value, grade=grade(value), penalty=penalty, by_source=by_source)
