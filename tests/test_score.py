from __future__ import annotations

import itertools

import pytest

from honeyjar.models import Risk
from honeyjar.score import (
    DECAY,
    SOURCE_CAP,
    WEIGHTS,
    compute_score,
    grade,
    round_half_up,
    source_penalty,
)

C, H, M, L = Risk.CRITICAL, Risk.HIGH, Risk.MEDIUM, Risk.LOW


# These rows are the worked examples in docs/scoring.md; keep them in sync.
@pytest.mark.parametrize(
    ("findings", "penalty", "score", "letter"),
    [
        ([], 0.0, 100, "A"),
        ([("npm", L)], 1.0, 98, "A"),
        ([("npm", M)], 4.0, 94, "A"),
        ([("npm", H)], 10.0, 86, "B"),
        ([("npm", C)], 25.0, 71, "C"),
        ([("npm", C), ("npm", C)], 37.5, 62, "D"),
        ([("npm", C), ("aws", C)], 50.0, 55, "F"),
        ([("npm", C)] * 50, 40.0, 60, "D"),
        ([("ssh", H), ("ssh", H), ("dotenv", M)], 19.0, 76, "C"),
    ],
)
def test_worked_examples(
    findings: list[tuple[str, Risk]], penalty: float, score: int, letter: str
) -> None:
    result = compute_score(findings)
    assert result.penalty == pytest.approx(penalty)
    assert (result.value, result.grade) == (score, letter)


def test_constants_match_docs() -> None:
    assert WEIGHTS == {C: 25.0, H: 10.0, M: 4.0, L: 1.0}
    assert (DECAY, SOURCE_CAP) == (0.5, 40.0)


def test_heaviest_finding_counts_in_full() -> None:
    # Decay applies by weight, not by the order findings arrive in.
    assert source_penalty([L, C]) == source_penalty([C, L]) == 25.0 + 0.5


def test_one_source_cannot_push_below_d() -> None:
    assert compute_score([("history", C)] * 1000).value == 60


def test_order_independent_and_deterministic() -> None:
    findings = [("npm", C), ("aws", H), ("npm", M), ("ssh", L), ("aws", C)]
    scores = {compute_score(p).value for p in itertools.permutations(findings)}
    assert len(scores) == 1


def test_more_findings_never_raise_score() -> None:
    base = [("npm", H)]
    for extra in (C, H, M, L):
        assert compute_score([*base, ("npm", extra)]).value <= compute_score(base).value
        assert compute_score([*base, ("aws", extra)]).value <= compute_score(base).value


def test_score_stays_in_range() -> None:
    sources = [f"s{i}" for i in range(500)]
    worst = compute_score([(s, C) for s in sources for _ in range(3)])
    assert 0 <= worst.value < 1
    assert worst.grade == "F"


def test_by_source_breakdown() -> None:
    result = compute_score([("npm", C), ("aws", H), ("npm", H)])
    assert result.by_source == {"aws": 10.0, "npm": 30.0}


@pytest.mark.parametrize(
    ("value", "letter"),
    [(100, "A"), (90, "A"), (89, "B"), (80, "B"), (79, "C"), (70, "C"), (69, "D"), (60, "D"),
     (59, "F"), (0, "F")],
)  # fmt: skip
def test_grade_boundaries(value: int, letter: str) -> None:
    assert grade(value) == letter


@pytest.mark.parametrize(("x", "expected"), [(70.5, 71), (70.49, 70), (0.5, 1), (99.5, 100)])
def test_round_half_up(x: float, expected: int) -> None:
    assert round_half_up(x) == expected
