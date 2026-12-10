from __future__ import annotations

import math

import pytest
from hypothesis import given
from hypothesis import strategies as st

from gira_live.stats import discordant, mcnemar_exact, wilson


def test_wilson_zero_of_100_upper_bound() -> None:
    lo, hi = wilson(0, 100)
    assert lo == 0.0
    assert hi == pytest.approx(0.0370, abs=5e-4)


def test_wilson_zero_of_600_upper_bound() -> None:
    assert wilson(0, 600)[1] == pytest.approx(0.00636, abs=5e-5)


def test_wilson_half() -> None:
    lo, hi = wilson(50, 100)
    assert lo == pytest.approx(0.4038, abs=5e-4)
    assert hi == pytest.approx(0.5962, abs=5e-4)


def test_wilson_empty_and_bad_input() -> None:
    assert wilson(0, 0) == (0.0, 1.0)
    with pytest.raises(ValueError):
        wilson(3, 2)


@given(st.integers(min_value=1, max_value=5000).flatmap(lambda n: st.tuples(st.integers(0, n), st.just(n))))
def test_wilson_contains_estimate_and_stays_in_unit_interval(kn: tuple[int, int]) -> None:
    k, n = kn
    lo, hi = wilson(k, n)
    assert 0.0 <= lo <= k / n <= hi <= 1.0


@given(st.integers(min_value=2, max_value=2000).flatmap(lambda n: st.tuples(st.integers(0, n - 1), st.just(n))))
def test_wilson_bounds_increase_with_successes(kn: tuple[int, int]) -> None:
    k, n = kn
    lo1, hi1 = wilson(k, n)
    lo2, hi2 = wilson(k + 1, n)
    assert lo2 >= lo1 and hi2 >= hi1


def test_mcnemar_known_values() -> None:
    assert mcnemar_exact(0, 0) == 1.0
    assert mcnemar_exact(5, 0) == pytest.approx(0.0625)
    assert mcnemar_exact(10, 2) == pytest.approx(2 * (1 + 12 + 66) / 4096)
    assert mcnemar_exact(3, 3) == 1.0


@given(st.integers(0, 200), st.integers(0, 200))
def test_mcnemar_is_symmetric_and_a_probability(b: int, c: int) -> None:
    p = mcnemar_exact(b, c)
    assert 0.0 < p <= 1.0
    assert math.isclose(p, mcnemar_exact(c, b))


def test_discordant_counts() -> None:
    pairs = [(True, False), (True, True), (False, True), (False, True), (False, False)]
    assert discordant(pairs) == (1, 2)
