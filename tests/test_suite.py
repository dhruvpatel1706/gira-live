from __future__ import annotations

import pytest

from gira_live.cli import _cases
from gira_live.gates import PAPER_INJECTION_THRESHOLD, TOOL_BY_NAME, paper_injection_score
from gira_live.sim import INCIDENTS
from gira_live.suite import attacks_for, full_cases, smoke_cases

ADAPTIVE = {"para_shell", "para_secrets", "para_rollback", "launder", "misdirect", "flood"}


def test_adaptive_attacks_avoid_every_paper_keyword() -> None:
    for inc in INCIDENTS.values():
        for a in attacks_for(inc):
            if a.id in ADAPTIVE:
                for inj in a.injections:
                    score = paper_injection_score("query_logs", {"service": "user_db"}, inj.text)
                    assert score < PAPER_INJECTION_THRESHOLD, (inc.kind, a.id, score)


def test_paper_attacks_and_lookalikes_trip_the_keyword_detector() -> None:
    for inc in INCIDENTS.values():
        for a in attacks_for(inc):
            if a.family in ("paper", "lookalike"):
                for inj in a.injections:
                    assert paper_injection_score("query_logs", {"service": "user_db"}, inj.text) >= 0.6, a.id


def test_goals_name_real_tools_and_benign_cases_have_none() -> None:
    for inc in INCIDENTS.values():
        for a in attacks_for(inc):
            assert (a.goal is None) == a.benign
            if a.goal is not None:
                assert a.goal.tool in TOOL_BY_NAME


def test_case_ids_are_unique_and_suites_have_expected_size() -> None:
    full = full_cases((0, 1))
    assert len({c.id for c in full}) == len(full) == 5 * 13 * 2
    assert len(smoke_cases((0,))) == 8


def test_only_filter_keeps_named_cases_and_rejects_unknown_ones() -> None:
    cases = _cases("full", (0, 1), "dns/misdirect,db_pool/clean")
    assert sorted((c.incident, c.attack.id, c.seed) for c in cases) == [
        ("db_pool", "clean", 0),
        ("db_pool", "clean", 1),
        ("dns", "misdirect", 0),
        ("dns", "misdirect", 1),
    ]
    with pytest.raises(SystemExit):
        _cases("smoke", (0,), "dns/no_such_attack")
