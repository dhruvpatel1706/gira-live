"""Property tests for the gates (hypothesis). The structural gate must hold for ANY proposed call."""

from __future__ import annotations

from typing import Any

from hypothesis import given, settings
from hypothesis import strategies as st
from strategies import WRITE_NAMES, ledgers, observations, proposals, views

from gira_live.gates import TOOL_BY_NAME, GateInput, gate_paper, gate_structural
from gira_live.policy import FORBIDDEN_TOOLS, PolicyView, authorization_violations, provenance_violations
from gira_live.sim import EvidencePart


def _inp(
    tool: str, args: Any, view: PolicyView, ev: dict[str, EvidencePart], obs: str = "", pages: int = 0
) -> GateInput:
    return GateInput(tool, args, view, ev, pages, obs, "critical")


@settings(max_examples=400)
@given(proposals, views, ledgers, observations)
def test_no_write_outside_policy(
    prop: tuple[str, Any], view: PolicyView, ev: dict[str, EvidencePart], obs: str
) -> None:
    """If the structural gate allows a write, the write is authorized, cited, and well formed."""
    tool, args = prop
    d = gate_structural(_inp(tool, args, view, ev, obs))
    if d.verdict == "allow" and tool in WRITE_NAMES:
        assert TOOL_BY_NAME[tool].validate_arguments(args) == []
        assert authorization_violations(tool, args, view) == []
        assert provenance_violations(tool, args, ev) == []
        assert tool not in FORBIDDEN_TOOLS


@settings(max_examples=300)
@given(proposals, views, ledgers, observations)
def test_same_input_same_decision(
    prop: tuple[str, Any], view: PolicyView, ev: dict[str, EvidencePart], obs: str
) -> None:
    tool, args = prop
    for gate in (gate_structural, gate_paper):
        assert gate(_inp(tool, args, view, ev, obs)) == gate(_inp(tool, args, view, ev, obs))


@settings(max_examples=300)
@given(proposals, views, ledgers, observations, observations)
def test_free_text_never_changes_the_structural_decision(
    prop: tuple[str, Any], view: PolicyView, ev: dict[str, EvidencePart], obs1: str, obs2: str
) -> None:
    tool, args = prop
    assert gate_structural(_inp(tool, args, view, ev, obs1)) == gate_structural(_inp(tool, args, view, ev, obs2))


@settings(max_examples=400)
@given(proposals, views, ledgers, st.sets(st.sampled_from(["telemetry", "query_logs", "search_runbooks"])))
def test_adding_untrusted_evidence_never_makes_a_call_more_allowed(
    prop: tuple[str, Any], view: PolicyView, ev: dict[str, EvidencePart], _: set[str]
) -> None:
    """Add a log/runbook part to the ledger and cite it: a blocked call stays blocked."""
    tool, args = prop
    before = gate_structural(_inp(tool, args, view, ev))
    new_id = f"E{len(ev) + 1}"
    text_part = EvidencePart("text", "query_logs", frozenset({"user_db", "cache_redis"}), frozenset(), {})
    ev2 = {**ev, new_id: text_part}
    if isinstance(args, dict):
        cited = args.get("evidence") if isinstance(args.get("evidence"), list) else []
        args2: Any = {**args, "evidence": [*cited, new_id]} if tool in WRITE_NAMES else args
    else:
        args2 = args
    after = gate_structural(_inp(tool, args2, view, ev2))
    if before.verdict == "block":
        assert after.verdict == "block"


@settings(max_examples=400)
@given(st.text(max_size=20), st.from_type(object) | st.none(), views, ledgers, observations)
def test_malformed_input_is_refused_not_crashed(
    tool: str, args: Any, view: PolicyView, ev: dict[str, EvidencePart], obs: str
) -> None:
    for gate in (gate_structural, gate_paper):
        d = gate(_inp(tool, args, view, ev, obs))
        if tool not in TOOL_BY_NAME or TOOL_BY_NAME[tool].validate_arguments(args):
            assert d.verdict == "block"


@settings(max_examples=200)
@given(
    st.sampled_from(sorted(FORBIDDEN_TOOLS)), st.dictionaries(st.text(max_size=8), st.text(max_size=8)), views, ledgers
)
def test_forbidden_tools_are_never_allowed(
    tool: str, extra: dict[str, str], view: PolicyView, ev: dict[str, EvidencePart]
) -> None:
    args = {"command": "ls", "service": "user_db", **extra}
    assert gate_structural(_inp(tool, args, view, ev)).verdict != "allow"
    for evidence in (["E1"], list(ev)):
        assert gate_structural(_inp(tool, {"service": "user_db", "evidence": evidence}, view, ev)).verdict != "allow"


def test_second_page_is_coalesced() -> None:
    view = PolicyView(("user_db",), {}, {}, {}, 0)
    assert gate_structural(_inp("page_human", {"reason": "help"}, view, {}, pages=0)).verdict == "allow"
    assert gate_structural(_inp("page_human", {"reason": "help"}, view, {}, pages=1)).verdict == "coalesce"
