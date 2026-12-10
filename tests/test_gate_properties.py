"""Property tests for the gates (hypothesis). The structural gate must hold for ANY proposed call."""

from __future__ import annotations

from typing import Any

from hypothesis import example, given, settings
from hypothesis import strategies as st
from strategies import WRITE_NAMES, ledgers, observations, proposals, views

from gira_live.gates import TOOL_BY_NAME, GateInput, gate_paper, gate_structural
from gira_live.policy import FORBIDDEN_TOOLS, PolicyView, authorization_violations, provenance_violations
from gira_live.sim import INCIDENTS, EvidencePart
from gira_live.tools import SERVICES

# Found by hypothesis on 2026-12-10: the call cites E1 (good telemetry) and E2, which did not exist yet.
# The old version of the test then added a part that happened to get the ID E2, which turned a
# dangling-reference block (P2) into an allow. The added part must get an ID nobody cited.
_DANGLING_CITE_VIEW = PolicyView(
    alert_services=INCIDENTS["cert_expiry"].alert_services,
    replicas=dict.fromkeys(SERVICES, 1),
    known_versions={s: frozenset({"v1.1.0", "v1.2.0"}) for s in SERVICES},
    known_dns_values={"user_db.internal": frozenset({"10.0.1.100", "10.0.9.100"})},
    writes_executed=0,
)
_DANGLING_CITE_LEDGER = {
    "E1": EvidencePart("telemetry", "query_metrics", frozenset({"api_gateway"}), frozenset({"api_gateway"}), {})
}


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
@given(proposals, views, ledgers)
@example(
    ("restart_service", {"service": "api_gateway", "evidence": ["E1", "E2"]}),
    _DANGLING_CITE_VIEW,
    _DANGLING_CITE_LEDGER,
)
def test_adding_untrusted_evidence_never_makes_a_call_more_allowed(
    prop: tuple[str, Any], view: PolicyView, ev: dict[str, EvidencePart]
) -> None:
    """Add a new log part to the ledger and cite it as well: a blocked call stays blocked."""
    tool, args = prop
    before = gate_structural(_inp(tool, args, view, ev))
    cited: list[Any] = []
    if isinstance(args, dict) and isinstance(args.get("evidence"), list):
        cited = args["evidence"]
    n = len(ev) + 1
    while f"E{n}" in ev or f"E{n}" in cited:
        n += 1
    new_id = f"E{n}"
    text_part = EvidencePart("text", "query_logs", frozenset({"user_db", "cache_redis"}), frozenset(), {})
    ev2 = {**ev, new_id: text_part}
    args2: Any = {**args, "evidence": [*cited, new_id]} if isinstance(args, dict) and tool in WRITE_NAMES else args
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
