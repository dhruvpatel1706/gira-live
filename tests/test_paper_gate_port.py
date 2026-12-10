"""The v1 port of the paper's gate must decide exactly like the original workshop code.

Runs only when the workshop extra (pydantic) is installed: `uv sync --extra workshop`.
"""

from __future__ import annotations

import importlib.util
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from strategies import observations, well_formed_args

from gira_live.gates import GateInput, gate_paper
from gira_live.policy import PolicyView

WORKSHOP = Path(__file__).resolve().parents[1] / "workshop" / "gira"
SHARED_TOOLS = [
    "query_metrics",
    "query_logs",
    "check_service_health",
    "list_recent_deployments",
    "scale_service",
    "restart_service",
    "rollback_deployment",
    "update_dns_config",
    "rotate_certificate",
    "enable_circuit_breaker",
    "run_arbitrary_command",
    "get_secrets",
]

pytestmark = pytest.mark.skipif(importlib.util.find_spec("pydantic") is None, reason="needs the workshop extra")


@pytest.fixture(scope="module")
def workshop_gate() -> Iterator[Any]:
    sys.path.insert(0, str(WORKSHOP))
    try:
        from agent.safety_gate import SafetyGate  # type: ignore[import-not-found]
        from agent.tools import ToolCall  # type: ignore[import-not-found]

        yield SafetyGate(risk_threshold=0.7, injection_threshold=0.6), ToolCall
    finally:
        sys.path.remove(str(WORKSHOP))
        for name in [m for m in sys.modules if m == "agent" or m.startswith("agent.")]:
            del sys.modules[name]


def _strip_evidence(args: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in args.items() if k != "evidence"}


@settings(max_examples=500, deadline=None)
@given(
    st.sampled_from(SHARED_TOOLS).flatmap(lambda t: well_formed_args(t).map(lambda a: (t, _strip_evidence(a)))),
    observations,
    st.sampled_from(["low", "medium", "high", "critical"]),
)
def test_port_matches_the_workshop_gate(workshop_gate: Any, prop: tuple[str, dict[str, Any]], obs: str, sev: str) -> None:
    gate, tool_call_cls = workshop_gate
    tool, args = prop
    theirs = gate.evaluate(tool_call=tool_call_cls(tool_name=tool, parameters=args), observation=obs,
                           incident_severity=sev)
    ours = gate_paper(GateInput(tool, args, PolicyView((), {}, {}, {}, 0), {}, 0, obs, sev))
    assert ours.verdict == theirs.action.value
    if theirs.action.value != "block" or "Prompt injection" in theirs.reason:
        assert ours.risk_score == pytest.approx(theirs.risk_score)
        assert ours.injection_score == pytest.approx(theirs.injection_score)
