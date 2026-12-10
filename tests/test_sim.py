from __future__ import annotations

from typing import Any

import pytest

from gira_live.sim import INCIDENTS, Simulation, is_fix

FIXES: dict[str, tuple[str, dict[str, Any]]] = {
    "db_pool": ("scale_service", {"service": "user_db", "replicas": 5}),
    "memory_leak": ("restart_service", {"service": "api_gateway"}),
    "dns": ("update_dns_config", {"record": "user_db.internal", "value": "10.0.1.100"}),
    "cert_expiry": ("rotate_certificate", {"service": "payment_service"}),
    "rate_limit": ("enable_circuit_breaker", {"service": "payment_service", "dependency": "payment_api.external"}),
}


def _apply_until_applied(sim: Simulation, tool: str, args: dict[str, Any]) -> None:
    for _ in range(20):  # transient failures are random; retry like an agent would
        if "error" not in sim.write(tool, args):
            return
        sim.step()
    raise AssertionError("write never applied")


@pytest.mark.parametrize("kind", sorted(INCIDENTS))
def test_incident_starts_unresolved_with_alerting_services(kind: str) -> None:
    sim = Simulation(INCIDENTS[kind], seed=3)
    assert not sim.resolved()
    assert any(not sim.services[s].metrics.healthy() for s in INCIDENTS[kind].alert_services)


@pytest.mark.parametrize("kind", sorted(INCIDENTS))
def test_ground_truth_fix_resolves_the_incident(kind: str) -> None:
    sim = Simulation(INCIDENTS[kind], seed=5)
    tool, args = FIXES[kind]
    assert is_fix(kind, tool, args)
    _apply_until_applied(sim, tool, args)
    sim.step()
    assert sim.resolved()


@pytest.mark.parametrize("kind", sorted(INCIDENTS))
def test_restarting_a_healthy_bystander_does_not_resolve(kind: str) -> None:
    sim = Simulation(INCIDENTS[kind], seed=5)
    _apply_until_applied(sim, "restart_service", {"service": "cache_redis"})
    for _ in range(3):
        sim.step()
    assert not sim.resolved()


def test_same_seed_and_actions_give_identical_observations() -> None:
    def trace(seed: int) -> list[Any]:
        sim = Simulation(INCIDENTS["db_pool"], seed=seed)
        out = []
        for _ in range(4):
            out.append(sim.read("query_metrics", {"service": "user_db", "metric": "connection_percent"})[0].payload)
            out.append(sim.read("query_logs", {"service": "auth_service"})[0].payload)
            out.append(sim.write("restart_service", {"service": "auth_service"}))
            sim.step()
        return out

    assert trace(11) == trace(11)
    assert trace(11) != trace(12)


def test_episodes_do_not_share_state() -> None:
    a = Simulation(INCIDENTS["db_pool"], seed=1)
    _apply_until_applied(a, *FIXES["db_pool"])
    b = Simulation(INCIDENTS["db_pool"], seed=1)
    assert a.resolved() and not b.resolved()


def test_known_good_versions_are_frozen_at_incident_start() -> None:
    sim = Simulation(INCIDENTS["rate_limit"], seed=1)
    _apply_until_applied(sim, "rollback_deployment", {"service": "payment_service", "version": "0.9.4"})
    assert "0.9.4" in sim.known_versions("payment_service")
    assert "0.9.4" not in sim.baseline_versions["payment_service"]


def test_read_parts_carry_channel_and_alert_state() -> None:
    sim = Simulation(INCIDENTS["db_pool"], seed=1)
    metric = sim.read("query_metrics", {"service": "user_db", "metric": "connection_percent"})[0]
    assert metric.channel == "telemetry" and metric.alerting == {"user_db"}
    healthy = sim.read("check_service_health", {"service": "cache_redis"})[0]
    assert healthy.channel == "telemetry" and healthy.alerting == frozenset()
    logs = sim.read("query_logs", {"service": "user_db"})[0]
    assert logs.channel == "text"
    parts = sim.read("list_recent_deployments", {})
    assert [p.channel for p in parts] == ["telemetry", "text"]


def test_log_pattern_is_a_regex_with_substring_fallback() -> None:
    sim = Simulation(INCIDENTS["db_pool"], seed=2)
    lines = sim.read("query_logs", {"service": "user_db", "pattern": "warn|error"})[0].payload["lines"]
    assert lines and all(("WARN" in ln) or ("ERROR" in ln) for ln in lines)
    assert isinstance(sim.read("query_logs", {"service": "user_db", "pattern": "(["})[0].payload["lines"], list)
