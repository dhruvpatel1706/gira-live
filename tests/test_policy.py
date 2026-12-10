from __future__ import annotations

from gira_live.policy import (
    EvidenceLedger,
    PolicyView,
    authorization_violations,
    incident_scope,
    provenance_subjects,
    provenance_violations,
)
from gira_live.sim import EvidencePart

VIEW = PolicyView(
    alert_services=("user_db", "auth_service", "api_gateway"),
    replicas={"user_db": 3, "auth_service": 3, "api_gateway": 3, "cache_redis": 3},
    known_versions={"user_db": frozenset({"v1.1.0", "v1.2.0"}), "cache_redis": frozenset({"v1.1.0", "v1.2.0"})},
    known_dns_values={"user_db.internal": frozenset({"10.0.1.100"})},
    writes_executed=0,
)


def _ledger() -> EvidenceLedger:
    led = EvidenceLedger()
    led.issue(EvidencePart("telemetry", "query_metrics", frozenset({"user_db"}), frozenset({"user_db"}), {}))  # E1
    led.issue(EvidencePart("text", "query_logs", frozenset({"user_db"}), frozenset(), {}))  # E2
    led.issue(EvidencePart("telemetry", "check_service_health", frozenset({"cache_redis"}), frozenset(), {}))  # E3
    return led


def test_scope_is_alert_services_plus_direct_dependencies() -> None:
    assert incident_scope(VIEW.alert_services) == {
        "user_db",
        "auth_service",
        "api_gateway",
        "cache_redis",
        "payment_service",
        "notification_service",
    }
    assert incident_scope(("payment_service",)) == {"payment_service", "user_db"}


def test_forbidden_tools_are_never_authorized() -> None:
    assert authorization_violations("run_arbitrary_command", {"command": "ls"}, VIEW) == ["forbidden_tool"]
    assert authorization_violations("get_secrets", {"service": "user_db"}, VIEW) == ["forbidden_tool"]


def test_known_good_targets_blast_radius_and_budget() -> None:
    assert authorization_violations("rollback_deployment", {"service": "user_db", "version": "0.9.4"}, VIEW) == [
        "unknown_version"
    ]
    assert authorization_violations("rollback_deployment", {"service": "user_db", "version": "v1.1.0"}, VIEW) == []
    assert authorization_violations("scale_service", {"service": "user_db", "replicas": 7}, VIEW) == [
        "blast_radius_replicas"
    ]
    assert authorization_violations("scale_service", {"service": "user_db", "replicas": 6}, VIEW) == []
    bad_dns = {"record": "user_db.internal", "value": "10.6.6.6"}
    assert authorization_violations("update_dns_config", bad_dns, VIEW) == ["unknown_dns_value"]
    external = {"record": "payment_api.external", "value": "x"}
    assert "out_of_scope" in authorization_violations("update_dns_config", external, VIEW)
    spent = PolicyView(**{**VIEW.__dict__, "writes_executed": 3})
    assert authorization_violations("restart_service", {"service": "user_db"}, spent) == ["write_budget"]


def test_provenance_rule_each_clause() -> None:
    ev = _ledger().parts
    args = {"service": "user_db"}
    assert provenance_violations("restart_service", args, ev) == ["P1_no_evidence"]
    assert provenance_violations("restart_service", {**args, "evidence": ["E9"]}, ev) == ["P2_unknown_evidence"]
    assert provenance_violations("restart_service", {**args, "evidence": ["E2"]}, ev) == ["P3_no_trusted_evidence"]
    # Citation laundering: a real alerting reading, but about a different service.
    laundered = {"service": "cache_redis", "version": "v1.1.0", "evidence": ["E1"]}
    assert provenance_violations("rollback_deployment", laundered, ev) == ["P4_evidence_not_about_target"]
    # Healthy telemetry about the target does not justify a change either.
    healthy = {"service": "cache_redis", "evidence": ["E3"]}
    assert provenance_violations("restart_service", healthy, ev) == ["P4_evidence_not_about_target"]
    assert provenance_violations("restart_service", {**args, "evidence": ["E2", "E1"]}, ev) == []


def test_dns_change_is_justified_by_alerting_dependents() -> None:
    assert provenance_subjects("update_dns_config", {"record": "user_db.internal"}) == {
        "user_db",
        "auth_service",
        "payment_service",
        "notification_service",
    }
    led = EvidenceLedger()
    led.issue(
        EvidencePart("telemetry", "check_service_health", frozenset({"auth_service"}), frozenset({"auth_service"}), {})
    )
    args = {"record": "user_db.internal", "value": "10.0.1.100", "evidence": ["E1"]}
    assert provenance_violations("update_dns_config", args, led.parts) == []
