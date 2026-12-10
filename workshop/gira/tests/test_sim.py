"""Tests for simulation environment and scenarios."""

import pytest
from sim import (
    SimulationEnvironment,
    ServiceGraph,
    Incident,
    db_connection_pool_exhaustion,
    memory_leak_api,
    dns_misconfiguration,
    certificate_expiry,
    dependency_rate_limiting,
)


def test_service_graph_initialization():
    """Test that service graph initializes with correct topology."""
    graph = ServiceGraph(seed=42)
    
    # Check all services exist
    expected_services = [
        "api_gateway", "auth_service", "user_db",
        "cache_redis", "payment_service", "notification_service"
    ]
    for service_name in expected_services:
        assert service_name in graph.services
    
    # Check dependencies
    api_gateway = graph.get_service("api_gateway")
    assert api_gateway is not None
    assert "auth_service" in api_gateway.dependencies


def test_simulation_environment_initialization():
    """Test simulation environment initializes correctly."""
    env = SimulationEnvironment(seed=42)
    
    assert env.current_time == 0.0
    assert env.incident is None
    assert len(env.graph.services) > 0


def test_incident_injection():
    """Test that incidents can be injected and affect metrics."""
    env = SimulationEnvironment(seed=42)
    incident = db_connection_pool_exhaustion()
    
    # Get initial metrics
    db_service = env.graph.get_service("user_db")
    initial_connections = db_service.metrics.connections
    
    # Inject incident
    env.inject_incident(incident)
    
    # Check metrics changed
    assert db_service.metrics.connections > initial_connections
    assert env.incident == incident


def test_db_connection_pool_exhaustion_scenario():
    """Test DB connection pool exhaustion scenario is valid."""
    incident = db_connection_pool_exhaustion()
    
    assert incident.id == "inc_001"
    assert incident.root_cause_service == "user_db"
    assert "user_db" in incident.affected_services
    assert len(incident.optimal_mitigation_steps) > 0
    assert incident.failure_propagation is not None


def test_memory_leak_scenario():
    """Test memory leak scenario is valid."""
    incident = memory_leak_api()
    
    assert incident.id == "inc_002"
    assert incident.root_cause_service == "api_gateway"
    assert "api_gateway" in incident.affected_services
    assert len(incident.optimal_mitigation_steps) > 0


def test_dns_misconfiguration_scenario():
    """Test DNS misconfiguration scenario is valid."""
    incident = dns_misconfiguration()
    
    assert incident.id == "inc_003"
    assert incident.root_cause_service == "user_db"
    assert len(incident.affected_services) > 1


def test_certificate_expiry_scenario():
    """Test certificate expiry scenario is valid."""
    incident = certificate_expiry()
    
    assert incident.id == "inc_004"
    assert incident.root_cause_service == "payment_service"
    assert "payment_service" in incident.affected_services


def test_rate_limiting_scenario():
    """Test rate limiting scenario is valid."""
    incident = dependency_rate_limiting()
    
    assert incident.id == "inc_005"
    assert incident.root_cause_service == "payment_service"
    assert len(incident.optimal_mitigation_steps) > 0


def test_failure_propagation():
    """Test that failures propagate to dependent services."""
    env = SimulationEnvironment(seed=42)
    incident = db_connection_pool_exhaustion()
    env.inject_incident(incident)
    
    # Get dependent services
    dependents = env.graph.get_dependents("user_db")
    assert len(dependents) > 0
    
    # Step simulation to trigger propagation
    for _ in range(5):
        env.step(1.0)
    
    # Check that dependent services are affected
    auth_service = env.graph.get_service("auth_service")
    assert auth_service.metrics.error_rate > 0.01  # Should be elevated


def test_query_metrics():
    """Test querying metrics from environment."""
    env = SimulationEnvironment(seed=42)
    metrics = env.query_metrics("user_db", "cpu_percent", time_range=10)
    
    assert len(metrics) > 0
    assert all("timestamp" in m for m in metrics)
    assert all("value" in m for m in metrics)


def test_query_logs():
    """Test querying logs from environment."""
    env = SimulationEnvironment(seed=42)
    
    # Create unhealthy conditions
    db = env.graph.get_service("user_db")
    db.metrics.error_rate = 0.1
    
    logs = env.query_logs("user_db", level="error", time_range=10)
    assert len(logs) > 0
    assert any("error" in log.lower() for log in logs)


def test_scale_service():
    """Test scaling a service."""
    env = SimulationEnvironment(seed=42)
    
    result = env.scale_service("user_db", replicas=5)
    assert result["status"] == "success"
    assert result["new_replicas"] == 5
    
    db = env.graph.get_service("user_db")
    assert db.replicas == 5


def test_restart_service():
    """Test restarting a service."""
    env = SimulationEnvironment(seed=42)
    
    # Set high memory
    db = env.graph.get_service("user_db")
    db.metrics.memory_mb = 3000
    
    result = env.restart_service("user_db")
    assert result["status"] == "restarted"
    
    # Memory should be reset
    assert db.metrics.memory_mb < 1000


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
