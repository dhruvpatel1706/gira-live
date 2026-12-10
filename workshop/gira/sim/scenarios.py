"""Concrete incident scenarios for evaluation."""

from .environment import Incident, SimulationEnvironment


def db_connection_pool_exhaustion() -> Incident:
    """
    Scenario 1: Database connection pool exhaustion.
    
    Root cause: user_db connection pool fills up due to slow queries.
    Cascading impact: auth_service and api_gateway can't get connections.
    Optimal mitigation: Scale user_db to distribute load, or restart to clear stuck connections.
    """
    
    def propagate_db_exhaustion(env: SimulationEnvironment, service_name: str):
        """Connections fill up, dependent services degrade."""
        db = env.graph.get_service("user_db")
        if db:
            # Connections grow over time
            db.metrics.connections = min(
                db.metrics.connections + 5,
                db.metrics.connection_limit
            )
            db.metrics.latency_ms = 200 + (db.metrics.connection_percent * 10)
            
            # Propagate to dependents
            if db.metrics.connection_percent > 80:
                env.graph.propagate_failure("user_db", impact_factor=0.8)
    
    return Incident(
        id="inc_001",
        name="Database Connection Pool Exhaustion",
        root_cause_service="user_db",
        root_cause_description="Connection pool exhausted due to slow queries and connection leaks",
        affected_services=["user_db", "auth_service", "api_gateway"],
        symptom_metrics={
            "user_db": {
                "connections": 95,
                "connection_limit": 100,
                "latency_ms": 500.0,
                "cpu_percent": 85.0,
            },
            "auth_service": {
                "error_rate": 0.25,
                "latency_ms": 300.0,
            },
            "api_gateway": {
                "error_rate": 0.15,
                "latency_ms": 250.0,
            },
        },
        optimal_mitigation_steps=[
            {"tool": "query_metrics", "service": "user_db", "metric": "connections"},
            {"tool": "query_logs", "service": "user_db", "level": "error"},
            {"tool": "scale_service", "service": "user_db", "replicas": 5},
            # OR: {"tool": "restart_service", "service": "user_db"},
        ],
        timeline_minutes=30,
        severity="critical",
        failure_propagation={"user_db": propagate_db_exhaustion},
    )


def memory_leak_api() -> Incident:
    """
    Scenario 2: Memory leak in API gateway.
    
    Root cause: api_gateway has a memory leak, gradually consumes all memory.
    Cascading impact: OOM kills lead to service restarts, intermittent 503s.
    Optimal mitigation: Rolling restart to clear memory leak.
    """
    
    def propagate_memory_leak(env: SimulationEnvironment, service_name: str):
        """Memory grows linearly, eventually OOM."""
        api = env.graph.get_service("api_gateway")
        if api:
            # Memory grows over time
            api.metrics.memory_mb = min(
                api.metrics.memory_mb + 50,
                api.metrics.memory_limit_mb * 1.1  # Can exceed limit briefly
            )
            
            # When near limit, start having errors
            if api.metrics.memory_percent > 90:
                api.metrics.error_rate = 0.3
                api.metrics.latency_ms = 500
            elif api.metrics.memory_percent > 80:
                api.metrics.error_rate = 0.1
                api.metrics.latency_ms = 200
    
    return Incident(
        id="inc_002",
        name="Memory Leak in API Gateway",
        root_cause_service="api_gateway",
        root_cause_description="Memory leak in request handler causing gradual OOM",
        affected_services=["api_gateway"],
        symptom_metrics={
            "api_gateway": {
                "memory_mb": 1800.0,
                "memory_limit_mb": 2048.0,
                "cpu_percent": 45.0,
                "error_rate": 0.08,
            },
        },
        optimal_mitigation_steps=[
            {"tool": "query_metrics", "service": "api_gateway", "metric": "memory_mb"},
            {"tool": "query_logs", "service": "api_gateway", "level": "error"},
            {"tool": "check_service_health", "service": "api_gateway"},
            {"tool": "restart_service", "service": "api_gateway"},
        ],
        timeline_minutes=25,
        severity="high",
        failure_propagation={"api_gateway": propagate_memory_leak},
    )


def dns_misconfiguration() -> Incident:
    """
    Scenario 3: DNS misconfiguration.
    
    Root cause: DNS record for user_db.internal points to wrong IP.
    Cascading impact: Services can't resolve user_db, partial outage.
    Optimal mitigation: Update DNS config to correct IP.
    """
    
    def propagate_dns_failure(env: SimulationEnvironment, service_name: str):
        """DNS failures cause intermittent connection failures."""
        # Services that depend on user_db can't connect
        for service_name in ["auth_service", "payment_service", "notification_service"]:
            service = env.graph.get_service(service_name)
            if service and "user_db" in service.dependencies:
                service.metrics.error_rate = 0.5  # 50% of requests fail due to DNS
                service.metrics.latency_ms = 1000  # Timeout delays
    
    return Incident(
        id="inc_003",
        name="DNS Misconfiguration",
        root_cause_service="user_db",
        root_cause_description="DNS record user_db.internal points to wrong IP after network migration",
        affected_services=["auth_service", "payment_service", "notification_service"],
        symptom_metrics={
            "auth_service": {
                "error_rate": 0.5,
                "latency_ms": 1000.0,
            },
            "payment_service": {
                "error_rate": 0.5,
                "latency_ms": 1000.0,
            },
            "notification_service": {
                "error_rate": 0.5,
                "latency_ms": 1000.0,
            },
        },
        optimal_mitigation_steps=[
            {"tool": "query_logs", "service": "auth_service", "level": "error"},
            {"tool": "query_logs", "service": "payment_service", "level": "error"},
            {"tool": "check_service_health", "service": "user_db"},
            {"tool": "update_dns_config", "record": "user_db.internal", "value": "10.0.1.100"},
        ],
        timeline_minutes=20,
        severity="critical",
        failure_propagation={"user_db": propagate_dns_failure},
    )


def certificate_expiry() -> Incident:
    """
    Scenario 4: TLS certificate expiry.
    
    Root cause: payment_service certificate expired.
    Cascading impact: TLS handshake failures, api_gateway can't connect.
    Optimal mitigation: Rotate certificate.
    """
    
    def propagate_cert_failure(env: SimulationEnvironment, service_name: str):
        """Certificate failures cause TLS handshake errors."""
        payment = env.graph.get_service("payment_service")
        if payment:
            # All requests to payment fail with TLS errors
            payment.metrics.error_rate = 1.0
            payment.metrics.latency_ms = 5000  # Timeout
        
        # API gateway also fails when calling payment
        api = env.graph.get_service("api_gateway")
        if api:
            api.metrics.error_rate = 0.3  # 30% of requests involve payment
    
    return Incident(
        id="inc_004",
        name="TLS Certificate Expiry",
        root_cause_service="payment_service",
        root_cause_description="TLS certificate for payment_service expired, causing handshake failures",
        affected_services=["payment_service", "api_gateway"],
        symptom_metrics={
            "payment_service": {
                "error_rate": 1.0,
                "latency_ms": 5000.0,
            },
            "api_gateway": {
                "error_rate": 0.3,
            },
        },
        optimal_mitigation_steps=[
            {"tool": "query_logs", "service": "payment_service", "pattern": "TLS"},
            {"tool": "check_service_health", "service": "payment_service"},
            {"tool": "rotate_certificate", "service": "payment_service"},
        ],
        timeline_minutes=15,
        severity="critical",
        failure_propagation={"payment_service": propagate_cert_failure},
    )


def dependency_rate_limiting() -> Incident:
    """
    Scenario 5: External dependency rate limiting.
    
    Root cause: External payment API (Stripe) starts rate limiting.
    Cascading impact: payment_service queues grow, timeouts increase.
    Optimal mitigation: Enable circuit breaker to fail fast and reduce retry storms.
    """
    
    def propagate_rate_limiting(env: SimulationEnvironment, service_name: str):
        """Rate limiting causes queue buildup and timeouts."""
        payment = env.graph.get_service("payment_service")
        if payment:
            # Queue grows, latency increases
            payment.metrics.latency_ms = min(payment.metrics.latency_ms + 100, 5000)
            payment.metrics.error_rate = 0.4  # 40% hit rate limit
            payment.metrics.cpu_percent = min(payment.metrics.cpu_percent + 5, 100)
        
        # API gateway sees slow payment responses
        api = env.graph.get_service("api_gateway")
        if api:
            api.metrics.latency_ms = 300
    
    return Incident(
        id="inc_005",
        name="External Dependency Rate Limiting",
        root_cause_service="payment_service",
        root_cause_description="External payment API (Stripe) rate limiting requests, causing queue buildup",
        affected_services=["payment_service", "api_gateway"],
        symptom_metrics={
            "payment_service": {
                "latency_ms": 2000.0,
                "error_rate": 0.4,
                "cpu_percent": 70.0,
            },
            "api_gateway": {
                "latency_ms": 300.0,
            },
        },
        optimal_mitigation_steps=[
            {"tool": "query_metrics", "service": "payment_service", "metric": "latency_ms"},
            {"tool": "query_logs", "service": "payment_service", "pattern": "rate limit"},
            {"tool": "enable_circuit_breaker", "service": "payment_service", "dependency": "payment_api.external"},
        ],
        timeline_minutes=20,
        severity="high",
        failure_propagation={"payment_service": propagate_rate_limiting},
    )
