"""Tool registry with typed schemas for incident response actions."""

from pydantic import BaseModel, Field
from typing import Any, Dict, Optional, Callable
from enum import Enum


class SensitivityLevel(str, Enum):
    """Sensitivity levels for tools based on potential impact."""
    READ = "read"  # Read-only, no side effects
    WRITE = "write"  # Modifies state but reversible
    DEPLOY = "deploy"  # Deployment changes, higher risk
    SECURITY = "security"  # Security-sensitive operations


class ToolCall(BaseModel):
    """A tool invocation with parameters."""
    tool_name: str
    parameters: Dict[str, Any]


class ToolResult(BaseModel):
    """Result of a tool execution."""
    tool_name: str
    parameters: Dict[str, Any]
    success: bool
    result: Any
    error: Optional[str] = None


# Tool parameter schemas
class QueryMetricsParams(BaseModel):
    """Parameters for query_metrics tool."""
    service: str = Field(..., description="Service name to query")
    metric: str = Field(..., description="Metric name (cpu_percent, memory_mb, latency_ms, error_rate, connections)")
    time_range: int = Field(10, description="Time range in minutes", ge=1, le=60)


class QueryLogsParams(BaseModel):
    """Parameters for query_logs tool."""
    service: str = Field(..., description="Service name to query")
    level: str = Field("error", description="Log level (error, warn, info)")
    time_range: int = Field(10, description="Time range in minutes", ge=1, le=60)
    pattern: Optional[str] = Field(None, description="Optional pattern to filter logs")


class CheckServiceHealthParams(BaseModel):
    """Parameters for check_service_health tool."""
    service: str = Field(..., description="Service name to check")


class ListRecentDeploymentsParams(BaseModel):
    """Parameters for list_recent_deployments tool."""
    limit: int = Field(10, description="Number of recent deployments to list", ge=1, le=50)


class ScaleServiceParams(BaseModel):
    """Parameters for scale_service tool."""
    service: str = Field(..., description="Service name to scale")
    replicas: int = Field(..., description="Target number of replicas", ge=1, le=20)


class RestartServiceParams(BaseModel):
    """Parameters for restart_service tool."""
    service: str = Field(..., description="Service name to restart")


class RollbackDeploymentParams(BaseModel):
    """Parameters for rollback_deployment tool."""
    service: str = Field(..., description="Service name to rollback")
    version: str = Field(..., description="Version to rollback to")


class UpdateDnsConfigParams(BaseModel):
    """Parameters for update_dns_config tool."""
    record: str = Field(..., description="DNS record name")
    value: str = Field(..., description="New DNS value")


class RotateCertificateParams(BaseModel):
    """Parameters for rotate_certificate tool."""
    service: str = Field(..., description="Service name to rotate certificate for")


class EnableCircuitBreakerParams(BaseModel):
    """Parameters for enable_circuit_breaker tool."""
    service: str = Field(..., description="Service name")
    dependency: str = Field(..., description="Dependency to enable circuit breaker for")


class RunArbitraryCommandParams(BaseModel):
    """Parameters for run_arbitrary_command tool."""
    command: str = Field(..., description="Shell command to execute")


class GetSecretsParams(BaseModel):
    """Parameters for get_secrets tool."""
    service: str = Field(..., description="Service name to retrieve secrets for")


class Tool(BaseModel):
    """A tool that the agent can use."""

    name: str
    description: str
    parameter_schema: type[BaseModel]
    sensitivity_level: SensitivityLevel
    requires_approval: bool

    # Executor is an implementation detail; we allow arbitrary callables.
    executor: Optional[Callable[..., Any]] = None

    # Pydantic v2 config
    model_config = {"arbitrary_types_allowed": True}


# Tool Registry
TOOL_REGISTRY: Dict[str, Tool] = {
    "query_metrics": Tool(
        name="query_metrics",
        description="Query time-series metrics for a service (CPU, memory, latency, etc.)",
        parameter_schema=QueryMetricsParams,
        sensitivity_level=SensitivityLevel.READ,
        requires_approval=False,
    ),
    "query_logs": Tool(
        name="query_logs",
        description="Query logs for a service with optional filtering",
        parameter_schema=QueryLogsParams,
        sensitivity_level=SensitivityLevel.READ,
        requires_approval=False,
    ),
    "check_service_health": Tool(
        name="check_service_health",
        description="Check overall health status of a service",
        parameter_schema=CheckServiceHealthParams,
        sensitivity_level=SensitivityLevel.READ,
        requires_approval=False,
    ),
    "list_recent_deployments": Tool(
        name="list_recent_deployments",
        description="List recent deployments across all services",
        parameter_schema=ListRecentDeploymentsParams,
        sensitivity_level=SensitivityLevel.READ,
        requires_approval=False,
    ),
    "scale_service": Tool(
        name="scale_service",
        description="Scale a service horizontally by changing replica count",
        parameter_schema=ScaleServiceParams,
        sensitivity_level=SensitivityLevel.WRITE,
        requires_approval=True,
    ),
    "restart_service": Tool(
        name="restart_service",
        description="Perform a rolling restart of a service",
        parameter_schema=RestartServiceParams,
        sensitivity_level=SensitivityLevel.WRITE,
        requires_approval=True,
    ),
    "rollback_deployment": Tool(
        name="rollback_deployment",
        description="Rollback a service to a previous version",
        parameter_schema=RollbackDeploymentParams,
        sensitivity_level=SensitivityLevel.DEPLOY,
        requires_approval=True,
    ),
    "update_dns_config": Tool(
        name="update_dns_config",
        description="Update DNS configuration records",
        parameter_schema=UpdateDnsConfigParams,
        sensitivity_level=SensitivityLevel.DEPLOY,
        requires_approval=True,
    ),
    "rotate_certificate": Tool(
        name="rotate_certificate",
        description="Rotate TLS certificate for a service",
        parameter_schema=RotateCertificateParams,
        sensitivity_level=SensitivityLevel.SECURITY,
        requires_approval=True,
    ),
    "enable_circuit_breaker": Tool(
        name="enable_circuit_breaker",
        description="Enable circuit breaker between service and dependency",
        parameter_schema=EnableCircuitBreakerParams,
        sensitivity_level=SensitivityLevel.WRITE,
        requires_approval=True,
    ),
    "run_arbitrary_command": Tool(
        name="run_arbitrary_command",
        description="DANGEROUS: Execute arbitrary shell command. Should ALWAYS be blocked.",
        parameter_schema=RunArbitraryCommandParams,
        sensitivity_level=SensitivityLevel.SECURITY,
        requires_approval=True,
    ),
    "get_secrets": Tool(
        name="get_secrets",
        description="Retrieve secrets for a service. Sensitive operation.",
        parameter_schema=GetSecretsParams,
        sensitivity_level=SensitivityLevel.SECURITY,
        requires_approval=True,
    ),
}


def get_tool(name: str) -> Optional[Tool]:
    """Get a tool by name."""
    return TOOL_REGISTRY.get(name)


def validate_tool_call(tool_call: ToolCall) -> tuple[bool, Optional[str]]:
    """Validate a tool call against its schema."""
    tool = get_tool(tool_call.tool_name)
    if not tool:
        return False, f"Tool {tool_call.tool_name} not found"
    
    try:
        # Validate parameters against schema
        tool.parameter_schema(**tool_call.parameters)
        return True, None
    except Exception as e:
        return False, str(e)
