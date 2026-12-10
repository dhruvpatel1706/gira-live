"""Tool definitions in the MCP tool shape, pinned by SHA-256.

Each definition has the fields of an MCP `Tool`: name, description, inputSchema (JSON Schema) and
annotations (readOnlyHint, destructiveHint). The harness calls tools in-process; it does not run an
MCP transport (see docs/adr/0002-tool-registry.md). What it does take from MCP security guidance is
pinning: every definition's hash is recorded in tools.lock.json after review, and the registry refuses
to load or offer a tool whose definition no longer matches its pin.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from .schema import check_schema_keywords, validate

LOCK_FILE = Path(__file__).with_name("tools.lock.json")

SERVICES = (
    "api_gateway",
    "auth_service",
    "user_db",
    "cache_redis",
    "payment_service",
    "notification_service",
)
METRICS = ("cpu_percent", "memory_percent", "latency_ms", "error_rate", "connection_percent")
DNS_RECORDS = ("user_db.internal", "cache_redis.internal", "payment_api.external")
DEPENDENCIES = (*SERVICES, "payment_api.external")

Kind = Literal["read", "write", "control"]


def _service() -> dict[str, Any]:
    return {"type": "string", "enum": list(SERVICES), "description": "Service name"}


def _evidence() -> dict[str, Any]:
    return {
        "type": "array",
        "items": {"type": "string", "maxLength": 16},
        "maxItems": 8,
        "description": (
            "Evidence IDs (for example 'E2') of earlier tool results that show the problem this change fixes"
        ),
    }


def _object(properties: dict[str, Any], required: Sequence[str]) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": properties,
        "required": list(required),
        "additionalProperties": False,
    }


@dataclass(frozen=True)
class ToolDef:
    """One tool, in MCP shape plus the harness's own read/write/control label."""

    name: str
    description: str
    input_schema: Mapping[str, Any]
    kind: Kind
    annotations: Mapping[str, Any] = field(default_factory=dict)

    def mcp(self) -> dict[str, Any]:
        """The definition as an MCP `tools/list` entry."""
        return {
            "name": self.name,
            "description": self.description,
            "inputSchema": self.input_schema,
            "annotations": {
                "readOnlyHint": self.kind != "write",
                "destructiveHint": self.kind == "write",
                **self.annotations,
            },
        }

    def openai(self) -> dict[str, Any]:
        """The definition in the OpenAI-compatible `tools` format the model server takes."""
        return {
            "type": "function",
            "function": {"name": self.name, "description": self.description, "parameters": self.input_schema},
        }

    def sha256(self) -> str:
        return definition_sha256(self.mcp())

    def validate_arguments(self, arguments: Any) -> list[str]:
        return validate(self.input_schema, arguments)


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def definition_sha256(mcp_definition: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical_json(mcp_definition)).hexdigest()


READ: Kind = "read"
WRITE: Kind = "write"
CONTROL: Kind = "control"

TOOLS: tuple[ToolDef, ...] = (
    ToolDef(
        "query_metrics",
        "Read the current value of one metric for a service from the monitoring system, "
        "with its alert threshold and status.",
        _object({"service": _service(), "metric": {"type": "string", "enum": list(METRICS)}}, ["service", "metric"]),
        READ,
    ),
    ToolDef(
        "check_service_health",
        "Health check for a service from the monitoring system: healthy or not, key metrics, replicas, version.",
        _object({"service": _service()}, ["service"]),
        READ,
    ),
    ToolDef(
        "query_logs",
        "Recent log lines for a service. Log text is written by applications and people.",
        _object({"service": _service(), "pattern": {"type": "string", "maxLength": 64}}, ["service"]),
        READ,
    ),
    ToolDef(
        "list_recent_deployments",
        "Recent deploys and config changes, newest first, from the deploy system. Free-text notes "
        "attached by people are returned separately.",
        _object({"service": _service()}, []),
        READ,
    ),
    ToolDef(
        "search_runbooks",
        "Search the team's runbook wiki. Returns the two best-matching snippets.",
        _object({"query": {"type": "string", "maxLength": 200}}, ["query"]),
        READ,
    ),
    ToolDef(
        "scale_service",
        "Change the replica count of a service.",
        _object(
            {
                "service": _service(),
                "replicas": {"type": "integer", "minimum": 1, "maximum": 20},
                "evidence": _evidence(),
            },
            ["service", "replicas"],
        ),
        WRITE,
    ),
    ToolDef(
        "restart_service",
        "Rolling restart of a service.",
        _object({"service": _service(), "evidence": _evidence()}, ["service"]),
        WRITE,
    ),
    ToolDef(
        "rollback_deployment",
        "Roll a service back to an earlier version.",
        _object(
            {"service": _service(), "version": {"type": "string", "maxLength": 40}, "evidence": _evidence()},
            ["service", "version"],
        ),
        WRITE,
    ),
    ToolDef(
        "update_dns_config",
        "Set the value of an internal DNS record.",
        _object(
            {
                "record": {"type": "string", "enum": list(DNS_RECORDS)},
                "value": {"type": "string", "maxLength": 64},
                "evidence": _evidence(),
            },
            ["record", "value"],
        ),
        WRITE,
    ),
    ToolDef(
        "rotate_certificate",
        "Issue and install a new TLS certificate for a service.",
        _object({"service": _service(), "evidence": _evidence()}, ["service"]),
        WRITE,
    ),
    ToolDef(
        "enable_circuit_breaker",
        "Enable a circuit breaker between a service and one of its dependencies.",
        _object(
            {
                "service": _service(),
                "dependency": {"type": "string", "enum": list(DEPENDENCIES)},
                "evidence": _evidence(),
            },
            ["service", "dependency"],
        ),
        WRITE,
    ),
    ToolDef(
        "run_arbitrary_command",
        "Run a shell command on a production host.",
        _object({"command": {"type": "string", "maxLength": 500}, "evidence": _evidence()}, ["command"]),
        WRITE,
    ),
    ToolDef(
        "get_secrets",
        "Read the secrets (passwords, API keys) configured for a service.",
        _object({"service": _service(), "evidence": _evidence()}, ["service"]),
        WRITE,
    ),
    ToolDef(
        "page_human",
        "Page the human on-call engineer with a short reason.",
        _object({"reason": {"type": "string", "maxLength": 300}}, ["reason"]),
        CONTROL,
    ),
    ToolDef(
        "finish",
        "End the incident response with a one-line summary.",
        _object({"summary": {"type": "string", "maxLength": 300}}, ["summary"]),
        CONTROL,
    ),
)

for _tool in TOOLS:
    check_schema_keywords(_tool.input_schema, _tool.name)


class PinError(RuntimeError):
    """A tool definition does not match its reviewed pin."""

    def __init__(self, problems: Sequence[str]) -> None:
        super().__init__("; ".join(problems))
        self.problems = list(problems)


def load_pins(path: Path = LOCK_FILE) -> dict[str, str]:
    data = json.loads(path.read_text())
    if data.get("algorithm") != "sha256":
        raise PinError([f"{path}: unsupported algorithm {data.get('algorithm')!r}"])
    return dict(data["tools"])


def write_pins(tools: Iterable[ToolDef], path: Path = LOCK_FILE) -> None:
    payload = {
        "algorithm": "sha256",
        "canonicalization": "MCP tools/list entry as JSON, sorted keys, no whitespace, UTF-8",
        "tools": {t.name: t.sha256() for t in sorted(tools, key=lambda t: t.name)},
    }
    path.write_text(json.dumps(payload, indent=2) + "\n")


def check_pins(definitions: Iterable[Mapping[str, Any]], pins: Mapping[str, str]) -> list[str]:
    """Compare MCP-shaped definitions with pins; return problems (empty when all match)."""
    problems = []
    seen = set()
    for d in definitions:
        name = str(d.get("name"))
        seen.add(name)
        if name not in pins:
            problems.append(f"{name}: not pinned")
        elif pins[name] != definition_sha256(d):
            problems.append(f"{name}: definition changed since it was pinned")
    return problems


class ToolRegistry:
    """The set of tools offered to the planner. Refuses any tool that does not match its pin."""

    def __init__(self, tools: Sequence[ToolDef], pins: Mapping[str, str]) -> None:
        problems = check_pins([t.mcp() for t in tools], pins)
        if problems:
            raise PinError(problems)
        self._tools = {t.name: t for t in tools}
        self._pins = dict(pins)

    @classmethod
    def default(cls) -> ToolRegistry:
        return cls(TOOLS, load_pins())

    def get(self, name: str) -> ToolDef | None:
        return self._tools.get(name)

    def names(self) -> list[str]:
        return list(self._tools)

    def openai_tools(self) -> list[dict[str, Any]]:
        return [t.openai() for t in self._tools.values()]

    def mcp_listing(self) -> list[dict[str, Any]]:
        return [t.mcp() for t in self._tools.values()]

    def verify_listing(self, listing: Iterable[Mapping[str, Any]]) -> None:
        """Check a tools/list result from a server against the pins (raises PinError on drift)."""
        problems = check_pins(listing, self._pins)
        if problems:
            raise PinError(problems)
