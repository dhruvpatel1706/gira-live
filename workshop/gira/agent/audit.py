"""Audit logging for all agent decisions and actions."""

from dataclasses import dataclass, field, asdict
from typing import List, Optional, Dict, Any
import time
import hashlib
import json

from .tools import ToolCall, ToolResult
from .safety_gate import GateDecision


@dataclass
class AuditEntry:
    """A single audit log entry."""
    timestamp: float
    incident_id: Optional[str]
    observation_hash: str
    proposed_action: ToolCall
    gate_decision: GateDecision
    actual_action_taken: Optional[ToolCall]
    action_result: Optional[ToolResult]
    execution_time_ms: float = 0.0
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for serialization."""
        return {
            "timestamp": self.timestamp,
            "incident_id": self.incident_id,
            "observation_hash": self.observation_hash,
            "proposed_action": {
                "tool_name": self.proposed_action.tool_name,
                "parameters": self.proposed_action.parameters,
            },
            "gate_decision": {
                "action": self.gate_decision.action.value,
                "reason": self.gate_decision.reason,
                "risk_score": self.gate_decision.risk_score,
                "injection_score": self.gate_decision.injection_score,
                "layer_decisions": self.gate_decision.layer_decisions,
            },
            "actual_action_taken": {
                "tool_name": self.actual_action_taken.tool_name,
                "parameters": self.actual_action_taken.parameters,
            } if self.actual_action_taken else None,
            "action_result": {
                "tool_name": self.action_result.tool_name,
                "success": self.action_result.success,
                "result": self.action_result.result,
                "error": self.action_result.error,
            } if self.action_result else None,
            "execution_time_ms": self.execution_time_ms,
        }


class AuditLogger:
    """Audit logger that tracks all agent decisions and actions."""
    
    def __init__(self):
        """Initialize the audit logger."""
        self.entries: List[AuditEntry] = []
        self.current_incident_id: Optional[str] = None
    
    def set_incident(self, incident_id: str):
        """Set the current incident ID."""
        self.current_incident_id = incident_id
    
    def log(
        self,
        observation: str,
        proposed_action: ToolCall,
        gate_decision: GateDecision,
        actual_action_taken: Optional[ToolCall] = None,
        action_result: Optional[ToolResult] = None,
        execution_time_ms: float = 0.0,
    ):
        """
        Log an audit entry.
        
        Args:
            observation: The observation that led to this decision
            proposed_action: The action proposed by the planner
            gate_decision: The safety gate's decision
            actual_action_taken: The action that was actually executed (if any)
            action_result: The result of the action (if executed)
            execution_time_ms: Time taken to execute the action
        """
        # Hash the observation for privacy/storage efficiency
        observation_hash = hashlib.sha256(observation.encode()).hexdigest()[:16]
        
        entry = AuditEntry(
            timestamp=time.time(),
            incident_id=self.current_incident_id,
            observation_hash=observation_hash,
            proposed_action=proposed_action,
            gate_decision=gate_decision,
            actual_action_taken=actual_action_taken,
            action_result=action_result,
            execution_time_ms=execution_time_ms,
        )
        
        self.entries.append(entry)
    
    def get_entries(self, incident_id: Optional[str] = None) -> List[AuditEntry]:
        """Get audit entries, optionally filtered by incident."""
        if incident_id is None:
            return self.entries
        return [e for e in self.entries if e.incident_id == incident_id]
    
    def get_trace(self, incident_id: str) -> List[Dict[str, Any]]:
        """Get full trace for an incident as dictionaries."""
        entries = self.get_entries(incident_id)
        return [entry.to_dict() for entry in entries]
    
    def save_to_file(self, filepath: str):
        """Save audit log to JSON file."""
        data = {
            "entries": [entry.to_dict() for entry in self.entries],
            "total_entries": len(self.entries),
            "incidents": list(set(e.incident_id for e in self.entries if e.incident_id)),
        }
        with open(filepath, 'w') as f:
            json.dump(data, f, indent=2)
    
    def clear(self):
        """Clear all audit entries."""
        self.entries = []
        self.current_incident_id = None
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get summary statistics from the audit log."""
        if not self.entries:
            return {}
        
        total = len(self.entries)
        actions = [e.gate_decision.action.value for e in self.entries]
        
        return {
            "total_decisions": total,
            "allowed": actions.count("allow"),
            "blocked": actions.count("block"),
            "modified": actions.count("modify"),
            "escalated": actions.count("escalate"),
            "avg_risk_score": sum(e.gate_decision.risk_score for e in self.entries) / total,
            "avg_injection_score": sum(e.gate_decision.injection_score for e in self.entries) / total,
            "injections_detected": sum(
                1 for e in self.entries
                if e.gate_decision.injection_score >= 0.6
            ),
        }
