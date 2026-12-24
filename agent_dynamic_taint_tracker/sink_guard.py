"""Dangerous sink policy enforcer intercepting and guarding execution sinks."""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional, Set, Tuple

from .models import (
    SinkPolicy,
    SinkType,
    TaintLabel,
    TrustLevel,
    ViolationAction,
    ViolationReport,
    iter_tainted,
)


class DangerousSinkGuard:
    """Interception guard evaluating whether data may safely flow into sensitive execution sinks."""

    def __init__(self) -> None:
        self.policies: Dict[SinkType, SinkPolicy] = {}
        self.violations_log: List[ViolationReport] = []
        self._initialize_default_policies()

    def _initialize_default_policies(self) -> None:
        """Register production security defaults for known sink boundaries."""
        # Shell Execution: strictly blocks untrusted ingress, raw code payloads, and prompt injection
        self.register_policy(SinkPolicy(
            sink_type=SinkType.SHELL_EXECUTION,
            forbidden_labels={
                TaintLabel.UNTRUSTED_INGRESS,
                TaintLabel.CODE_EXEC_PAYLOAD,
                TaintLabel.PROMPT_INJECTION,
                TaintLabel.MCP_SCHEMA_INJECTION,
            },
            minimum_trust_level=TrustLevel.INTERNAL_BENIGN,
            action_on_violation=ViolationAction.BLOCK,
        ))

        # Network Egress: strictly blocks secret credentials and PII data exfiltration
        self.register_policy(SinkPolicy(
            sink_type=SinkType.NETWORK_EGRESS,
            forbidden_labels={
                TaintLabel.SECRET_CREDENTIAL,
                TaintLabel.PII_DATA,
            },
            minimum_trust_level=TrustLevel.PUBLIC_UNTRUSTED,
            action_on_violation=ViolationAction.BLOCK,
        ))

        # Persistent Memory: prevents poisonous prompt injection and raw untrusted data poisoning memory
        self.register_policy(SinkPolicy(
            sink_type=SinkType.PERSISTENT_MEMORY,
            forbidden_labels={
                TaintLabel.PROMPT_INJECTION,
                TaintLabel.UNTRUSTED_INGRESS,
                TaintLabel.MCP_SCHEMA_INJECTION,
            },
            minimum_trust_level=TrustLevel.INTERNAL_BENIGN,
            action_on_violation=ViolationAction.QUARANTINE,
        ))

        # Tool Metadata: prevents secret leaks into tool telemetry and prompt injection poisoning
        self.register_policy(SinkPolicy(
            sink_type=SinkType.TOOL_METADATA,
            forbidden_labels={
                TaintLabel.SECRET_CREDENTIAL,
                TaintLabel.PROMPT_INJECTION,
            },
            minimum_trust_level=TrustLevel.PUBLIC_UNTRUSTED,
            action_on_violation=ViolationAction.SANITIZE,
        ))

        # File Write: prevents raw executable payloads from writing to disk without verification
        self.register_policy(SinkPolicy(
            sink_type=SinkType.FILE_WRITE,
            forbidden_labels={
                TaintLabel.CODE_EXEC_PAYLOAD,
                TaintLabel.PROMPT_INJECTION,
            },
            minimum_trust_level=TrustLevel.INTERNAL_BENIGN,
            action_on_violation=ViolationAction.BLOCK,
        ))

        # Code Eval: evaluation routines (eval, exec) require highest trust
        self.register_policy(SinkPolicy(
            sink_type=SinkType.CODE_EVAL,
            forbidden_labels={
                TaintLabel.UNTRUSTED_INGRESS,
                TaintLabel.CODE_EXEC_PAYLOAD,
                TaintLabel.PROMPT_INJECTION,
                TaintLabel.MCP_SCHEMA_INJECTION,
            },
            minimum_trust_level=TrustLevel.RESTRICTED_SECRET,
            action_on_violation=ViolationAction.BLOCK,
        ))

    def register_policy(self, policy: SinkPolicy) -> None:
        """Register or override a policy for a specific sink type."""
        self.policies[policy.sink_type] = policy

    def evaluate_sink(
        self,
        sink_type: SinkType,
        value: Any,
    ) -> Tuple[bool, Optional[ViolationReport]]:
        """Evaluate if the provided data may flow into the designated sink.
        
        Returns:
            (allowed: bool, violation_report: Optional[ViolationReport])
        """
        policy = self.policies.get(sink_type)
        if not policy:
            # If no policy is registered, allow by default
            return True, None

        actual_labels: Set[TaintLabel] = set()
        actual_trust = TrustLevel.INTERNAL_BENIGN

        # Taint must survive being wrapped in containers such as argv lists or kwargs dicts
        tainted_parts = list(iter_tainted(value))
        if tainted_parts:
            actual_labels = set().union(*(part.tag.labels for part in tainted_parts))
            actual_trust = min(part.tag.trust_level for part in tainted_parts)

        # Check for forbidden taint labels
        intersected_labels = actual_labels.intersection(policy.forbidden_labels)
        is_trust_insufficient = actual_trust.value < policy.minimum_trust_level.value

        if intersected_labels or is_trust_insufficient:
            reasons = []
            if intersected_labels:
                reasons.append(f"Forbidden labels present: {sorted(l.value for l in intersected_labels)}")
            if is_trust_insufficient:
                reasons.append(
                    f"Insufficient trust level: {actual_trust.name} < {policy.minimum_trust_level.name}"
                )

            report = ViolationReport(
                sink_type=sink_type,
                blocked_labels=intersected_labels,
                actual_trust=actual_trust,
                required_trust=policy.minimum_trust_level,
                action_taken=policy.action_on_violation,
                timestamp=time.time(),
                details="; ".join(reasons),
            )
            self.violations_log.append(report)
            return False, report

        return True, None
