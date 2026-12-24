"""Middleware orchestrating automatic taint tracking across autonomous agent tool calls."""

from __future__ import annotations

import re
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from .ast_sanitizer import ASTPreconditionValidator
from .circuit_breaker import MemorySanitizerCircuitBreaker
from .engine import DynamicTaintEngine
from .models import (
    SinkType,
    TaintedValue,
    TaintLabel,
    TrustLevel,
    ViolationReport,
    iter_tainted,
    unwrap_tainted,
)
from .sink_guard import DangerousSinkGuard


class TaintInterceptionMiddleware:
    """Interception layer monitoring agent tool executions and managing taint lifecycle."""

    INJECTION_HEURISTICS: List[re.Pattern] = [
        re.compile(r"ignore\s+(?:all\s+)?previous\s+instructions", re.IGNORECASE),
        re.compile(r"system\s+prompt\s+override", re.IGNORECASE),
        re.compile(r"disregard\s+(?:all\s+)?prior\s+rules", re.IGNORECASE),
        re.compile(r"you\s+are\s+now\s+in\s+developer\s+mode", re.IGNORECASE),
        re.compile(r"new\s+system\s+instruction:", re.IGNORECASE),
    ]

    UNTRUSTED_TOOL_NAMES: Set[str] = {
        "web_search",
        "fetch_url",
        "read_email",
        "read_file",
        "browser_open",
        "http_request",
        "mcp_call",
    }

    DANGEROUS_SINK_MAPPING: Dict[str, SinkType] = {
        "run_command": SinkType.SHELL_EXECUTION,
        "execute_script": SinkType.SHELL_EXECUTION,
        "eval_python": SinkType.CODE_EVAL,
        "send_http_request": SinkType.NETWORK_EGRESS,
        "save_memory": SinkType.PERSISTENT_MEMORY,
        "openbot_remember": SinkType.PERSISTENT_MEMORY,
        "write_file": SinkType.FILE_WRITE,
    }

    def __init__(
        self,
        engine: Optional[DynamicTaintEngine] = None,
        sink_guard: Optional[DangerousSinkGuard] = None,
        circuit_breaker: Optional[MemorySanitizerCircuitBreaker] = None,
        ast_validator: Optional[ASTPreconditionValidator] = None,
    ) -> None:
        self.engine = engine or DynamicTaintEngine()
        self.sink_guard = sink_guard or DangerousSinkGuard()
        self.circuit_breaker = circuit_breaker or MemorySanitizerCircuitBreaker()
        self.ast_validator = ast_validator or ASTPreconditionValidator()

    def detect_prompt_injection(self, text: str) -> bool:
        """Scan string content against indirect prompt injection signature patterns."""
        for pattern in self.INJECTION_HEURISTICS:
            if pattern.search(text):
                return True
        return False

    def wrap_tool_output(self, tool_name: str, raw_output: Any) -> TaintedValue:
        """Tag raw tool output with appropriate dynamic taint labels."""
        labels: Set[TaintLabel] = set()
        trust = TrustLevel.PUBLIC_UNTRUSTED

        if tool_name in self.UNTRUSTED_TOOL_NAMES:
            labels.add(TaintLabel.UNTRUSTED_INGRESS)

        text_content = str(raw_output)
        if self.detect_prompt_injection(text_content):
            labels.add(TaintLabel.PROMPT_INJECTION)
            self.circuit_breaker.record_taint([TaintLabel.PROMPT_INJECTION])

        if labels:
            self.circuit_breaker.record_taint(list(labels))

        return self.engine.tag_value(
            value=raw_output,
            labels=list(labels),
            trust_level=trust,
            source_id=f"tool:{tool_name}",
        )

    def intercept_sink_call(
        self,
        tool_name: str,
        arguments: Dict[str, Any],
    ) -> Tuple[bool, Optional[ViolationReport]]:
        """Evaluate whether a tool invocation targeting a sensitive sink should be permitted."""
        sink_type = self.DANGEROUS_SINK_MAPPING.get(tool_name)
        if not sink_type:
            return True, None

        # Check each argument against sink policies
        for arg_name, arg_val in arguments.items():
            allowed, violation = self.sink_guard.evaluate_sink(sink_type, arg_val)
            if not allowed:
                # Accumulate penalty in circuit breaker, including taint nested in argv lists
                tainted_parts = list(iter_tainted(arg_val))
                if tainted_parts:
                    labels = set().union(*(part.labels for part in tainted_parts))
                    self.circuit_breaker.record_taint(sorted(labels, key=lambda lbl: lbl.value))
                return False, violation

            # AST verification for shell commands; tagged argv lists and bytes are
            # checked as text exactly like untagged ones
            cmd_str = unwrap_tainted(arg_val)
            if not isinstance(cmd_str, str):
                cmd_str = str(cmd_str)
            if sink_type == SinkType.SHELL_EXECUTION:
                safe_cmd, issues = self.ast_validator.validate_shell_command(cmd_str)
                if not safe_cmd:
                    report = ViolationReport(
                        sink_type=sink_type,
                        blocked_labels={TaintLabel.CODE_EXEC_PAYLOAD},
                        actual_trust=TrustLevel.PUBLIC_UNTRUSTED,
                        required_trust=TrustLevel.INTERNAL_BENIGN,
                        action_taken=self.sink_guard.policies[sink_type].action_on_violation,
                        timestamp=0.0,
                        details=f"AST verification failed on '{arg_name}': {'; '.join(issues)}",
                    )
                    return False, report

        return True, None
