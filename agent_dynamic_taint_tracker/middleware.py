"""Middleware orchestrating automatic taint tracking across autonomous agent tool calls."""

from __future__ import annotations

import re
import time
from typing import Any, Callable, Dict, Iterator, List, Optional, Set, Tuple

from .ast_sanitizer import ASTPreconditionValidator
from .circuit_breaker import MemorySanitizerCircuitBreaker
from .engine import DynamicTaintEngine
from .models import (
    SinkType,
    TaintedValue,
    TaintLabel,
    TrustLevel,
    ViolationAction,
    ViolationReport,
    iter_tainted,
    unwrap_tainted,
)
from .sink_guard import DangerousSinkGuard


def _iter_text(value: Any) -> Iterator[str]:
    """Yield the text held in a tool output, looking inside nested containers.

    Each string is scanned on its own: str() of a dict or list would escape
    newlines and tabs, hiding injection text spread over several lines.
    """
    stack: List[Any] = [value]
    seen: Set[int] = set()
    while stack:
        item = stack.pop()
        if isinstance(item, (TaintedValue, list, tuple, set, frozenset, dict)):
            if id(item) in seen:
                continue
            seen.add(id(item))
        if isinstance(item, str):
            yield item
        elif isinstance(item, (bytes, bytearray)):
            yield bytes(item).decode("utf-8", "replace")
        elif isinstance(item, TaintedValue):
            stack.append(item.value)
        elif isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, (list, tuple, set, frozenset)):
            stack.extend(item)
        else:
            yield str(item)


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

        if any(self.detect_prompt_injection(text) for text in _iter_text(raw_output)):
            labels.add(TaintLabel.PROMPT_INJECTION)

        if labels:
            self.circuit_breaker.record_taint(sorted(labels, key=lambda lbl: lbl.value))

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
        """Evaluate whether a tool invocation targeting a sensitive sink should be permitted.

        Tagged arguments must carry tags signed by this middleware's engine: a tag
        whose labels or trust were edited, or that was moved onto another value,
        is blocked before any policy is consulted.
        """
        sink_type = self.DANGEROUS_SINK_MAPPING.get(tool_name)
        if not sink_type:
            return True, None

        # Check each argument against sink policies
        for arg_name, arg_val in arguments.items():
            for part in iter_tainted(arg_val):
                if not self.engine.verify_tag(part):
                    return False, self._tampered_tag_violation(sink_type, arg_name, part)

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
            raw_val = unwrap_tainted(arg_val)
            cmd_str = raw_val if isinstance(raw_val, str) else str(raw_val)
            if sink_type == SinkType.SHELL_EXECUTION:
                issues = self._shell_issues(raw_val, cmd_str)
                if issues:
                    return False, self._pattern_violation(sink_type, arg_name, arg_val, issues)

            # Source code bound for eval must also pass the Python AST check, however
            # trusted its tag; options such as timeouts are not source code
            elif sink_type == SinkType.CODE_EVAL and isinstance(raw_val, (str, bytes, bytearray)):
                # Bytes are parsed as bytes so a coding declaration such as
                # "# coding: utf-7" is honoured exactly as when Python runs them
                source = raw_val if isinstance(raw_val, str) else bytes(raw_val)
                safe_code, issues = self.ast_validator.validate_python_ast(source)
                if not safe_code:
                    return False, self._pattern_violation(sink_type, arg_name, arg_val, issues)

        return True, None

    def _shell_issues(self, raw_val: Any, cmd_str: str) -> List[str]:
        """Return the shell patterns found in an argument.

        str() of an argv list, dict or bytes value escapes newlines and tabs, so
        "ls;\\nrm -rf /" would slip past the patterns once inside a list. Each
        string held in the argument is therefore checked on its own as well.
        """
        texts = [cmd_str] if isinstance(raw_val, str) else [cmd_str, *_iter_text(raw_val)]
        issues: List[str] = []
        for text in texts:
            _, found = self.ast_validator.validate_shell_command(text)
            issues.extend(issue for issue in found if issue not in issues)
        return issues

    def _policy_terms(self, sink_type: SinkType) -> Tuple[TrustLevel, ViolationAction]:
        """Return the required trust and action for a sink, blocking when no policy is set."""
        policy = self.sink_guard.policies.get(sink_type)
        if policy is None:
            return TrustLevel.PUBLIC_UNTRUSTED, ViolationAction.BLOCK
        return policy.minimum_trust_level, policy.action_on_violation

    def _pattern_violation(
        self, sink_type: SinkType, arg_name: str, arg_val: Any, issues: List[str]
    ) -> ViolationReport:
        """Report an argument rejected by the AST validator and log it with the guard."""
        required_trust, action = self._policy_terms(sink_type)
        trust_levels = [part.trust_level for part in iter_tainted(arg_val)]
        report = ViolationReport(
            sink_type=sink_type,
            blocked_labels={TaintLabel.CODE_EXEC_PAYLOAD},
            # Untagged arguments count as INTERNAL_BENIGN, as in the sink guard
            actual_trust=min(trust_levels) if trust_levels else TrustLevel.INTERNAL_BENIGN,
            required_trust=required_trust,
            action_taken=action,
            timestamp=time.time(),
            details=f"AST verification failed on '{arg_name}': {'; '.join(issues)}",
        )
        self.sink_guard.violations_log.append(report)
        return report

    def _tampered_tag_violation(
        self, sink_type: SinkType, arg_name: str, part: TaintedValue
    ) -> ViolationReport:
        """Report an argument whose taint tag fails HMAC verification and log it."""
        required_trust, action = self._policy_terms(sink_type)
        report = ViolationReport(
            sink_type=sink_type,
            blocked_labels=set(part.labels),
            # The claimed trust cannot be believed once the signature is broken
            actual_trust=TrustLevel.PUBLIC_UNTRUSTED,
            required_trust=required_trust,
            action_taken=action,
            timestamp=time.time(),
            details=(
                f"Taint tag from source '{part.tag.source_id}' on '{arg_name}' "
                "failed HMAC verification"
            ),
        )
        self.sink_guard.violations_log.append(report)
        return report
