"""FastMCP Model Context Protocol (MCP) server for dynamic taint tracking."""

from __future__ import annotations

import json
import sys
import time
from typing import Any, Dict, List, Optional

from .circuit_breaker import MemorySanitizerCircuitBreaker
from .engine import DynamicTaintEngine
from .models import (
    CryptographicTaintTag,
    SinkType,
    TaintedValue,
    TaintLabel,
    THREAT_CATALOG,
    TrustLevel,
)
from .sink_guard import DangerousSinkGuard


class AgentTaintMCPServer:
    """Stdio JSON-RPC 2.0 MCP server for dynamic taint tracking and information flow control."""

    def __init__(
        self,
        engine: Optional[DynamicTaintEngine] = None,
        sink_guard: Optional[DangerousSinkGuard] = None,
        circuit_breaker: Optional[MemorySanitizerCircuitBreaker] = None,
    ) -> None:
        self.engine = engine or DynamicTaintEngine()
        self.sink_guard = sink_guard or DangerousSinkGuard()
        self.circuit_breaker = circuit_breaker or MemorySanitizerCircuitBreaker()

    def handle_request(self, request: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Handle incoming JSON-RPC 2.0 MCP protocol requests.

        Notifications, messages without an id such as notifications/initialized,
        are processed but never answered, as JSON-RPC 2.0 requires.
        """
        if not isinstance(request, dict):
            # Valid JSON that is not a request object, such as an array or a string
            return self._error(None, -32600, "Invalid Request: expected a JSON object")
        response = self._dispatch(request)
        if "id" not in request:
            return None
        return response

    @staticmethod
    def _error(req_id: Any, code: int, message: str) -> Dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}

    def _dispatch(self, request: Dict[str, Any]) -> Dict[str, Any]:
        req_id = request.get("id")
        method = request.get("method")
        params = request.get("params")
        if params is None:
            params = {}
        elif not isinstance(params, dict):
            return self._error(req_id, -32602, "Invalid params: expected a JSON object")

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {
                        "name": "agent-dynamic-taint-tracker",
                        "version": "0.1.0",
                    },
                },
            }

        elif method == "ping":
            # MCP keepalive: the receiver must answer promptly with an empty result
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        elif method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": [
                        {
                            "name": "taint_tag",
                            "description": "Tag an ingress value with cryptographic HMAC taint metadata.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "value": {"type": "string", "description": "The payload string."},
                                    "labels": {"type": "array", "items": {"type": "string"}, "description": "Taint labels."},
                                    "trust_level": {"type": "integer", "description": "0=Untrusted, 1=Internal, 2=Confidential, 3=Secret"},
                                    "source_id": {"type": "string", "description": "Source identifier."},
                                },
                                "required": ["value"],
                            },
                        },
                        {
                            "name": "taint_verify",
                            "description": "Verify cryptographic HMAC integrity of a tagged value.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "value": {"type": "string"},
                                    "tag": {"type": "object"},
                                },
                                "required": ["value", "tag"],
                            },
                        },
                        {
                            "name": "taint_check_sink",
                            "description": "Evaluate if a value is permitted to flow into a sensitive sink.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "sink_type": {"type": "string", "enum": [s.value for s in SinkType]},
                                    "value": {"type": "string"},
                                    "labels": {"type": "array", "items": {"type": "string"}},
                                    "trust_level": {"type": "integer"},
                                },
                                "required": ["sink_type"],
                            },
                        },
                        {
                            "name": "taint_circuit_status",
                            "description": "Query current memory sanitizer circuit breaker state and taint score.",
                            "inputSchema": {"type": "object", "properties": {}},
                        },
                        {
                            "name": "taint_create_snapshot",
                            "description": "Capture a clean golden snapshot of agent working memory.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "context_id": {"type": "string"},
                                    "memory_state": {"type": "object"},
                                },
                                "required": ["context_id", "memory_state"],
                            },
                        },
                        {
                            "name": "taint_rollback",
                            "description": "Execute rollback to the golden snapshot, purging contaminated memory.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "context_id": {"type": "string"},
                                },
                            },
                        },
                        {
                            "name": "taint_threat_catalog",
                            "description": "Retrieve CVSS v3.1 threat matrix catalog and mitigations.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "threat_id": {"type": "string"},
                                },
                            },
                        },
                    ]
                },
            }

        elif method == "tools/call":
            tool_name = params.get("name")
            args = params.get("arguments", {})
            try:
                result_content = self.execute_tool(tool_name, args)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {"type": "text", "text": json.dumps(result_content, indent=2)}
                        ]
                    },
                }
            except Exception as e:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32000, "message": str(e)},
                }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method '{method}' not found"},
        }

    def execute_tool(self, tool_name: str, args: Dict[str, Any]) -> Any:
        if tool_name == "taint_tag":
            labels = [TaintLabel(l) for l in args.get("labels", [])]
            trust = TrustLevel(args.get("trust_level", 0))
            tagged = self.engine.tag_value(
                value=args["value"],
                labels=labels,
                trust_level=trust,
                source_id=args.get("source_id", "mcp_client"),
            )
            return {
                "value": tagged.value,
                "tag": tagged.tag.to_dict(),
            }

        elif tool_name == "taint_verify":
            tag_dict = args["tag"]
            tag = CryptographicTaintTag.from_dict(tag_dict)
            tagged_val = TaintedValue(value=args["value"], tag=tag)
            valid = self.engine.verify_tag(tagged_val)
            return {"valid": valid}

        elif tool_name == "taint_check_sink":
            sink_type = SinkType(args["sink_type"])
            labels = [TaintLabel(l) for l in args.get("labels", [])]
            trust = TrustLevel(args.get("trust_level", 0))
            tag = CryptographicTaintTag(
                source_id="sink_check",
                labels=set(labels),
                trust_level=trust,
                timestamp=time.time(),
                hop_count=0,
                hmac_signature="",
            )
            tagged = TaintedValue(value=args.get("value", ""), tag=tag)
            allowed, violation = self.sink_guard.evaluate_sink(sink_type, tagged)
            return {
                "allowed": allowed,
                "violation": violation.to_dict() if violation else None,
            }

        elif tool_name == "taint_circuit_status":
            return {
                "state": self.circuit_breaker.state.value,
                "taint_score": self.circuit_breaker.taint_score,
                "active_context": self.circuit_breaker.active_context_id,
                "attenuate_capabilities": self.circuit_breaker.should_attenuate_capabilities(),
            }

        elif tool_name == "taint_create_snapshot":
            fp = self.circuit_breaker.create_snapshot(args["context_id"], args["memory_state"])
            return {"context_id": args["context_id"], "fingerprint": fp}

        elif tool_name == "taint_rollback":
            restored = self.circuit_breaker.rollback_to_golden(args.get("context_id"))
            return {
                "status": "rolled_back",
                "new_state": self.circuit_breaker.state.value,
                "restored_memory": restored,
            }

        elif tool_name == "taint_threat_catalog":
            tid = args.get("threat_id")
            if tid:
                if tid not in THREAT_CATALOG:
                    raise ValueError(f"Unknown threat id: {tid}")
                return {tid: THREAT_CATALOG[tid]}
            return THREAT_CATALOG

        raise ValueError(f"Unknown tool: {tool_name}")

    def run_stdio(self) -> None:
        """Run standard I/O JSON-RPC 2.0 loop.

        MCP stdio messages are UTF-8, so the raw bytes are decoded here rather
        than with the locale encoding, and a line that is not UTF-8 gets a
        parse error instead of ending the loop.
        """
        stdin = getattr(sys.stdin, "buffer", sys.stdin)
        for raw_line in stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                if isinstance(line, bytes):
                    line = line.decode("utf-8")
                req = json.loads(line)
            except ValueError as e:
                resp: Optional[Dict[str, Any]] = self._error(None, -32700, f"Parse error: {e}")
            else:
                try:
                    resp = self.handle_request(req)
                except Exception as e:
                    req_id = req.get("id") if isinstance(req, dict) else None
                    resp = self._error(req_id, -32603, f"Internal error: {e}")
            if resp is None:
                continue
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
