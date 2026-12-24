"""Unit tests for AgentTaintMCPServer (FastMCP JSON-RPC)."""

import io
import json
from unittest.mock import patch

import pytest
from agent_dynamic_taint_tracker.mcp_server import AgentTaintMCPServer
from agent_dynamic_taint_tracker.models import BreakerState, SinkType, TaintLabel, TrustLevel


def test_mcp_initialize():
    server = AgentTaintMCPServer()
    resp = server.handle_request({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {},
    })
    assert resp["id"] == 1
    assert "result" in resp
    assert resp["result"]["serverInfo"]["name"] == "agent-dynamic-taint-tracker"


def test_mcp_tools_list():
    server = AgentTaintMCPServer()
    resp = server.handle_request({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": {},
    })
    tools = resp["result"]["tools"]
    tool_names = [t["name"] for t in tools]
    assert "taint_tag" in tool_names
    assert "taint_verify" in tool_names
    assert "taint_check_sink" in tool_names
    assert "taint_circuit_status" in tool_names
    assert "taint_create_snapshot" in tool_names
    assert "taint_rollback" in tool_names
    assert "taint_threat_catalog" in tool_names


def test_mcp_tool_calls_tag_and_verify():
    server = AgentTaintMCPServer()

    # Call taint_tag
    resp_tag = server.handle_request({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "taint_tag",
            "arguments": {
                "value": "secret_api_key",
                "labels": ["SECRET_CREDENTIAL"],
                "trust_level": 3,
                "source_id": "test_src",
            },
        },
    })
    assert "result" in resp_tag
    content = json.loads(resp_tag["result"]["content"][0]["text"])
    assert content["value"] == "secret_api_key"
    tag_data = content["tag"]
    assert tag_data["trust_level"] == 3

    # Call taint_verify
    resp_verify = server.handle_request({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "taint_verify",
            "arguments": {
                "value": "secret_api_key",
                "tag": tag_data,
            },
        },
    })
    content_verify = json.loads(resp_verify["result"]["content"][0]["text"])
    assert content_verify["valid"] is True


def test_mcp_tool_check_sink():
    server = AgentTaintMCPServer()

    # Check shell sink with untrusted ingress
    resp = server.handle_request({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {
            "name": "taint_check_sink",
            "arguments": {
                "sink_type": "SHELL_EXECUTION",
                "value": "rm -rf /",
                "labels": ["UNTRUSTED_INGRESS"],
                "trust_level": 0,
            },
        },
    })
    content = json.loads(resp["result"]["content"][0]["text"])
    assert content["allowed"] is False
    assert content["violation"] is not None


def test_mcp_snapshot_and_rollback_and_status():
    server = AgentTaintMCPServer()

    # Snapshot
    resp_snap = server.handle_request({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "tools/call",
        "params": {
            "name": "taint_create_snapshot",
            "arguments": {
                "context_id": "conv_99",
                "memory_state": {"session_active": True, "token": "xyz"},
            },
        },
    })
    content_snap = json.loads(resp_snap["result"]["content"][0]["text"])
    assert content_snap["context_id"] == "conv_99"

    # Status
    resp_status = server.handle_request({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {
            "name": "taint_circuit_status",
            "arguments": {},
        },
    })
    content_status = json.loads(resp_status["result"]["content"][0]["text"])
    assert content_status["state"] == "CLEAN"
    assert content_status["active_context"] == "conv_99"

    # Rollback
    resp_rb = server.handle_request({
        "jsonrpc": "2.0",
        "id": 8,
        "method": "tools/call",
        "params": {
            "name": "taint_rollback",
            "arguments": {"context_id": "conv_99"},
        },
    })
    content_rb = json.loads(resp_rb["result"]["content"][0]["text"])
    assert content_rb["status"] == "rolled_back"
    assert content_rb["restored_memory"]["token"] == "xyz"


def test_mcp_threat_catalog_tool():
    server = AgentTaintMCPServer()
    resp = server.handle_request({
        "jsonrpc": "2.0",
        "id": 9,
        "method": "tools/call",
        "params": {
            "name": "taint_threat_catalog",
            "arguments": {"threat_id": "DTT-001"},
        },
    })
    content = json.loads(resp["result"]["content"][0]["text"])
    assert "DTT-001" in content
    assert content["DTT-001"]["cvss"] == 9.8


def test_mcp_unknown_method_and_tool():
    server = AgentTaintMCPServer()
    resp_meth = server.handle_request({"jsonrpc": "2.0", "id": 10, "method": "unknown_method"})
    assert "error" in resp_meth

    resp_tool = server.handle_request({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "tools/call",
        "params": {"name": "invalid_tool", "arguments": {}},
    })
    assert "error" in resp_tool


def test_mcp_verify_rejects_a_tag_moved_to_another_value():
    server = AgentTaintMCPServer()
    tagged = server.execute_tool("taint_tag", {"value": "ls", "trust_level": 1})
    assert server.execute_tool("taint_verify", {"value": "ls", "tag": tagged["tag"]})["valid"]
    moved = server.execute_tool("taint_verify", {"value": "rm -rf /", "tag": tagged["tag"]})
    assert moved["valid"] is False


def test_mcp_notifications_get_no_response():
    server = AgentTaintMCPServer()
    notification = {"jsonrpc": "2.0", "method": "notifications/initialized"}
    assert server.handle_request(notification) is None

    # Over stdio the client only sees replies to the requests that carry an id
    lines = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        notification,
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    ]
    stdin = io.StringIO("".join(json.dumps(line) + "\n" for line in lines))
    with patch("sys.stdin", stdin), patch("sys.stdout", new_callable=io.StringIO) as stdout:
        server.run_stdio()
    replies = [json.loads(line) for line in stdout.getvalue().splitlines()]
    assert [reply["id"] for reply in replies] == [1, 2]
    assert all("error" not in reply for reply in replies)


def test_mcp_ping_returns_empty_result():
    server = AgentTaintMCPServer()
    resp = server.handle_request({"jsonrpc": "2.0", "id": 7, "method": "ping"})
    assert resp == {"jsonrpc": "2.0", "id": 7, "result": {}}


def test_mcp_threat_catalog_rejects_unknown_threat_id():
    server = AgentTaintMCPServer()
    resp = server.handle_request({
        "jsonrpc": "2.0",
        "id": 30,
        "method": "tools/call",
        "params": {"name": "taint_threat_catalog", "arguments": {"threat_id": "DTT-999"}},
    })
    assert "result" not in resp
    assert resp["error"]["code"] == -32000
    assert "DTT-999" in resp["error"]["message"]


def _run_stdio_lines(server, lines):
    stdin = io.StringIO("".join(line + "\n" for line in lines))
    with patch("sys.stdin", stdin), patch("sys.stdout", new_callable=io.StringIO) as stdout:
        server.run_stdio()
    return [json.loads(line) for line in stdout.getvalue().splitlines()]


def test_mcp_stdio_reports_malformed_requests_with_the_right_codes():
    server = AgentTaintMCPServer()
    replies = _run_stdio_lines(server, [
        "{not json",
        "[1, 2]",
        '"ping"',
        json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": [1]}),
        json.dumps({"jsonrpc": "2.0", "id": 5, "method": "ping", "params": None}),
    ])
    assert [(reply["id"], reply.get("error", {}).get("code")) for reply in replies] == [
        (None, -32700),  # Parse error: the line is not JSON
        (None, -32600),  # Invalid Request: JSON, but not a request object
        (None, -32600),
        (4, -32602),  # Invalid params, answered with the request id
        (5, None),
    ]


def test_mcp_stdio_reports_handler_failures_as_internal_errors():
    server = AgentTaintMCPServer()
    with patch.object(server, "_dispatch", side_effect=RuntimeError("boom")):
        request = json.dumps({"jsonrpc": "2.0", "id": 9, "method": "ping"})
        replies = _run_stdio_lines(server, [request])
    assert replies == [
        {"jsonrpc": "2.0", "id": 9, "error": {"code": -32603, "message": "Internal error: boom"}}
    ]


def test_mcp_verify_reports_non_ascii_signature_as_invalid():
    server = AgentTaintMCPServer()
    tagged = server.execute_tool("taint_tag", {"value": "ls"})
    tag = dict(tagged["tag"], hmac_signature="\u00fc" * 64)
    resp = server.handle_request({
        "jsonrpc": "2.0",
        "id": 9,
        "method": "tools/call",
        "params": {"name": "taint_verify", "arguments": {"value": "ls", "tag": tag}},
    })
    assert "error" not in resp
    assert json.loads(resp["result"]["content"][0]["text"]) == {"valid": False}


def _run_stdio_bytes(server, data, encoding):
    stdin = io.TextIOWrapper(io.BytesIO(data), encoding=encoding)
    with patch("sys.stdin", stdin), patch("sys.stdout", new_callable=io.StringIO) as stdout:
        server.run_stdio()
    return [json.loads(line) for line in stdout.getvalue().splitlines()]


def test_mcp_stdio_answers_invalid_utf8_with_a_parse_error():
    ping = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}).encode()
    responses = _run_stdio_bytes(AgentTaintMCPServer(), b"\xff\xfe\n" + ping + b"\n", "utf-8")
    assert responses[0]["id"] is None
    assert responses[0]["error"]["code"] == -32700
    assert responses[1] == {"jsonrpc": "2.0", "id": 2, "result": {}}


def test_mcp_stdio_reads_utf8_whatever_the_locale_encoding():
    request = {
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {"name": "taint_tag", "arguments": {"value": "caf\u00e9 \u2615"}},
    }
    data = json.dumps(request, ensure_ascii=False).encode("utf-8") + b"\n"
    # A Windows console or a Latin-1 locale would decode these bytes differently
    (response,) = _run_stdio_bytes(AgentTaintMCPServer(), data, "latin-1")
    result = json.loads(response["result"]["content"][0]["text"])
    assert result["value"] == "caf\u00e9 \u2615"
