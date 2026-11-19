"""Additional unit tests to achieve >95% test coverage."""

import io
from unittest.mock import patch
from agent_dynamic_taint_tracker.lattice import InformationFlowLattice
from agent_dynamic_taint_tracker.mcp_server import AgentTaintMCPServer
from agent_dynamic_taint_tracker.middleware import TaintInterceptionMiddleware
from agent_dynamic_taint_tracker.models import TrustLevel


def test_lattice_non_interference_empty_secrets():
    lattice = InformationFlowLattice()
    valid, reason = lattice.verify_non_interference([], ["pub"], lambda s, p: p)
    assert valid
    assert reason is None


def test_lattice_non_interference_exceptions():
    lattice = InformationFlowLattice()

    def buggy_computation(secret, pub):
        if secret == "boom":
            raise ValueError("failure")
        return pub

    valid, reason = lattice.verify_non_interference(["boom", "alt"], ["pub"], buggy_computation)
    assert not valid
    assert "Computation failed on base input" in reason

    valid2, reason2 = lattice.verify_non_interference(["good", "boom"], ["pub"], buggy_computation)
    assert not valid2
    assert "Computation failed on alternate secret" in reason2


def test_middleware_ast_shell_injection_intercepted():
    mw = TaintInterceptionMiddleware()
    # Tagged with INTERNAL_BENIGN trust, but contains malicious shell injection pattern
    tagged_cmd = mw.engine.tag_value(
        "cat foo.txt; rm -rf /",
        labels=[],
        trust_level=TrustLevel.INTERNAL_BENIGN,
    )
    allowed, violation = mw.intercept_sink_call(
        "run_command",
        {"CommandLine": tagged_cmd}
    )
    assert not allowed
    assert violation is not None
    assert "AST verification failed" in violation.details


def test_mcp_threat_catalog_tool():
    server = AgentTaintMCPServer()
    # Query single threat
    res1 = server.execute_tool("taint_threat_catalog", {"threat_id": "DTT-001"})
    assert "DTT-001" in res1

    # Query full catalog
    res2 = server.execute_tool("taint_threat_catalog", {})
    assert len(res2) == 10


def test_mcp_run_stdio_loop():
    server = AgentTaintMCPServer()
    input_data = '{"jsonrpc": "2.0", "id": 10, "method": "initialize", "params": {}}\n'

    with patch("sys.stdin", io.StringIO(input_data)):
        with patch("sys.stdout", new_callable=io.StringIO) as mock_stdout:
            server.run_stdio()
            output = mock_stdout.getvalue()
            assert "agent-dynamic-taint-tracker" in output


def test_trust_level_label_property():
    assert TrustLevel.PUBLIC_UNTRUSTED.label == "PUBLIC_UNTRUSTED"
