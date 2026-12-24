"""Run the example scripts and check they show what they set out to demonstrate."""

import runpy
from pathlib import Path

import pytest

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def _run_example(name, capsys):
    runpy.run_path(str(EXAMPLES / name), run_name="__main__")
    return capsys.readouterr().out


@pytest.mark.parametrize("name", sorted(p.name for p in EXAMPLES.glob("*.py")))
def test_example_runs(name, capsys):
    assert _run_example(name, capsys)


def test_basic_taint_flow_blocks_the_tainted_shell_command(capsys):
    out = _run_example("basic_taint_flow.py", capsys)
    assert "SINK INTERCEPTION: BLOCKED!" in out
    assert "UNTRUSTED_INGRESS" in out.split("SINK INTERCEPTION", 1)[1]


def test_agent_tool_containment_blocks_shell_and_egress(capsys):
    out = _run_example("agent_tool_containment.py", capsys)
    assert "Shell Sink Decision: BLOCKED" in out
    assert "Egress Sink Decision: BLOCKED" in out
