"""Keep the README examples and MCP tool list in step with the code."""

import re
from pathlib import Path

from agent_dynamic_taint_tracker.mcp_server import AgentTaintMCPServer

README = Path(__file__).resolve().parent.parent / "README.md"


def _readme_text() -> str:
    return README.read_text(encoding="utf-8")


def test_readme_python_examples_run():
    blocks = re.findall(r"```python\n(.*?)```", _readme_text(), re.DOTALL)
    assert blocks
    namespace: dict = {}
    for block in blocks:
        exec(compile(block, str(README), "exec"), namespace)


def test_readme_lists_the_registered_mcp_tools():
    section = _readme_text().split("### Registered Tools", 1)[1].split("\n---", 1)[0]
    documented = set(re.findall(r"^- `([a-z_]+)`:", section, re.MULTILINE))
    resp = AgentTaintMCPServer().handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    registered = {tool["name"] for tool in resp["result"]["tools"]}
    assert documented == registered
