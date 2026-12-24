"""Unit tests for Click/Rich CLI."""

import pytest
from click.testing import CliRunner
from agent_dynamic_taint_tracker.cli import main


def test_cli_version():
    runner = CliRunner()
    result = runner.invoke(main, ["--version"])
    assert result.exit_code == 0
    assert "0.1.0" in result.output


def test_cli_status():
    runner = CliRunner()
    result = runner.invoke(main, ["status"])
    assert result.exit_code == 0
    assert "Engine Status" in result.output
    assert "0.1.0" in result.output


def test_cli_threats():
    runner = CliRunner()
    # List all threats
    result = runner.invoke(main, ["threats"])
    assert result.exit_code == 0
    assert "DTT-001" in result.output
    assert "DTT-010" in result.output

    # Filter single threat
    result_filter = runner.invoke(main, ["threats", "--threat-id", "DTT-002"])
    assert result_filter.exit_code == 0
    assert "DTT-002" in result_filter.output


def test_cli_evaluate_allowed():
    runner = CliRunner()
    result = runner.invoke(main, [
        "evaluate",
        "--sink", "NETWORK_EGRESS",
        "--trust", "0",
        "--value", "public harmless query",
    ])
    assert result.exit_code == 0
    assert "ALLOWED" in result.output


def test_cli_evaluate_blocked():
    runner = CliRunner()
    result = runner.invoke(main, [
        "evaluate",
        "--sink", "SHELL_EXECUTION",
        "--label", "UNTRUSTED_INGRESS",
        "--value", "rm -rf /",
    ])
    assert result.exit_code != 0
    assert "BLOCKED" in result.output


def test_cli_audit():
    runner = CliRunner()
    result = runner.invoke(main, ["audit"])
    assert result.exit_code == 0
    assert "30/30 Security Gates Passed" in result.output


@pytest.mark.parametrize(
    "args",
    [
        ["--label", "NOT_A_LABEL"],
        ["--trust", "9"],
        ["--trust", "-1"],
    ],
)
def test_cli_evaluate_rejects_invalid_label_and_trust(args):
    runner = CliRunner()
    result = runner.invoke(main, ["evaluate", "--sink", "SHELL_EXECUTION", *args])
    # A usage error, not an unhandled ValueError traceback
    assert result.exit_code == 2
    assert result.exception is None or isinstance(result.exception, SystemExit)
    assert "Invalid value" in result.output


def test_cli_threats_rejects_unknown_threat_id():
    runner = CliRunner()
    result = runner.invoke(main, ["threats", "--threat-id", "DTT-999"])
    # An unknown id is a usage error, not an empty table with exit status 0
    assert result.exit_code == 2
    assert "Invalid value for '--threat-id'" in result.output
