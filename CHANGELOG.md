# Changelog

All notable changes to `agent-dynamic-taint-tracker` will be documented in this file.

## [0.1.0] - 2026-11-20

### Added
- **Formal Denning Information Flow Lattice**: Partial ordering, least upper bound (join), greatest lower bound (meet), and non-interference verification.
- **Cryptographic Taint Tagging & Propagation Engine**: HMAC-SHA256 signature chain verification, monotonic label union, trust level minimization, string slicing, and functional transformation.
- **Dangerous Sink Policy Enforcer**: Granular security policies for shell execution, network egress, persistent memory, tool metadata, file writes, and code evaluation.
- **Memory Sanitizer Circuit Breaker**: Golden context snapshotting, weighted dynamic taint accumulation, automatic state transitions (CLEAN -> TAINT_SUSPECT -> TAINT_QUARANTINED -> PURGED), capability attenuation, and rollback.
- **AST Precondition Validator**: Syntax tree analysis blocking dangerous builtins (`eval`, `exec`, `open`) and hazardous shell injection delimiters.
- **Taint Interception Middleware**: Automatic wrapper for autonomous agent tool execution loops with heuristic prompt injection detection.
- **FastMCP Stdio Server**: JSON-RPC 2.0 interface exposing 7 security tools.
- **Rich/Click Command-Line Interface (`agent-taint`)**: Subcommands for engine status, CVSS threat matrix inspection, sink evaluation, 30-point release-veto audit, and MCP server launch.
- **Comprehensive Test Suite**: 52 unit and integration tests passing with 97% code coverage.
