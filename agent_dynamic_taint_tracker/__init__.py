"""Autonomous Multi-Agent Dynamic Information Flow and Memory Taint Tracking Engine."""

from .models import (
    TrustLevel,
    TaintLabel,
    SinkType,
    BreakerState,
    ViolationAction,
    CryptographicTaintTag,
    TaintIntegrityError,
    TaintedValue,
    SinkPolicy,
    ViolationReport,
    THREAT_CATALOG,
)
from .lattice import InformationFlowLattice
from .engine import DynamicTaintEngine
from .sink_guard import DangerousSinkGuard
from .circuit_breaker import MemorySanitizerCircuitBreaker
from .ast_sanitizer import ASTPreconditionValidator
from .middleware import TaintInterceptionMiddleware
from .mcp_server import AgentTaintMCPServer

__version__ = "0.1.0"
__all__ = [
    "TrustLevel",
    "TaintLabel",
    "SinkType",
    "BreakerState",
    "ViolationAction",
    "CryptographicTaintTag",
    "TaintIntegrityError",
    "TaintedValue",
    "SinkPolicy",
    "ViolationReport",
    "THREAT_CATALOG",
    "InformationFlowLattice",
    "DynamicTaintEngine",
    "DangerousSinkGuard",
    "MemorySanitizerCircuitBreaker",
    "ASTPreconditionValidator",
    "TaintInterceptionMiddleware",
    "AgentTaintMCPServer",
]
