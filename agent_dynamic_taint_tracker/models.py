"""Core data models and type definitions for dynamic taint tracking."""

from __future__ import annotations

import copy
import hashlib
import hmac
import time
from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import Any, Dict, Iterator, List, Optional, Set, Union


class TrustLevel(IntEnum):
    """Denning security lattice trust classification levels."""
    PUBLIC_UNTRUSTED = 0
    INTERNAL_BENIGN = 1
    CONFIDENTIAL = 2
    RESTRICTED_SECRET = 3

    @property
    def label(self) -> str:
        return self.name


class TaintLabel(str, Enum):
    """Dynamic taint categorization labels for data propagation."""
    UNTRUSTED_INGRESS = "UNTRUSTED_INGRESS"
    PROMPT_INJECTION = "PROMPT_INJECTION"
    SECRET_CREDENTIAL = "SECRET_CREDENTIAL"
    PII_DATA = "PII_DATA"
    CODE_EXEC_PAYLOAD = "CODE_EXEC_PAYLOAD"
    MCP_SCHEMA_INJECTION = "MCP_SCHEMA_INJECTION"


class SinkType(str, Enum):
    """Critical output and execution sinks subjected to policy boundaries."""
    SHELL_EXECUTION = "SHELL_EXECUTION"
    NETWORK_EGRESS = "NETWORK_EGRESS"
    PERSISTENT_MEMORY = "PERSISTENT_MEMORY"
    TOOL_METADATA = "TOOL_METADATA"
    FILE_WRITE = "FILE_WRITE"
    CODE_EVAL = "CODE_EVAL"


class BreakerState(str, Enum):
    """Operational lifecycle states of the memory sanitization circuit breaker."""
    CLEAN = "CLEAN"
    TAINT_SUSPECT = "TAINT_SUSPECT"
    TAINT_QUARANTINED = "TAINT_QUARANTINED"
    PURGED = "PURGED"


class ViolationAction(str, Enum):
    """Remediation actions taken when a sink violation is detected."""
    BLOCK = "BLOCK"
    SANITIZE = "SANITIZE"
    QUARANTINE = "QUARANTINE"
    AUDIT_ONLY = "AUDIT_ONLY"


def fingerprint_value(value: Any) -> str:
    """Return a SHA-256 fingerprint of a tagged value, bound into the tag signature."""
    if isinstance(value, str):
        data = b"str:" + value.encode("utf-8", "surrogatepass")
    elif isinstance(value, (bytes, bytearray)):
        data = b"bytes:" + bytes(value)
    else:
        kind = f"{type(value).__module__}.{type(value).__qualname__}"
        data = f"{kind}:{value!r}".encode("utf-8", "surrogatepass")
    return hashlib.sha256(data).hexdigest()


class TaintIntegrityError(ValueError):
    """Raised when a taint tag fails HMAC verification and must not be trusted."""


@dataclass
class CryptographicTaintTag:
    """Cryptographically attested HMAC metadata attached to tracked data flows."""
    source_id: str
    labels: Set[TaintLabel]
    trust_level: TrustLevel
    timestamp: float
    hop_count: int
    hmac_signature: str
    value_digest: str = ""

    def compute_digest(self, secret_key: bytes) -> str:
        """Calculate HMAC-SHA256 signature over immutable tag fields."""
        sorted_labels = ",".join(sorted(lbl.value for lbl in self.labels))
        payload = f"{self.source_id}|{sorted_labels}|{self.trust_level.value}|{self.timestamp:.6f}|{self.hop_count}|{self.value_digest}"
        return hmac.new(secret_key, payload.encode("utf-8"), hashlib.sha256).hexdigest()

    def verify_integrity(self, secret_key: bytes) -> bool:
        """Verify the cryptographic authenticity of this tag."""
        signature = self.hmac_signature
        if not isinstance(signature, str):
            return False
        expected = self.compute_digest(secret_key)
        # compare_digest raises on str holding non-ASCII text, so compare bytes
        return hmac.compare_digest(
            signature.encode("utf-8", "surrogatepass"), expected.encode("ascii")
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source_id": self.source_id,
            "labels": sorted(lbl.value for lbl in self.labels),
            "trust_level": self.trust_level.value,
            "timestamp": self.timestamp,
            "hop_count": self.hop_count,
            "hmac_signature": self.hmac_signature,
            "value_digest": self.value_digest,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> CryptographicTaintTag:
        return cls(
            source_id=data["source_id"],
            labels={TaintLabel(l) for l in data.get("labels", [])},
            trust_level=TrustLevel(data.get("trust_level", 0)),
            timestamp=float(data.get("timestamp", time.time())),
            hop_count=int(data.get("hop_count", 0)),
            hmac_signature=data.get("hmac_signature", ""),
            value_digest=data.get("value_digest", ""),
        )


@dataclass
class TaintedValue:
    """Container holding a value together with its cryptographic taint tag."""
    value: Any
    tag: CryptographicTaintTag

    def has_label(self, label: TaintLabel) -> bool:
        return label in self.tag.labels

    @property
    def labels(self) -> Set[TaintLabel]:
        return self.tag.labels

    @property
    def trust_level(self) -> TrustLevel:
        return self.tag.trust_level

    def __str__(self) -> str:
        return str(self.value)

    def __repr__(self) -> str:
        return f"TaintedValue(val={self.value!r}, trust={self.tag.trust_level.name}, labels={sorted(l.value for l in self.tag.labels)})"


def iter_tainted(value: Any) -> Iterator[TaintedValue]:
    """Yield every TaintedValue in value, looking inside nested lists, tuples, sets and dicts."""
    stack: List[Any] = [value]
    seen: Set[int] = set()
    while stack:
        item = stack.pop()
        if isinstance(item, (TaintedValue, list, tuple, set, frozenset, dict)):
            if id(item) in seen:
                continue
            seen.add(id(item))
        if isinstance(item, TaintedValue):
            yield item
            stack.append(item.value)
        elif isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, (list, tuple, set, frozenset)):
            stack.extend(item)


def _empty_like(value: Any) -> Any:
    """Return an empty list or dict of the same type as value.

    Subclasses such as OrderedDict or defaultdict are copied and cleared, so they
    keep their type and settings like the default factory.
    """
    if type(value) in (list, dict):
        return type(value)()
    result = copy.copy(value)
    result.clear()
    return result


def unwrap_tainted(value: Any, _memo: Optional[Dict[int, Any]] = None) -> Any:
    """Return value with every nested TaintedValue replaced by its raw value.

    Values with nothing tainted inside are returned as they are, so callers keep
    the same object.
    """
    if _memo is None and next(iter_tainted(value), None) is None:
        return value
    memo: Dict[int, Any] = {} if _memo is None else _memo
    if isinstance(value, TaintedValue):
        return unwrap_tainted(value.value, memo)
    if not isinstance(value, (list, tuple, set, frozenset, dict)):
        return value
    if id(value) in memo:
        return memo[id(value)]
    if isinstance(value, list):
        result: Any = _empty_like(value)
        memo[id(value)] = result
        result.extend(unwrap_tainted(item, memo) for item in value)
    elif isinstance(value, dict):
        result = _empty_like(value)
        memo[id(value)] = result
        for key, item in value.items():
            result[unwrap_tainted(key, memo)] = unwrap_tainted(item, memo)
    else:
        items = [unwrap_tainted(item, memo) for item in value]
        # Named tuples take their fields as separate arguments
        make = getattr(type(value), "_make", None)
        result = make(items) if make is not None else type(value)(items)
        memo[id(value)] = result
    return result


@dataclass
class SinkPolicy:
    """Policy rules governing access to a particular execution sink."""
    sink_type: SinkType
    forbidden_labels: Set[TaintLabel]
    minimum_trust_level: TrustLevel = TrustLevel.PUBLIC_UNTRUSTED
    action_on_violation: ViolationAction = ViolationAction.BLOCK


@dataclass
class ViolationReport:
    """Details of a policy boundary violation intercepted by the guard."""
    sink_type: SinkType
    blocked_labels: Set[TaintLabel]
    actual_trust: TrustLevel
    required_trust: TrustLevel
    action_taken: ViolationAction
    timestamp: float
    details: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "sink_type": self.sink_type.value,
            "blocked_labels": sorted(l.value for l in self.blocked_labels),
            "actual_trust": self.actual_trust.value,
            "required_trust": self.required_trust.value,
            "action_taken": self.action_taken.value,
            "timestamp": self.timestamp,
            "details": self.details,
        }


THREAT_CATALOG: Dict[str, Dict[str, Any]] = {
    "DTT-001": {
        "title": "Untrusted Ingress Taint Flow to Shell Sink",
        "cvss": 9.8,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "description": "Untrusted tool outputs flow into shell execution sinks without sanitization.",
        "remediation": "Block tainted data at shell sinks; enforce strict AST invariant checks.",
    },
    "DTT-002": {
        "title": "Indirect Prompt Injection Context Contamination",
        "cvss": 9.6,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "description": "External untrusted text with injection patterns contaminates reasoning context.",
        "remediation": "Tag ingress text with PROMPT_INJECTION; trip memory sanitization circuit breaker.",
    },
    "DTT-003": {
        "title": "Secret Credential Exfiltration via Egress Sink",
        "cvss": 9.8,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N",
        "description": "Protected API keys or secrets flow into external HTTP, browser, or chat sinks.",
        "remediation": "Tag secrets with SECRET_CREDENTIAL; drop outbound transmission immediately.",
    },
    "DTT-004": {
        "title": "Cryptographic Taint Tag Tampering / Stripping",
        "cvss": 9.1,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        "description": "Attacker strips or modifies HMAC taint metadata to evade sink security checks.",
        "remediation": "Verify cryptographic HMAC signature chain on every taint tag; reject invalid tags.",
    },
    "DTT-005": {
        "title": "Toxic Persistent Memory Contamination",
        "cvss": 8.8,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L",
        "description": "Untrusted or hostile payload committed into long-term agent memory or shared DB.",
        "remediation": "Block tainted memory writes; enforce golden snapshot rollback.",
    },
    "DTT-006": {
        "title": "MCP Schema Injection and Tool Argument Poisoning",
        "cvss": 8.9,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "description": "Compromised MCP server responses inject tainted instructions into tool calls.",
        "remediation": "Propagate MCP output taint directly to dependent tool calls; isolate rogue servers.",
    },
    "DTT-007": {
        "title": "Covert Channel Information Flow Leakage",
        "cvss": 7.8,
        "vector": "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:C/C:H/I:N/A:N",
        "description": "Indirect context exfiltration through timing variations, lengths, or error responses.",
        "remediation": "Enforce non-interference invariance: low-trust observers see zero high-trust variance.",
    },
    "DTT-008": {
        "title": "Capability Token Attenuation Failure under Taint",
        "cvss": 8.5,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        "description": "Agent handling tainted input continues issuing unattenuated authority tokens.",
        "remediation": "Automatically attenuate issued capability tokens to read-only tiers under taint.",
    },
    "DTT-009": {
        "title": "Non-Interference Lattice Invariant Violation",
        "cvss": 8.6,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "description": "Low-trust tainted variables dictate high-security branching and authorization.",
        "remediation": "Enforce Denning lattice flow bounds: Trust(Sink) <= Trust(Source) for all writes.",
    },
    "DTT-010": {
        "title": "Failure to Purge Dirty Memory upon Breaker Trip",
        "cvss": 9.1,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "description": "Compromised context lingers in agent memory across turns after breaker trigger.",
        "remediation": "Execute atomic volatile memory zeroing and rollback context to pre-taint snapshot.",
    },
}
