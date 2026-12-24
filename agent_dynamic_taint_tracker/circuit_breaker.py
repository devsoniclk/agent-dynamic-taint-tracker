"""Memory Sanitizer Circuit Breaker with Golden Snapshotting and Rollback."""

from __future__ import annotations

import copy
import hashlib
import json
import time
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .models import BreakerState, TaintLabel


def _fingerprint(memory_state: Any) -> str:
    """Return the SHA-256 fingerprint of a memory state.

    States whose dicts mix key types such as 1 and "1", or use keys such as
    tuples, cannot go through json.dumps with sort_keys. Those fall back to a
    form where each key is written with its type, so distinct keys stay apart.
    """
    try:
        serialized = json.dumps(memory_state, sort_keys=True, default=str)
    except TypeError:
        serialized = json.dumps(_typed_keys(memory_state, set()), sort_keys=True, default=str)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def _typed_keys(value: Any, active: Set[int]) -> Any:
    """Copy value with every dict key replaced by a string naming its type and repr."""
    if not isinstance(value, (dict, list, tuple)):
        return value
    if id(value) in active:
        raise ValueError("Circular reference detected")
    active.add(id(value))
    try:
        if isinstance(value, dict):
            return {
                f"{type(key).__qualname__}:{key!r}": _typed_keys(item, active)
                for key, item in value.items()
            }
        return [_typed_keys(item, active) for item in value]
    finally:
        active.discard(id(value))


class MemorySanitizerCircuitBreaker:
    """State machine maintaining memory integrity and executing golden rollbacks under taint."""

    TAINT_WEIGHTS: Dict[TaintLabel, float] = {
        TaintLabel.PROMPT_INJECTION: 8.0,
        TaintLabel.CODE_EXEC_PAYLOAD: 6.0,
        TaintLabel.SECRET_CREDENTIAL: 7.0,
        TaintLabel.MCP_SCHEMA_INJECTION: 7.0,
        TaintLabel.UNTRUSTED_INGRESS: 3.0,
        TaintLabel.PII_DATA: 2.0,
    }

    SUSPECT_THRESHOLD: float = 3.0
    QUARANTINE_THRESHOLD: float = 10.0

    def __init__(self) -> None:
        self.state: BreakerState = BreakerState.CLEAN
        self.taint_score: float = 0.0
        self.golden_snapshots: Dict[str, Dict[str, Any]] = {}
        self.active_context_id: Optional[str] = None
        self.history: List[Dict[str, Any]] = []

    def create_snapshot(self, context_id: str, memory_state: Dict[str, Any]) -> str:
        """Capture a clean golden snapshot of conversational context and working memory.
        
        Returns the SHA-256 fingerprint hash of the snapshot.
        """
        cloned = copy.deepcopy(memory_state)
        # Fingerprint first so a state that cannot be hashed leaves nothing half stored
        fingerprint = _fingerprint(cloned)
        self.golden_snapshots[context_id] = cloned
        self.active_context_id = context_id

        self.history.append({
            "timestamp": time.time(),
            "event": "SNAPSHOT_CREATED",
            "context_id": context_id,
            "fingerprint": fingerprint,
        })
        return fingerprint

    def record_taint(self, labels: Sequence[TaintLabel]) -> Tuple[BreakerState, float]:
        """Record newly encountered taint labels, accumulate penalty score, and update state.

        Labels may be TaintLabel members or their names. They are checked before
        anything changes, so an unknown label leaves the score and state alone.
        """
        # A list also lets a generator of labels be both scored and logged
        labels = [TaintLabel(lbl) for lbl in labels]
        incremental_score = sum(self.TAINT_WEIGHTS.get(lbl, 1.0) for lbl in labels)
        self.taint_score += incremental_score

        previous_state = self.state
        if self.taint_score >= self.QUARANTINE_THRESHOLD:
            self.state = BreakerState.TAINT_QUARANTINED
        elif self.taint_score >= self.SUSPECT_THRESHOLD:
            self.state = BreakerState.TAINT_SUSPECT
        else:
            self.state = BreakerState.CLEAN

        self.history.append({
            "timestamp": time.time(),
            "event": "TAINT_ACCUMULATED",
            "added_labels": [lbl.value for lbl in labels],
            "incremental": incremental_score,
            "total_score": self.taint_score,
            "previous_state": previous_state.value,
            "new_state": self.state.value,
        })
        return self.state, self.taint_score

    def rollback_to_golden(self, context_id: Optional[str] = None) -> Dict[str, Any]:
        """Execute atomic rollback to the golden snapshot, wiping contaminated memory state."""
        # An empty string is a context id of its own, not a request for the active one
        target_ctx = self.active_context_id if context_id is None else context_id
        if target_ctx is None or target_ctx not in self.golden_snapshots:
            raise KeyError(f"No golden snapshot found for context '{target_ctx}'")

        restored_memory = copy.deepcopy(self.golden_snapshots[target_ctx])
        self.state = BreakerState.PURGED
        self.taint_score = 0.0

        self.history.append({
            "timestamp": time.time(),
            "event": "ROLLBACK_EXECUTED",
            "context_id": target_ctx,
            "new_state": self.state.value,
        })
        return restored_memory

    def reset(self) -> None:
        """Reset the circuit breaker back to initial clean state."""
        self.state = BreakerState.CLEAN
        self.taint_score = 0.0
        self.active_context_id = None
        self.history.append({
            "timestamp": time.time(),
            "event": "BREAKER_RESET",
        })

    def should_attenuate_capabilities(self) -> bool:
        """Determine if agent capability tokens must be attenuated to read-only permissions."""
        return self.state in (BreakerState.TAINT_SUSPECT, BreakerState.TAINT_QUARANTINED)
