"""Unit tests for MemorySanitizerCircuitBreaker and rollback mechanics."""

import pytest
from agent_dynamic_taint_tracker.circuit_breaker import MemorySanitizerCircuitBreaker
from agent_dynamic_taint_tracker.models import BreakerState, TaintLabel


def test_circuit_breaker_snapshot_and_rollback():
    breaker = MemorySanitizerCircuitBreaker()
    assert breaker.state == BreakerState.CLEAN
    assert breaker.taint_score == 0.0

    original_memory = {
        "user": "Alice",
        "plan": ["step1", "step2"],
        "scratchpad": "clean notes",
    }
    fp = breaker.create_snapshot("ctx_123", original_memory)
    assert len(fp) == 64
    assert breaker.active_context_id == "ctx_123"

    # Now observe mild taint
    state, score = breaker.record_taint([TaintLabel.PII_DATA])
    assert score == 2.0
    assert state == BreakerState.CLEAN
    assert not breaker.should_attenuate_capabilities()

    # Now observe more taint reaching suspect threshold (>= 3.0)
    state, score = breaker.record_taint([TaintLabel.UNTRUSTED_INGRESS])
    assert score == 5.0
    assert state == BreakerState.TAINT_SUSPECT
    assert breaker.should_attenuate_capabilities()

    # Now observe severe injection reaching quarantine threshold (>= 10.0)
    state, score = breaker.record_taint([TaintLabel.PROMPT_INJECTION])
    assert score >= 13.0
    assert state == BreakerState.TAINT_QUARANTINED
    assert breaker.should_attenuate_capabilities()

    # Execute rollback
    restored = breaker.rollback_to_golden("ctx_123")
    assert restored == original_memory
    assert breaker.state == BreakerState.PURGED
    assert breaker.taint_score == 0.0

    # Reset
    breaker.reset()
    assert breaker.state == BreakerState.CLEAN
    assert breaker.taint_score == 0.0


def test_rollback_missing_context_raises():
    breaker = MemorySanitizerCircuitBreaker()
    with pytest.raises(KeyError, match="No golden snapshot found"):
        breaker.rollback_to_golden("nonexistent_ctx")


def test_snapshot_of_memory_with_mixed_key_types():
    breaker = MemorySanitizerCircuitBreaker()
    memory = {1: "first turn", "user": "Alice", "nested": {(0, 1): "pair", "k": 2}}
    fp = breaker.create_snapshot("ctx_mixed", memory)
    assert len(fp) == 64
    # Same state, same fingerprint; 1 and "1" are different keys
    assert MemorySanitizerCircuitBreaker().create_snapshot("other", dict(memory)) == fp
    assert breaker.create_snapshot("ctx_str", {"1": "first turn", "user": "Alice"}) != (
        breaker.create_snapshot("ctx_int", {1: "first turn", "user": "Alice"})
    )
    assert breaker.rollback_to_golden("ctx_mixed") == memory


def test_failed_snapshot_leaves_breaker_unchanged():
    breaker = MemorySanitizerCircuitBreaker()
    breaker.create_snapshot("ctx_ok", {"a": 1})
    cyclic: dict = {1: "x", "b": 2}
    cyclic["self"] = cyclic
    with pytest.raises(ValueError):
        breaker.create_snapshot("ctx_bad", cyclic)
    assert "ctx_bad" not in breaker.golden_snapshots
    assert breaker.active_context_id == "ctx_ok"


def test_rollback_to_an_empty_context_id_restores_that_snapshot():
    breaker = MemorySanitizerCircuitBreaker()
    breaker.create_snapshot("", {"owner": "default context"})
    assert breaker.rollback_to_golden() == {"owner": "default context"}

    breaker.create_snapshot("ctx_other", {"owner": "other context"})
    assert breaker.rollback_to_golden("") == {"owner": "default context"}

    fresh = MemorySanitizerCircuitBreaker()
    fresh.create_snapshot("ctx_only", {"owner": "only context"})
    with pytest.raises(KeyError, match="No golden snapshot found"):
        fresh.rollback_to_golden("")


def test_record_taint_accepts_label_names():
    breaker = MemorySanitizerCircuitBreaker()
    state, score = breaker.record_taint(["PROMPT_INJECTION"])
    assert (state, score) == (BreakerState.TAINT_SUSPECT, 8.0)
    assert breaker.history[-1]["added_labels"] == ["PROMPT_INJECTION"]


def test_record_taint_with_an_unknown_label_changes_nothing():
    breaker = MemorySanitizerCircuitBreaker()
    with pytest.raises(ValueError):
        breaker.record_taint([TaintLabel.PROMPT_INJECTION, "NOT_A_LABEL"])
    assert breaker.taint_score == 0.0
    assert breaker.state == BreakerState.CLEAN
    assert breaker.history == []


def test_record_taint_logs_labels_given_as_a_generator():
    breaker = MemorySanitizerCircuitBreaker()
    breaker.record_taint(lbl for lbl in [TaintLabel.PII_DATA, TaintLabel.UNTRUSTED_INGRESS])
    assert breaker.taint_score == 5.0
    assert breaker.history[-1]["added_labels"] == ["PII_DATA", "UNTRUSTED_INGRESS"]
