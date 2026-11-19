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
