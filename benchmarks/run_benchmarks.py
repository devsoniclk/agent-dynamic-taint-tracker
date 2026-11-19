"""Performance benchmark suite for Agent Dynamic Taint Tracker."""

import time
from agent_dynamic_taint_tracker.circuit_breaker import MemorySanitizerCircuitBreaker
from agent_dynamic_taint_tracker.engine import DynamicTaintEngine
from agent_dynamic_taint_tracker.models import SinkType, TaintLabel, TrustLevel
from agent_dynamic_taint_tracker.sink_guard import DangerousSinkGuard


def run_benchmarks():
    print("=== Agent Dynamic Taint Tracker Benchmark Suite ===")
    engine = DynamicTaintEngine()
    guard = DangerousSinkGuard()
    breaker = MemorySanitizerCircuitBreaker()

    iterations = 20_000

    # 1. Tagging throughput
    start = time.perf_counter()
    for i in range(iterations):
        engine.tag_value(f"sample_value_{i}", [TaintLabel.UNTRUSTED_INGRESS], TrustLevel.PUBLIC_UNTRUSTED)
    elapsed = time.perf_counter() - start
    tag_throughput = iterations / elapsed
    print(f"Tagging Throughput:        {tag_throughput:,.0f} ops/sec ({elapsed/iterations*1e6:.2f} µs/op)")

    # 2. Verification latency
    sample = engine.tag_value("verified_sample", [TaintLabel.SECRET_CREDENTIAL], TrustLevel.RESTRICTED_SECRET)
    start = time.perf_counter()
    for _ in range(iterations):
        engine.verify_tag(sample)
    elapsed = time.perf_counter() - start
    verify_throughput = iterations / elapsed
    print(f"HMAC Verify Throughput:    {verify_throughput:,.0f} ops/sec ({elapsed/iterations*1e6:.2f} µs/op)")

    # 3. Concatenation propagation
    item_a = engine.tag_value("alpha_", [TaintLabel.CODE_EXEC_PAYLOAD], TrustLevel.INTERNAL_BENIGN)
    item_b = engine.tag_value("beta", [TaintLabel.UNTRUSTED_INGRESS], TrustLevel.PUBLIC_UNTRUSTED)
    start = time.perf_counter()
    for _ in range(iterations):
        engine.propagate_concat(item_a, item_b)
    elapsed = time.perf_counter() - start
    prop_throughput = iterations / elapsed
    print(f"Propagation Throughput:    {prop_throughput:,.0f} ops/sec ({elapsed/iterations*1e6:.2f} µs/op)")

    # 4. Sink policy evaluation
    start = time.perf_counter()
    for _ in range(iterations):
        guard.evaluate_sink(SinkType.SHELL_EXECUTION, sample)
    elapsed = time.perf_counter() - start
    eval_throughput = iterations / elapsed
    print(f"Sink Guard Throughput:     {eval_throughput:,.0f} ops/sec ({elapsed/iterations*1e6:.2f} µs/op)")

    # 5. Snapshot & Rollback
    mem_state = {"session": "benchmark", "history": ["line1", "line2", "line3"]}
    start = time.perf_counter()
    for i in range(2000):
        breaker.create_snapshot(f"snap_{i}", mem_state)
        breaker.rollback_to_golden(f"snap_{i}")
    elapsed = time.perf_counter() - start
    snap_throughput = 2000 / elapsed
    print(f"Snapshot/Rollback Cycles:  {snap_throughput:,.0f} cycles/sec ({elapsed/2000*1e6:.2f} µs/cycle)")

    print("\nBenchmark successfully completed!")


if __name__ == "__main__":
    run_benchmarks()
