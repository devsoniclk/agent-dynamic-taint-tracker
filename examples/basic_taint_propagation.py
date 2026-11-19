"""Example demonstrating basic dynamic taint tagging, propagation, and declassification."""

from agent_dynamic_taint_tracker.engine import DynamicTaintEngine
from agent_dynamic_taint_tracker.models import TaintLabel, TrustLevel


def main():
    print("=== Agent Dynamic Taint Tracker: Basic Propagation ===")
    engine = DynamicTaintEngine()

    # 1. Tag untrusted web ingress
    web_snippet = engine.tag_value(
        value="https://api.github.com/repos/devsoniclk",
        labels=[TaintLabel.UNTRUSTED_INGRESS],
        trust_level=TrustLevel.PUBLIC_UNTRUSTED,
        source_id="web_scraper",
    )
    print(f"Tagged Ingress: {web_snippet.value} | Labels: {[l.value for l in web_snippet.labels]} | Trust: {web_snippet.trust_level.name}")

    # 2. Tag internal command template
    cmd_prefix = engine.tag_value(
        value="curl -s ",
        labels=[],
        trust_level=TrustLevel.INTERNAL_BENIGN,
        source_id="agent_planner",
    )

    # 3. Concatenate — labels union monotonically, trust level bounded by least trusted
    constructed_cmd = engine.propagate_concat(cmd_prefix, web_snippet)
    print(f"Constructed Command: {constructed_cmd.value}")
    print(f"Propagated Labels: {[l.value for l in constructed_cmd.labels]}")
    print(f"Derived Trust Level: {constructed_cmd.trust_level.name}")
    print(f"HMAC Signature Verified: {engine.verify_tag(constructed_cmd)}")


if __name__ == "__main__":
    main()
