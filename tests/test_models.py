"""Unit tests for models, cryptographic taint tag, and threat catalog."""

import time
import pytest
from agent_dynamic_taint_tracker.models import (
    BreakerState,
    CryptographicTaintTag,
    SinkPolicy,
    SinkType,
    TaintedValue,
    TaintLabel,
    THREAT_CATALOG,
    TrustLevel,
    ViolationAction,
    ViolationReport,
)


def test_trust_level_ordering():
    assert TrustLevel.PUBLIC_UNTRUSTED < TrustLevel.INTERNAL_BENIGN
    assert TrustLevel.INTERNAL_BENIGN < TrustLevel.CONFIDENTIAL
    assert TrustLevel.CONFIDENTIAL < TrustLevel.RESTRICTED_SECRET
    assert TrustLevel.PUBLIC_UNTRUSTED.label == "PUBLIC_UNTRUSTED"


def test_cryptographic_taint_tag_hmac():
    secret_key = b"0123456789abcdef0123456789abcdef"
    tag = CryptographicTaintTag(
        source_id="ingress_stream_1",
        labels={TaintLabel.UNTRUSTED_INGRESS, TaintLabel.PROMPT_INJECTION},
        trust_level=TrustLevel.PUBLIC_UNTRUSTED,
        timestamp=time.time(),
        hop_count=0,
        hmac_signature="",
    )
    sig = tag.compute_digest(secret_key)
    assert len(sig) == 64
    tag.hmac_signature = sig

    # Valid integrity check
    assert tag.verify_integrity(secret_key)

    # Invalid secret key
    assert not tag.verify_integrity(b"wrong_secret_key_000000000000000")

    # Tampered tag fields
    tampered_tag = CryptographicTaintTag(
        source_id="ingress_stream_1",
        labels={TaintLabel.UNTRUSTED_INGRESS},  # Stripped PROMPT_INJECTION
        trust_level=TrustLevel.PUBLIC_UNTRUSTED,
        timestamp=tag.timestamp,
        hop_count=0,
        hmac_signature=sig,
    )
    assert not tampered_tag.verify_integrity(secret_key)


def test_cryptographic_taint_tag_serialization():
    tag = CryptographicTaintTag(
        source_id="source_abc",
        labels={TaintLabel.SECRET_CREDENTIAL, TaintLabel.PII_DATA},
        trust_level=TrustLevel.RESTRICTED_SECRET,
        timestamp=1700000000.0,
        hop_count=2,
        hmac_signature="abcdef123456",
    )
    d = tag.to_dict()
    assert d["source_id"] == "source_abc"
    assert "SECRET_CREDENTIAL" in d["labels"]
    assert "PII_DATA" in d["labels"]
    assert d["trust_level"] == TrustLevel.RESTRICTED_SECRET.value
    assert d["hop_count"] == 2
    assert d["hmac_signature"] == "abcdef123456"

    restored = CryptographicTaintTag.from_dict(d)
    assert restored.source_id == tag.source_id
    assert restored.labels == tag.labels
    assert restored.trust_level == tag.trust_level
    assert restored.hop_count == tag.hop_count
    assert restored.hmac_signature == tag.hmac_signature


def test_tainted_value_properties():
    tag = CryptographicTaintTag(
        source_id="test_src",
        labels={TaintLabel.CODE_EXEC_PAYLOAD},
        trust_level=TrustLevel.PUBLIC_UNTRUSTED,
        timestamp=time.time(),
        hop_count=1,
        hmac_signature="sig",
    )
    tv = TaintedValue(value="echo hello", tag=tag)

    assert tv.has_label(TaintLabel.CODE_EXEC_PAYLOAD)
    assert not tv.has_label(TaintLabel.SECRET_CREDENTIAL)
    assert tv.labels == {TaintLabel.CODE_EXEC_PAYLOAD}
    assert tv.trust_level == TrustLevel.PUBLIC_UNTRUSTED
    assert str(tv) == "echo hello"
    assert "TaintedValue" in repr(tv)


def test_violation_report_serialization():
    report = ViolationReport(
        sink_type=SinkType.SHELL_EXECUTION,
        blocked_labels={TaintLabel.CODE_EXEC_PAYLOAD},
        actual_trust=TrustLevel.PUBLIC_UNTRUSTED,
        required_trust=TrustLevel.INTERNAL_BENIGN,
        action_taken=ViolationAction.BLOCK,
        timestamp=1700000000.0,
        details="Disallowed shell execution",
    )
    d = report.to_dict()
    assert d["sink_type"] == "SHELL_EXECUTION"
    assert "CODE_EXEC_PAYLOAD" in d["blocked_labels"]
    assert d["action_taken"] == "BLOCK"
    assert d["details"] == "Disallowed shell execution"


def test_threat_catalog_completeness():
    assert len(THREAT_CATALOG) == 10
    for threat_id, info in THREAT_CATALOG.items():
        assert threat_id.startswith("DTT-")
        assert "title" in info
        assert "cvss" in info
        assert "vector" in info
        assert "description" in info
        assert "remediation" in info
        assert info["cvss"] >= 7.0
