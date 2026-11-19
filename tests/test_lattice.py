"""Unit tests for Denning Information Flow Control lattice and non-interference."""

from agent_dynamic_taint_tracker.lattice import InformationFlowLattice
from agent_dynamic_taint_tracker.models import TrustLevel


def test_lattice_order_confidentiality():
    lattice = InformationFlowLattice()
    # Untrusted can flow to Secret, but Secret cannot flow to Untrusted
    assert lattice.can_flow_confidentiality(TrustLevel.PUBLIC_UNTRUSTED, TrustLevel.RESTRICTED_SECRET)
    assert lattice.can_flow_confidentiality(TrustLevel.INTERNAL_BENIGN, TrustLevel.CONFIDENTIAL)
    assert not lattice.can_flow_confidentiality(TrustLevel.RESTRICTED_SECRET, TrustLevel.PUBLIC_UNTRUSTED)
    assert not lattice.can_flow_confidentiality(TrustLevel.CONFIDENTIAL, TrustLevel.INTERNAL_BENIGN)


def test_lattice_order_integrity():
    lattice = InformationFlowLattice()
    # Secret/High-trust can write to Untrusted sink, but Untrusted cannot write to Secret sink
    assert lattice.can_flow_integrity(TrustLevel.RESTRICTED_SECRET, TrustLevel.PUBLIC_UNTRUSTED)
    assert not lattice.can_flow_integrity(TrustLevel.PUBLIC_UNTRUSTED, TrustLevel.INTERNAL_BENIGN)
    assert not lattice.can_flow_integrity(TrustLevel.INTERNAL_BENIGN, TrustLevel.RESTRICTED_SECRET)


def test_lattice_join_and_meet():
    lattice = InformationFlowLattice()
    # Join takes maximum trust
    assert lattice.join(TrustLevel.PUBLIC_UNTRUSTED, TrustLevel.CONFIDENTIAL) == TrustLevel.CONFIDENTIAL
    assert lattice.join(TrustLevel.INTERNAL_BENIGN, TrustLevel.RESTRICTED_SECRET) == TrustLevel.RESTRICTED_SECRET

    # Meet takes minimum trust
    assert lattice.meet(TrustLevel.PUBLIC_UNTRUSTED, TrustLevel.CONFIDENTIAL) == TrustLevel.PUBLIC_UNTRUSTED
    assert lattice.meet(TrustLevel.INTERNAL_BENIGN, TrustLevel.RESTRICTED_SECRET) == TrustLevel.INTERNAL_BENIGN


def test_non_interference_success():
    lattice = InformationFlowLattice()
    secrets = ["key_alpha", "key_beta", "key_gamma"]
    publics = ["query_1", "query_2"]

    # Computation where secret does NOT leak into public output
    def safe_computation(secret: str, pub: str) -> str:
        return f"Processed: {pub.upper()}"

    valid, reason = lattice.verify_non_interference(secrets, publics, safe_computation)
    assert valid
    assert reason is None


def test_non_interference_violation():
    lattice = InformationFlowLattice()
    secrets = ["key_alpha", "key_beta"]
    publics = ["query_1"]

    # Leaky computation where secret affects output
    def leaky_computation(secret: str, pub: str) -> str:
        return f"Echo {pub} with {secret}"

    valid, reason = lattice.verify_non_interference(secrets, publics, leaky_computation)
    assert not valid
    assert reason is not None
    assert "Non-interference violation detected" in reason
