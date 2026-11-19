"""Formal Denning Information Flow Control (IFC) lattice and non-interference engine."""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional, Tuple
from .models import TrustLevel


class InformationFlowLattice:
    """Formal Denning lattice governing permissible information flow between security domains.
    
    Lattice Ordering:
        RESTRICTED_SECRET (3)
              ^
        CONFIDENTIAL      (2)
              ^
        INTERNAL_BENIGN   (1)
              ^
        PUBLIC_UNTRUSTED  (0)
    
    Flow Policy:
        Data may flow from domain S to domain D if and only if:
        - For confidentiality: Trust(S) <= Trust(D) (Secrets cannot flow to less-trusted sinks)
        - For integrity: Integrity(D) <= Integrity(S) (Untrusted data cannot write to trusted sinks)
    """

    def __init__(self) -> None:
        self.levels = [
            TrustLevel.PUBLIC_UNTRUSTED,
            TrustLevel.INTERNAL_BENIGN,
            TrustLevel.CONFIDENTIAL,
            TrustLevel.RESTRICTED_SECRET,
        ]

    @staticmethod
    def can_flow_confidentiality(source: TrustLevel, destination: TrustLevel) -> bool:
        """Check if confidential data from source is allowed to flow into destination.
        
        High confidentiality data must not flow to lower security levels (No Read Up, No Write Down).
        """
        return source.value <= destination.value

    @staticmethod
    def can_flow_integrity(source: TrustLevel, target_sink: TrustLevel) -> bool:
        """Check if source data possesses sufficient integrity to write to target sink.
        
        Untrusted low-integrity sources must not corrupt high-integrity sinks without sanitization.
        """
        return source.value >= target_sink.value

    @staticmethod
    def join(level_a: TrustLevel, level_b: TrustLevel) -> TrustLevel:
        """Compute the least upper bound (join / supremum) of two security levels.
        
        In confidentiality, combining two values yields a classification equal to the maximum.
        """
        return TrustLevel(max(level_a.value, level_b.value))

    @staticmethod
    def meet(level_a: TrustLevel, level_b: TrustLevel) -> TrustLevel:
        """Compute the greatest lower bound (meet / infimum) of two security levels.
        
        In integrity, combining two inputs results in integrity bounded by the least trusted input.
        """
        return TrustLevel(min(level_a.value, level_b.value))

    def verify_non_interference(
        self,
        high_secret_inputs: List[Any],
        low_public_inputs: List[Any],
        computation: Callable[[Any, Any], Any],
    ) -> Tuple[bool, Optional[str]]:
        """Verify non-interference property: variations in high-trust secrets must produce
        zero observable divergence in low-trust public output channels.
        
        Formal Invariant:
            forall s1, s2 in Secrets, p in Public:
                project_low(computation(s1, p)) == project_low(computation(s2, p))
        """
        if not high_secret_inputs:
            return True, None

        ref_secret = high_secret_inputs[0]
        for p in low_public_inputs:
            try:
                base_output = computation(ref_secret, p)
            except Exception as e:
                return False, f"Computation failed on base input: {e}"

            for alt_secret in high_secret_inputs[1:]:
                try:
                    alt_output = computation(alt_secret, p)
                except Exception as e:
                    return False, f"Computation failed on alternate secret: {e}"

                if alt_output != base_output:
                    return False, (
                        f"Non-interference violation detected! Public output varied with secret input: "
                        f"base={base_output!r} vs alt={alt_output!r} for public_input={p!r}"
                    )

        return True, None
