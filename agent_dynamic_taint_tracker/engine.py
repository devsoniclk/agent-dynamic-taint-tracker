"""Dynamic Taint Tracking Engine with Cryptographic Propagation Laws."""

from __future__ import annotations

import hmac
import os
import secrets
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple, Union

from .lattice import InformationFlowLattice
from .models import (
    CryptographicTaintTag,
    TaintedValue,
    TaintIntegrityError,
    TaintLabel,
    TrustLevel,
    fingerprint_value,
    iter_tainted,
    unwrap_tainted,
)

# Values that keep their own type when sliced or concatenated with one another.
_SEQUENCE_TYPES = (str, bytes, bytearray, list, tuple)


class DynamicTaintEngine:
    """Core cryptographic engine enforcing dynamic taint tracking and propagation."""

    def __init__(self, secret_key: Optional[bytes] = None) -> None:
        self.secret_key = secret_key or secrets.token_bytes(32)
        self.lattice = InformationFlowLattice()
        self.audit_log: List[Dict[str, Any]] = []

    def _record_audit(self, event_type: str, details: Dict[str, Any]) -> None:
        self.audit_log.append({
            "timestamp": time.time(),
            "event_type": event_type,
            "details": details,
        })

    def _sign(self, tag: CryptographicTaintTag, value: Any) -> None:
        """Bind the tag to its value and sign every field with the engine key."""
        tag.value_digest = fingerprint_value(value)
        tag.hmac_signature = tag.compute_digest(self.secret_key)

    def tag_value(
        self,
        value: Any,
        labels: Optional[Sequence[TaintLabel]] = None,
        trust_level: TrustLevel = TrustLevel.PUBLIC_UNTRUSTED,
        source_id: str = "default_source",
    ) -> TaintedValue:
        """Wrap an untrusted or classified value with an attested cryptographic taint tag."""
        label_set = set(labels) if labels else set()
        timestamp = time.time()
        hop_count = 0

        # Construct unsigned tag
        tag = CryptographicTaintTag(
            source_id=source_id,
            labels=label_set,
            trust_level=trust_level,
            timestamp=timestamp,
            hop_count=hop_count,
            hmac_signature="",
        )
        self._sign(tag, value)

        tainted = TaintedValue(value=value, tag=tag)
        self._record_audit("TAG_CREATED", {
            "source_id": source_id,
            "trust_level": trust_level.name,
            "labels": sorted(lbl.value for lbl in label_set),
        })
        return tainted

    def verify_tag(self, tainted_val: TaintedValue) -> bool:
        """Verify the cryptographic HMAC authenticity of a tainted value."""
        is_valid = tainted_val.tag.verify_integrity(self.secret_key) and hmac.compare_digest(
            tainted_val.tag.value_digest, fingerprint_value(tainted_val.value)
        )
        if not is_valid:
            self._record_audit("SIGNATURE_VERIFICATION_FAILED", {
                "source_id": tainted_val.tag.source_id,
                "labels": sorted(lbl.value for lbl in tainted_val.tag.labels),
            })
        return is_valid

    def _require_valid(self, tainted_val: TaintedValue) -> None:
        """Refuse to derive a freshly signed tag from one that fails verification.

        Re-signing a stripped or forged tag would launder it into a valid one.
        """
        if not self.verify_tag(tainted_val):
            raise TaintIntegrityError(
                f"Taint tag from source '{tainted_val.tag.source_id}' failed HMAC verification"
            )

    def propagate_concat(
        self,
        val_a: Union[TaintedValue, str, Any],
        val_b: Union[TaintedValue, str, Any],
        source_id: Optional[str] = None,
    ) -> TaintedValue:
        """Apply monotonic propagation law to string concatenation or collection merging:
        - Labels: Union(Labels_A, Labels_B)
        - TrustLevel: min(TrustLevel_A, TrustLevel_B) (bounded by least-trusted component)
        - Hop Count: max(Hop_A, Hop_B) + 1
        """
        combined_labels: Set[TaintLabel] = set()
        trust_levels: List[TrustLevel] = []
        hop_counts: List[int] = [0]
        sources: List[str] = []

        for val in (val_a, val_b):
            if isinstance(val, TaintedValue):
                sources.append(val.tag.source_id)
            # Lists and tuples being merged may carry tainted items of their own
            for part in iter_tainted(val):
                self._require_valid(part)
                combined_labels.update(part.tag.labels)
                trust_levels.append(part.tag.trust_level)
                hop_counts.append(part.tag.hop_count)

        raw_a = unwrap_tainted(val_a)
        raw_b = unwrap_tainted(val_b)
        if type(raw_a) is type(raw_b) and isinstance(raw_a, _SEQUENCE_TYPES):
            concatenated_value = raw_a + raw_b
        else:
            concatenated_value = f"{raw_a}{raw_b}"

        derived_trust = min(trust_levels, key=lambda t: t.value) if trust_levels else TrustLevel.PUBLIC_UNTRUSTED
        derived_hop = max(hop_counts) + 1
        derived_source = source_id or "+".join(sources) or "concatenation"

        new_tag = CryptographicTaintTag(
            source_id=derived_source,
            labels=combined_labels,
            trust_level=derived_trust,
            timestamp=time.time(),
            hop_count=derived_hop,
            hmac_signature="",
        )
        self._sign(new_tag, concatenated_value)

        return TaintedValue(value=concatenated_value, tag=new_tag)

    def propagate_slice(
        self,
        tainted_val: TaintedValue,
        start: Optional[int] = None,
        end: Optional[int] = None,
    ) -> TaintedValue:
        """Propagate taint metadata to string slice or substring.
        Substrings inherit all taint labels and trust bounds of the parent.
        """
        self._require_valid(tainted_val)
        labels = set(tainted_val.tag.labels)
        trust = tainted_val.tag.trust_level
        raw_val = tainted_val.value
        if not isinstance(raw_val, _SEQUENCE_TYPES):
            # Other values are sliced as text, so tainted values nested inside a
            # dict lose their own tags there: carry their taint into the new tag
            for part in iter_tainted(raw_val):
                self._require_valid(part)
                labels.update(part.tag.labels)
                trust = min(trust, part.tag.trust_level)
            raw_val = str(unwrap_tainted(raw_val))
        sliced_val = raw_val[start:end]

        new_tag = CryptographicTaintTag(
            source_id=f"{tainted_val.tag.source_id}[slice]",
            labels=labels,
            trust_level=trust,
            timestamp=time.time(),
            hop_count=tainted_val.tag.hop_count + 1,
            hmac_signature="",
        )
        self._sign(new_tag, sliced_val)
        return TaintedValue(value=sliced_val, tag=new_tag)

    def propagate_transform(
        self,
        inputs: Sequence[Union[TaintedValue, Any]],
        transform_fn: Callable[[List[Any]], Any],
        source_id: str = "transform",
    ) -> TaintedValue:
        """Apply functional transformation over multiple inputs, monotonically accumulating taint."""
        combined_labels: Set[TaintLabel] = set()
        trust_levels: List[TrustLevel] = []
        hop_counts: List[int] = [0]
        raw_inputs: List[Any] = []

        for item in inputs:
            # Inputs may hold tainted values inside lists or dicts, e.g. items to join
            for part in iter_tainted(item):
                self._require_valid(part)
                combined_labels.update(part.tag.labels)
                trust_levels.append(part.tag.trust_level)
                hop_counts.append(part.tag.hop_count)
            raw_inputs.append(unwrap_tainted(item))

        output_val = transform_fn(raw_inputs)
        derived_trust = min(trust_levels, key=lambda t: t.value) if trust_levels else TrustLevel.PUBLIC_UNTRUSTED
        derived_hop = max(hop_counts) + 1

        new_tag = CryptographicTaintTag(
            source_id=source_id,
            labels=combined_labels,
            trust_level=derived_trust,
            timestamp=time.time(),
            hop_count=derived_hop,
            hmac_signature="",
        )
        self._sign(new_tag, output_val)
        return TaintedValue(value=output_val, tag=new_tag)

    def declassify(
        self,
        tainted_val: TaintedValue,
        labels_to_remove: Sequence[TaintLabel],
        elevate_trust: Optional[TrustLevel] = None,
        authorized_by: str = "security_officer",
        reason: str = "verified_clean_after_sanitization",
        sanitize_fn: Optional[Callable[[Any], Any]] = None,
    ) -> TaintedValue:
        """Explicitly declassify a tainted value through an audited boundary."""
        self._require_valid(tainted_val)
        cleaned_value = sanitize_fn(tainted_val.value) if sanitize_fn else tainted_val.value
        remaining_labels = set(tainted_val.tag.labels) - set(labels_to_remove)
        new_trust = tainted_val.tag.trust_level if elevate_trust is None else elevate_trust

        new_tag = CryptographicTaintTag(
            source_id=f"declassified:{tainted_val.tag.source_id}",
            labels=remaining_labels,
            trust_level=new_trust,
            timestamp=time.time(),
            hop_count=tainted_val.tag.hop_count + 1,
            hmac_signature="",
        )
        self._sign(new_tag, cleaned_value)

        self._record_audit("DECLASSIFICATION", {
            "source_id": tainted_val.tag.source_id,
            "removed_labels": [l.value for l in labels_to_remove],
            "authorized_by": authorized_by,
            "reason": reason,
        })

        return TaintedValue(value=cleaned_value, tag=new_tag)
