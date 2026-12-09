"""Witness countersignatures (SPEC v1.4): portable offline recognition receipts."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .crypto import (
    derive_did,
    hash_object,
    is_valid_sha256,
    is_valid_utc_timestamp,
    public_key_from_b64,
    public_key_to_b64,
    sign_object,
    utc_now,
    verify_object,
)
from .passport import SPEC_VERSION_V14, verify_passport

DOMAIN_WITNESS = "tannhauser:witness:v1"

__all__ = [
    "DOMAIN_WITNESS",
    "WitnessVerificationResult",
    "create_witness_receipt",
    "verify_witness_receipt",
]


@dataclass
class WitnessVerificationResult:
    """Outcome of verifying a standalone witness receipt against a subject passport."""

    valid: bool
    status: str = "INVALID"  # "CURRENT", "HISTORICAL", or "INVALID"
    subject_id: str | None = None
    witness_id: str | None = None
    witness_public_key: str | None = None
    continuity_head: str | None = None
    timestamp: str | None = None
    note: str | None = None
    errors: list[str] = field(default_factory=list)


def create_witness_receipt(
    subject_passport: dict[str, Any],
    witness_private_key: Ed25519PrivateKey,
    *,
    witness_passport: dict[str, Any] | None = None,
    note: str | None = None,
    timestamp: str | None = None,
) -> dict[str, Any]:
    """Create a standalone witness receipt over the subject's current continuity head."""
    subj_check = verify_passport(subject_passport)
    if not subj_check.valid:
        raise ValueError(
            f"Cannot witness an invalid subject passport: {'; '.join(subj_check.errors)}"
        )

    witness_pub_b64 = public_key_to_b64(witness_private_key.public_key())
    witness_did: str | None = None

    if witness_passport is not None:
        wit_check = verify_passport(witness_passport)
        if not wit_check.valid:
            raise ValueError(
                f"Invalid witness passport: {'; '.join(wit_check.errors)}"
            )
        expected_wit_did = derive_did(witness_private_key.public_key())
        if witness_passport.get("id") != expected_wit_did:
            raise ValueError(
                "Witness private key does not match witness passport id "
                f"(key={expected_wit_did}, passport={witness_passport.get('id')})."
            )
        witness_did = expected_wit_did

    receipt: dict[str, Any] = {
        "spec_version": SPEC_VERSION_V14,
        "witness_public_key": witness_pub_b64,
        "subject_id": subject_passport["id"],
        "continuity_head": hash_object(subject_passport["continuity_log"][-1]),
        "timestamp": timestamp or utc_now(),
    }
    if witness_did is not None:
        receipt["witness_id"] = witness_did
    if note is not None:
        receipt["note"] = note

    receipt["signature"] = sign_object(witness_private_key, DOMAIN_WITNESS, receipt)
    return receipt


def verify_witness_receipt(
    subject_passport: dict[str, Any],
    receipt: dict[str, Any],
) -> WitnessVerificationResult:
    """Verify a standalone witness receipt against a subject passport."""
    subj_check = verify_passport(subject_passport)
    if not subj_check.valid:
        return WitnessVerificationResult(
            valid=False,
            status="INVALID",
            errors=[f"Subject passport is invalid: {'; '.join(subj_check.errors)}"],
        )

    if not isinstance(receipt, dict):
        return WitnessVerificationResult(
            valid=False,
            status="INVALID",
            errors=["Witness receipt must be a JSON object."],
        )

    errors: list[str] = []
    wit_pub_b64 = receipt.get("witness_public_key")
    wit_id = receipt.get("witness_id")
    subj_id = receipt.get("subject_id")
    head = receipt.get("continuity_head")
    ts = receipt.get("timestamp")
    note = receipt.get("note")

    if receipt.get("spec_version") != SPEC_VERSION_V14:
        errors.append(f"Unsupported witness receipt spec_version: {receipt.get('spec_version')!r}.")

    witness_pub = None
    if not isinstance(wit_pub_b64, str):
        errors.append("Missing or invalid witness_public_key.")
    else:
        try:
            witness_pub = public_key_from_b64(wit_pub_b64)
        except ValueError as exc:
            errors.append(f"Invalid witness_public_key: {exc}")

    if wit_id is not None:
        if witness_pub is not None:
            expected_wit_did = derive_did(witness_pub)
            if wit_id != expected_wit_did:
                errors.append(
                    f"witness_id does not match witness_public_key (expected {expected_wit_did})."
                )
        elif not isinstance(wit_id, str):
            errors.append("witness_id must be a string when present.")

    if subj_id != subject_passport["id"]:
        errors.append(
            "Receipt subject_id does not match passport id "
            f"(receipt={subj_id}, passport={subject_passport['id']})."
        )

    if not is_valid_utc_timestamp(ts):
        errors.append(f"Receipt timestamp is not a valid UTC timestamp: {ts!r}.")

    if note is not None and not isinstance(note, str):
        errors.append("Receipt note must be a string when present.")

    status = "INVALID"
    if not is_valid_sha256(head):
        errors.append(f"Receipt continuity_head is not a valid SHA-256 digest: {head!r}.")
    else:
        log_hashes = [hash_object(e) for e in subject_passport["continuity_log"]]
        if head == log_hashes[-1]:
            status = "CURRENT"
        elif head in log_hashes:
            status = "HISTORICAL"
        else:
            errors.append("Receipt continuity_head is not present in subject continuity_log.")

    sig = receipt.get("signature")
    if witness_pub is not None:
        if not isinstance(sig, str) or not verify_object(witness_pub, DOMAIN_WITNESS, receipt, sig):
            errors.append("Witness receipt signature is invalid.")

    valid = len(errors) == 0
    return WitnessVerificationResult(
        valid=valid,
        status=status if valid else "INVALID",
        subject_id=subj_id if isinstance(subj_id, str) else None,
        witness_id=wit_id if isinstance(wit_id, str) else None,
        witness_public_key=wit_pub_b64 if isinstance(wit_pub_b64, str) else None,
        continuity_head=head if isinstance(head, str) else None,
        timestamp=ts if isinstance(ts, str) else None,
        note=note if isinstance(note, str) else None,
        errors=errors,
    )
