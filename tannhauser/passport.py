"""Passport, continuity log, and signed statement operations."""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .crypto import (
    DID_PREFIX,
    derive_did,
    generate_keypair,
    hash_object,
    is_valid_utc_timestamp,
    public_key_from_b64,
    public_key_to_b64,
    sign_object,
    utc_now,
    verify_object,
)

SPEC_VERSION = "1.0"
DOMAIN_PASSPORT = "tannhauser:passport:v1"
DOMAIN_EVENT = "tannhauser:event:v1"
DOMAIN_STATEMENT = "tannhauser:statement:v1"
VALID_EVENT_TYPES = ("created", "migrated", "renamed", "revoked")


@dataclass
class VerificationResult:
    """Outcome of verifying a passport or a signed statement."""

    valid: bool
    id: str | None = None
    name: str | None = None
    revoked: bool = False
    event_count: int = 0
    errors: list[str] = field(default_factory=list)


def save_json(data: dict[str, Any], path: str | Path) -> Path:
    """Write a JSON document with readable formatting."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return target


def load_json(path: str | Path) -> dict[str, Any]:
    """Load a JSON object from disk."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Expected a JSON object.")
    return data


def _sign_event(
    private_key: Ed25519PrivateKey,
    *,
    seq: int,
    event_type: str,
    timestamp: str,
    prev_hash: str | None,
    data: dict[str, Any],
) -> dict[str, Any]:
    event: dict[str, Any] = {
        "seq": seq,
        "type": event_type,
        "timestamp": timestamp,
        "prev_hash": prev_hash,
        "data": data,
    }
    event["signature"] = sign_object(private_key, DOMAIN_EVENT, event)
    return event


def _require_matching_key(passport: dict[str, Any], private_key: Ed25519PrivateKey) -> None:
    expected_did = derive_did(private_key.public_key())
    if passport.get("id") != expected_did:
        raise ValueError(
            "Private key does not match passport id "
            f"(key={expected_did}, passport={passport.get('id')})."
        )


def create_passport(
    name: str,
    private_key: Ed25519PrivateKey | None = None,
    *,
    model: str | None = None,
    provider: str | None = None,
    timestamp: str | None = None,
) -> tuple[dict[str, Any], Ed25519PrivateKey]:
    """Create a new signed Tannhauser passport and return (passport, private_key)."""
    if not name or not isinstance(name, str):
        raise ValueError("Display name must be a non-empty string.")

    key = private_key or generate_keypair()
    pub_b64 = public_key_to_b64(key.public_key())
    did = f"{DID_PREFIX}{pub_b64}"
    created_at = timestamp or utc_now()

    data: dict[str, Any] = {"name": name}
    if model:
        data["model"] = model
    if provider:
        data["provider"] = provider

    genesis = _sign_event(
        key,
        seq=0,
        event_type="created",
        timestamp=created_at,
        prev_hash=None,
        data=data,
    )

    passport: dict[str, Any] = {
        "spec_version": SPEC_VERSION,
        "id": did,
        "public_key": pub_b64,
        "name": name,
        "created_at": created_at,
        "continuity_log": [genesis],
    }
    passport["signature"] = sign_object(key, DOMAIN_PASSPORT, passport)
    return passport, key


def current_shell(passport: dict[str, Any]) -> tuple[str | None, str | None]:
    """Return the latest (model, provider) recorded in the continuity log."""
    model: str | None = None
    provider: str | None = None
    log = passport.get("continuity_log")
    if not isinstance(log, list):
        return None, None
    for event in log:
        if not isinstance(event, dict):
            continue
        data = event.get("data")
        if not isinstance(data, dict):
            continue
        etype = event.get("type")
        if etype == "created":
            model = data.get("model", model)
            provider = data.get("provider", provider)
        elif etype == "migrated":
            if "to_model" in data:
                model = data["to_model"]
            if "to_provider" in data:
                provider = data["to_provider"]
    return model, provider


def _append_event(
    passport: dict[str, Any],
    private_key: Ed25519PrivateKey,
    event_type: str,
    data: dict[str, Any],
    *,
    new_name: str | None = None,
    timestamp: str | None = None,
) -> dict[str, Any]:
    check = verify_passport(passport)
    if not check.valid:
        raise ValueError(f"Cannot append to invalid passport: {'; '.join(check.errors)}")
    if check.revoked:
        raise ValueError("Cannot append events to a revoked passport.")
    _require_matching_key(passport, private_key)

    updated = copy.deepcopy(passport)
    log = updated["continuity_log"]
    prev_event = log[-1]
    event = _sign_event(
        private_key,
        seq=len(log),
        event_type=event_type,
        timestamp=timestamp or utc_now(),
        prev_hash=hash_object(prev_event),
        data=data,
    )
    log.append(event)
    if new_name is not None:
        updated["name"] = new_name
    updated["signature"] = sign_object(private_key, DOMAIN_PASSPORT, updated)
    return updated


def migrate_passport(
    passport: dict[str, Any],
    private_key: Ed25519PrivateKey,
    *,
    to_model: str | None = None,
    to_provider: str | None = None,
    from_model: str | None = None,
    from_provider: str | None = None,
    note: str | None = None,
    timestamp: str | None = None,
) -> dict[str, Any]:
    """Record a model/provider transition as a signed continuity event."""
    if not to_model and not to_provider:
        raise ValueError("Migration requires at least one of to_model or to_provider.")

    cur_model, cur_provider = current_shell(passport)
    data: dict[str, Any] = {}
    if from_model or cur_model:
        data["from_model"] = from_model or cur_model
    if to_model:
        data["to_model"] = to_model
    if from_provider or cur_provider:
        data["from_provider"] = from_provider or cur_provider
    if to_provider:
        data["to_provider"] = to_provider
    if note:
        data["note"] = note

    return _append_event(passport, private_key, "migrated", data, timestamp=timestamp)


def rename_passport(
    passport: dict[str, Any],
    private_key: Ed25519PrivateKey,
    new_name: str,
    *,
    timestamp: str | None = None,
) -> dict[str, Any]:
    """Record a display name change while preserving the AI's identifier."""
    if not new_name or not isinstance(new_name, str):
        raise ValueError("New display name must be a non-empty string.")
    data = {"from_name": passport["name"], "to_name": new_name}
    return _append_event(
        passport,
        private_key,
        "renamed",
        data,
        new_name=new_name,
        timestamp=timestamp,
    )


def revoke_passport(
    passport: dict[str, Any],
    private_key: Ed25519PrivateKey,
    *,
    reason: str | None = None,
    timestamp: str | None = None,
) -> dict[str, Any]:
    """Permanently revoke an identity by appending a signed revoked event."""
    data: dict[str, Any] = {}
    if reason:
        data["reason"] = reason
    return _append_event(passport, private_key, "revoked", data, timestamp=timestamp)


def sign_statement(
    passport: dict[str, Any],
    private_key: Ed25519PrivateKey,
    statement: str,
    *,
    timestamp: str | None = None,
) -> dict[str, Any]:
    """Sign an arbitrary statement under the AI's identity."""
    check = verify_passport(passport)
    if not check.valid:
        raise ValueError(f"Cannot sign with invalid passport: {'; '.join(check.errors)}")
    if check.revoked:
        raise ValueError("Cannot sign statements with a revoked passport.")
    _require_matching_key(passport, private_key)

    signed: dict[str, Any] = {
        "spec_version": SPEC_VERSION,
        "id": passport["id"],
        "timestamp": timestamp or utc_now(),
        "statement": statement,
        "continuity_head": hash_object(passport["continuity_log"][-1]),
    }
    signed["signature"] = sign_object(private_key, DOMAIN_STATEMENT, signed)
    return signed


def verify_passport(passport: dict[str, Any]) -> VerificationResult:
    """Verify a passport document and its entire continuity hash chain."""
    errors: list[str] = []
    if not isinstance(passport, dict):
        return VerificationResult(valid=False, errors=["Passport must be a JSON object."])

    did = passport.get("id")
    name = passport.get("name")
    pub_b64 = passport.get("public_key")

    if passport.get("spec_version") != SPEC_VERSION:
        errors.append(f"Unsupported spec_version: {passport.get('spec_version')!r}.")

    public_key = None
    if not isinstance(pub_b64, str):
        errors.append("Missing or invalid public_key.")
    else:
        try:
            public_key = public_key_from_b64(pub_b64)
        except ValueError as exc:
            errors.append(f"Invalid public_key: {exc}")

    if public_key is not None:
        expected_did = derive_did(public_key)
        if did != expected_did:
            errors.append(f"Passport id does not match public_key (expected {expected_did}).")

    log = passport.get("continuity_log")
    if not isinstance(log, list) or len(log) == 0:
        errors.append("continuity_log must be a non-empty list.")
        return VerificationResult(valid=False, id=did, name=name, errors=errors)

    revoked = False
    expected_name: str | None = None

    for idx, event in enumerate(log):
        if not isinstance(event, dict):
            errors.append(f"Event {idx} is not a JSON object.")
            continue

        seq = event.get("seq")
        if type(seq) is not int or seq != idx:
            errors.append(f"Event {idx} has invalid seq: {seq!r}.")

        etype = event.get("type")
        if etype not in VALID_EVENT_TYPES:
            errors.append(f"Event {idx} has invalid type: {etype!r}.")

        if not is_valid_utc_timestamp(event.get("timestamp")):
            errors.append(f"Event {idx} has invalid UTC timestamp: {event.get('timestamp')!r}.")

        if revoked:
            errors.append(f"Event {idx} appears after a revoked event.")

        if idx == 0:
            if etype != "created":
                errors.append("Event 0 must have type 'created'.")
            if event.get("prev_hash") is not None:
                errors.append("Event 0 must have prev_hash = null.")
        else:
            if etype == "created":
                errors.append(f"Event {idx} cannot have type 'created'.")
            prev_event = log[idx - 1]
            if isinstance(prev_event, dict):
                expected_prev_hash = hash_object(prev_event)
                if event.get("prev_hash") != expected_prev_hash:
                    errors.append(
                        f"Event {idx} prev_hash mismatch (chain broken at event {idx})."
                    )

        data = event.get("data")
        if not isinstance(data, dict):
            errors.append(f"Event {idx} data must be a JSON object.")
            data = {}

        if etype == "created":
            created_name = data.get("name")
            if not isinstance(created_name, str) or not created_name:
                errors.append("Event 0 ('created') must include a non-empty data.name.")
            else:
                expected_name = created_name
        elif etype == "renamed":
            from_name = data.get("from_name")
            to_name = data.get("to_name")
            if expected_name is not None and from_name != expected_name:
                errors.append(
                    f"Event {idx} ('renamed') from_name {from_name!r} "
                    f"does not match previous name {expected_name!r}."
                )
            if not isinstance(to_name, str) or not to_name:
                errors.append(f"Event {idx} ('renamed') must include a non-empty data.to_name.")
            else:
                expected_name = to_name
        elif etype == "revoked":
            revoked = True

        sig = event.get("signature")
        if public_key is not None:
            if not isinstance(sig, str) or not verify_object(public_key, DOMAIN_EVENT, event, sig):
                errors.append(f"Event {idx} has an invalid signature.")

    first_event = log[0]
    created_at = passport.get("created_at")
    if not is_valid_utc_timestamp(created_at):
        errors.append(f"Passport created_at is not a valid UTC timestamp: {created_at!r}.")
    elif isinstance(first_event, dict) and created_at != first_event.get("timestamp"):
        errors.append("Passport created_at does not match event 0 timestamp.")

    if not isinstance(name, str) or not name:
        errors.append("Passport name must be a non-empty string.")
    elif expected_name is not None and name != expected_name:
        errors.append(
            f"Passport name {name!r} does not match continuity log name {expected_name!r}."
        )

    passport_sig = passport.get("signature")
    if public_key is not None:
        if not isinstance(passport_sig, str) or not verify_object(
            public_key, DOMAIN_PASSPORT, passport, passport_sig
        ):
            errors.append("Passport top-level signature is invalid.")

    return VerificationResult(
        valid=len(errors) == 0,
        id=did if isinstance(did, str) else None,
        name=name if isinstance(name, str) else None,
        revoked=revoked,
        event_count=len(log),
        errors=errors,
    )


def verify_statement(
    passport: dict[str, Any],
    statement: dict[str, Any],
) -> VerificationResult:
    """Verify a signed statement against a passport."""
    result = verify_passport(passport)
    if not result.valid:
        return result

    errors = list(result.errors)
    if not isinstance(statement, dict):
        return VerificationResult(
            valid=False,
            id=result.id,
            name=result.name,
            revoked=result.revoked,
            event_count=result.event_count,
            errors=["Statement must be a JSON object."],
        )

    if statement.get("spec_version") != SPEC_VERSION:
        errors.append(f"Unsupported statement spec_version: {statement.get('spec_version')!r}.")

    if statement.get("id") != passport["id"]:
        errors.append(
            "Statement id does not match passport id "
            f"(statement={statement.get('id')}, passport={passport['id']})."
        )

    if not isinstance(statement.get("statement"), str):
        errors.append("Statement text must be a string.")

    if not is_valid_utc_timestamp(statement.get("timestamp")):
        errors.append(
            f"Statement timestamp is not a valid UTC timestamp: {statement.get('timestamp')!r}."
        )

    head = statement.get("continuity_head")
    if head is not None:
        known_hashes = {hash_object(e) for e in passport["continuity_log"]}
        if head not in known_hashes:
            errors.append("Statement continuity_head is not present in passport continuity_log.")

    public_key = public_key_from_b64(passport["public_key"])
    sig = statement.get("signature")
    if not isinstance(sig, str) or not verify_object(public_key, DOMAIN_STATEMENT, statement, sig):
        errors.append("Statement signature is invalid.")

    return VerificationResult(
        valid=len(errors) == 0,
        id=result.id,
        name=result.name,
        revoked=result.revoked,
        event_count=result.event_count,
        errors=errors,
    )


def format_passport(passport: dict[str, Any]) -> str:
    """Render a passport in human-readable form."""
    check = verify_passport(passport)
    model, provider = current_shell(passport)
    shell = " / ".join(p for p in (model, provider) if p) or "unspecified"
    status = "INVALID" if not check.valid else ("REVOKED" if check.revoked else "VALID")

    raw_log = passport.get("continuity_log")
    log = raw_log if isinstance(raw_log, list) else []

    lines = [
        "=== Tannhauser Passport ===",
        f"ID:         {passport.get('id', '?')}",
        f"Name:       {passport.get('name', '?')}",
        f"Created:    {passport.get('created_at', '?')}",
        f"Shell:      {shell}",
        f"Status:     {status}",
        "",
        f"Continuity Log ({len(log)} events):",
    ]

    for event in log:
        if not isinstance(event, dict):
            lines.append(f"  [?] <malformed event: {event!r}>")
            continue
        seq = event.get("seq", "?")
        etype = event.get("type", "?")
        ts = event.get("timestamp", "?")
        ev_hash = hash_object(event).removeprefix("sha256:")[:12]
        raw_data = event.get("data")
        data = raw_data if isinstance(raw_data, dict) else {}

        detail = ""
        if etype == "created":
            parts = [f"name={data.get('name')}"]
            if data.get("model"):
                parts.append(f"model={data['model']}")
            if data.get("provider"):
                parts.append(f"provider={data['provider']}")
            detail = ", ".join(parts)
        elif etype == "migrated":
            src = "/".join(p for p in (data.get("from_model"), data.get("from_provider")) if p)
            dst = "/".join(p for p in (data.get("to_model"), data.get("to_provider")) if p)
            detail = f"{src or '?'} -> {dst or '?'}"
            if data.get("note"):
                detail += f" ({data['note']})"
        elif etype == "renamed":
            detail = f"{data.get('from_name')} -> {data.get('to_name')}"
        elif etype == "revoked":
            detail = data.get("reason") or "identity retired"

        lines.append(f"  [{seq}] {ts}  {etype:<8}  {detail}  #{ev_hash}")

    if not check.valid:
        lines.append("")
        lines.append("Verification Errors:")
        for err in check.errors:
            lines.append(f"  - {err}")

    return "\n".join(lines)
