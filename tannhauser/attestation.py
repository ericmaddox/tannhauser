"""Memory attestation (SPEC v1.2): deterministic snapshots and verification."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Any, Sequence

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .crypto import compute_snapshot_hash, hash_object
from .passport import (
    DOMAIN_ATTESTATION,
    VerificationResult,
    _append_event,
    verify_passport,
)

__all__ = [
    "DOMAIN_ATTESTATION",
    "attest_memory",
    "compute_snapshot",
    "hash_file",
    "normalize_file_paths",
    "verify_attestation",
]


def hash_file(path: str | Path) -> str:
    """Compute the SHA-256 digest of a file's exact raw bytes."""
    h = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            h.update(chunk)
    return f"sha256:{h.hexdigest()}"


def normalize_file_paths(
    paths: Sequence[str | Path],
    *,
    base_dir: str | Path | None = None,
) -> list[tuple[str, Path]]:
    """Map input paths to deterministic POSIX relative names sorted by name."""
    if not paths:
        raise ValueError("At least one file path is required for attestation.")

    path_objs = [Path(p) for p in paths]
    normalized: list[tuple[str, Path]] = []

    if base_dir is not None:
        base = Path(base_dir).resolve()
        for p in path_objs:
            rel = p.resolve().relative_to(base).as_posix()
            normalized.append((rel, p))
    elif all(not p.is_absolute() for p in path_objs):
        for p in path_objs:
            rel = p.as_posix()
            while rel.startswith("./"):
                rel = rel[2:]
            if not rel or rel.startswith("../") or rel == "..":
                rel = p.name
            normalized.append((rel, p))
    else:
        resolved = [p.resolve() for p in path_objs]
        if len(resolved) == 1:
            normalized.append((path_objs[0].name, path_objs[0]))
        else:
            try:
                common = Path(os.path.commonpath([str(r) for r in resolved]))
                if common in resolved:
                    common = common.parent
                for orig, res in zip(path_objs, resolved):
                    normalized.append((res.relative_to(common).as_posix(), orig))
            except ValueError:
                for orig in path_objs:
                    normalized.append((orig.name, orig))

    seen: set[str] = set()
    for name, _ in normalized:
        if name in seen:
            raise ValueError(f"Duplicate file name in attestation set: {name!r}.")
        seen.add(name)

    normalized.sort(key=lambda item: item[0])
    return normalized


def compute_snapshot(
    paths: Sequence[str | Path],
    *,
    base_dir: str | Path | None = None,
) -> tuple[str, list[str], dict[str, str]]:
    """Compute (snapshot_hash, sorted_files, file_hashes) for the given files."""
    normalized = normalize_file_paths(paths, base_dir=base_dir)
    file_hashes: dict[str, str] = {}
    for name, path in normalized:
        if not path.is_file():
            raise FileNotFoundError(f"Attestation file not found: {path}")
        file_hashes[name] = hash_file(path)

    files = sorted(file_hashes.keys())
    snapshot_hash = compute_snapshot_hash(file_hashes)
    return snapshot_hash, files, file_hashes


def _latest_attestation(passport: dict[str, Any]) -> tuple[dict[str, Any] | None, int]:
    """Return (latest_attested_event, total_attestation_count)."""
    latest: dict[str, Any] | None = None
    count = 0
    for event in passport.get("continuity_log", []):
        if isinstance(event, dict) and event.get("type") == "attested":
            latest = event
            count += 1
    return latest, count


def attest_memory(
    passport: dict[str, Any],
    private_key: Ed25519PrivateKey,
    files: Sequence[str | Path],
    *,
    base_dir: str | Path | None = None,
    timestamp: str | None = None,
) -> dict[str, Any]:
    """Sign a deterministic memory snapshot and append an 'attested' event to the passport."""
    snapshot_hash, file_names, file_hashes = compute_snapshot(files, base_dir=base_dir)
    prev_event, _ = _latest_attestation(passport)
    prev_attestation = hash_object(prev_event) if prev_event is not None else None

    data: dict[str, Any] = {
        "snapshot_hash": snapshot_hash,
        "files": file_names,
        "file_hashes": file_hashes,
        "prev_attestation": prev_attestation,
    }
    return _append_event(passport, private_key, "attested", data, timestamp=timestamp)


def verify_attestation(
    passport: dict[str, Any],
    files: Sequence[str | Path],
    *,
    base_dir: str | Path | None = None,
) -> VerificationResult:
    """Verify a passport's attestation chain and check that the given files match the latest snapshot."""
    result = verify_passport(passport)
    if not result.valid:
        return result

    latest, count = _latest_attestation(passport)
    if latest is None:
        return VerificationResult(
            valid=True,
            id=result.id,
            name=result.name,
            revoked=result.revoked,
            event_count=result.event_count,
            attestation_count=0,
            errors=[],
            warnings=["No memory is attested on this passport."],
        )

    errors: list[str] = []
    warnings: list[str] = []

    if count == 1 and latest["data"].get("prev_attestation") is None:
        warnings.append(
            "Attestation chain has no prior history (1 attestation; first snapshot in chain)."
        )

    expected_hashes: dict[str, str] = latest["data"]["file_hashes"]
    expected_snapshot: str = latest["data"]["snapshot_hash"]

    try:
        normalized = normalize_file_paths(files, base_dir=base_dir)
    except ValueError as exc:
        errors.append(str(exc))
        return VerificationResult(
            valid=False,
            id=result.id,
            name=result.name,
            revoked=result.revoked,
            event_count=result.event_count,
            attestation_count=count,
            errors=errors,
            warnings=warnings,
        )

    provided_map = dict(normalized)
    actual_hashes: dict[str, str] = {}

    for name in sorted(expected_hashes.keys()):
        if name not in provided_map:
            errors.append(f"Missing attested file: {name}")
            continue
        path = provided_map[name]
        if not path.is_file():
            errors.append(f"Missing attested file on disk: {name}")
            continue
        digest = hash_file(path)
        actual_hashes[name] = digest
        if digest != expected_hashes[name]:
            errors.append(
                f"Modified memory file: {name} "
                f"(expected {expected_hashes[name][:19]}..., got {digest[:19]}...)"
            )

    for name, path in normalized:
        if name not in expected_hashes:
            if not path.is_file():
                errors.append(f"File not found on disk: {name}")
            else:
                errors.append(f"Unexpected file not in latest attestation: {name}")

    if not errors:
        actual_snapshot = compute_snapshot_hash(actual_hashes)
        if actual_snapshot != expected_snapshot:
            errors.append(
                f"Snapshot hash mismatch (expected {expected_snapshot}, got {actual_snapshot})."
            )

    return VerificationResult(
        valid=len(errors) == 0,
        id=result.id,
        name=result.name,
        revoked=result.revoked,
        event_count=result.event_count,
        attestation_count=count,
        errors=errors,
        warnings=warnings,
    )
