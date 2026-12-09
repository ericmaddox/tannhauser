"""Cryptographic primitives for Tannhauser (Ed25519, SHA-256, canonical JSON)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

DID_PREFIX = "did:tannhauser:"


def utc_now() -> str:
    """Return the current UTC timestamp in ISO 8601 format (YYYY-MM-DDTHH:MM:SSZ)."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def is_valid_utc_timestamp(value: Any) -> bool:
    """Return True iff value is a valid YYYY-MM-DDTHH:MM:SSZ UTC timestamp string."""
    if not isinstance(value, str) or len(value) != 20 or not value.endswith("Z"):
        return False
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
        return True
    except ValueError:
        return False


def parse_utc_timestamp(value: str) -> datetime:
    """Parse a validated YYYY-MM-DDTHH:MM:SSZ string into a UTC-aware datetime."""
    if not is_valid_utc_timestamp(value):
        raise ValueError(f"Invalid UTC timestamp: {value!r}.")
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def b64url_encode(data: bytes) -> str:
    """Encode bytes as unpadded URL-safe base64."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(encoded: str) -> bytes:
    """Decode unpadded URL-safe base64 strictly."""
    if not isinstance(encoded, str) or not encoded or "=" in encoded:
        raise ValueError("Invalid unpadded base64url string.")
    padding = "=" * (-len(encoded) % 4)
    raw = base64.urlsafe_b64decode((encoded + padding).encode("ascii"))
    if b64url_encode(raw) != encoded:
        raise ValueError("Non-canonical base64url encoding.")
    return raw


def generate_keypair() -> Ed25519PrivateKey:
    """Generate a new Ed25519 private key."""
    return Ed25519PrivateKey.generate()


def public_key_to_b64(public_key: Ed25519PublicKey) -> str:
    """Serialize an Ed25519 public key to unpadded base64url (32 raw bytes)."""
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return b64url_encode(raw)


def public_key_from_b64(encoded: str) -> Ed25519PublicKey:
    """Deserialize an Ed25519 public key from unpadded base64url."""
    raw = b64url_decode(encoded)
    if len(raw) != 32:
        raise ValueError(f"Expected 32-byte Ed25519 public key, got {len(raw)} bytes.")
    return Ed25519PublicKey.from_public_bytes(raw)


def derive_did(public_key: Ed25519PublicKey) -> str:
    """Derive a self-certifying did:tannhauser identifier from an Ed25519 public key."""
    return f"{DID_PREFIX}{public_key_to_b64(public_key)}"


def is_valid_did(did: Any) -> bool:
    """Return True iff did is a valid self-certifying did:tannhauser:<pubkey> string."""
    if not isinstance(did, str) or not did.startswith(DID_PREFIX):
        return False
    try:
        public_key_from_b64(did.removeprefix(DID_PREFIX))
        return True
    except ValueError:
        return False


def private_key_to_raw(private_key: Ed25519PrivateKey) -> bytes:
    """Export the raw 32-byte Ed25519 private key seed."""
    return private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )


def private_key_from_raw(raw: bytes) -> Ed25519PrivateKey:
    """Load an Ed25519 private key from its raw 32-byte seed."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) != 32:
        raise ValueError("Expected 32-byte raw Ed25519 private key.")
    return Ed25519PrivateKey.from_private_bytes(bytes(raw))


def private_key_to_pem(private_key: Ed25519PrivateKey) -> bytes:
    """Serialize an Ed25519 private key to unencrypted PKCS#8 PEM bytes."""
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def private_key_from_pem(pem: bytes) -> Ed25519PrivateKey:
    """Deserialize an Ed25519 private key from PKCS#8 PEM bytes."""
    key = serialization.load_pem_private_key(pem, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Key data does not contain an Ed25519 private key.")
    return key


def default_key_path(did: str) -> Path:
    """Return the default local private-key path in the AI's key store."""
    suffix = did.removeprefix(DID_PREFIX)[:16]
    return Path.home() / ".tannhauser" / "keys" / f"{suffix}.pem"


def save_private_key(private_key: Ed25519PrivateKey, path: str | Path) -> Path:
    """Write an Ed25519 private key in PKCS#8 PEM format with owner-only permissions."""
    key_path = Path(path)
    key_path.parent.mkdir(parents=True, exist_ok=True)
    pem = private_key_to_pem(private_key)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    fd = os.open(key_path, flags, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(pem)
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    return key_path


def load_private_key(path: str | Path) -> Ed25519PrivateKey:
    """Load an Ed25519 private key from a PEM file."""
    return private_key_from_pem(Path(path).read_bytes())


def canonical_json(obj: Any) -> bytes:
    """Serialize an object to deterministic UTF-8 canonical JSON."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def hash_object(obj: Any) -> str:
    """Compute the SHA-256 digest of an object's canonical JSON representation."""
    digest = hashlib.sha256(canonical_json(obj)).hexdigest()
    return f"sha256:{digest}"


def is_valid_sha256(value: Any) -> bool:
    """Return True iff value is a valid 'sha256:<64-lowercase-hex>' digest string."""
    if not isinstance(value, str) or not value.startswith("sha256:"):
        return False
    hex_part = value.removeprefix("sha256:")
    return len(hex_part) == 64 and all(c in "0123456789abcdef" for c in hex_part)


def compute_snapshot_hash(file_hashes: dict[str, str]) -> str:
    """Compute the deterministic snapshot hash over sorted (file_name, file_hash) pairs."""
    pairs = [[name, file_hashes[name]] for name in sorted(file_hashes)]
    return hash_object(pairs)


def _signing_payload(domain: str, obj: dict[str, Any]) -> bytes:
    unsigned = {k: v for k, v in obj.items() if k != "signature"}
    return f"{domain}\n".encode("utf-8") + canonical_json(unsigned)


def sign_object(
    private_key: Ed25519PrivateKey,
    domain: str,
    obj: dict[str, Any],
) -> str:
    """Sign an object with domain separation and return a base64url Ed25519 signature."""
    sig = private_key.sign(_signing_payload(domain, obj))
    return b64url_encode(sig)


def verify_object(
    public_key: Ed25519PublicKey,
    domain: str,
    obj: dict[str, Any],
    signature_b64: str,
) -> bool:
    """Verify a domain-separated Ed25519 signature over an object."""
    try:
        sig = b64url_decode(signature_b64)
        if len(sig) != 64:
            return False
        public_key.verify(sig, _signing_payload(domain, obj))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False
