"""Pure-stdlib Shamir's Secret Sharing over GF(256) for Ed25519 keys."""

from __future__ import annotations

import secrets
from typing import Any, Sequence

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .crypto import (
    b64url_decode,
    b64url_encode,
    derive_did,
    private_key_from_raw,
    private_key_to_raw,
    utc_now,
)
from .passport import SPEC_VERSION_V11, verify_passport

SHARE_DOC_TYPE = "shamir_share"


def gf_mul(a: int, b: int) -> int:
    """Multiply two elements in GF(2^8) with irreducible polynomial 0x11B."""
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def gf_pow(a: int, exp: int) -> int:
    """Exponentiate an element in GF(256)."""
    result = 1
    base = a
    e = exp
    while e > 0:
        if e & 1:
            result = gf_mul(result, base)
        base = gf_mul(base, base)
        e >>= 1
    return result


def gf_inv(a: int) -> int:
    """Return the multiplicative inverse of a non-zero element in GF(256)."""
    if a == 0:
        raise ZeroDivisionError("Cannot invert 0 in GF(256).")
    return gf_pow(a, 254)


def gf_div(a: int, b: int) -> int:
    """Divide a by b in GF(256)."""
    return gf_mul(a, gf_inv(b))


def split_secret(
    secret: bytes,
    shares: int,
    threshold: int,
) -> list[tuple[int, bytes]]:
    """Split a byte secret into `shares` shares with `threshold` required to reconstruct."""
    if not secret:
        raise ValueError("Secret must be non-empty.")
    if not (2 <= threshold <= shares <= 255):
        raise ValueError("Require 2 <= threshold <= shares <= 255.")

    out = [bytearray(len(secret)) for _ in range(shares)]
    for byte_idx, secret_byte in enumerate(secret):
        coeffs = [secret_byte] + [secrets.randbelow(256) for _ in range(threshold - 1)]
        for x in range(1, shares + 1):
            y = 0
            for coeff in reversed(coeffs):
                y = gf_mul(y, x) ^ coeff
            out[x - 1][byte_idx] = y

    return [(x, bytes(out[x - 1])) for x in range(1, shares + 1)]


def reconstruct_secret(shares: Sequence[tuple[int, bytes]]) -> bytes:
    """Reconstruct a byte secret from GF(256) Shamir shares via Lagrange interpolation at x=0."""
    if len(shares) < 2:
        raise ValueError("At least 2 shares are required to reconstruct a secret.")

    xs: list[int] = []
    seen: set[int] = set()
    length: int | None = None
    for x, data in shares:
        if type(x) is not int or not (1 <= x <= 255):
            raise ValueError(f"Invalid share index: {x!r} (must be integer 1..255).")
        if x in seen:
            raise ValueError(f"Duplicate share index: {x}.")
        seen.add(x)
        xs.append(x)
        if length is None:
            length = len(data)
            if length == 0:
                raise ValueError("Share data must be non-empty.")
        elif len(data) != length:
            raise ValueError("All shares must have the same byte length.")

    assert length is not None
    lambdas: list[int] = []
    for i, xi in enumerate(xs):
        num = 1
        den = 1
        for j, xj in enumerate(xs):
            if i != j:
                num = gf_mul(num, xj)
                den = gf_mul(den, xj ^ xi)
        lambdas.append(gf_div(num, den))

    secret = bytearray(length)
    for pos in range(length):
        acc = 0
        for (_, data), lam in zip(shares, lambdas):
            acc ^= gf_mul(data[pos], lam)
        secret[pos] = acc

    return bytes(secret)


def split_key(
    passport: dict[str, Any],
    private_key: Ed25519PrivateKey,
    *,
    shares: int = 5,
    threshold: int = 3,
    timestamp: str | None = None,
) -> list[dict[str, Any]]:
    """Split a verified passport's Ed25519 private key into JSON share documents."""
    check = verify_passport(passport)
    if not check.valid:
        raise ValueError(f"Cannot split key for invalid passport: {'; '.join(check.errors)}")
    expected_did = derive_did(private_key.public_key())
    if passport["id"] != expected_did:
        raise ValueError(
            "Private key does not match passport id "
            f"(key={expected_did}, passport={passport['id']})."
        )

    raw_key = private_key_to_raw(private_key)
    raw_shares = split_secret(raw_key, shares=shares, threshold=threshold)
    created_at = timestamp or utc_now()

    return [
        {
            "spec_version": SPEC_VERSION_V11,
            "type": SHARE_DOC_TYPE,
            "id": passport["id"],
            "index": idx,
            "threshold": threshold,
            "total_shares": shares,
            "share": b64url_encode(data),
            "created_at": created_at,
        }
        for idx, data in raw_shares
    ]


def resurrect_key(
    share_docs: Sequence[dict[str, Any]],
    passport: dict[str, Any],
) -> Ed25519PrivateKey:
    """Reconstruct an Ed25519 private key from share docs and verify its DID matches passport."""
    check = verify_passport(passport)
    if not check.valid:
        raise ValueError(f"Cannot resurrect against invalid passport: {'; '.join(check.errors)}")

    if not share_docs:
        raise ValueError("No shares provided.")

    target_did = passport["id"]
    threshold: int | None = None
    parsed: list[tuple[int, bytes]] = []

    for i, doc in enumerate(share_docs):
        if not isinstance(doc, dict):
            raise ValueError(f"Share #{i + 1} is not a JSON object.")
        if doc.get("type") != SHARE_DOC_TYPE:
            raise ValueError(f"Share #{i + 1} has invalid type: {doc.get('type')!r}.")
        if doc.get("id") != target_did:
            raise ValueError(
                f"Share #{i + 1} belongs to {doc.get('id')!r}, not {target_did!r}."
            )
        doc_threshold = doc.get("threshold")
        if type(doc_threshold) is not int or doc_threshold < 2:
            raise ValueError(f"Share #{i + 1} has invalid threshold: {doc_threshold!r}.")
        if threshold is None:
            threshold = doc_threshold
        elif doc_threshold != threshold:
            raise ValueError("Shares disagree on threshold.")

        idx = doc.get("index")
        raw_share = b64url_decode(doc.get("share", ""))
        if len(raw_share) != 32:
            raise ValueError(f"Share #{i + 1} must decode to 32 bytes.")
        parsed.append((idx, raw_share))

    assert threshold is not None
    if len(parsed) < threshold:
        raise ValueError(
            f"Insufficient shares: got {len(parsed)}, but threshold requires at least {threshold}."
        )

    raw_key = reconstruct_secret(parsed)
    private_key = private_key_from_raw(raw_key)
    derived_did = derive_did(private_key.public_key())
    if derived_did != target_did:
        raise ValueError(
            "Reconstructed key DID does not match passport id "
            f"(reconstructed={derived_did}, expected={target_did}). "
            "Refusing to write key — one or more shares may be corrupted or mismatched."
        )

    return private_key
