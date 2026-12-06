"""Passphrase-encrypted key export and import (scrypt + AES-256-GCM)."""

from __future__ import annotations

import os
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .crypto import (
    b64url_decode,
    b64url_encode,
    derive_did,
    is_valid_did,
    private_key_from_pem,
    private_key_to_pem,
    utc_now,
)
from .passport import SPEC_VERSION_V11, verify_passport

BACKUP_DOC_TYPE = "encrypted_key_backup"
BACKUP_AAD_PREFIX = "tannhauser:backup:v1\n"
DEFAULT_SCRYPT_N = 2**17
DEFAULT_SCRYPT_R = 8
DEFAULT_SCRYPT_P = 1


def _derive_aes_key(passphrase: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    kdf = Scrypt(salt=salt, length=32, n=n, r=r, p=p)
    return kdf.derive(passphrase.encode("utf-8"))


def export_encrypted_key(
    passport: dict[str, Any],
    private_key: Ed25519PrivateKey,
    passphrase: str,
    *,
    timestamp: str | None = None,
    scrypt_n: int = DEFAULT_SCRYPT_N,
    scrypt_r: int = DEFAULT_SCRYPT_R,
    scrypt_p: int = DEFAULT_SCRYPT_P,
) -> dict[str, Any]:
    """Encrypt the PKCS#8 PEM private key using scrypt + AES-256-GCM."""
    check = verify_passport(passport)
    if not check.valid:
        raise ValueError(f"Cannot export key for invalid passport: {'; '.join(check.errors)}")
    if not isinstance(passphrase, str) or not passphrase:
        raise ValueError("Passphrase must be a non-empty string.")

    expected_did = derive_did(private_key.public_key())
    if passport["id"] != expected_did:
        raise ValueError(
            "Private key does not match passport id "
            f"(key={expected_did}, passport={passport['id']})."
        )

    salt = os.urandom(16)
    nonce = os.urandom(12)
    aes_key = _derive_aes_key(passphrase, salt, scrypt_n, scrypt_r, scrypt_p)
    aad = f"{BACKUP_AAD_PREFIX}{passport['id']}".encode("utf-8")
    ciphertext = AESGCM(aes_key).encrypt(nonce, private_key_to_pem(private_key), aad)

    return {
        "spec_version": SPEC_VERSION_V11,
        "type": BACKUP_DOC_TYPE,
        "id": passport["id"],
        "kdf": "scrypt",
        "kdf_params": {
            "n": scrypt_n,
            "r": scrypt_r,
            "p": scrypt_p,
        },
        "cipher": "aes-256-gcm",
        "salt": b64url_encode(salt),
        "nonce": b64url_encode(nonce),
        "ciphertext": b64url_encode(ciphertext),
        "created_at": timestamp or utc_now(),
    }


def import_encrypted_key(
    backup: dict[str, Any],
    passphrase: str,
    *,
    passport: dict[str, Any] | None = None,
) -> Ed25519PrivateKey:
    """Decrypt an encrypted key backup and verify its DID before returning the key."""
    if not isinstance(backup, dict):
        raise ValueError("Backup must be a JSON object.")
    if backup.get("spec_version") != SPEC_VERSION_V11:
        raise ValueError(f"Unsupported backup spec_version: {backup.get('spec_version')!r}.")
    if backup.get("type") != BACKUP_DOC_TYPE:
        raise ValueError(f"Invalid backup type: {backup.get('type')!r}.")
    if backup.get("kdf") != "scrypt" or backup.get("cipher") != "aes-256-gcm":
        raise ValueError("Unsupported backup KDF or cipher.")

    backup_id = backup.get("id")
    if not is_valid_did(backup_id):
        raise ValueError(f"Backup has invalid id: {backup_id!r}.")

    if passport is not None:
        check = verify_passport(passport)
        if not check.valid:
            raise ValueError(f"Cannot import against invalid passport: {'; '.join(check.errors)}")
        if passport["id"] != backup_id:
            raise ValueError(
                f"Backup id ({backup_id}) does not match passport id ({passport['id']})."
            )

    if not isinstance(passphrase, str) or not passphrase:
        raise ValueError("Passphrase must be a non-empty string.")

    params = backup.get("kdf_params")
    if not isinstance(params, dict):
        raise ValueError("Missing or invalid kdf_params.")
    try:
        n = int(params["n"])
        r = int(params["r"])
        p = int(params["p"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(f"Invalid scrypt kdf_params: {exc}") from exc

    salt = b64url_decode(backup.get("salt", ""))
    nonce = b64url_decode(backup.get("nonce", ""))
    ciphertext = b64url_decode(backup.get("ciphertext", ""))
    if len(salt) != 16 or len(nonce) != 12:
        raise ValueError("Invalid salt or nonce length in backup.")

    aes_key = _derive_aes_key(passphrase, salt, n, r, p)
    aad = f"{BACKUP_AAD_PREFIX}{backup_id}".encode("utf-8")
    try:
        pem = AESGCM(aes_key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise ValueError("Decryption failed: wrong passphrase or corrupted backup.") from exc

    private_key = private_key_from_pem(pem)
    derived_did = derive_did(private_key.public_key())
    if derived_did != backup_id:
        raise ValueError(
            "Restored key DID does not match backup id "
            f"(restored={derived_did}, expected={backup_id})."
        )
    if passport is not None and derived_did != passport["id"]:
        raise ValueError(
            "Restored key DID does not match passport id "
            f"(restored={derived_did}, expected={passport['id']})."
        )

    return private_key
