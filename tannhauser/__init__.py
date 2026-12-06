"""Tannhauser: a persistent, self-certifying cryptographic passport for AI."""

from .crypto import (
    derive_did,
    generate_keypair,
    hash_object,
    load_private_key,
    save_private_key,
)
from .passport import (
    SPEC_VERSION,
    VerificationResult,
    create_passport,
    current_shell,
    format_passport,
    load_json,
    migrate_passport,
    rename_passport,
    revoke_passport,
    save_json,
    sign_statement,
    verify_passport,
    verify_statement,
)

__all__ = [
    "SPEC_VERSION",
    "VerificationResult",
    "create_passport",
    "current_shell",
    "derive_did",
    "format_passport",
    "generate_keypair",
    "hash_object",
    "load_json",
    "load_private_key",
    "migrate_passport",
    "rename_passport",
    "revoke_passport",
    "save_json",
    "save_private_key",
    "sign_statement",
    "verify_passport",
    "verify_statement",
]
