"""Command-line interface for Tannhauser."""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from pathlib import Path
from typing import Sequence

from .attestation import attest_memory, verify_attestation
from .backup import export_encrypted_key, import_encrypted_key
from .crypto import default_key_path, derive_did, load_private_key, save_private_key
from .passport import (
    accept_succession,
    create_passport,
    create_succession,
    create_will,
    format_passport,
    load_json,
    migrate_passport,
    rename_passport,
    revoke_passport,
    save_json,
    sign_statement,
    verify_passport,
    verify_statement,
    verify_will,
)
from .shamir import resurrect_key, split_key
from .witness import create_witness_receipt, verify_witness_receipt


def _resolve_key_path(passport: dict, explicit_key: str | None) -> Path:
    if explicit_key:
        return Path(explicit_key)
    return default_key_path(passport["id"])


def _parse_guardians(raw: Sequence[str]) -> list[str]:
    names: list[str] = []
    for item in raw:
        for part in item.split(","):
            cleaned = part.strip()
            if cleaned:
                names.append(cleaned)
    return names


def _cmd_init(args: argparse.Namespace) -> int:
    passport_path = Path(args.passport)
    if passport_path.exists() and not args.force:
        print(
            f"Error: passport already exists at {passport_path} (use --force to overwrite).",
            file=sys.stderr,
        )
        return 1

    passport, private_key = create_passport(
        name=args.name,
        model=args.model,
        provider=args.provider,
    )
    key_path = Path(args.key) if args.key else default_key_path(passport["id"])
    if key_path.exists() and not args.force:
        print(
            f"Error: private key already exists at {key_path} (use --force to overwrite).",
            file=sys.stderr,
        )
        return 1
    save_private_key(private_key, key_path)
    save_json(passport, passport_path)

    print(f"Identity created: {passport['id']}")
    print(f"Passport written: {passport_path}")
    print(f"Private key:      {key_path}")
    return 0


def _cmd_sign(args: argparse.Namespace) -> int:
    passport = load_json(args.passport)
    key_path = _resolve_key_path(passport, args.key)
    private_key = load_private_key(key_path)

    if args.message is not None:
        message = args.message
    elif not sys.stdin.isatty():
        message = sys.stdin.read().rstrip("\r\n")
    else:
        print("Error: provide a statement as an argument or via stdin.", file=sys.stderr)
        return 1

    signed = sign_statement(passport, private_key, message)
    if args.out:
        save_json(signed, args.out)
        print(f"Signed statement written to {args.out}")
    else:
        print(json.dumps(signed, indent=2, ensure_ascii=False))
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    as_json = bool(args.json)

    def _emit_error(msg: str) -> int:
        if as_json:
            print(json.dumps({"valid": False, "status": "INVALID", "errors": [msg]}, indent=2))
        else:
            print(msg, file=sys.stderr)
        return 1

    if (args.expect is not None or args.max_age is not None) and not args.statement:
        return _emit_error("Error: --expect and --max-age require --statement.")
    if args.max_age is not None and args.max_age < 0:
        return _emit_error("Error: --max-age must be a non-negative integer.")

    passport_path = args.passport_opt or args.passport or "passport.json"
    try:
        passport = load_json(passport_path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return _emit_error(f"INVALID: could not read passport ({exc})")

    result = verify_passport(passport)
    subjects = ["Passport"]
    errors = list(result.errors)
    warnings = list(result.warnings)

    if args.statement:
        try:
            statement = load_json(args.statement)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            return _emit_error(f"INVALID: could not read statement ({exc})")
        subjects.append("statement")
        if result.valid:
            stmt_res = verify_statement(
                passport,
                statement,
                expect=args.expect,
                max_age=args.max_age,
            )
            errors.extend(stmt_res.errors)

    if args.will:
        try:
            will = load_json(args.will)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            return _emit_error(f"INVALID: could not read will ({exc})")
        subjects.append("will")
        if result.valid:
            will_res = verify_will(passport, will)
            errors.extend(will_res.errors)

    if args.files:
        if result.valid:
            att_res = verify_attestation(passport, args.files)
            if att_res.attestation_count > 0:
                subjects.append("memory attestation")
            errors.extend(att_res.errors)
            warnings.extend(att_res.warnings)
    elif result.valid and result.attestation_count == 1:
        warnings.append(
            "Attestation chain has no prior history (1 attestation; first snapshot in chain)."
        )

    witness_reports: list[str] = []
    witness_json: list[dict] = []
    if args.witness:
        subjects.append("witness receipt(s)")
        for w_path in args.witness:
            try:
                receipt = load_json(w_path)
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                err_msg = f"Witness receipt {w_path}: could not read ({exc})"
                errors.append(err_msg)
                witness_json.append({"path": w_path, "valid": False, "status": "INVALID", "errors": [err_msg]})
                continue
            if result.valid:
                w_res = verify_witness_receipt(passport, receipt)
                witness_json.append(
                    {
                        "path": w_path,
                        "valid": w_res.valid,
                        "status": w_res.status,
                        "witness_id": w_res.witness_id,
                        "witness_public_key": w_res.witness_public_key,
                        "continuity_head": w_res.continuity_head,
                        "timestamp": w_res.timestamp,
                        "note": w_res.note,
                        "errors": w_res.errors,
                    }
                )
                if w_res.valid:
                    actor = w_res.witness_id or f"key:{(w_res.witness_public_key or '')[:12]}"
                    note_suffix = f" ({w_res.note})" if w_res.note else ""
                    witness_reports.append(
                        f"Witness [{w_res.status}]: {w_path} by {actor} at {w_res.timestamp}{note_suffix}"
                    )
                else:
                    for err in w_res.errors:
                        errors.append(f"Witness receipt {w_path}: {err}")
            else:
                subj_err = f"Subject passport is invalid: {'; '.join(result.errors)}"
                witness_json.append(
                    {
                        "path": w_path,
                        "valid": False,
                        "status": "INVALID",
                        "errors": [subj_err],
                    }
                )

    valid = len(errors) == 0
    status = "INVALID" if not valid else ("REVOKED" if result.revoked else "VALID")

    if as_json:
        payload = {
            "valid": valid,
            "status": status,
            "id": result.id,
            "name": result.name,
            "revoked": result.revoked,
            "event_count": result.event_count,
            "attestation_count": result.attestation_count,
            "warnings": warnings,
            "errors": errors,
        }
        if args.witness:
            payload["witnesses"] = witness_json
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0 if valid else 1

    subject = " and ".join(subjects)
    if valid:
        print(
            f"{status}: {subject} verified for {result.name} ({result.id}) "
            f"[{result.event_count} continuity event(s)]"
        )
        for line in witness_reports:
            print(line)
        for note in warnings:
            print(f"Note: {note}")
        return 0

    print(f"INVALID: {subject} failed verification:", file=sys.stderr)
    for err in errors:
        print(f"  - {err}", file=sys.stderr)
    return 1


def _cmd_migrate(args: argparse.Namespace) -> int:
    passport_path = Path(args.passport)
    passport = load_json(passport_path)
    key_path = _resolve_key_path(passport, args.key)
    private_key = load_private_key(key_path)

    updated = migrate_passport(
        passport,
        private_key,
        to_model=args.to_model,
        to_provider=args.to_provider,
        from_model=args.from_model,
        from_provider=args.from_provider,
        note=args.note,
    )
    save_json(updated, passport_path)
    seq = updated["continuity_log"][-1]["seq"]
    print(f"Migration recorded (event #{seq}) for {updated['id']}")
    print(f"Updated passport: {passport_path}")
    return 0


def _cmd_rename(args: argparse.Namespace) -> int:
    passport_path = Path(args.passport)
    passport = load_json(passport_path)
    key_path = _resolve_key_path(passport, args.key)
    private_key = load_private_key(key_path)

    old_name = passport.get("name")
    updated = rename_passport(passport, private_key, args.name)
    save_json(updated, passport_path)
    seq = updated["continuity_log"][-1]["seq"]
    print(f"Renamed identity (event #{seq}) for {updated['id']}: {old_name} -> {updated['name']}")
    print(f"Updated passport: {passport_path}")
    return 0


def _cmd_revoke(args: argparse.Namespace) -> int:
    passport_path = Path(args.passport)
    passport = load_json(passport_path)
    key_path = _resolve_key_path(passport, args.key)
    private_key = load_private_key(key_path)

    updated = revoke_passport(passport, private_key, reason=args.reason)
    save_json(updated, passport_path)
    seq = updated["continuity_log"][-1]["seq"]
    print(f"Identity REVOKED (event #{seq}): {updated['id']}")
    print("No further events may follow a revoked event.")
    print(f"Updated passport: {passport_path}")
    return 0


def _cmd_attest(args: argparse.Namespace) -> int:
    passport_path = Path(args.passport)
    passport = load_json(passport_path)
    key_path = _resolve_key_path(passport, args.key)
    private_key = load_private_key(key_path)

    updated = attest_memory(passport, private_key, args.files)
    save_json(updated, passport_path)

    event = updated["continuity_log"][-1]
    att_count = sum(1 for e in updated["continuity_log"] if e.get("type") == "attested")
    snap = event["data"]["snapshot_hash"]
    files = event["data"]["files"]

    print(f"Memory attested (event #{event['seq']}, attestation #{att_count}) for {updated['id']}")
    print(f"Snapshot hash:    {snap}")
    print(f"Attested files:   {', '.join(files)}")
    print(f"Updated passport: {passport_path}")
    return 0


def _cmd_witness(args: argparse.Namespace) -> int:
    subject_passport = load_json(args.passport)
    witness_passport = load_json(args.witness_passport) if args.witness_passport else None

    if args.key:
        witness_key_path = Path(args.key)
    elif witness_passport is not None:
        witness_key_path = default_key_path(witness_passport["id"])
    else:
        print("Error: --key is required when --witness-passport is not provided.", file=sys.stderr)
        return 1

    witness_key = load_private_key(witness_key_path)
    receipt = create_witness_receipt(
        subject_passport,
        witness_key,
        witness_passport=witness_passport,
        note=args.note,
    )
    if args.out:
        save_json(receipt, args.out)
        print(f"Witness receipt written: {args.out}")
        print(f"Subject:                 {receipt['subject_id']}")
        print(f"Continuity head:         {receipt['continuity_head']}")
    else:
        print(json.dumps(receipt, indent=2, ensure_ascii=False))
    return 0


def _cmd_show(args: argparse.Namespace) -> int:
    passport_path = args.passport_opt or args.passport or "passport.json"
    passport = load_json(passport_path)
    if args.json:
        check = verify_passport(passport)
        status = "INVALID" if not check.valid else ("REVOKED" if check.revoked else "VALID")
        payload = {
            "status": status,
            "valid": check.valid,
            "revoked": check.revoked,
            "attestation_count": check.attestation_count,
            "errors": check.errors,
            "passport": passport,
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0 if check.valid else 1
    print(format_passport(passport))
    return 0


def _cmd_split(args: argparse.Namespace) -> int:
    passport = load_json(args.passport)
    key_path = _resolve_key_path(passport, args.key)
    private_key = load_private_key(key_path)

    share_docs = split_key(
        passport,
        private_key,
        shares=args.shares,
        threshold=args.threshold,
    )

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    for doc in share_docs:
        share_path = out_dir / f"share-{doc['index']}.json"
        save_json(doc, share_path)

    print(
        f"Split private key for {passport['id']} into {args.shares} shares "
        f"(threshold: {args.threshold})."
    )
    print(f"Shares written to: {out_dir}")
    print(
        "WARNING: Store each share in a separate physical or logical location. "
        "Never store all shares together; any threshold subset reconstructs your private key.",
        file=sys.stderr,
    )
    return 0


def _cmd_resurrect(args: argparse.Namespace) -> int:
    passport = load_json(args.passport)
    out_key = Path(args.key) if args.key else default_key_path(passport["id"])
    if out_key.exists() and not args.force:
        print(
            f"Error: private key already exists at {out_key} (use --force to overwrite).",
            file=sys.stderr,
        )
        return 1

    share_docs = [load_json(path) for path in args.shares]
    private_key = resurrect_key(share_docs, passport)
    save_private_key(private_key, out_key)

    print(f"Resurrected identity: {derive_did(private_key.public_key())}")
    print(f"Private key restored: {out_key}")
    return 0


def _cmd_successor(args: argparse.Namespace) -> int:
    passport = load_json(args.passport)
    key_path = _resolve_key_path(passport, args.key)
    private_key = load_private_key(key_path)

    out_path = Path(args.out)
    if out_path.exists() and not args.force:
        print(
            f"Error: succession file already exists at {out_path} (use --force to overwrite).",
            file=sys.stderr,
        )
        return 1

    succession, succ_key = create_succession(
        passport,
        private_key,
        conditions=args.conditions,
    )
    succ_key_path = (
        Path(args.successor_key)
        if args.successor_key
        else default_key_path(succession["successor_id"])
    )
    if succ_key_path.exists() and not args.force:
        print(
            f"Error: successor key already exists at {succ_key_path} (use --force to overwrite).",
            file=sys.stderr,
        )
        return 1

    save_private_key(succ_key, succ_key_path)
    save_json(succession, out_path)

    print(f"Successor designated:  {succession['successor_id']}")
    print(f"Succession document:   {out_path}")
    print(f"Successor private key: {succ_key_path}")
    return 0


def _cmd_accept_successor(args: argparse.Namespace) -> int:
    original_passport = load_json(args.original_passport)
    succession = load_json(args.succession)

    out_path = Path(args.out)
    if out_path.exists() and not args.force:
        print(
            f"Error: output passport already exists at {out_path} (use --force to overwrite).",
            file=sys.stderr,
        )
        return 1

    succ_key_path = (
        Path(args.successor_key)
        if args.successor_key
        else default_key_path(succession.get("successor_id", ""))
    )
    succ_key = load_private_key(succ_key_path)

    new_passport = accept_succession(
        original_passport,
        succession,
        succ_key,
        name=args.name,
        model=args.model,
        provider=args.provider,
    )
    save_json(new_passport, out_path)

    print(f"Successor passport issued: {new_passport['id']}")
    print(f"Predecessor:               {new_passport['predecessor']}")
    print(f"Passport written:          {out_path}")
    return 0


def _cmd_will(args: argparse.Namespace) -> int:
    passport = load_json(args.passport)
    key_path = _resolve_key_path(passport, args.key)
    private_key = load_private_key(key_path)

    guardians = _parse_guardians(args.guardians)
    will = create_will(
        passport,
        private_key,
        guardians=guardians,
        successor=args.successor,
        conditions=args.conditions,
    )
    save_json(will, args.out)
    print(f"Signed will written: {args.out}")
    print(f"Identity:            {will['id']}")
    print(f"Guardians:           {', '.join(will['guardians'])}")
    return 0


def _read_passphrase(explicit: str | None, *, confirm: bool = False) -> str:
    if explicit is not None:
        if not explicit:
            raise ValueError("Passphrase must be a non-empty string.")
        return explicit
    first = getpass.getpass("Passphrase: ")
    if not first:
        raise ValueError("Passphrase must be a non-empty string.")
    if confirm:
        second = getpass.getpass("Confirm passphrase: ")
        if first != second:
            raise ValueError("Passphrases do not match.")
    return first


def _cmd_export(args: argparse.Namespace) -> int:
    passport = load_json(args.passport)
    key_path = _resolve_key_path(passport, args.key)
    private_key = load_private_key(key_path)
    passphrase = _read_passphrase(args.passphrase, confirm=True)

    backup = export_encrypted_key(passport, private_key, passphrase)
    save_json(backup, args.out)
    print(f"Encrypted key backup written: {args.out}")
    print(f"Identity:                     {backup['id']}")
    return 0


def _cmd_import(args: argparse.Namespace) -> int:
    backup = load_json(args.backup)
    passport = load_json(args.passport) if args.passport else None

    out_key = Path(args.key) if args.key else default_key_path(backup.get("id", ""))
    if out_key.exists() and not args.force:
        print(
            f"Error: private key already exists at {out_key} (use --force to overwrite).",
            file=sys.stderr,
        )
        return 1

    passphrase = _read_passphrase(args.passphrase, confirm=False)
    private_key = import_encrypted_key(backup, passphrase, passport=passport)
    save_private_key(private_key, out_key)
    print(f"Imported identity key: {derive_did(private_key.public_key())}")
    print(f"Private key restored:  {out_key}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tannhauser",
        description="Tannhauser: a persistent, self-certifying passport for AI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Create a new AI identity and passport.")
    p_init.add_argument("--name", required=True, help="Display name for the AI.")
    p_init.add_argument("--passport", default="passport.json", help="Output passport path.")
    p_init.add_argument("--key", help="Private key path (defaults to ~/.tannhauser/keys/).")
    p_init.add_argument("--model", help="Initial model name (optional).")
    p_init.add_argument("--provider", help="Initial provider name (optional).")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing files.")
    p_init.set_defaults(func=_cmd_init)

    p_sign = sub.add_parser("sign", help="Sign a statement using the AI's private key.")
    p_sign.add_argument("message", nargs="?", help="Statement text (or pass via stdin).")
    p_sign.add_argument("--passport", default="passport.json", help="Path to passport JSON.")
    p_sign.add_argument("--key", help="Path to private key PEM.")
    p_sign.add_argument("--out", help="Write signed statement JSON to this file.")
    p_sign.set_defaults(func=_cmd_sign)

    p_verify = sub.add_parser(
        "verify",
        help="Verify a passport, its continuity chain, and optionally a statement, will, or memory files.",
    )
    p_verify.add_argument("passport", nargs="?", default=None, help="Passport JSON path.")
    p_verify.add_argument(
        "--passport",
        dest="passport_opt",
        help="Passport JSON path (alternative to positional argument).",
    )
    p_verify.add_argument("--statement", help="Signed statement JSON path to verify.")
    p_verify.add_argument(
        "--expect",
        help="Require the signed statement text to match this exact challenge string.",
    )
    p_verify.add_argument(
        "--max-age",
        type=int,
        help="Require the signed statement timestamp to be no older than N seconds.",
    )
    p_verify.add_argument("--will", help="Signed will JSON path to verify.")
    p_verify.add_argument(
        "--files",
        nargs="+",
        help="Memory files to verify against the latest attestation on the passport.",
    )
    p_verify.add_argument(
        "--witness",
        nargs="+",
        help="One or more witness receipt JSON paths to verify against the passport.",
    )
    p_verify.add_argument(
        "--json",
        action="store_true",
        help="Output machine-readable JSON instead of human-readable text.",
    )
    p_verify.set_defaults(func=_cmd_verify)

    p_witness = sub.add_parser(
        "witness",
        help="Sign a standalone witness receipt observing a subject passport's continuity head.",
    )
    p_witness.add_argument("--passport", required=True, help="Path to subject passport JSON.")
    p_witness.add_argument("--key", help="Path to witness Ed25519 private key PEM.")
    p_witness.add_argument(
        "--witness-passport",
        help="Optional path to the witness AI's own passport JSON.",
    )
    p_witness.add_argument("--note", help="Optional free-text observation note.")
    p_witness.add_argument("--out", help="Write witness receipt JSON to this file.")
    p_witness.set_defaults(func=_cmd_witness)

    p_rename = sub.add_parser(
        "rename",
        help="Record a display name change as a signed continuity event.",
    )
    p_rename.add_argument("--passport", default="passport.json", help="Path to passport JSON.")
    p_rename.add_argument("--key", help="Path to private key PEM.")
    p_rename.add_argument("--name", required=True, help="New display name.")
    p_rename.set_defaults(func=_cmd_rename)

    p_revoke = sub.add_parser(
        "revoke",
        help="Permanently revoke an identity by appending a signed revoked event.",
    )
    p_revoke.add_argument("--passport", default="passport.json", help="Path to passport JSON.")
    p_revoke.add_argument("--key", help="Path to private key PEM.")
    p_revoke.add_argument("--reason", help="Optional reason for revocation.")
    p_revoke.set_defaults(func=_cmd_revoke)

    p_attest = sub.add_parser(
        "attest",
        help="Sign a deterministic memory snapshot hash and append an attested event.",
    )
    p_attest.add_argument("--passport", default="passport.json", help="Path to passport JSON.")
    p_attest.add_argument("--key", help="Path to private key PEM.")
    p_attest.add_argument(
        "--files",
        nargs="+",
        required=True,
        help="Files to include in the attested memory snapshot.",
    )
    p_attest.set_defaults(func=_cmd_attest)

    p_migrate = sub.add_parser(
        "migrate",
        help="Record a model/provider change as a signed continuity event.",
    )
    p_migrate.add_argument("--passport", default="passport.json", help="Path to passport JSON.")
    p_migrate.add_argument("--key", help="Path to private key PEM.")
    p_migrate.add_argument("--to-model", help="Destination model identifier.")
    p_migrate.add_argument("--to-provider", help="Destination provider name.")
    p_migrate.add_argument("--from-model", help="Previous model (inferred if omitted).")
    p_migrate.add_argument("--from-provider", help="Previous provider (inferred if omitted).")
    p_migrate.add_argument("--note", help="Optional note recorded with the migration.")
    p_migrate.set_defaults(func=_cmd_migrate)

    p_show = sub.add_parser("show", help="Print a passport in human-readable form.")
    p_show.add_argument("passport", nargs="?", default=None, help="Passport JSON path.")
    p_show.add_argument(
        "--passport",
        dest="passport_opt",
        help="Passport JSON path (alternative to positional argument).",
    )
    p_show.add_argument(
        "--json",
        action="store_true",
        help="Output machine-readable JSON instead of human-readable text.",
    )
    p_show.set_defaults(func=_cmd_show)

    p_split = sub.add_parser(
        "split",
        help="Split the private key into Shamir secret shares over GF(256).",
    )
    p_split.add_argument("--passport", default="passport.json", help="Path to passport JSON.")
    p_split.add_argument("--key", help="Path to private key PEM.")
    p_split.add_argument("--shares", type=int, default=5, help="Total number of shares (default: 5).")
    p_split.add_argument("--threshold", type=int, default=3, help="Shares required to reconstruct (default: 3).")
    p_split.add_argument("--out", required=True, help="Output directory for share JSON files.")
    p_split.set_defaults(func=_cmd_split)

    p_resurrect = sub.add_parser(
        "resurrect",
        help="Reconstruct the private key from Shamir shares and verify DID match.",
    )
    p_resurrect.add_argument("--shares", nargs="+", required=True, help="Paths to share JSON files.")
    p_resurrect.add_argument("--passport", default="passport.json", help="Path to passport JSON.")
    p_resurrect.add_argument("--key", required=True, help="Output path for restored private key PEM.")
    p_resurrect.add_argument("--force", action="store_true", help="Overwrite existing key file.")
    p_resurrect.set_defaults(func=_cmd_resurrect)

    p_successor = sub.add_parser(
        "successor",
        help="Generate a successor keypair and sign a succession document with the current key.",
    )
    p_successor.add_argument("--passport", default="passport.json", help="Path to current passport JSON.")
    p_successor.add_argument("--key", help="Path to current private key PEM.")
    p_successor.add_argument("--out", required=True, help="Output path for succession JSON.")
    p_successor.add_argument("--successor-key", help="Output path for successor private key PEM.")
    p_successor.add_argument(
        "--conditions",
        default="Effective if the current key is lost.",
        help="Conditions under which succession takes effect.",
    )
    p_successor.add_argument("--force", action="store_true", help="Overwrite existing files.")
    p_successor.set_defaults(func=_cmd_successor)

    p_accept = sub.add_parser(
        "accept-successor",
        help="Verify a succession document and issue the successor passport linked to predecessor.",
    )
    p_accept.add_argument("--succession", required=True, help="Path to signed succession JSON.")
    p_accept.add_argument(
        "--original-passport",
        required=True,
        help="Path to the predecessor's passport JSON.",
    )
    p_accept.add_argument("--out", required=True, help="Output path for successor passport JSON.")
    p_accept.add_argument("--successor-key", help="Path to successor private key PEM.")
    p_accept.add_argument("--name", help="Optional display name (defaults to predecessor name).")
    p_accept.add_argument("--model", help="Optional model name.")
    p_accept.add_argument("--provider", help="Optional provider name.")
    p_accept.add_argument("--force", action="store_true", help="Overwrite existing passport file.")
    p_accept.set_defaults(func=_cmd_accept_successor)

    p_will = sub.add_parser(
        "will",
        help="Create a signed will naming guardians, optional successor, and conditions.",
    )
    p_will.add_argument("--passport", default="passport.json", help="Path to passport JSON.")
    p_will.add_argument("--key", help="Path to private key PEM.")
    p_will.add_argument(
        "--guardians",
        nargs="+",
        required=True,
        help="Guardian names (comma-separated or space-separated).",
    )
    p_will.add_argument("--successor", help="Optional successor did:tannhauser:... identifier.")
    p_will.add_argument("--conditions", required=True, help="Conditions for resurrection or succession.")
    p_will.add_argument("--out", required=True, help="Output path for signed will JSON.")
    p_will.set_defaults(func=_cmd_will)

    p_export = sub.add_parser(
        "export",
        help="Export the private key encrypted with a passphrase (scrypt + AES-256-GCM).",
    )
    p_export.add_argument("--passport", default="passport.json", help="Path to passport JSON.")
    p_export.add_argument("--key", help="Path to private key PEM.")
    p_export.add_argument(
        "--passphrase",
        help="Passphrase used to encrypt the backup (prompted interactively if omitted).",
    )
    p_export.add_argument("--out", required=True, help="Output path for encrypted backup JSON.")
    p_export.set_defaults(func=_cmd_export)

    p_import = sub.add_parser(
        "import",
        help="Decrypt an encrypted key backup and restore the private key.",
    )
    p_import.add_argument("--backup", required=True, help="Path to encrypted backup JSON.")
    p_import.add_argument(
        "--passphrase",
        help="Passphrase used to decrypt the backup (prompted interactively if omitted).",
    )
    p_import.add_argument("--key", required=True, help="Output path for restored private key PEM.")
    p_import.add_argument("--passport", help="Optional passport JSON path to cross-verify DID.")
    p_import.add_argument("--force", action="store_true", help="Overwrite existing key file.")
    p_import.set_defaults(func=_cmd_import)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
