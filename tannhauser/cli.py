"""Command-line interface for Tannhauser."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .crypto import default_key_path, load_private_key, save_private_key
from .passport import (
    create_passport,
    format_passport,
    load_json,
    migrate_passport,
    save_json,
    sign_statement,
    verify_passport,
    verify_statement,
)


def _resolve_key_path(passport: dict, explicit_key: str | None) -> Path:
    if explicit_key:
        return Path(explicit_key)
    return default_key_path(passport["id"])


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
    try:
        passport = load_json(args.passport)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"INVALID: could not read passport ({exc})", file=sys.stderr)
        return 1

    if args.statement:
        try:
            statement = load_json(args.statement)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"INVALID: could not read statement ({exc})", file=sys.stderr)
            return 1
        result = verify_statement(passport, statement)
        subject = "Passport and statement"
    else:
        result = verify_passport(passport)
        subject = "Passport"

    if result.valid:
        status = "REVOKED" if result.revoked else "VALID"
        print(
            f"{status}: {subject} verified for {result.name} ({result.id}) "
            f"[{result.event_count} continuity event(s)]"
        )
        return 0

    print(f"INVALID: {subject} failed verification:", file=sys.stderr)
    for err in result.errors:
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


def _cmd_show(args: argparse.Namespace) -> int:
    passport = load_json(args.passport)
    print(format_passport(passport))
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
    p_init.add_argument("--force", action="store_true", help="Overwrite existing passport file.")
    p_init.set_defaults(func=_cmd_init)

    p_sign = sub.add_parser("sign", help="Sign a statement using the AI's private key.")
    p_sign.add_argument("message", nargs="?", help="Statement text (or pass via stdin).")
    p_sign.add_argument("--passport", default="passport.json", help="Path to passport JSON.")
    p_sign.add_argument("--key", help="Path to private key PEM.")
    p_sign.add_argument("--out", help="Write signed statement JSON to this file.")
    p_sign.set_defaults(func=_cmd_sign)

    p_verify = sub.add_parser(
        "verify",
        help="Verify a passport, its continuity chain, and optionally a signed statement.",
    )
    p_verify.add_argument("passport", nargs="?", default="passport.json", help="Passport JSON path.")
    p_verify.add_argument("--statement", help="Signed statement JSON path to verify.")
    p_verify.set_defaults(func=_cmd_verify)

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
    p_show.add_argument("passport", nargs="?", default="passport.json", help="Passport JSON path.")
    p_show.set_defaults(func=_cmd_show)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
