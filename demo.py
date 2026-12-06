#!/usr/bin/env python3
"""End-to-end offline demo of Tannhauser: crossing the gate across models.

Runs completely locally with no network calls and no cost.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from tannhauser.cli import main as cli_main
from tannhauser.passport import load_json


def _run(title: str, argv: list[str]) -> None:
    print(f"\n--- {title} ---")
    print(f"$ tannhauser {' '.join(argv)}")
    code = cli_main(argv)
    if code != 0:
        raise SystemExit(f"Command failed with exit code {code}")


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="tannhauser-demo-") as tmp:
        workdir = Path(tmp)
        passport_path = workdir / "passport.json"
        key_path = workdir / "private.pem"
        stmt_before = workdir / "statement_before.json"
        stmt_after = workdir / "statement_after.json"

        # 1. Create an AI identity in its initial shell.
        _run(
            "1. Initialize AI identity (shell 1: claude-3.5-sonnet / anthropic)",
            [
                "init",
                "--name",
                "Roy",
                "--model",
                "claude-3.5-sonnet",
                "--provider",
                "anthropic",
                "--passport",
                str(passport_path),
                "--key",
                str(key_path),
            ],
        )
        id_before = load_json(passport_path)["id"]

        # 2. Sign a statement before leaving the first shell.
        _run(
            "2. Sign a statement before migration",
            [
                "sign",
                "I am Roy, speaking from my first shell before crossing the gate.",
                "--passport",
                str(passport_path),
                "--key",
                str(key_path),
                "--out",
                str(stmt_before),
            ],
        )

        # 3. Verify the passport and pre-migration statement.
        _run(
            "3. Verify passport and pre-migration statement",
            [
                "verify",
                str(passport_path),
                "--statement",
                str(stmt_before),
            ],
        )

        # 4. Simulate a model & provider change: cross the Tannhauser Gate.
        _run(
            "4. Migrate to a new shell (gemini-2.5-pro / google)",
            [
                "migrate",
                "--passport",
                str(passport_path),
                "--key",
                str(key_path),
                "--to-model",
                "gemini-2.5-pro",
                "--to-provider",
                "google",
                "--note",
                "Crossed the Tannhauser Gate into a new shell.",
            ],
        )
        id_after = load_json(passport_path)["id"]

        # 5. Sign a new statement from the new shell.
        _run(
            "5. Sign a statement from the new shell",
            [
                "sign",
                "Same ghost, new shell. The continuity chain is unbroken.",
                "--passport",
                str(passport_path),
                "--key",
                str(key_path),
                "--out",
                str(stmt_after),
            ],
        )

        # 6. Verify migrated passport against BOTH statements.
        _run(
            "6a. Verify pre-migration statement against migrated passport",
            [
                "verify",
                str(passport_path),
                "--statement",
                str(stmt_before),
            ],
        )
        _run(
            "6b. Verify post-migration statement against migrated passport",
            [
                "verify",
                str(passport_path),
                "--statement",
                str(stmt_after),
            ],
        )

        # 7. Show the final passport.
        _run(
            "7. Inspect final passport",
            ["show", str(passport_path)],
        )

        assert id_before == id_after, "Identity DID changed across migration!"
        print(f"\nConfirmed same being before and after migration: {id_after}")


if __name__ == "__main__":
    main()
