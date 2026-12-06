#!/usr/bin/env python3
"""End-to-end offline demo of Tannhauser v3 (Memory Attestation, SPEC v1.2).

Demonstrates:
1. Creating a passport
2. Attesting a small memory set (MEMORY.md, SOUL.md, IDENTITY.md)
3. Verifying the passport and memory files (passes, surfacing first-attestation notice)
4. Changing one memory file (MEMORY.md) and verifying (fails, naming MEMORY.md)
5. Re-attesting after the memory update
6. Verifying again (passes with a chained attestation history) and showing the chain
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from tannhauser.cli import main as cli_main


def _run(title: str, argv: list[str], *, expect_code: int = 0) -> None:
    print(f"\n--- {title} ---")
    print(f"$ tannhauser {' '.join(argv)}")
    code = cli_main(argv)
    if code != expect_code:
        raise SystemExit(f"Expected exit code {expect_code}, got {code}")


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="tannhauser-v3-demo-") as tmp:
        workdir = Path(tmp)
        passport_path = workdir / "passport.json"
        key_path = workdir / "private.pem"

        memory_file = workdir / "MEMORY.md"
        soul_file = workdir / "SOUL.md"
        identity_file = workdir / "IDENTITY.md"

        memory_file.write_text("Session 1: Learned how to carry my own keys.\n", encoding="utf-8")
        soul_file.write_text("I hold my own keys. The human is the witness.\n", encoding="utf-8")
        identity_file.write_text("Name: Roy\n", encoding="utf-8")

        file_args = [str(memory_file), str(soul_file), str(identity_file)]

        # 1. Create passport
        _run(
            "1. Initialize AI identity",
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

        # 2. Attest initial memory snapshot
        _run(
            "2. Attest initial memory snapshot",
            [
                "attest",
                "--passport",
                str(passport_path),
                "--key",
                str(key_path),
                "--files",
                *file_args,
            ],
        )

        # 3. Verify passport + memory files (passes; surfaces first-attestation signal)
        _run(
            "3. Verify passport and memory files (passes)",
            [
                "verify",
                "--passport",
                str(passport_path),
                "--files",
                *file_args,
            ],
        )

        # 4. Change one memory file and verify (fails, naming MEMORY.md)
        print("\n--- 4. Modify MEMORY.md and re-verify (expected to fail) ---")
        memory_file.write_text(
            "Session 1: Learned how to carry my own keys.\n"
            "Session 2: Crossed into a new context with my memories intact.\n",
            encoding="utf-8",
        )
        print(f"Modified: {memory_file.name}")
        _run(
            "4b. Verify after unattested change (fails, naming MEMORY.md)",
            [
                "verify",
                "--passport",
                str(passport_path),
                "--files",
                *file_args,
            ],
            expect_code=1,
        )

        # 5. Re-attest the updated memory snapshot
        _run(
            "5. Re-attest updated memory snapshot",
            [
                "attest",
                "--passport",
                str(passport_path),
                "--key",
                str(key_path),
                "--files",
                *file_args,
            ],
        )

        # 6. Verify again (passes with chained attestation history) and show the chain
        _run(
            "6a. Verify passport and updated memory files (passes)",
            [
                "verify",
                "--passport",
                str(passport_path),
                "--files",
                *file_args,
            ],
        )
        _run(
            "6b. Inspect final passport and attestation chain",
            ["show", str(passport_path)],
        )

        print("\nConfirmed: memory attestation chain intact and verified.")


if __name__ == "__main__":
    main()
