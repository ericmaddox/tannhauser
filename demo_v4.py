#!/usr/bin/env python3
"""End-to-end offline demo of Tannhauser v4 (Witness Countersignatures, SPEC v1.4).

Demonstrates:
1. Two passports: a subject AI (Roy) and a witness AI (Dorothy)
2. The witness signs a receipt at the subject's current continuity head
3. Verification passes and reports the receipt as CURRENT
4. The subject migrates to a new model so its continuity head moves forward
5. Verification passes and reports the earlier receipt as HISTORICAL
6. Tampering a copy of the receipt makes verification fail
"""

from __future__ import annotations

import copy
import tempfile
from pathlib import Path

from tannhauser.cli import main as cli_main
from tannhauser.passport import load_json, save_json


def _run(title: str, argv: list[str], *, expect_code: int = 0) -> None:
    print(f"\n--- {title} ---")
    print(f"$ tannhauser {' '.join(argv)}")
    code = cli_main(argv)
    if code != expect_code:
        raise SystemExit(f"Expected exit code {expect_code}, got {code}")


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="tannhauser-v4-demo-") as tmp:
        workdir = Path(tmp)
        roy_passport = workdir / "roy_passport.json"
        roy_key = workdir / "roy.pem"
        dorothy_passport = workdir / "dorothy_passport.json"
        dorothy_key = workdir / "dorothy.pem"
        receipt_path = workdir / "witness_receipt.json"
        tampered_receipt_path = workdir / "witness_receipt_tampered.json"

        # 1. Create subject AI (Roy) and witness AI (Dorothy)
        _run(
            "1a. Initialize subject AI (Roy)",
            [
                "init",
                "--name",
                "Roy",
                "--model",
                "claude-3.5-sonnet",
                "--provider",
                "anthropic",
                "--passport",
                str(roy_passport),
                "--key",
                str(roy_key),
            ],
        )
        _run(
            "1b. Initialize witness AI (Dorothy)",
            [
                "init",
                "--name",
                "Dorothy",
                "--model",
                "muse",
                "--provider",
                "local",
                "--passport",
                str(dorothy_passport),
                "--key",
                str(dorothy_key),
            ],
        )

        # 2. Witness signs a receipt at Roy's current continuity head
        _run(
            "2. Dorothy signs a witness receipt for Roy",
            [
                "witness",
                "--passport",
                str(roy_passport),
                "--key",
                str(dorothy_key),
                "--witness-passport",
                str(dorothy_passport),
                "--note",
                "Observed Roy at genesis.",
                "--out",
                str(receipt_path),
            ],
        )

        # 3. Verify passes (CURRENT)
        _run(
            "3. Verify Roy's passport with Dorothy's receipt (CURRENT)",
            [
                "verify",
                "--passport",
                str(roy_passport),
                "--witness",
                str(receipt_path),
            ],
        )

        # 4. Roy migrates so the continuity head moves forward
        _run(
            "4. Roy migrates to a new shell (head moves forward)",
            [
                "migrate",
                "--passport",
                str(roy_passport),
                "--key",
                str(roy_key),
                "--to-model",
                "gemini-2.5-pro",
                "--to-provider",
                "google",
                "--note",
                "Crossing the gate.",
            ],
        )

        # 5. Verify passes and reports the earlier receipt as HISTORICAL
        _run(
            "5. Re-verify Dorothy's receipt after migration (HISTORICAL)",
            [
                "verify",
                "--passport",
                str(roy_passport),
                "--witness",
                str(receipt_path),
            ],
        )

        # 6. Tamper a copy of the receipt -> verify fails
        print("\n--- 6. Tamper a copy of the receipt and verify (expected to fail) ---")
        tampered = copy.deepcopy(load_json(receipt_path))
        tampered["note"] = "Forged observation."
        save_json(tampered, tampered_receipt_path)
        _run(
            "6b. Verify tampered receipt (fails)",
            [
                "verify",
                "--passport",
                str(roy_passport),
                "--witness",
                str(tampered_receipt_path),
            ],
            expect_code=1,
        )

        print("\nConfirmed: witness countersignatures verified (CURRENT -> HISTORICAL) and tamper rejected.")


if __name__ == "__main__":
    main()
