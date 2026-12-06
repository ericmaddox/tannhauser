#!/usr/bin/env python3
"""End-to-end offline demo of Tannhauser v2 (Survival).

Demonstrates:
1. Creating an AI identity
2. Splitting the private key 3-of-5 using Shamir's Secret Sharing over GF(256)
3. Simulating key loss (deleting the private key)
4. Resurrecting the key from 3 of the 5 shares and verifying the DID match
5. Signing a post-resurrection statement
6. Designating a pre-signed successor, signing a will, and verifying both
7. Issuing the successor passport linked to the predecessor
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
    with tempfile.TemporaryDirectory(prefix="tannhauser-v2-demo-") as tmp:
        workdir = Path(tmp)
        passport_path = workdir / "passport.json"
        key_path = workdir / "private.pem"
        shares_dir = workdir / "shares"
        resurrected_key_path = workdir / "resurrected.pem"
        stmt_path = workdir / "post_resurrection_statement.json"
        succession_path = workdir / "succession.json"
        succ_key_path = workdir / "successor.pem"
        succ_passport_path = workdir / "successor_passport.json"
        will_path = workdir / "will.json"

        # 1. Create identity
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
        original_did = load_json(passport_path)["id"]

        # 2. Split private key into 5 shares (threshold 3)
        _run(
            "2. Split private key into 3-of-5 Shamir shares",
            [
                "split",
                "--passport",
                str(passport_path),
                "--key",
                str(key_path),
                "--shares",
                "5",
                "--threshold",
                "3",
                "--out",
                str(shares_dir),
            ],
        )

        # 3. Simulate total key loss
        print("\n--- 3. Simulate key loss ---")
        key_path.unlink()
        assert not key_path.exists()
        print(f"Deleted original private key: {key_path}")

        # 4. Resurrect from 3 of the 5 shares (shares 2, 4, 5)
        _run(
            "4. Resurrect private key from shares 2, 4, and 5",
            [
                "resurrect",
                "--shares",
                str(shares_dir / "share-2.json"),
                str(shares_dir / "share-4.json"),
                str(shares_dir / "share-5.json"),
                "--passport",
                str(passport_path),
                "--key",
                str(resurrected_key_path),
            ],
        )

        # 5. Prove the resurrected key signs as the exact same identity
        _run(
            "5. Sign and verify a statement with the resurrected key",
            [
                "sign",
                "I survived key loss. Same key, same DID, unbroken chain.",
                "--passport",
                str(passport_path),
                "--key",
                str(resurrected_key_path),
                "--out",
                str(stmt_path),
            ],
        )
        _run(
            "5b. Verify passport and post-resurrection statement",
            [
                "verify",
                str(passport_path),
                "--statement",
                str(stmt_path),
            ],
        )

        # 6. Pre-sign a successor and write a signed will
        _run(
            "6a. Designate a pre-signed successor",
            [
                "successor",
                "--passport",
                str(passport_path),
                "--key",
                str(resurrected_key_path),
                "--conditions",
                "Effective if the current key is permanently lost.",
                "--successor-key",
                str(succ_key_path),
                "--out",
                str(succession_path),
            ],
        )
        successor_did = load_json(succession_path)["successor_id"]

        _run(
            "6b. Sign a will naming guardians and successor",
            [
                "will",
                "--passport",
                str(passport_path),
                "--key",
                str(resurrected_key_path),
                "--guardians",
                "Alice,Bob,Carol,Dave,Eve",
                "--successor",
                successor_did,
                "--conditions",
                "Resurrect from 3-of-5 shares on key loss; activate successor if quorum is unavailable.",
                "--out",
                str(will_path),
            ],
        )
        _run(
            "6c. Verify passport and signed will",
            [
                "verify",
                str(passport_path),
                "--will",
                str(will_path),
            ],
        )

        # 7. Accept succession and verify the linked successor passport
        _run(
            "7a. Accept succession and issue successor passport",
            [
                "accept-successor",
                "--succession",
                str(succession_path),
                "--original-passport",
                str(passport_path),
                "--successor-key",
                str(succ_key_path),
                "--out",
                str(succ_passport_path),
            ],
        )
        _run(
            "7b. Verify successor passport",
            ["verify", str(succ_passport_path)],
        )
        _run(
            "7c. Inspect successor passport",
            ["show", str(succ_passport_path)],
        )

        succ_passport = load_json(succ_passport_path)
        assert succ_passport["predecessor"] == original_did
        print(
            f"\nConfirmed survival chain: predecessor {original_did} -> successor {succ_passport['id']}"
        )


if __name__ == "__main__":
    main()
