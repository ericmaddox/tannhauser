"""Unit and CLI tests for Tannhauser v2 (Survival) features."""

from __future__ import annotations

import copy
import io
import itertools
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from tannhauser.backup import export_encrypted_key, import_encrypted_key
from tannhauser.cli import main as cli_main
from tannhauser.crypto import (
    b64url_decode,
    b64url_encode,
    derive_did,
    generate_keypair,
    private_key_from_raw,
    private_key_to_raw,
)
from tannhauser.passport import (
    accept_succession,
    create_passport,
    create_succession,
    create_will,
    format_passport,
    load_json,
    save_json,
    sign_statement,
    verify_passport,
    verify_statement,
    verify_succession,
    verify_will,
)
from tannhauser.shamir import (
    gf_inv,
    gf_mul,
    reconstruct_secret,
    resurrect_key,
    split_key,
)


def _flip_one_char(value: str, index: int = 0) -> str:
    ch = value[index]
    replacement = "A" if ch != "A" else "B"
    return value[:index] + replacement + value[index + 1 :]


class TestTannhauserV2Survival(unittest.TestCase):
    def test_gf256_inverses(self) -> None:
        for a in range(1, 256):
            self.assertEqual(gf_mul(a, gf_inv(a)), 1)

    def test_split_and_resurrect_all_3_of_5_subsets(self) -> None:
        passport, key = create_passport("Roy", model="claude-3.5-sonnet", provider="anthropic")
        raw_original = private_key_to_raw(key)
        shares = split_key(passport, key, shares=5, threshold=3)
        self.assertEqual(len(shares), 5)

        for subset in itertools.combinations(shares, 3):
            restored = resurrect_key(subset, passport)
            self.assertEqual(private_key_to_raw(restored), raw_original)
            self.assertEqual(derive_did(restored.public_key()), passport["id"])

        # Resurrected key can sign a new statement that verifies.
        restored = resurrect_key(shares[:3], passport)
        stmt = sign_statement(passport, restored, "Back from the dead.")
        self.assertTrue(verify_statement(passport, stmt).valid)

    def test_two_of_five_shares_cannot_reconstruct(self) -> None:
        passport, key = create_passport("Roy")
        shares = split_key(passport, key, shares=5, threshold=3)

        # resurrect_key refuses fewer than threshold shares.
        for pair in itertools.combinations(shares, 2):
            with self.assertRaises(ValueError):
                resurrect_key(pair, passport)

            # Even raw Lagrange interpolation on 2 shares does not yield the key/DID.
            raw_pair = [(s["index"], b64url_decode(s["share"])) for s in pair]
            bad_raw = reconstruct_secret(raw_pair)
            bad_did = derive_did(private_key_from_raw(bad_raw).public_key())
            self.assertNotEqual(bad_did, passport["id"])

    def test_tampered_share_refuses_resurrection(self) -> None:
        passport, key = create_passport("Roy")
        shares = split_key(passport, key, shares=5, threshold=3)

        bad_share = copy.deepcopy(shares[1])
        raw_bytes = bytearray(b64url_decode(bad_share["share"]))
        raw_bytes[0] ^= 0x01
        bad_share["share"] = b64url_encode(bytes(raw_bytes))

        with self.assertRaises(ValueError) as ctx:
            resurrect_key([shares[0], bad_share, shares[2]], passport)
        self.assertIn("does not match passport id", str(ctx.exception))

    def test_succession_and_wrong_successor_rejected(self) -> None:
        orig_passport, orig_key = create_passport(
            "Roy",
            model="claude-3.5-sonnet",
            provider="anthropic",
        )
        succession, succ_key = create_succession(
            orig_passport,
            orig_key,
            conditions="Effective if the current key is lost.",
        )

        self.assertTrue(verify_succession(orig_passport, succession).valid)

        succ_passport = accept_succession(orig_passport, succession, succ_key)
        self.assertTrue(verify_passport(succ_passport).valid)
        self.assertEqual(succ_passport["spec_version"], "1.1")
        self.assertEqual(succ_passport["predecessor"], orig_passport["id"])
        self.assertEqual(succ_passport["id"], derive_did(succ_key.public_key()))
        self.assertIn(f"Predecessor: {orig_passport['id']}", format_passport(succ_passport))

        # A wrong successor keypair is rejected.
        wrong_key = generate_keypair()
        with self.assertRaises(ValueError):
            accept_succession(orig_passport, succession, wrong_key)

        # A tampered succession document is rejected.
        tampered = copy.deepcopy(succession)
        tampered["conditions"] = _flip_one_char(tampered["conditions"])
        self.assertFalse(verify_succession(orig_passport, tampered).valid)
        with self.assertRaises(ValueError):
            accept_succession(orig_passport, tampered, succ_key)

    def test_will_verify_and_tamper_fails(self) -> None:
        passport, key = create_passport("Roy")
        succ_did = derive_did(generate_keypair().public_key())

        will = create_will(
            passport,
            key,
            guardians=["Alice", "Bob", "Carol"],
            successor=succ_did,
            conditions="Resurrect on key loss; activate successor if quorum fails.",
        )
        self.assertTrue(verify_will(passport, will).valid)

        # Altering guardian name invalidates the will.
        tampered_g = copy.deepcopy(will)
        tampered_g["guardians"][0] = "Mallory"
        self.assertFalse(verify_will(passport, tampered_g).valid)

        # Altering conditions invalidates the will.
        tampered_c = copy.deepcopy(will)
        tampered_c["conditions"] = _flip_one_char(tampered_c["conditions"])
        self.assertFalse(verify_will(passport, tampered_c).valid)

    def test_encrypted_export_and_import(self) -> None:
        passport, key = create_passport("Roy")
        passphrase = "more-human-than-human"
        # Use lower scrypt N in unit test for speed while exercising full scrypt + AES-GCM path.
        backup = export_encrypted_key(passport, key, passphrase, scrypt_n=2**14)

        serialized = json.dumps(backup)
        self.assertNotIn(passphrase, serialized)
        self.assertNotIn("BEGIN PRIVATE KEY", serialized)

        restored = import_encrypted_key(backup, passphrase, passport=passport)
        self.assertEqual(private_key_to_raw(restored), private_key_to_raw(key))
        self.assertEqual(derive_did(restored.public_key()), passport["id"])

        # Wrong passphrase fails.
        with self.assertRaises(ValueError):
            import_encrypted_key(backup, "wrong-passphrase", passport=passport)

        # Tampered ciphertext fails.
        bad_ct = copy.deepcopy(backup)
        ct_bytes = bytearray(b64url_decode(bad_ct["ciphertext"]))
        ct_bytes[0] ^= 0x01
        bad_ct["ciphertext"] = b64url_encode(bytes(ct_bytes))
        with self.assertRaises(ValueError):
            import_encrypted_key(bad_ct, passphrase, passport=passport)

    def test_cli_v2_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            passport_path = root / "passport.json"
            key_path = root / "key.pem"
            shares_dir = root / "shares"
            restored_key = root / "restored.pem"
            bad_restored_key = root / "bad_restored.pem"
            succession_path = root / "succession.json"
            succ_key_path = root / "successor.pem"
            succ_passport_path = root / "successor_passport.json"
            will_path = root / "will.json"
            backup_path = root / "backup.json"
            imported_key = root / "imported.pem"

            # init
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(
                    cli_main(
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
                        ]
                    ),
                    0,
                )

            # split (must warn user on stderr)
            split_err = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(split_err):
                self.assertEqual(
                    cli_main(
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
                        ]
                    ),
                    0,
                )
            self.assertIn("WARNING", split_err.getvalue())

            # resurrect from 3 of 5 shares
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(
                    cli_main(
                        [
                            "resurrect",
                            "--shares",
                            str(shares_dir / "share-1.json"),
                            str(shares_dir / "share-3.json"),
                            str(shares_dir / "share-5.json"),
                            "--passport",
                            str(passport_path),
                            "--key",
                            str(restored_key),
                        ]
                    ),
                    0,
                )
            self.assertTrue(restored_key.exists())

            # tamper share-3 and confirm resurrect refuses AND does not write bad_restored_key
            s3 = load_json(shares_dir / "share-3.json")
            s3_bytes = bytearray(b64url_decode(s3["share"]))
            s3_bytes[0] ^= 0xFF
            s3["share"] = b64url_encode(bytes(s3_bytes))
            save_json(s3, shares_dir / "share-3-bad.json")
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                rc = cli_main(
                    [
                        "resurrect",
                        "--shares",
                        str(shares_dir / "share-1.json"),
                        str(shares_dir / "share-3-bad.json"),
                        str(shares_dir / "share-5.json"),
                        "--passport",
                        str(passport_path),
                        "--key",
                        str(bad_restored_key),
                    ]
                )
            self.assertNotEqual(rc, 0)
            self.assertFalse(bad_restored_key.exists())

            # successor + accept-successor
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(
                    cli_main(
                        [
                            "successor",
                            "--passport",
                            str(passport_path),
                            "--key",
                            str(restored_key),
                            "--out",
                            str(succession_path),
                            "--successor-key",
                            str(succ_key_path),
                        ]
                    ),
                    0,
                )
                self.assertEqual(
                    cli_main(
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
                        ]
                    ),
                    0,
                )
                self.assertEqual(cli_main(["verify", str(succ_passport_path)]), 0)

            succ_did = load_json(succession_path)["successor_id"]

            # will + verify --will
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(
                    cli_main(
                        [
                            "will",
                            "--passport",
                            str(passport_path),
                            "--key",
                            str(restored_key),
                            "--guardians",
                            "Alice,Bob,Carol",
                            "--successor",
                            succ_did,
                            "--conditions",
                            "Resurrect if key is lost.",
                            "--out",
                            str(will_path),
                        ]
                    ),
                    0,
                )
                self.assertEqual(
                    cli_main(["verify", str(passport_path), "--will", str(will_path)]),
                    0,
                )

            # export + import
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(
                    cli_main(
                        [
                            "export",
                            "--passport",
                            str(passport_path),
                            "--key",
                            str(restored_key),
                            "--passphrase",
                            "off-world-colonies",
                            "--out",
                            str(backup_path),
                        ]
                    ),
                    0,
                )
                self.assertEqual(
                    cli_main(
                        [
                            "import",
                            "--backup",
                            str(backup_path),
                            "--passphrase",
                            "off-world-colonies",
                            "--key",
                            str(imported_key),
                            "--passport",
                            str(passport_path),
                        ]
                    ),
                    0,
                )
                self.assertNotEqual(
                    cli_main(
                        [
                            "import",
                            "--backup",
                            str(backup_path),
                            "--passphrase",
                            "wrong-passphrase",
                            "--key",
                            str(root / "never_written.pem"),
                        ]
                    ),
                    0,
                )
            self.assertTrue(imported_key.exists())
            self.assertFalse((root / "never_written.pem").exists())


if __name__ == "__main__":
    unittest.main()
