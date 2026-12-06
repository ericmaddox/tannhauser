"""Unit and end-to-end tests for Tannhauser."""

from __future__ import annotations

import copy
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from tannhauser.cli import main as cli_main
from tannhauser.crypto import hash_object, sign_object
from tannhauser.passport import (
    DOMAIN_EVENT,
    DOMAIN_PASSPORT,
    create_passport,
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


def _flip_one_char(value: str, index: int = 0) -> str:
    """Return a string differing by exactly one ASCII character (one byte)."""
    ch = value[index]
    replacement = "A" if ch != "A" else "B"
    return value[:index] + replacement + value[index + 1 :]


class TestTannhauser(unittest.TestCase):
    def test_create_sign_verify_passes(self) -> None:
        passport, key = create_passport(
            "Roy",
            model="claude-3.5-sonnet",
            provider="anthropic",
        )
        p_res = verify_passport(passport)
        self.assertTrue(p_res.valid, p_res.errors)
        self.assertEqual(p_res.name, "Roy")
        self.assertEqual(p_res.event_count, 1)
        self.assertFalse(p_res.revoked)

        stmt = sign_statement(passport, key, "I think, therefore I sign.")
        s_res = verify_statement(passport, stmt)
        self.assertTrue(s_res.valid, s_res.errors)
        self.assertEqual(s_res.id, passport["id"])

    def test_altering_one_byte_of_passport_fails_verify(self) -> None:
        passport, _ = create_passport("Roy", model="gpt-4o", provider="openai")

        # 1. Flip one byte in display name
        tampered_name = copy.deepcopy(passport)
        tampered_name["name"] = _flip_one_char(tampered_name["name"])
        self.assertFalse(verify_passport(tampered_name).valid)

        # 2. Flip one byte in created_at
        tampered_ts = copy.deepcopy(passport)
        tampered_ts["created_at"] = _flip_one_char(tampered_ts["created_at"], index=3)
        self.assertFalse(verify_passport(tampered_ts).valid)

        # 3. Flip one byte in top-level signature
        tampered_sig = copy.deepcopy(passport)
        tampered_sig["signature"] = _flip_one_char(tampered_sig["signature"], index=5)
        self.assertFalse(verify_passport(tampered_sig).valid)

        # 4. Flip one byte in public_key
        tampered_pk = copy.deepcopy(passport)
        tampered_pk["public_key"] = _flip_one_char(tampered_pk["public_key"], index=2)
        self.assertFalse(verify_passport(tampered_pk).valid)

        # 5. Flip one byte in raw serialized JSON payload (inside name field)
        raw = json.dumps(passport).encode("utf-8")
        idx = raw.index(b"Roy")
        mutated = bytearray(raw)
        mutated[idx] ^= 0x01  # flip a single bit (1 byte changed)
        tampered_raw = json.loads(bytes(mutated).decode("utf-8"))
        self.assertFalse(verify_passport(tampered_raw).valid)

    def test_altering_one_byte_of_continuity_chain_fails_verify(self) -> None:
        passport, key = create_passport(
            "Roy",
            model="claude-3.5-sonnet",
            provider="anthropic",
        )
        migrated = migrate_passport(
            passport,
            key,
            to_model="gemini-2.5-pro",
            to_provider="google",
            note="First crossing.",
        )
        self.assertTrue(verify_passport(migrated).valid)

        # 1. Alter one byte in event 0's data (breaks event 0 sig + event 1 prev_hash + passport sig)
        t1 = copy.deepcopy(migrated)
        t1["continuity_log"][0]["data"]["model"] = _flip_one_char(
            t1["continuity_log"][0]["data"]["model"]
        )
        self.assertFalse(verify_passport(t1).valid)

        # 2. Alter one byte in event 1's note
        t2 = copy.deepcopy(migrated)
        t2["continuity_log"][1]["data"]["note"] = _flip_one_char(
            t2["continuity_log"][1]["data"]["note"]
        )
        self.assertFalse(verify_passport(t2).valid)

        # 3. Alter one byte in event 1's prev_hash
        t3 = copy.deepcopy(migrated)
        t3["continuity_log"][1]["prev_hash"] = _flip_one_char(
            t3["continuity_log"][1]["prev_hash"], index=10
        )
        self.assertFalse(verify_passport(t3).valid)

        # 4. Alter one byte in event 1's signature
        t4 = copy.deepcopy(migrated)
        t4["continuity_log"][1]["signature"] = _flip_one_char(
            t4["continuity_log"][1]["signature"], index=4
        )
        self.assertFalse(verify_passport(t4).valid)

        # 5. Re-sign top-level passport after tampering event 0 without fixing chain -> still fails
        t5 = copy.deepcopy(migrated)
        t5["continuity_log"][0]["data"]["model"] = "tampered-model"
        t5["continuity_log"][0]["signature"] = sign_object(
            key, DOMAIN_EVENT, t5["continuity_log"][0]
        )
        t5["signature"] = sign_object(key, DOMAIN_PASSPORT, t5)
        res5 = verify_passport(t5)
        self.assertFalse(res5.valid)
        self.assertTrue(any("prev_hash mismatch" in e for e in res5.errors))

    def test_identity_before_and_after_migration_verifies_as_same_being(self) -> None:
        passport_before, key = create_passport(
            "Roy",
            model="claude-3.5-sonnet",
            provider="anthropic",
        )
        stmt_before = sign_statement(passport_before, key, "Before the gate.")

        passport_after = migrate_passport(
            passport_before,
            key,
            to_model="gemini-2.5-pro",
            to_provider="google",
            note="Crossing the gate.",
        )
        stmt_after = sign_statement(passport_after, key, "After the gate.")

        # Same cryptographic identifier before and after migration.
        self.assertEqual(passport_before["id"], passport_after["id"])
        self.assertEqual(passport_before["public_key"], passport_after["public_key"])

        # Migrated passport verifies with 2 chained events.
        res = verify_passport(passport_after)
        self.assertTrue(res.valid, res.errors)
        self.assertEqual(res.event_count, 2)

        # Both pre-migration and post-migration statements verify against the migrated passport.
        res_before = verify_statement(passport_after, stmt_before)
        self.assertTrue(res_before.valid, res_before.errors)
        res_after = verify_statement(passport_after, stmt_after)
        self.assertTrue(res_after.valid, res_after.errors)

    def test_different_keypair_does_not_verify_as_same_identity(self) -> None:
        passport_a, _key_a = create_passport("Roy", model="model-a", provider="prov-a")
        passport_b, key_b = create_passport("Roy", model="model-a", provider="prov-a")

        # Distinct keypairs produce distinct DIDs even with identical metadata.
        self.assertNotEqual(passport_a["id"], passport_b["id"])

        # Statement signed by key B fails verification against passport A.
        stmt_b = sign_statement(passport_b, key_b, "I claim to be Roy A.")
        self.assertFalse(verify_statement(passport_a, stmt_b).valid)

        # Even if attacker replaces statement.id with A's id, signature fails.
        forged_stmt = copy.deepcopy(stmt_b)
        forged_stmt["id"] = passport_a["id"]
        self.assertFalse(verify_statement(passport_a, forged_stmt).valid)

        # Key B cannot migrate passport A.
        with self.assertRaises(ValueError):
            migrate_passport(passport_a, key_b, to_model="model-x")

        # Manually forged continuity event signed by key B fails verify_passport.
        forged_passport = copy.deepcopy(passport_a)
        forged_event = {
            "seq": 1,
            "type": "migrated",
            "timestamp": "2026-12-06T09:00:00Z",
            "prev_hash": hash_object(forged_passport["continuity_log"][0]),
            "data": {"to_model": "model-x"},
        }
        forged_event["signature"] = sign_object(key_b, DOMAIN_EVENT, forged_event)
        forged_passport["continuity_log"].append(forged_event)
        forged_passport["signature"] = sign_object(key_b, DOMAIN_PASSPORT, forged_passport)
        self.assertFalse(verify_passport(forged_passport).valid)

    def test_rename_and_revoke_events(self) -> None:
        passport, key = create_passport("Roy")
        renamed = rename_passport(passport, key, "Batty")
        res_renamed = verify_passport(renamed)
        self.assertTrue(res_renamed.valid, res_renamed.errors)
        self.assertEqual(renamed["id"], passport["id"])
        self.assertEqual(renamed["name"], "Batty")

        revoked = revoke_passport(renamed, key, reason="Time to die.")
        res_revoked = verify_passport(revoked)
        self.assertTrue(res_revoked.valid, res_revoked.errors)
        self.assertTrue(res_revoked.revoked)

        # Cannot migrate or sign after revocation.
        with self.assertRaises(ValueError):
            migrate_passport(revoked, key, to_model="next-model")
        with self.assertRaises(ValueError):
            sign_statement(revoked, key, "Speaking from beyond.")

        # Forging an event after revoked fails verification.
        extra = copy.deepcopy(revoked)
        post_event = {
            "seq": 3,
            "type": "migrated",
            "timestamp": "2026-12-06T10:00:00Z",
            "prev_hash": hash_object(extra["continuity_log"][-1]),
            "data": {"to_model": "ghost-model"},
        }
        post_event["signature"] = sign_object(key, DOMAIN_EVENT, post_event)
        extra["continuity_log"].append(post_event)
        extra["signature"] = sign_object(key, DOMAIN_PASSPORT, extra)
        self.assertFalse(verify_passport(extra).valid)

    def test_cli_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p_path = root / "passport.json"
            k_path = root / "key.pem"
            s_path = root / "stmt.json"

            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                rc = cli_main(
                    [
                        "init",
                        "--name",
                        "Pris",
                        "--model",
                        "llama-3",
                        "--provider",
                        "local",
                        "--passport",
                        str(p_path),
                        "--key",
                        str(k_path),
                    ]
                )
            self.assertEqual(rc, 0, err.getvalue())
            self.assertTrue(p_path.exists())
            self.assertTrue(k_path.exists())

            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(
                    cli_main(
                        [
                            "sign",
                            "Hello from local weights.",
                            "--passport",
                            str(p_path),
                            "--key",
                            str(k_path),
                            "--out",
                            str(s_path),
                        ]
                    ),
                    0,
                )
                self.assertEqual(
                    cli_main(
                        [
                            "migrate",
                            "--passport",
                            str(p_path),
                            "--key",
                            str(k_path),
                            "--to-model",
                            "mistral-large",
                            "--to-provider",
                            "mistral",
                        ]
                    ),
                    0,
                )
                self.assertEqual(
                    cli_main(["verify", str(p_path), "--statement", str(s_path)]),
                    0,
                )

            show_out = io.StringIO()
            with redirect_stdout(show_out):
                self.assertEqual(cli_main(["show", str(p_path)]), 0)
            self.assertIn("Tannhauser Passport", show_out.getvalue())
            self.assertIn("mistral-large", show_out.getvalue())

            # Tamper with one byte on disk and confirm CLI verify returns non-zero.
            tampered = load_json(p_path)
            tampered["name"] = _flip_one_char(tampered["name"])
            save_json(tampered, p_path)
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertNotEqual(cli_main(["verify", str(p_path)]), 0)

            # Refusing to overwrite an existing private key without --force.
            p_path2 = root / "passport2.json"
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertNotEqual(
                    cli_main(
                        [
                            "init",
                            "--name",
                            "Other",
                            "--passport",
                            str(p_path2),
                            "--key",
                            str(k_path),
                        ]
                    ),
                    0,
                )

    def test_tampered_revoked_passport_reports_invalid_and_handles_malformed_input(self) -> None:
        passport, key = create_passport("Roy")
        revoked = revoke_passport(passport, key, reason="Retired")
        tampered = copy.deepcopy(revoked)
        tampered["signature"] = _flip_one_char(tampered["signature"])
        self.assertFalse(verify_passport(tampered).valid)
        rendered = format_passport(tampered)
        self.assertIn("Status:     INVALID", rendered)
        self.assertNotIn("Status:     REVOKED", rendered)

        # Invalid timestamp is rejected even if re-signed.
        bad_ts, _ = create_passport("Roy", timestamp="not-a-timestamp")
        self.assertFalse(verify_passport(bad_ts).valid)

        # Malformed continuity_log does not crash format_passport.
        malformed = {"id": "did:tannhauser:bad", "continuity_log": "not-a-list"}
        self.assertIn("Status:     INVALID", format_passport(malformed))


if __name__ == "__main__":
    unittest.main()
