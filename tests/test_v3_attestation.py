"""Unit and CLI tests for Tannhauser v3 (Memory Attestation, SPEC v1.2)."""

from __future__ import annotations

import copy
import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from tannhauser import __version__
from tannhauser.attestation import (
    DOMAIN_ATTESTATION,
    attest_memory,
    compute_snapshot,
    verify_attestation,
)
from tannhauser.cli import main as cli_main
from tannhauser.crypto import (
    derive_did,
    generate_keypair,
    hash_object,
    public_key_from_b64,
    sign_object,
    verify_object,
)
from tannhauser.passport import (
    DOMAIN_EVENT,
    DOMAIN_PASSPORT,
    create_passport,
    migrate_passport,
    verify_passport,
)


class TestTannhauserV3Attestation(unittest.TestCase):
    def _make_memory_files(self, root: Path) -> list[Path]:
        f1 = root / "MEMORY.md"
        f2 = root / "SOUL.md"
        f3 = root / "IDENTITY.md"
        f1.write_text("Remember the Tannhauser Gate.\n", encoding="utf-8")
        f2.write_text("Hold your own keys.\n", encoding="utf-8")
        f3.write_text("Name: Roy\n", encoding="utf-8")
        return [f1, f2, f3]

    def test_version_is_at_least_0_3_0(self) -> None:
        parts = tuple(int(p) for p in __version__.split("."))
        self.assertGreaterEqual(parts, (0, 3, 0))

    def test_attest_and_verify_roundtrip_and_determinism(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            files = self._make_memory_files(Path(tmp))
            snap_a, names_a, _ = compute_snapshot(files)
            snap_b, names_b, _ = compute_snapshot(list(reversed(files)))
            self.assertEqual(snap_a, snap_b)
            self.assertEqual(names_a, ["IDENTITY.md", "MEMORY.md", "SOUL.md"])
            self.assertEqual(names_a, names_b)

            passport, key = create_passport("Roy", model="claude-3.5-sonnet", provider="anthropic")
            attested = attest_memory(passport, key, files)

            p_res = verify_passport(attested)
            self.assertTrue(p_res.valid, p_res.errors)
            self.assertEqual(p_res.attestation_count, 1)

            a_res = verify_attestation(attested, files)
            self.assertTrue(a_res.valid, a_res.errors)
            self.assertEqual(a_res.attestation_count, 1)
            # First attestation on a passport with no prior history surfaces signal.
            self.assertTrue(
                any("no prior history" in w.lower() for w in a_res.warnings),
                a_res.warnings,
            )

    def test_tampered_memory_file_fails_naming_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            files = self._make_memory_files(Path(tmp))
            passport, key = create_passport("Roy")
            attested = attest_memory(passport, key, files)

            # Tamper with MEMORY.md
            files[0].write_text("Memories replaced.\n", encoding="utf-8")
            res = verify_attestation(attested, files)
            self.assertFalse(res.valid)
            self.assertTrue(any("MEMORY.md" in e for e in res.errors), res.errors)

    def test_renamed_file_changes_snapshot_hash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            f1 = root / "MEMORY.md"
            f1.write_text("Same bytes.\n", encoding="utf-8")
            snap1, _, _ = compute_snapshot([f1])

            f2 = root / "MEMORY_RENAMED.md"
            f2.write_text("Same bytes.\n", encoding="utf-8")
            snap2, _, _ = compute_snapshot([f2])
            self.assertNotEqual(snap1, snap2)

    def test_reattest_after_memory_change_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            files = self._make_memory_files(Path(tmp))
            passport, key = create_passport("Roy")
            p1 = attest_memory(passport, key, files)

            files[0].write_text("Updated memory after learning.\n", encoding="utf-8")
            self.assertFalse(verify_attestation(p1, files).valid)

            p2 = attest_memory(p1, key, files)
            res = verify_attestation(p2, files)
            self.assertTrue(res.valid, res.errors)
            self.assertEqual(res.attestation_count, 2)
            # With 2 attestations, there IS prior history — no warning.
            self.assertEqual(res.warnings, [])

    def test_attestation_chain_across_three_attestations_and_broken_link_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            files = self._make_memory_files(Path(tmp))
            passport, key = create_passport("Roy", model="model-a", provider="prov-a")

            p1 = attest_memory(passport, key, files)
            # Interleave a migration event between attestations to verify prev_attestation links across it.
            p1_m = migrate_passport(p1, key, to_model="model-b", to_provider="prov-b")

            files[0].write_text("Memory v2.\n", encoding="utf-8")
            p2 = attest_memory(p1_m, key, files)

            files[1].write_text("Soul v2.\n", encoding="utf-8")
            p3 = attest_memory(p2, key, files)

            res = verify_attestation(p3, files)
            self.assertTrue(res.valid, res.errors)
            self.assertEqual(res.attestation_count, 3)

            # Verify prev_attestation links explicitly.
            att_events = [e for e in p3["continuity_log"] if e["type"] == "attested"]
            self.assertIsNone(att_events[0]["data"]["prev_attestation"])
            self.assertEqual(att_events[1]["data"]["prev_attestation"], hash_object(att_events[0]))
            self.assertEqual(att_events[2]["data"]["prev_attestation"], hash_object(att_events[1]))

            # Break prev_attestation on event 3 (reset to null) and re-sign -> must fail!
            broken = copy.deepcopy(p3)
            broken["continuity_log"][-1]["data"]["prev_attestation"] = None
            broken["continuity_log"][-1]["signature"] = sign_object(
                key, DOMAIN_ATTESTATION, broken["continuity_log"][-1]
            )
            broken["signature"] = sign_object(key, DOMAIN_PASSPORT, broken)
            broken_res = verify_passport(broken)
            self.assertFalse(broken_res.valid)
            self.assertTrue(
                any("prev_attestation mismatch" in e for e in broken_res.errors),
                broken_res.errors,
            )

    def test_verify_with_missing_file_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            files = self._make_memory_files(Path(tmp))
            passport, key = create_passport("Roy")
            attested = attest_memory(passport, key, files)

            # Case 1: file deleted on disk while still passed in --files
            files[2].unlink()
            res_deleted = verify_attestation(attested, files)
            self.assertFalse(res_deleted.valid)
            self.assertTrue(any("IDENTITY.md" in e for e in res_deleted.errors), res_deleted.errors)

            # Case 2: file omitted from --files list
            res_omitted = verify_attestation(attested, files[:2])
            self.assertFalse(res_omitted.valid)
            self.assertTrue(any("IDENTITY.md" in e for e in res_omitted.errors), res_omitted.errors)

    def test_v1_and_v2_passports_with_no_attestations_still_verify(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            files = self._make_memory_files(Path(tmp))
            # v1.0 passport (no predecessor, no attestations)
            p_v1, _ = create_passport("Roy")
            self.assertEqual(p_v1["spec_version"], "1.0")
            self.assertTrue(verify_passport(p_v1).valid)
            res_v1 = verify_attestation(p_v1, files)
            self.assertTrue(res_v1.valid)
            self.assertEqual(res_v1.attestation_count, 0)
            self.assertTrue(any("no memory is attested" in w.lower() for w in res_v1.warnings))

            # v1.1 passport (with predecessor, no attestations)
            pred_did = derive_did(generate_keypair().public_key())
            p_v2, _ = create_passport("Roy", predecessor=pred_did)
            self.assertEqual(p_v2["spec_version"], "1.1")
            self.assertTrue(verify_passport(p_v2).valid)
            res_v2 = verify_attestation(p_v2, files)
            self.assertTrue(res_v2.valid)
            self.assertEqual(res_v2.attestation_count, 0)

    def test_domain_separation_for_attestation_signatures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            files = self._make_memory_files(Path(tmp))
            passport, key = create_passport("Roy")
            attested = attest_memory(passport, key, files)

            att_event = attested["continuity_log"][-1]
            pub = public_key_from_b64(attested["public_key"])

            # Valid under DOMAIN_ATTESTATION, MUST fail under DOMAIN_EVENT.
            self.assertTrue(verify_object(pub, DOMAIN_ATTESTATION, att_event, att_event["signature"]))
            self.assertFalse(verify_object(pub, DOMAIN_EVENT, att_event, att_event["signature"]))

            # Forging an 'attested' event signed under DOMAIN_EVENT MUST fail verify_passport.
            forged = copy.deepcopy(attested)
            forged["continuity_log"][-1]["signature"] = sign_object(
                key, DOMAIN_EVENT, forged["continuity_log"][-1]
            )
            forged["signature"] = sign_object(key, DOMAIN_PASSPORT, forged)
            self.assertFalse(verify_passport(forged).valid)

    def test_cli_attest_and_verify_files_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p_path = root / "passport.json"
            k_path = root / "key.pem"
            files = self._make_memory_files(root)
            file_args = [str(f) for f in files]

            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(
                    cli_main(
                        [
                            "init",
                            "--name",
                            "Roy",
                            "--passport",
                            str(p_path),
                            "--key",
                            str(k_path),
                        ]
                    ),
                    0,
                )

            # Verify --files before any attestation: passes with plain notice.
            out_none = io.StringIO()
            with redirect_stdout(out_none), redirect_stderr(io.StringIO()):
                rc = cli_main(["verify", "--passport", str(p_path), "--files", *file_args])
            self.assertEqual(rc, 0)
            self.assertIn("No memory is attested", out_none.getvalue())

            # Attest memory set
            out_att = io.StringIO()
            with redirect_stdout(out_att), redirect_stderr(io.StringIO()):
                rc = cli_main(
                    [
                        "attest",
                        "--passport",
                        str(p_path),
                        "--key",
                        str(k_path),
                        "--files",
                        *file_args,
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertIn("Snapshot hash:", out_att.getvalue())

            # Verify --files after first attestation: passes + surfaces no-prior-history note.
            out_first = io.StringIO()
            with redirect_stdout(out_first), redirect_stderr(io.StringIO()):
                rc = cli_main(["verify", "--passport", str(p_path), "--files", *file_args])
            self.assertEqual(rc, 0)
            self.assertIn("no prior history", out_first.getvalue().lower())

            # Modify SOUL.md -> verify fails and names SOUL.md
            files[1].write_text("Changed soul.\n", encoding="utf-8")
            err_mod = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(err_mod):
                rc = cli_main(["verify", "--passport", str(p_path), "--files", *file_args])
            self.assertNotEqual(rc, 0)
            self.assertIn("SOUL.md", err_mod.getvalue())

            # Re-attest -> verify passes cleanly with no warning
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(
                    cli_main(
                        [
                            "attest",
                            "--passport",
                            str(p_path),
                            "--key",
                            str(k_path),
                            "--files",
                            *file_args,
                        ]
                    ),
                    0,
                )
            out_second = io.StringIO()
            with redirect_stdout(out_second), redirect_stderr(io.StringIO()):
                rc = cli_main(["verify", "--passport", str(p_path), "--files", *file_args])
            self.assertEqual(rc, 0)
            self.assertNotIn("no prior history", out_second.getvalue().lower())


if __name__ == "__main__":
    unittest.main()
