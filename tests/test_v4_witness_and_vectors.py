"""Unit, CLI, and golden-vector tests for Tannhauser Phase B (0.4.0 / SPEC v1.4)."""

from __future__ import annotations

import copy
import hashlib
import io
import itertools
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from tannhauser.attestation import DOMAIN_ATTESTATION, attest_memory
from tannhauser.cli import main as cli_main
from tannhauser.crypto import (
    canonical_json,
    compute_snapshot_hash,
    derive_did,
    generate_keypair,
    hash_object,
    private_key_to_raw,
    public_key_from_b64,
    save_private_key,
    sign_object,
    verify_object,
)
from tannhauser.passport import (
    DOMAIN_EVENT,
    DOMAIN_PASSPORT,
    DOMAIN_STATEMENT,
    DOMAIN_SUCCESSION,
    DOMAIN_WILL,
    create_passport,
    load_json,
    migrate_passport,
    save_json,
    verify_passport,
    verify_succession,
)
from tannhauser.shamir import resurrect_key
from tannhauser.witness import (
    DOMAIN_WITNESS,
    create_witness_receipt,
    verify_witness_receipt,
)

VECTORS_DIR = Path(__file__).resolve().parent.parent / "vectors"


def _flip_one_char(value: str, index: int = 0) -> str:
    ch = value[index]
    replacement = "A" if ch != "A" else "B"
    return value[:index] + replacement + value[index + 1 :]


class TestWitnessCountersignatures(unittest.TestCase):
    def test_witness_create_and_verify_peer_and_bare_key(self) -> None:
        subj_passport, _ = create_passport("Roy", model="claude-3.5-sonnet", provider="anthropic")
        wit_passport, wit_key = create_passport("Dorothy", model="muse", provider="local")

        # 1. Peer AI witness (with witness_passport -> includes witness_id).
        peer_receipt = create_witness_receipt(
            subj_passport,
            wit_key,
            witness_passport=wit_passport,
            note="Observed Roy live.",
        )
        self.assertEqual(peer_receipt["spec_version"], "1.4")
        self.assertEqual(peer_receipt["witness_id"], wit_passport["id"])

        res_peer = verify_witness_receipt(subj_passport, peer_receipt)
        self.assertTrue(res_peer.valid, res_peer.errors)
        self.assertEqual(res_peer.status, "CURRENT")
        self.assertEqual(res_peer.witness_id, wit_passport["id"])

        # 2. Human witness with bare Ed25519 keypair (no witness_id).
        human_key = generate_keypair()
        human_receipt = create_witness_receipt(
            subj_passport,
            human_key,
            note="Eric (human witness)",
        )
        self.assertNotIn("witness_id", human_receipt)

        res_human = verify_witness_receipt(subj_passport, human_receipt)
        self.assertTrue(res_human.valid, res_human.errors)
        self.assertEqual(res_human.status, "CURRENT")
        self.assertIsNone(res_human.witness_id)

    def test_tampered_receipt_and_wrong_subject_fail(self) -> None:
        subj_a, _ = create_passport("Roy")
        subj_b, _ = create_passport("Pris")
        wit_passport, wit_key = create_passport("Dorothy")

        receipt = create_witness_receipt(
            subj_a,
            wit_key,
            witness_passport=wit_passport,
            note="Original note",
        )

        # Tamper note
        tampered = copy.deepcopy(receipt)
        tampered["note"] = _flip_one_char(tampered["note"])
        self.assertFalse(verify_witness_receipt(subj_a, tampered).valid)

        # Wrong subject passport
        res_wrong = verify_witness_receipt(subj_b, receipt)
        self.assertFalse(res_wrong.valid)
        self.assertTrue(any("subject_id" in e for e in res_wrong.errors))

    def test_superseded_head_verifies_as_historical_and_absent_head_fails(self) -> None:
        subj_v1, subj_key = create_passport("Roy", model="model-a", provider="prov-a")
        wit_key = generate_keypair()

        receipt = create_witness_receipt(subj_v1, wit_key, note="At genesis")
        self.assertEqual(verify_witness_receipt(subj_v1, receipt).status, "CURRENT")

        # Subject migrates so head moves forward.
        subj_v2 = migrate_passport(subj_v1, subj_key, to_model="model-b", to_provider="prov-b")
        res_hist = verify_witness_receipt(subj_v2, receipt)
        self.assertTrue(res_hist.valid, res_hist.errors)
        self.assertEqual(res_hist.status, "HISTORICAL")

        # Receipt referencing a head not in the subject's continuity_log fails.
        fake_head = copy.deepcopy(receipt)
        fake_head["continuity_head"] = "sha256:" + ("00" * 32)
        fake_head["signature"] = sign_object(wit_key, DOMAIN_WITNESS, fake_head)
        res_absent = verify_witness_receipt(subj_v2, fake_head)
        self.assertFalse(res_absent.valid)
        self.assertEqual(res_absent.status, "INVALID")

    def test_witness_id_key_mismatch_fails(self) -> None:
        subj, _ = create_passport("Roy")
        wit_a, key_a = create_passport("Dorothy")
        wit_b, _ = create_passport("Other")

        # Attempting to create with mismatched witness_passport raises ValueError.
        with self.assertRaises(ValueError):
            create_witness_receipt(subj, key_a, witness_passport=wit_b)

        # Forging witness_id in a receipt fails verification.
        receipt = create_witness_receipt(subj, key_a, witness_passport=wit_a)
        forged = copy.deepcopy(receipt)
        forged["witness_id"] = wit_b["id"]
        forged["signature"] = sign_object(key_a, DOMAIN_WITNESS, forged)
        res = verify_witness_receipt(subj, forged)
        self.assertFalse(res.valid)
        self.assertTrue(any("witness_id" in e for e in res.errors))

    def test_witness_domain_separation(self) -> None:
        subj, _ = create_passport("Roy")
        wit_key = generate_keypair()
        receipt = create_witness_receipt(subj, wit_key)
        pub = public_key_from_b64(receipt["witness_public_key"])

        self.assertTrue(verify_object(pub, DOMAIN_WITNESS, receipt, receipt["signature"]))
        for other_domain in (
            DOMAIN_PASSPORT,
            DOMAIN_EVENT,
            DOMAIN_STATEMENT,
            DOMAIN_SUCCESSION,
            DOMAIN_WILL,
            DOMAIN_ATTESTATION,
        ):
            self.assertFalse(
                verify_object(pub, other_domain, receipt, receipt["signature"]),
                f"Witness signature verified under {other_domain}!",
            )

        # Forged receipt signed under DOMAIN_STATEMENT must fail verify_witness_receipt.
        forged = copy.deepcopy(receipt)
        forged["signature"] = sign_object(wit_key, DOMAIN_STATEMENT, forged)
        self.assertFalse(verify_witness_receipt(subj, forged).valid)

    def test_cli_witness_and_verify_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subj_p = root / "subject.json"
            subj_k = root / "subject.pem"
            wit_p = root / "witness.json"
            wit_k = root / "witness.pem"
            receipt_path = root / "receipt.json"
            mem_file = root / "MEMORY.md"
            mem_file.write_text("Hello.\n", encoding="utf-8")

            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(
                    cli_main(
                        ["init", "--name", "Roy", "--passport", str(subj_p), "--key", str(subj_k)]
                    ),
                    0,
                )
                self.assertEqual(
                    cli_main(
                        [
                            "init",
                            "--name",
                            "Dorothy",
                            "--passport",
                            str(wit_p),
                            "--key",
                            str(wit_k),
                        ]
                    ),
                    0,
                )
                self.assertEqual(
                    cli_main(
                        [
                            "witness",
                            "--passport",
                            str(subj_p),
                            "--key",
                            str(wit_k),
                            "--witness-passport",
                            str(wit_p),
                            "--note",
                            "Verified live",
                            "--out",
                            str(receipt_path),
                        ]
                    ),
                    0,
                )

            out_cur = io.StringIO()
            with redirect_stdout(out_cur), redirect_stderr(io.StringIO()):
                rc = cli_main(["verify", "--passport", str(subj_p), "--witness", str(receipt_path)])
            self.assertEqual(rc, 0)
            self.assertIn("Witness [CURRENT]", out_cur.getvalue())

            # Subject attests memory -> head moves -> receipt becomes HISTORICAL.
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(
                    cli_main(
                        [
                            "attest",
                            "--passport",
                            str(subj_p),
                            "--key",
                            str(subj_k),
                            "--files",
                            str(mem_file),
                        ]
                    ),
                    0,
                )
            out_hist = io.StringIO()
            with redirect_stdout(out_hist), redirect_stderr(io.StringIO()):
                rc = cli_main(["verify", "--passport", str(subj_p), "--witness", str(receipt_path)])
            self.assertEqual(rc, 0)
            self.assertIn("Witness [HISTORICAL]", out_hist.getvalue())

            # Missing witness file produces clean error, no traceback.
            err_missing = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(err_missing):
                rc = cli_main(
                    [
                        "witness",
                        "--passport",
                        str(root / "nope.json"),
                        "--key",
                        str(wit_k),
                    ]
                )
            self.assertEqual(rc, 1)
            self.assertNotIn("Traceback", err_missing.getvalue())
            self.assertTrue(err_missing.getvalue().startswith("Error:"))


class TestGoldenVectors(unittest.TestCase):
    def test_all_positive_and_negative_vectors(self) -> None:
        # 1. Valid v1.0 passport
        p_v10 = load_json(VECTORS_DIR / "v1_0_passport.json")
        self.assertEqual(p_v10["spec_version"], "1.0")
        self.assertTrue(verify_passport(p_v10).valid)

        # 2. Valid v1.1 succession + successor passport
        succession = load_json(VECTORS_DIR / "v1_1_succession.json")
        p_v11 = load_json(VECTORS_DIR / "v1_1_successor_passport.json")
        self.assertTrue(verify_succession(p_v10, succession).valid)
        self.assertTrue(verify_passport(p_v11).valid)
        self.assertEqual(p_v11["predecessor"], p_v10["id"])

        # 3. Valid v1.2 attested passport
        p_v12 = load_json(VECTORS_DIR / "v1_2_attested_passport.json")
        res_v12 = verify_passport(p_v12)
        self.assertTrue(res_v12.valid, res_v12.errors)
        self.assertEqual(res_v12.attestation_count, 2)

        # 4. Valid v1.4 witness receipt
        receipt = load_json(VECTORS_DIR / "v1_4_witness_receipt.json")
        res_wit = verify_witness_receipt(p_v12, receipt)
        self.assertTrue(res_wit.valid, res_wit.errors)
        self.assertEqual(res_wit.status, "CURRENT")

        # 5. Shamir 3-of-5 vector (every 3-share subset reconstructs exact raw key & DID)
        shamir_vec = load_json(VECTORS_DIR / "shamir_3of5.json")
        expected_raw = bytes.fromhex(shamir_vec["raw_private_key_hex"])
        for subset in itertools.combinations(shamir_vec["shares"], 3):
            restored = resurrect_key(subset, p_v10)
            self.assertEqual(private_key_to_raw(restored), expected_raw)
            self.assertEqual(derive_did(restored.public_key()), shamir_vec["id"])

        # 6. Deterministic snapshot hash vector
        snap_vec = load_json(VECTORS_DIR / "snapshot_hash.json")
        computed_file_hashes = {
            name: "sha256:" + hashlib.sha256(content.encode("utf-8")).hexdigest()
            for name, content in snap_vec["files"].items()
        }
        self.assertEqual(computed_file_hashes, snap_vec["file_hashes"])
        self.assertEqual(compute_snapshot_hash(computed_file_hashes), snap_vec["snapshot_hash"])

        # 7. Tampered-chain negative vector MUST fail
        tampered = load_json(VECTORS_DIR / "tampered_chain_passport.json")
        self.assertFalse(verify_passport(tampered).valid)

        # 8. Cross-language canonical JSON vector (Unicode code-point sort, escapes, types)
        canon_vec = load_json(VECTORS_DIR / "canonical_json.json")
        for case in canon_vec["cases"]:
            with self.subTest(case=case["name"]):
                raw = canonical_json(case["input"])
                self.assertEqual(raw.decode("utf-8"), case["canonical_utf8"])
                self.assertEqual(raw.hex(), case["canonical_hex"])
                self.assertEqual(hash_object(case["input"]), case["sha256"])


if __name__ == "__main__":
    unittest.main()
