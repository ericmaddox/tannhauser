"""Tests for machine-readable --json output and show --passport flag."""

from __future__ import annotations

import copy
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from tannhauser.cli import main as cli_main
from tannhauser.passport import load_json, save_json

VECTORS_DIR = Path(__file__).resolve().parent.parent / "vectors"


class TestJsonOutput(unittest.TestCase):
    def _init_identity(self, root: Path, name: str = "Roy") -> tuple[Path, Path]:
        p_path = root / f"{name.lower()}_passport.json"
        k_path = root / f"{name.lower()}_key.pem"
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            rc = cli_main(
                ["init", "--name", name, "--passport", str(p_path), "--key", str(k_path)]
            )
        self.assertEqual(rc, 0)
        return p_path, k_path

    def test_verify_json_valid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p_path, _ = self._init_identity(Path(tmp))
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                rc = cli_main(["verify", "--passport", str(p_path), "--json"])
            self.assertEqual(rc, 0)
            data = json.loads(out.getvalue())
            self.assertTrue(data["valid"])
            self.assertEqual(data["status"], "VALID")
            self.assertEqual(data["name"], "Roy")
            self.assertFalse(data["revoked"])
            self.assertEqual(data["errors"], [])

    def test_verify_json_invalid_bad_statement_signature(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p_path, k_path = self._init_identity(root)
            s_path = root / "stmt.json"
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(
                    cli_main(
                        [
                            "sign",
                            "original message",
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
            tampered = copy.deepcopy(load_json(s_path))
            tampered["statement"] = "tampered message"
            save_json(tampered, s_path)

            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                rc = cli_main(
                    ["verify", "--passport", str(p_path), "--statement", str(s_path), "--json"]
                )
            self.assertEqual(rc, 1)
            data = json.loads(out.getvalue())
            self.assertFalse(data["valid"])
            self.assertEqual(data["status"], "INVALID")
            self.assertTrue(any("signature" in e.lower() for e in data["errors"]))

    def test_verify_json_missing_passport(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "missing.json"
            out = io.StringIO()
            err = io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                rc = cli_main(["verify", str(missing), "--json"])
            self.assertEqual(rc, 1)
            self.assertEqual(err.getvalue(), "")
            data = json.loads(out.getvalue())
            self.assertFalse(data["valid"])
            self.assertEqual(data["status"], "INVALID")
            self.assertTrue(len(data["errors"]) > 0)

    def test_verify_json_expect_without_statement(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p_path, _ = self._init_identity(Path(tmp))
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                rc = cli_main(["verify", str(p_path), "--expect", "hello", "--json"])
            self.assertEqual(rc, 1)
            data = json.loads(out.getvalue())
            self.assertFalse(data["valid"])
            self.assertEqual(data["status"], "INVALID")
            self.assertTrue(any("--statement" in e for e in data["errors"]))

    def test_verify_json_witness_current_and_historical(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p_path, k_path = self._init_identity(root, "Roy")
            w_path, wk_path = self._init_identity(root, "Dorothy")
            r_path = root / "receipt.json"

            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(
                    cli_main(
                        [
                            "witness",
                            "--passport",
                            str(p_path),
                            "--key",
                            str(wk_path),
                            "--witness-passport",
                            str(w_path),
                            "--note",
                            "Live check",
                            "--out",
                            str(r_path),
                        ]
                    ),
                    0,
                )

            out_cur = io.StringIO()
            with redirect_stdout(out_cur), redirect_stderr(io.StringIO()):
                rc = cli_main(
                    ["verify", "--passport", str(p_path), "--witness", str(r_path), "--json"]
                )
            self.assertEqual(rc, 0)
            data_cur = json.loads(out_cur.getvalue())
            self.assertTrue(data_cur["valid"])
            self.assertEqual(len(data_cur["witnesses"]), 1)
            self.assertEqual(data_cur["witnesses"][0]["status"], "CURRENT")

            # Migrate subject so head advances -> receipt becomes HISTORICAL.
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(
                    cli_main(
                        [
                            "migrate",
                            "--passport",
                            str(p_path),
                            "--key",
                            str(k_path),
                            "--to-model",
                            "next-model",
                        ]
                    ),
                    0,
                )

            out_hist = io.StringIO()
            with redirect_stdout(out_hist), redirect_stderr(io.StringIO()):
                rc = cli_main(
                    ["verify", "--passport", str(p_path), "--witness", str(r_path), "--json"]
                )
            self.assertEqual(rc, 0)
            data_hist = json.loads(out_hist.getvalue())
            self.assertTrue(data_hist["valid"])
            self.assertEqual(data_hist["witnesses"][0]["status"], "HISTORICAL")

    def test_verify_json_witness_on_invalid_passport_not_dropped(self) -> None:
        tampered_p = VECTORS_DIR / "tampered_chain_passport.json"
        receipt_p = VECTORS_DIR / "v1_4_witness_receipt.json"

        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            rc = cli_main(
                ["verify", "--passport", str(tampered_p), "--witness", str(receipt_p), "--json"]
            )
        self.assertEqual(rc, 1)
        data = json.loads(out.getvalue())
        self.assertFalse(data["valid"])
        self.assertEqual(data["status"], "INVALID")
        self.assertEqual(len(data["witnesses"]), 1)
        self.assertEqual(data["witnesses"][0]["path"], str(receipt_p))
        self.assertFalse(data["witnesses"][0]["valid"])
        self.assertEqual(data["witnesses"][0]["status"], "INVALID")
        self.assertTrue(
            any("Subject passport is invalid" in e for e in data["witnesses"][0]["errors"])
        )

    def test_show_json_valid_revoked_and_invalid_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p_path, k_path = self._init_identity(root)

            # Valid passport -> exit 0
            out_ok = io.StringIO()
            with redirect_stdout(out_ok), redirect_stderr(io.StringIO()):
                rc = cli_main(["show", str(p_path), "--json"])
            self.assertEqual(rc, 0)
            data_ok = json.loads(out_ok.getvalue())
            self.assertTrue(data_ok["valid"])
            self.assertEqual(data_ok["status"], "VALID")

            # Revoked passport (valid history) -> exit 0
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(
                    cli_main(["revoke", "--passport", str(p_path), "--key", str(k_path)]),
                    0,
                )
            out_rev = io.StringIO()
            with redirect_stdout(out_rev), redirect_stderr(io.StringIO()):
                rc = cli_main(["show", str(p_path), "--json"])
            self.assertEqual(rc, 0)
            data_rev = json.loads(out_rev.getvalue())
            self.assertTrue(data_rev["valid"])
            self.assertEqual(data_rev["status"], "REVOKED")

        # Tampered passport vector -> exit 1
        tampered_p = VECTORS_DIR / "tampered_chain_passport.json"
        out_bad = io.StringIO()
        with redirect_stdout(out_bad), redirect_stderr(io.StringIO()):
            rc = cli_main(["show", "--passport", str(tampered_p), "--json"])
        self.assertEqual(rc, 1)
        data_bad = json.loads(out_bad.getvalue())
        self.assertFalse(data_bad["valid"])
        self.assertEqual(data_bad["status"], "INVALID")

    def test_show_passport_flag_and_precedence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p_roy, _ = self._init_identity(root, "Roy")
            p_pris, _ = self._init_identity(root, "Pris")

            # --passport flag alone works
            out_flag = io.StringIO()
            with redirect_stdout(out_flag), redirect_stderr(io.StringIO()):
                rc = cli_main(["show", "--passport", str(p_roy), "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out_flag.getvalue())["passport"]["name"], "Roy")

            # --passport wins when both positional and --passport are provided
            out_both = io.StringIO()
            with redirect_stdout(out_both), redirect_stderr(io.StringIO()):
                rc = cli_main(["show", str(p_roy), "--passport", str(p_pris), "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out_both.getvalue())["passport"]["name"], "Pris")


if __name__ == "__main__":
    unittest.main()
