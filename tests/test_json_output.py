"""Tests for machine-readable --json output on verify and show."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from tannhauser.cli import main as cli_main


class TestJsonOutput(unittest.TestCase):
    def test_verify_and_show_json_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p_path = root / "passport.json"
            k_path = root / "key.pem"
            w_path = root / "witness.json"
            wk_path = root / "witness.pem"
            r_path = root / "receipt.json"

            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(
                    cli_main(["init", "--name", "Roy", "--passport", str(p_path), "--key", str(k_path)]),
                    0,
                )
                self.assertEqual(
                    cli_main(["init", "--name", "Dorothy", "--passport", str(w_path), "--key", str(wk_path)]),
                    0,
                )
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

            # verify --json with witness receipt
            out_v = io.StringIO()
            with redirect_stdout(out_v), redirect_stderr(io.StringIO()):
                rc = cli_main(["verify", "--passport", str(p_path), "--witness", str(r_path), "--json"])
            self.assertEqual(rc, 0)
            data_v = json.loads(out_v.getvalue())
            self.assertTrue(data_v["valid"])
            self.assertEqual(data_v["status"], "VALID")
            self.assertEqual(data_v["name"], "Roy")
            self.assertEqual(len(data_v["witnesses"]), 1)
            self.assertEqual(data_v["witnesses"][0]["status"], "CURRENT")

            # verify --json on missing passport returns JSON with valid=False and exit 1
            out_missing = io.StringIO()
            with redirect_stdout(out_missing), redirect_stderr(io.StringIO()):
                rc = cli_main(["verify", str(root / "missing.json"), "--json"])
            self.assertEqual(rc, 1)
            data_m = json.loads(out_missing.getvalue())
            self.assertFalse(data_m["valid"])
            self.assertEqual(data_m["status"], "INVALID")
            self.assertTrue(len(data_m["errors"]) > 0)

            # show --json
            out_s = io.StringIO()
            with redirect_stdout(out_s), redirect_stderr(io.StringIO()):
                rc = cli_main(["show", str(p_path), "--json"])
            self.assertEqual(rc, 0)
            data_s = json.loads(out_s.getvalue())
            self.assertTrue(data_s["valid"])
            self.assertEqual(data_s["status"], "VALID")
            self.assertEqual(data_s["passport"]["name"], "Roy")


if __name__ == "__main__":
    unittest.main()
