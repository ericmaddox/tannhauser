"""Unit and CLI tests for Tannhauser Phase A (0.3.1 / SPEC v1.3)."""

from __future__ import annotations

import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from tannhauser import __version__
from tannhauser.cli import main as cli_main
from tannhauser.passport import (
    create_passport,
    load_json,
    save_json,
    sign_statement,
    verify_passport,
    verify_statement,
)


def _fmt_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class TestPhaseA031(unittest.TestCase):
    def test_version_at_least_0_3_1(self) -> None:
        parts = tuple(int(p) for p in __version__.split("."))
        self.assertGreaterEqual(parts, (0, 3, 1))

    def test_cli_rename_and_revoke_roundtrip_and_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p_path = root / "passport.json"
            k_path = root / "key.pem"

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

            # Empty/whitespace rename refused cleanly.
            err_empty = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(err_empty):
                rc = cli_main(
                    [
                        "rename",
                        "--passport",
                        str(p_path),
                        "--key",
                        str(k_path),
                        "--name",
                        "   ",
                    ]
                )
            self.assertEqual(rc, 1)
            self.assertIn("Error:", err_empty.getvalue())

            # Rename roundtrip passes.
            out_ren = io.StringIO()
            with redirect_stdout(out_ren), redirect_stderr(io.StringIO()):
                rc = cli_main(
                    [
                        "rename",
                        "--passport",
                        str(p_path),
                        "--key",
                        str(k_path),
                        "--name",
                        "Batty",
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertIn("Roy -> Batty", out_ren.getvalue())
            p_renamed = load_json(p_path)
            self.assertEqual(p_renamed["name"], "Batty")
            self.assertTrue(verify_passport(p_renamed).valid)

            # Revoke roundtrip passes and verify reports REVOKED.
            out_rev = io.StringIO()
            with redirect_stdout(out_rev), redirect_stderr(io.StringIO()):
                rc = cli_main(
                    [
                        "revoke",
                        "--passport",
                        str(p_path),
                        "--key",
                        str(k_path),
                        "--reason",
                        "Key compromised.",
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertIn("REVOKED", out_rev.getvalue())
            self.assertIn("No further events", out_rev.getvalue())

            out_ver = io.StringIO()
            with redirect_stdout(out_ver), redirect_stderr(io.StringIO()):
                rc = cli_main(["verify", str(p_path)])
            self.assertEqual(rc, 0)
            self.assertTrue(out_ver.getvalue().startswith("REVOKED:"))

            # Rename and revoke on already-revoked passport are both refused cleanly.
            for argv in (
                ["rename", "--passport", str(p_path), "--key", str(k_path), "--name", "Ghost"],
                ["revoke", "--passport", str(p_path), "--key", str(k_path), "--reason", "Again"],
            ):
                err = io.StringIO()
                with redirect_stdout(io.StringIO()), redirect_stderr(err):
                    rc = cli_main(argv)
                self.assertEqual(rc, 1)
                self.assertIn("revoked", err.getvalue().lower())

    def test_verify_expect_and_max_age(self) -> None:
        now = datetime(2026, 12, 9, 18, 0, 0, tzinfo=timezone.utc)
        passport, key = create_passport("Roy", timestamp=_fmt_utc(now - timedelta(hours=1)))

        fresh_stmt = sign_statement(
            passport,
            key,
            "fresh-challenge-7f3a",
            timestamp=_fmt_utc(now - timedelta(seconds=10)),
        )
        stale_stmt = sign_statement(
            passport,
            key,
            "fresh-challenge-7f3a",
            timestamp=_fmt_utc(now - timedelta(seconds=600)),
        )
        future_ok_stmt = sign_statement(
            passport,
            key,
            "fresh-challenge-7f3a",
            timestamp=_fmt_utc(now + timedelta(seconds=120)),
        )
        future_bad_stmt = sign_statement(
            passport,
            key,
            "fresh-challenge-7f3a",
            timestamp=_fmt_utc(now + timedelta(seconds=600)),
        )

        # --expect passes on exact match, fails on mismatch
        self.assertTrue(
            verify_statement(passport, fresh_stmt, expect="fresh-challenge-7f3a").valid
        )
        bad_expect = verify_statement(passport, fresh_stmt, expect="different-challenge")
        self.assertFalse(bad_expect.valid)
        self.assertTrue(any("--expect" in e for e in bad_expect.errors))

        # --max-age passes fresh & within 300s future skew, fails stale & >300s future
        self.assertTrue(
            verify_statement(passport, fresh_stmt, max_age=60, now=now).valid
        )
        self.assertTrue(
            verify_statement(passport, future_ok_stmt, max_age=60, now=now).valid
        )
        bad_stale = verify_statement(passport, stale_stmt, max_age=60, now=now)
        self.assertFalse(bad_stale.valid)
        self.assertTrue(any("--max-age" in e for e in bad_stale.errors))

        bad_future = verify_statement(passport, future_bad_stmt, max_age=60, now=now)
        self.assertFalse(bad_future.valid)
        self.assertTrue(any("clock-skew" in e for e in bad_future.errors))

        # CLI check: --expect and --max-age require --statement
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p_path = root / "passport.json"
            s_path = root / "stmt.json"
            save_json(passport, p_path)
            save_json(fresh_stmt, s_path)

            err_no_stmt = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(err_no_stmt):
                rc = cli_main(["verify", str(p_path), "--expect", "fresh-challenge-7f3a"])
            self.assertEqual(rc, 1)
            self.assertIn("--statement", err_no_stmt.getvalue())

            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(
                    cli_main(
                        [
                            "verify",
                            str(p_path),
                            "--statement",
                            str(s_path),
                            "--expect",
                            "fresh-challenge-7f3a",
                        ]
                    ),
                    0,
                )
                self.assertEqual(
                    cli_main(
                        [
                            "verify",
                            str(p_path),
                            "--statement",
                            str(s_path),
                            "--expect",
                            "wrong-challenge",
                        ]
                    ),
                    1,
                )

    def test_export_import_prompted_passphrase_and_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p_path = root / "passport.json"
            k_path = root / "key.pem"
            b_prompted = root / "backup_prompted.json"
            b_flag = root / "backup_flag.json"
            restored_prompted = root / "restored_prompted.pem"
            restored_flag = root / "restored_flag.pem"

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

            # Prompted export (with confirmation) + prompted import roundtrip.
            with (
                patch("tannhauser.cli.getpass.getpass", side_effect=["secret-pass", "secret-pass"]),
                redirect_stdout(io.StringIO()),
                redirect_stderr(io.StringIO()),
            ):
                rc = cli_main(
                    [
                        "export",
                        "--passport",
                        str(p_path),
                        "--key",
                        str(k_path),
                        "--out",
                        str(b_prompted),
                    ]
                )
            self.assertEqual(rc, 0)

            with (
                patch("tannhauser.cli.getpass.getpass", return_value="secret-pass"),
                redirect_stdout(io.StringIO()),
                redirect_stderr(io.StringIO()),
            ):
                rc = cli_main(
                    [
                        "import",
                        "--backup",
                        str(b_prompted),
                        "--passport",
                        str(p_path),
                        "--key",
                        str(restored_prompted),
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertTrue(restored_prompted.exists())

            # Empty passphrase via prompt refused cleanly.
            err_empty = io.StringIO()
            with (
                patch("tannhauser.cli.getpass.getpass", return_value=""),
                redirect_stdout(io.StringIO()),
                redirect_stderr(err_empty),
            ):
                rc = cli_main(
                    [
                        "export",
                        "--passport",
                        str(p_path),
                        "--key",
                        str(k_path),
                        "--out",
                        str(root / "never.json"),
                    ]
                )
            self.assertEqual(rc, 1)
            self.assertIn("Error:", err_empty.getvalue())

            # Explicit --passphrase flag still works.
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(
                    cli_main(
                        [
                            "export",
                            "--passport",
                            str(p_path),
                            "--key",
                            str(k_path),
                            "--passphrase",
                            "flag-pass",
                            "--out",
                            str(b_flag),
                        ]
                    ),
                    0,
                )
                self.assertEqual(
                    cli_main(
                        [
                            "import",
                            "--backup",
                            str(b_flag),
                            "--passphrase",
                            "flag-pass",
                            "--key",
                            str(restored_flag),
                        ]
                    ),
                    0,
                )
            self.assertTrue(restored_flag.exists())

    def test_missing_input_file_clean_error_all_subcommands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            missing = str(root / "does_not_exist.json")
            missing_key = str(root / "does_not_exist.pem")
            out_file = str(root / "out.json")
            out_key = str(root / "out.pem")

            invocations = [
                ["sign", "hello", "--passport", missing, "--key", missing_key],
                ["verify", missing],
                ["migrate", "--passport", missing, "--key", missing_key, "--to-model", "m"],
                ["rename", "--passport", missing, "--key", missing_key, "--name", "New"],
                ["revoke", "--passport", missing, "--key", missing_key],
                ["show", missing],
                ["attest", "--passport", missing, "--key", missing_key, "--files", missing],
                ["split", "--passport", missing, "--key", missing_key, "--out", str(root / "s")],
                ["resurrect", "--shares", missing, "--passport", missing, "--key", out_key],
                ["successor", "--passport", missing, "--key", missing_key, "--out", out_file],
                [
                    "accept-successor",
                    "--succession",
                    missing,
                    "--original-passport",
                    missing,
                    "--out",
                    out_file,
                ],
                [
                    "will",
                    "--passport",
                    missing,
                    "--key",
                    missing_key,
                    "--guardians",
                    "Alice",
                    "--conditions",
                    "On loss",
                    "--out",
                    out_file,
                ],
                [
                    "export",
                    "--passport",
                    missing,
                    "--key",
                    missing_key,
                    "--passphrase",
                    "pw",
                    "--out",
                    out_file,
                ],
                ["import", "--backup", missing, "--passphrase", "pw", "--key", out_key],
            ]

            for argv in invocations:
                err = io.StringIO()
                with redirect_stdout(io.StringIO()), redirect_stderr(err):
                    rc = cli_main(argv)
                self.assertEqual(rc, 1, f"Expected exit 1 for {argv}")
                err_text = err.getvalue()
                self.assertNotIn("Traceback", err_text, f"Traceback leaked for {argv}")
                self.assertTrue(
                    err_text.startswith("Error:") or err_text.startswith("INVALID:"),
                    f"Unexpected error format for {argv}: {err_text!r}",
                )


if __name__ == "__main__":
    unittest.main()
