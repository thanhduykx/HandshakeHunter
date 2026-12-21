# Copyright (c) Thanh Duy-Steve Author (@thanhduykx) - original contributions. https://github.com/thanhduykx
import contextlib
import io
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import analyze, doctor


class DiagnosticsTests(unittest.TestCase):
    def test_windows_reports_driver_capability(self):
        with patch.object(doctor.platform, "system", return_value="Windows"), patch.object(
            doctor, "run_check", return_value=(0, "Network monitor mode : Not supported")
        ), contextlib.redirect_stdout(io.StringIO()) as output:
            doctor.report_wireless()
        self.assertIn("Not supported", output.getvalue())

    def test_missing_hashcat_blocks_benchmark(self):
        with patch("sys.argv", ["doctor.py", "--benchmark"]), patch.object(
            doctor.shutil, "which", return_value=None
        ), patch.object(doctor, "report_wireless"), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(doctor.main(), 1)

    def test_benchmark_uses_fixed_synthetic_mode(self):
        with patch("sys.argv", ["doctor.py", "--benchmark"]), patch.object(
            doctor.shutil, "which", return_value="hashcat"
        ), patch.object(doctor, "report_wireless"), patch.object(
            doctor, "run_check", side_effect=[(0, "CUDA"), (0, "Benchmark result")]
        ) as run, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(doctor.main(), 0)
        run.assert_any_call(["hashcat", "-b", "-m", "22000"], timeout=180)

    def test_command_timeout(self):
        with patch.object(
            doctor.subprocess, "run", side_effect=subprocess.TimeoutExpired(["example"], 5)
        ):
            code, message = doctor.run_check(["example"], timeout=5)
        self.assertEqual(code, 1)
        self.assertIn("Timed out", message)


class PasswordAnalysisTests(unittest.TestCase):
    def test_dictionary_states(self):
        with tempfile.TemporaryDirectory() as directory:
            wordlist = Path(directory) / "words.txt"
            self.assertEqual(analyze.dict_lookup("sample-password", wordlist), (None, None, None))
            wordlist.write_text("other\nsample-password\n", encoding="utf-8")
            self.assertEqual(analyze.dict_lookup("sample-password", wordlist)[:2], (True, 2))
            self.assertEqual(analyze.dict_lookup("absent", wordlist), (False, None, None))
            self.assertEqual(analyze.dict_lookup("absent", Path(directory)), (None, None, None))

    def test_prompt_masks_input_and_skips_report(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(analyze, "ROOT", Path(directory)), patch(
                "sys.argv", ["analyze.py", "--prompt"]
            ), patch("sys.stdin.isatty", return_value=True), patch.object(
                analyze.getpass, "getpass", return_value="unique-sample-678"
            ), contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(analyze.main(), 0)
            self.assertNotIn("unique-sample-678", output.getvalue())
            self.assertNotIn("un********", output.getvalue())
            self.assertFalse((Path(directory) / "results").exists())

    def test_no_report_does_not_create_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(analyze, "ROOT", Path(directory)), patch(
                "sys.argv", ["analyze.py", "--password", "sample-123", "--no-report"]
            ), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(analyze.main(), 0)
            self.assertFalse((Path(directory) / "results").exists())


if __name__ == "__main__":
    unittest.main()
