"""Tests for the overall result and exit codes."""

import contextlib
import io
import unittest
from unittest import mock

from pwcheck import __main__ as cli
from pwcheck.report import Check, Status, overall

PASSED = Check("A", Status.PASS, "ok")
FAILED = Check("B", Status.FAIL, "bad")
SKIPPED = Check("C", Status.NOT_CHECKED, "skipped")


class OverallTests(unittest.TestCase):
    def test_all_passed(self):
        self.assertEqual(overall([PASSED, PASSED]), "pass")

    def test_failure_wins(self):
        self.assertEqual(overall([PASSED, SKIPPED, FAILED]), "fail")

    def test_skipped_check_blocks_a_pass(self):
        self.assertEqual(overall([PASSED, SKIPPED]), "incomplete")

    def test_no_checks_is_not_a_pass(self):
        self.assertEqual(overall([]), "incomplete")


class MainTests(unittest.TestCase):
    def run_with(self, password):
        output = io.StringIO()
        with mock.patch.object(cli, "read_password", return_value=password):
            with contextlib.redirect_stdout(output):
                code = cli.main([])
        self.assertNotIn(password, output.getvalue())
        return code

    def test_short_password_fails(self):
        self.assertEqual(self.run_with("Zq7!made"), 1)

    def test_long_password_is_incomplete_for_now(self):
        self.assertEqual(self.run_with("made up example phrase"), 3)
