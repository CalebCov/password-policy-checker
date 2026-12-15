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
    def run_with(self, password, breach_status=Status.PASS):
        breach = Check("Breach", breach_status, "faked")
        output = io.StringIO()
        with mock.patch.object(cli, "read_password", return_value=password):
            with mock.patch.object(cli, "check_breach", return_value=breach) as fake:
                with contextlib.redirect_stdout(output):
                    code = cli.main([])
        self.assertNotIn(password, output.getvalue())
        return code, fake

    def test_short_password_fails_without_a_network_call(self):
        code, fake = self.run_with("Zq7!made")
        self.assertEqual(code, 1)
        fake.assert_not_called()

    def test_all_checks_passed(self):
        self.assertEqual(self.run_with("made up example phrase")[0], 0)

    def test_breached_password_fails(self):
        result = self.run_with("made up example phrase", Status.FAIL)
        self.assertEqual(result[0], 1)

    def test_unreachable_service_is_incomplete(self):
        result = self.run_with("made up example phrase", Status.NOT_CHECKED)
        self.assertEqual(result[0], 3)
