"""Tests for comparison mode. Every password here is made up."""

import contextlib
import io
import unittest
from unittest import mock

from pwcheck import __main__ as cli
from pwcheck.legacy import missing_old_rules
from pwcheck.report import Check, Status


class OldRuleTests(unittest.TestCase):
    def test_predictable_password_meets_old_rules(self):
        self.assertEqual(missing_old_rules("Password2026!"), [])

    def test_passphrase_does_not(self):
        self.assertEqual(
            missing_old_rules("purple kettle orbit lamp"),
            ["uppercase letter", "number", "symbol"],
        )

    def test_short_password(self):
        self.assertEqual(missing_old_rules("Ab1!"), ["8+ characters"])


class CompareOptionTests(unittest.TestCase):
    def run_cli(self, password, arguments):
        breach = Check("Breach", Status.PASS, "faked")
        output = io.StringIO()
        with mock.patch.object(cli, "read_password", return_value=password):
            with mock.patch.object(cli, "check_breach", return_value=breach):
                with contextlib.redirect_stdout(output):
                    code = cli.main(arguments)
        self.assertNotIn(password, output.getvalue())
        return code, output.getvalue()

    def test_off_by_default(self):
        _, text = self.run_cli("purple kettle orbit lamp", [])
        self.assertNotIn("Old-style", text)

    def test_old_rules_do_not_change_a_pass(self):
        code, text = self.run_cli("purple kettle orbit lamp", ["--compare"])
        self.assertEqual(code, 0)
        self.assertIn("Old-style rules: FAIL", text)

    def test_old_rules_do_not_rescue_a_failure(self):
        code, text = self.run_cli("Password2026!", ["--compare"])
        self.assertEqual(code, 1)
        self.assertIn("Old-style rules: PASS", text)
