"""Tests for the length rule. Every password here is made up."""

import unittest

from pwcheck.report import Status
from pwcheck.rules import check_length


class LengthTests(unittest.TestCase):
    def test_single_factor_boundary(self):
        self.assertEqual(check_length("a" * 14, mfa=False).status, Status.FAIL)
        self.assertEqual(check_length("a" * 15, mfa=False).status, Status.PASS)

    def test_mfa_boundary(self):
        self.assertEqual(check_length("a" * 7, mfa=True).status, Status.FAIL)
        self.assertEqual(check_length("a" * 8, mfa=True).status, Status.PASS)

    def test_long_password_is_accepted(self):
        self.assertEqual(check_length("a" * 500, mfa=False).status, Status.PASS)

    def test_spaces_and_emoji_count_without_composition_rules(self):
        password = "made up words \U0001f511"  # 15 code points
        self.assertEqual(check_length(password, mfa=False).status, Status.PASS)
