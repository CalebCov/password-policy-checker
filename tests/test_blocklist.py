"""Tests for the blocklist check. Every password and name here is made up."""

import unittest
from pathlib import Path

from pwcheck.blocklist import check_blocklist
from pwcheck.report import Status


def status(password, **context):
    return check_blocklist(password, **context).status


class CommonPasswordTests(unittest.TestCase):
    def test_exact_match_ignoring_case(self):
        self.assertEqual(status("PassWord"), Status.FAIL)

    def test_trailing_digits_and_symbols(self):
        self.assertEqual(status("Password2026!"), Status.FAIL)
        self.assertEqual(status("abc123!!"), Status.FAIL)

    def test_repeated_word(self):
        self.assertEqual(status("passwordpassword1"), Status.FAIL)

    def test_word_inside_a_longer_password_is_allowed(self):
        self.assertEqual(status("purple password kettle"), Status.PASS)


class ContextTests(unittest.TestCase):
    def test_username_variant(self):
        self.assertEqual(status("AlexDoeAlexDoe99", username="alexdoe"), Status.FAIL)

    def test_service_and_username_joined(self):
        result = status(
            "examplebankalexdoe", service="Example Bank", username="alexdoe"
        )
        self.assertEqual(result, Status.FAIL)

    def test_reason_does_not_reveal_the_word(self):
        reason = check_blocklist("alexdoe1234", username="alexdoe").reason
        self.assertNotIn("alexdoe", reason)


class MissingListTests(unittest.TestCase):
    def test_missing_list_is_not_a_pass(self):
        result = status("made up example phrase", path=Path("no-such-file.txt"))
        self.assertEqual(result, Status.NOT_CHECKED)
