"""Tests for the breach check. No test touches the network."""

import unittest
from unittest import mock

from pwcheck.breach import check_breach, fetch_range, split_hash
from pwcheck.report import Status

PASSWORD = "made up example phrase"
PREFIX, SUFFIX = split_hash(PASSWORD)
OTHER = "0" * 35


def result_for(reply):
    return check_breach(PASSWORD, fetch=lambda prefix: reply).status


class ReplyTests(unittest.TestCase):
    def test_match_fails(self):
        self.assertEqual(result_for(f"{OTHER}:4\r\n{SUFFIX}:12"), Status.FAIL)

    def test_no_match_passes(self):
        self.assertEqual(result_for(f"{OTHER}:4"), Status.PASS)

    def test_zero_count_is_padding(self):
        self.assertEqual(result_for(f"{SUFFIX}:0"), Status.PASS)

    def test_bad_reply_is_not_checked(self):
        self.assertEqual(result_for("<html>Sign in</html>"), Status.NOT_CHECKED)
        self.assertEqual(result_for(""), Status.NOT_CHECKED)

    def test_network_error_is_not_checked(self):
        def offline(prefix):
            raise TimeoutError

        result = check_breach(PASSWORD, fetch=offline)
        self.assertEqual(result.status, Status.NOT_CHECKED)


class RequestTests(unittest.TestCase):
    def test_only_five_characters_are_sent(self):
        sent = []
        check_breach(PASSWORD, fetch=lambda prefix: sent.append(prefix) or "")
        self.assertEqual(sent, [PREFIX])
        self.assertEqual(len(PREFIX), 5)

    def test_headers_and_timeout(self):
        with mock.patch("urllib.request.urlopen") as urlopen:
            response = urlopen.return_value.__enter__.return_value
            response.read.return_value = b"reply"
            self.assertEqual(fetch_range("ABCDE"), "reply")

        request = urlopen.call_args.args[0]
        self.assertTrue(request.full_url.endswith("/range/ABCDE"))
        self.assertEqual(request.get_header("Add-padding"), "true")
        self.assertIn("password-policy-checker", request.get_header("User-agent"))
        self.assertEqual(urlopen.call_args.kwargs["timeout"], 10)
        