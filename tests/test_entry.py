"""Tests for password entry. Every password here is made up."""

import contextlib
import getpass
import io
import unittest
import warnings
from unittest import mock

from pwcheck import __main__ as cli
from pwcheck import entry


class NormalizeTests(unittest.TestCase):
    def test_joins_split_emoji(self):
        self.assertEqual(entry.normalize("\ud83d\udd11"), "\U0001f511")

    def test_applies_nfc(self):
        self.assertEqual(entry.normalize("e\u0301"), "\u00e9")

    def test_keeps_spaces(self):
        self.assertEqual(entry.normalize("  made up  "), "  made up  ")

    def test_does_not_truncate(self):
        self.assertEqual(len(entry.normalize("a" * 500)), 500)

    def test_rejects_broken_character(self):
        with self.assertRaises(entry.EntryError):
            entry.normalize("abc\ud83d")

    def test_rejects_control_key(self):
        with self.assertRaises(entry.EntryError):
            entry.normalize("abc\x16")


class HiddenInputTests(unittest.TestCase):
    def test_refuses_without_terminal(self):
        with mock.patch("sys.stdin") as stdin, mock.patch("getpass.getpass") as prompt:
            stdin.isatty.return_value = False
            with self.assertRaises(entry.EntryError):
                entry.read_password()
        prompt.assert_not_called()

    def test_refuses_visible_input(self):
        def visible_fallback(prompt):
            warnings.warn("echo is on", getpass.GetPassWarning)
            self.fail("kept going after the warning")

        with mock.patch("getpass.getpass", visible_fallback):
            with self.assertRaises(entry.EntryError):
                entry.prompt_hidden()


class CommandLineTests(unittest.TestCase):
    def test_password_argument_is_not_echoed(self):
        output = io.StringIO()
        with contextlib.redirect_stderr(output):
            with self.assertRaises(SystemExit) as stopped:
                cli.main(["Made-Up-Secret-123"])
        self.assertEqual(stopped.exception.code, 2)
        self.assertNotIn("Made-Up-Secret-123", output.getvalue())
