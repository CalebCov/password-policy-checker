"""Read a password from the keyboard without showing or storing it."""

import getpass
import sys
import unicodedata
import warnings


class EntryError(Exception):
    """The password could not be read safely. Messages never contain it."""


def require_terminal() -> None:
    """Stop if there is no real terminal to hide the typing."""
    if sys.stdin is None or not sys.stdin.isatty():
        raise EntryError(
            "No usable terminal, so input cannot be safely hidden.\n"
            "In the Git Bash window, run: winpty python -m pwcheck"
        )


def prompt_hidden() -> str:
    """Ask for the password. Refuse to continue if it would be visible."""
    # When getpass cannot hide input it only warns, then shows what you type.
    # Turning the warning into an error stops it before it reads anything.
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            return getpass.getpass("Password (input is hidden): ")
        except getpass.GetPassWarning:
            raise EntryError("Hidden input is not available here.") from None


def normalize(raw: str) -> str:
    """Repair split characters, reject control keys and apply NFC."""
    # Windows can deliver one emoji as two halves; this joins them.
    try:
        text = raw.encode("utf-16-le", "surrogatepass").decode("utf-16-le")
    except UnicodeDecodeError:
        raise EntryError("The input had a broken character. Try again.") from None

    # "Cc" is Unicode's category for control characters such as Tab.
    if any(unicodedata.category(char) == "Cc" for char in text):
        raise EntryError("The input had a control key, such as Tab. Try again.")

    return unicodedata.normalize("NFC", text)


def read_password() -> str:
    """Return the typed password, safely read and normalized."""
    require_terminal()
    return normalize(prompt_hidden())
