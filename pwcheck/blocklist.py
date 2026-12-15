"""Blocklist check from NIST SP 800-63B-4, section 3.1.1.2.

The whole password is compared, never pieces of it.
"""

import string
import unicodedata
from pathlib import Path

from pwcheck.report import Check, Status

COMMON_LIST = Path(__file__).with_name("common_passwords.txt")


def fold(text: str) -> str:
    """Make text comparable: same Unicode form, upper and lower case ignored."""
    return unicodedata.normalize("NFC", text).casefold()


def load_words(path: Path) -> set[str]:
    """Read one entry per line, skipping blank lines and # comments."""
    lines = path.read_text(encoding="utf-8").splitlines()
    return {
        fold(line.strip())
        for line in lines
        if line.strip() and not line.startswith("#")
    }


def context_words(service: str, username: str) -> set[str]:
    """Build the service name and username, plus simple combinations."""
    names = [fold(name.strip()) for name in (service, username) if name.strip()]
    joined = [name.replace(" ", "") for name in names]
    words = set(names + joined)
    if len(joined) == 2:
        first, second = joined
        words.update({first + second, second + first})
    return words


def simple_forms(password: str) -> set[str]:
    """The password, and the password without trailing symbols or digits."""
    folded = fold(password)
    no_symbols = folded.rstrip(string.punctuation + " ")
    no_digits = folded.rstrip(string.punctuation + string.digits + " ")
    return {folded, no_symbols, no_digits} - {""}


def is_blocked(password: str, words: set[str]) -> bool:
    """True if a form of the password is a blocked word, once or repeated."""
    return any(
        word * (len(form) // len(word)) == form
        for form in simple_forms(password)
        for word in words
        if word
    )


def check_blocklist(
    password: str,
    service: str = "",
    username: str = "",
    path: Path = COMMON_LIST,
) -> Check:
    # Messages never name the matched word: it would reveal the password.
    if is_blocked(password, context_words(service, username)):
        return Check("Blocklist", Status.FAIL, "based on the service name or username.")

    try:
        common = load_words(path)
    except (OSError, UnicodeError):
        common = set()
    if not common:
        return Check("Blocklist", Status.NOT_CHECKED, "the common list could not be read.")

    if is_blocked(password, common):
        return Check("Blocklist", Status.FAIL, "a common password or a simple variant.")
    return Check("Blocklist", Status.PASS, "not found in the local list.")
