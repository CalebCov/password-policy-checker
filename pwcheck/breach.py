"""Breach check using the Have I Been Pwned range API.

Only the first 5 characters of the password's SHA-1 hash leave this PC.
"""

import hashlib
import http.client
import re
import urllib.request

from pwcheck.report import Check, Status

API_URL = "https://api.pwnedpasswords.com/range/"
USER_AGENT = "password-policy-checker (github.com/CalebCov/password-policy-checker)"
TIMEOUT_SECONDS = 10

# One reply line: the other 35 hash characters, a colon, and a count.
REPLY_LINE = re.compile(r"([0-9A-F]{35}):([0-9]+)")


def split_hash(password: str) -> tuple[str, str]:
    """Hash the password and split it into the part sent and the part kept."""
    # SHA-1 is required by this API. It is not used to store anything.
    digest = hashlib.sha1(password.encode("utf-8"), usedforsecurity=False)
    text = digest.hexdigest().upper()
    return text[:5], text[5:]


def fetch_range(prefix: str) -> str:
    """Download every known hash ending that shares this 5-character start."""
    request = urllib.request.Request(
        API_URL + prefix,
        headers={"User-Agent": USER_AGENT, "Add-Padding": "true"},
    )
    with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
        return response.read().decode("ascii")


def breach_count(reply: str, suffix: str) -> int:
    """Return how often the suffix was seen. Padding lines have a count of 0."""
    lines = reply.splitlines()
    if not lines:
        raise ValueError("empty reply")

    count = 0
    for line in lines:
        match = REPLY_LINE.fullmatch(line)
        # A Wi-Fi login page must not be mistaken for "not found".
        if match is None:
            raise ValueError("unexpected reply")
        if match[1] == suffix:
            count = int(match[2])
    return count


def check_breach(password: str, fetch=fetch_range) -> Check:
    prefix, suffix = split_hash(password)
    try:
        count = breach_count(fetch(prefix), suffix)
    except (OSError, http.client.HTTPException, ValueError):
        return Check("Breach", Status.NOT_CHECKED, "no usable reply from the service.")

    if count > 0:
        return Check("Breach", Status.FAIL, "found in known data breaches.")
    return Check("Breach", Status.PASS, "not found in known data breaches.")
