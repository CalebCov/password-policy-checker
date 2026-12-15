"""Old-style composition rules, kept only to contrast them with NIST.

NIST SP 800-63B-4 says these kinds of rules shall not be imposed.
"""

import string

OLD_MIN_LENGTH = 8


def missing_old_rules(password: str) -> list[str]:
    """Return the old rules the password does not meet."""
    rules = {
        f"{OLD_MIN_LENGTH}+ characters": len(password) >= OLD_MIN_LENGTH,
        "uppercase letter": any(char.isupper() for char in password),
        "lowercase letter": any(char.islower() for char in password),
        "number": any(char.isdigit() for char in password),
        "symbol": any(char in string.punctuation for char in password),
    }
    return [name for name, met in rules.items() if not met]


def format_comparison(password: str, nist_result: str) -> str:
    """Show the old verdict next to this tool's verdict."""
    missing = missing_old_rules(password)
    old = f"FAIL (missing: {', '.join(missing)})" if missing else "PASS"
    return (
        "\nComparison, for demonstration only:\n"
        f"  Old-style rules: {old}\n"
        f"  NIST checks:     {nist_result.upper()}"
    )
