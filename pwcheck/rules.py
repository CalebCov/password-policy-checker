"""Length rule from NIST SP 800-63B-4, section 3.1.1.2."""

from pwcheck.report import Check, Status

MIN_LENGTH_SINGLE_FACTOR = 15
MIN_LENGTH_WITH_MFA = 8


def check_length(password: str, mfa: bool) -> Check:
    """Check the minimum only. There is no maximum and nothing is cut off."""
    minimum = MIN_LENGTH_WITH_MFA if mfa else MIN_LENGTH_SINGLE_FACTOR
    use = "used with MFA" if mfa else "the only login factor"

    # len() counts Unicode code points, which is how NIST counts characters.
    if len(password) >= minimum:
        return Check("Length", Status.PASS, f"at least {minimum} characters ({use}).")
    return Check("Length", Status.FAIL, f"under {minimum} characters ({use}).")
