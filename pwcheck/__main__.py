"""Command-line entry point. Run with: python -m pwcheck"""

import argparse
import sys

from pwcheck.blocklist import check_blocklist
from pwcheck.breach import check_breach
from pwcheck.entry import EntryError, read_password
from pwcheck.legacy import format_comparison
from pwcheck.report import Check, Status, format_report, overall
from pwcheck.rules import check_length

EXIT_CODES = {"pass": 0, "fail": 1, "incomplete": 3}
EXIT_USAGE = 2


class SafeParser(argparse.ArgumentParser):
    """An argument parser that never repeats what was typed."""

    def error(self, message: str) -> None:
        # The default message echoes unknown arguments, maybe a password.
        self.print_usage(sys.stderr)
        self.exit(
            EXIT_USAGE,
            "error: invalid arguments. Never put a password on the command line.\n",
        )


def build_parser() -> SafeParser:
    parser = SafeParser(
        prog="pwcheck",
        description="Check a password. You will be asked to type it.",
    )
    parser.add_argument(
        "--mfa",
        action="store_true",
        help="the password is only used together with a second login factor",
    )
    parser.add_argument("--service", default="", help="name of the site or app")
    parser.add_argument("--username", default="", help="your login name there")
    parser.add_argument(
        "--compare",
        action="store_true",
        help="also show the old-style rules, for demonstration only",
    )
    return parser


def run_checks(password: str, mfa: bool, service: str, username: str) -> list[Check]:
    checks = [
        check_length(password, mfa),
        check_blocklist(password, service, username),
    ]
    # A password that already failed needs no network request.
    if overall(checks) == "fail":
        skipped = "skipped, because the password already failed."
        checks.append(Check("Breach", Status.NOT_CHECKED, skipped))
    else:
        checks.append(check_breach(password))
    return checks


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        password = read_password()
    except EntryError as error:
        print(f"Result: INCOMPLETE\n{error}")
        return EXIT_CODES["incomplete"]
    except (KeyboardInterrupt, EOFError):
        print("\nResult: INCOMPLETE\nEntry cancelled.")
        return EXIT_CODES["incomplete"]

    checks = run_checks(password, args.mfa, args.service, args.username)
    print(format_report(checks))
    if args.compare:
        print(format_comparison(password, overall(checks)))
    return EXIT_CODES[overall(checks)]


if __name__ == "__main__":
    sys.exit(main())
