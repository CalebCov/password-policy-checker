"""Command-line entry point. Run with: python -m pwcheck"""

import argparse
import sys

from pwcheck.entry import EntryError, read_password

EXIT_USAGE = 2
EXIT_INCOMPLETE = 3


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
    return SafeParser(
        prog="pwcheck",
        description="Check a password. You will be asked to type it.",
    )


def main(argv: list[str] | None = None) -> int:
    build_parser().parse_args(argv)
    try:
        read_password()
    except EntryError as error:
        print(f"Incomplete: {error}")
        return EXIT_INCOMPLETE
    except (KeyboardInterrupt, EOFError):
        print("\nIncomplete: entry cancelled.")
        return EXIT_INCOMPLETE

    print("Incomplete: password received, but no checks exist yet.")
    return EXIT_INCOMPLETE


if __name__ == "__main__":
    sys.exit(main())
