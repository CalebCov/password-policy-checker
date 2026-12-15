# password-policy-checker

A command-line tool that checks a password against the guidance in
NIST SP 800-63B-4 and shows how that differs from old complexity rules.

It is a learning and portfolio project. Using it does not make any system
"NIST compliant" (see [What this tool does not do](#what-this-tool-does-not-do)).

## The problem

For years, password policies demanded a mix of capitals, numbers and symbols.
People responded with predictable patterns such as `Password2026!`, which
meets those rules and is easy to guess.

NIST's current guidance (SP 800-63B-4, July 2025) takes the opposite
approach: require length, allow any characters, and reject passwords that are
known to be weak or leaked. This tool applies those checks to one password,
and can show the old rules next to them.

## Usage

Requires Python 3.12 or newer. No packages to install.

```
python -m pwcheck [--mfa] [--service NAME] [--username NAME] [--compare]
```

The tool asks for the password with hidden input. It never accepts a password
as an argument, and it never prints, logs or saves it.

| Option | Meaning |
|---|---|
| `--mfa` | The password is only used with a second login factor (minimum 8 characters instead of 15) |
| `--service NAME` | Site or app name; passwords based on it are rejected |
| `--username NAME` | Your login name; passwords based on it are rejected |
| `--compare` | Also show the old-style rules, for demonstration only |

| Exit code | Meaning |
|---|---|
| 0 | Pass: every check ran and passed |
| 1 | Fail |
| 2 | Bad command-line arguments |
| 3 | Incomplete: at least one check could not run |

In an older Git Bash window that cannot hide typing, the tool stops with a
message. Run `winpty python -m pwcheck` there instead.

Use made-up passwords while trying it out.

## Sample output

A passphrase that passes the NIST checks but fails the old rules:

```
$ python -m pwcheck --compare
Password (input is hidden):
Result: PASS
- Length (pass): at least 15 characters (the only login factor).
- Blocklist (pass): not found in the local list.
- Breach (pass): not found in known data breaches.

Comparison, for demonstration only:
  Old-style rules: FAIL (missing: uppercase letter, number, symbol)
  NIST checks:     PASS
```

A password that meets the old rules but fails the NIST checks:

```
$ python -m pwcheck --compare
Password (input is hidden):
Result: FAIL
- Length (fail): under 15 characters (the only login factor).
- Blocklist (fail): a common password or a simple variant.
- Breach (not checked): skipped, because the password already failed.

Comparison, for demonstration only:
  Old-style rules: PASS
  NIST checks:     FAIL
```

When the breach service cannot be reached, the tool never reports a pass:

```
Result: INCOMPLETE
- Length (pass): at least 15 characters (the only login factor).
- Blocklist (pass): not found in the local list.
- Breach (not checked): no usable reply from the service.
```

## Design choices

- **Hidden input only.** The standard argument parser repeats unknown
  arguments in its error message, which would print a password typed by
  mistake. The tool replaces that message. Anything typed as an argument also
  stays in shell history, so the tool never takes one.
- **No silent fallback.** If typing cannot be hidden, the tool stops instead
  of showing it.
- **Length counts characters, not bytes.** Spaces and Unicode are accepted,
  text is normalized to one form (NFC), there is no maximum, and nothing is
  trimmed or cut off. A joined-up emoji counts as one character.
- **No composition rules.** A long lowercase passphrase passes.
- **Blocklist compares the whole password.** It also catches simple variants:
  different case, trailing digits and symbols, a repeated word, and the
  service name or username (alone or joined). Failure messages never name the
  matched word, because that would reveal the password.
- **Breach check keeps the password private.** The SHA-1 hash is computed on
  your PC and only its first 5 characters are sent (the k-anonymity method of
  the Have I Been Pwned range API). Padding is requested so the reply size
  reveals little, zero-count padding entries are ignored, and a timeout and
  User-Agent are set. The reply is checked strictly, so a Wi-Fi login page is
  not mistaken for "not found".
- **Three outcomes, not two.** Pass needs every check to have run and passed.
  A failure always wins. A check that could not run makes the result
  incomplete. The network is skipped once a password has already failed.
- **Comparison mode is display only.** It cannot change the result.
- **Standard library only.** GitHub Actions are pinned to exact commits, and
  tests never touch the network.

## NIST SP 800-63B-4 mapping

The tool's checks are based on these parts of the guidance (section 3.1.1,
passwords). Read the
[official text](https://pages.nist.gov/800-63-4/sp800-63b.html) for exact wording.

| Section | Idea | Where |
|---|---|---|
| 3.1.1.2 | Minimum 15 characters alone, 8 with multi-factor | `rules.py`, `--mfa` |
| 3.1.1.2 | Accept long passwords, spaces and Unicode; count code points | `rules.py` |
| 3.1.1.2 | Normalize Unicode text (NFC) | `entry.py` |
| 3.1.1.2 | Verify the entire password, no truncation | whole tool |
| 3.1.1.1, 3.1.1.2 | No other composition rules | none exist |
| 3.1.1.2 | Reject known, common and context-specific passwords | `blocklist.py`, `breach.py` |
| 3.1.1.2 | Tell the user why a password was rejected | `report.py` |

## What this tool does not do

- **It does not make anything compliant.** NIST's requirements apply to the
  systems that verify logins. This tool checks one candidate password.
- **It does not cover the rest of 3.1.1.2:** password storage and hashing,
  rate limiting, password-change rules, hints, security questions, or paste
  and password-manager support.
- **A pass is not proof of strength.** A password missing from breach data may
  still be guessable.
- **The local list is tiny** (about 30 entries). The breach check covers far
  more, but only when the service is reachable.
- **It does not catch** passwords built from personal details (birthdays,
  pet names), general letter-for-symbol swaps, keyboard patterns beyond the
  list, or the same password reused on several sites.
- **It cannot protect the typing itself.** Keyloggers, screen watchers and
  malware are out of scope, and Python cannot reliably wipe a password from
  memory.
- **The breach service sees your IP address** and the 5-character hash start.
- **`--compare` shows which character types are missing,** a small hint to
  anyone watching your screen.
- **Hidden input is checked by hand,** because automated tests cannot type.

## Development

```
python -m unittest -v
```

GitHub Actions runs the tests on Windows and Linux with Python 3.12, 3.14 and
3.15.

## License

MIT. See `LICENSE`.
