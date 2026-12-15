"""Combine individual checks into one plain-English result."""

import enum
from dataclasses import dataclass


class Status(enum.Enum):
    PASS = "pass"
    FAIL = "fail"
    NOT_CHECKED = "not checked"


@dataclass(frozen=True)
class Check:
    name: str
    status: Status
    reason: str


def overall(checks: list[Check]) -> str:
    """Any failure wins. A pass requires every check to have run and passed."""
    statuses = [check.status for check in checks]
    if Status.FAIL in statuses:
        return "fail"
    if not statuses or Status.NOT_CHECKED in statuses:
        return "incomplete"
    return "pass"


def format_report(checks: list[Check]) -> str:
    lines = [f"Result: {overall(checks).upper()}"]
    for check in checks:
        lines.append(f"- {check.name} ({check.status.value}): {check.reason}")
    return "\n".join(lines)
