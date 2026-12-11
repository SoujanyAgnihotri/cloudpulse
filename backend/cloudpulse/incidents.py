"""Decide when an outage starts and ends.

Pure logic, no database, so it is easy to test. One failed check is not an
outage (networks blip); an incident opens after N failures in a row and
closes on the first successful check.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class MonitorState:
    status: str  # "up", "down" or "unknown"
    consecutive_failures: int
    has_open_incident: bool


OPEN = "open"
RESOLVE = "resolve"


def evaluate(state: MonitorState, is_up: bool, threshold: int) -> tuple[MonitorState, str | None]:
    """Return the new state and the action to take ("open", "resolve" or None)."""
    threshold = max(1, threshold)

    if is_up:
        action = RESOLVE if state.has_open_incident else None
        return MonitorState("up", 0, False), action

    failures = state.consecutive_failures + 1
    if failures >= threshold:
        action = None if state.has_open_incident else OPEN
        return MonitorState("down", failures, True), action

    # Failed, but not enough times in a row yet: keep the previous status.
    return MonitorState(state.status, failures, state.has_open_incident), None
