"""Uptime maths for the status page. Pure functions, easy to test."""

from __future__ import annotations

from datetime import date, datetime, timedelta
from typing import Iterable, Sequence


def uptime_percent(results: Iterable[tuple[datetime, bool]], since: datetime) -> float | None:
    """Share of successful checks since a point in time, or None if no data."""
    total = up = 0
    for checked_at, is_up in results:
        if checked_at >= since:
            total += 1
            up += 1 if is_up else 0
    if total == 0:
        return None
    return round(100.0 * up / total, 2)


def daily_bars(results: Iterable[tuple[datetime, bool]], days: int, today: date) -> list[dict]:
    """One entry per day (oldest first) for the coloured uptime bar."""
    start = today - timedelta(days=days - 1)
    buckets: dict[date, list[int]] = {start + timedelta(days=i): [0, 0] for i in range(days)}
    for checked_at, is_up in results:
        day = checked_at.date()
        if day in buckets:
            buckets[day][0] += 1
            buckets[day][1] += 1 if is_up else 0
    bars = []
    for day, (total, up) in buckets.items():
        bars.append({
            "date": day.isoformat(),
            "checks": total,
            "uptime": round(100.0 * up / total, 2) if total else None,
        })
    return bars


def average(values: Sequence[float | None]) -> float | None:
    clean = [v for v in values if v is not None]
    if not clean:
        return None
    return round(sum(clean) / len(clean), 1)


def downsample(points: Sequence[dict], max_points: int) -> list[dict]:
    """Keep charts light: average neighbouring points down to max_points."""
    if len(points) <= max_points:
        return list(points)
    size = -(-len(points) // max_points)  # ceiling division
    out = []
    for i in range(0, len(points), size):
        chunk = points[i:i + size]
        times = [p["response_ms"] for p in chunk if p.get("response_ms") is not None]
        out.append({
            "t": chunk[-1]["t"],
            "response_ms": round(sum(times) / len(times), 1) if times else None,
            "is_up": all(p["is_up"] for p in chunk),
        })
    return out


def format_duration(seconds: float) -> str:
    seconds = int(max(0, seconds))
    if seconds < 60:
        return f"{seconds}s"
    minutes, _ = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes}m"
    hours, minutes = divmod(minutes, 60)
    if hours < 24:
        return f"{hours}h {minutes}m" if minutes else f"{hours}h"
    days, hours = divmod(hours, 24)
    return f"{days}d {hours}h" if hours else f"{days}d"
