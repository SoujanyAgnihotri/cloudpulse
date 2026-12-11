from datetime import date, datetime, timedelta

from cloudpulse.incidents import OPEN, RESOLVE, MonitorState, evaluate
from cloudpulse.stats import average, daily_bars, downsample, format_duration, uptime_percent


# ----------------------------------------------------------------- incidents

def test_single_failure_does_not_open_incident():
    state, action = evaluate(MonitorState("up", 0, False), is_up=False, threshold=2)
    assert action is None
    assert state == MonitorState("up", 1, False)


def test_second_failure_opens_incident():
    state, action = evaluate(MonitorState("up", 1, False), is_up=False, threshold=2)
    assert action == OPEN
    assert state.status == "down" and state.has_open_incident


def test_more_failures_do_not_reopen():
    state, action = evaluate(MonitorState("down", 5, True), is_up=False, threshold=2)
    assert action is None
    assert state.consecutive_failures == 6


def test_recovery_resolves_incident():
    state, action = evaluate(MonitorState("down", 4, True), is_up=True, threshold=2)
    assert action == RESOLVE
    assert state == MonitorState("up", 0, False)


def test_success_without_incident_is_quiet():
    _, action = evaluate(MonitorState("unknown", 0, False), is_up=True, threshold=2)
    assert action is None


def test_threshold_of_one_opens_immediately():
    _, action = evaluate(MonitorState("up", 0, False), is_up=False, threshold=1)
    assert action == OPEN


# ----------------------------------------------------------------- stats

NOW = datetime(2026, 12, 12, 12, 0, 0)


def test_uptime_percent():
    results = [(NOW - timedelta(minutes=i), i % 4 != 0) for i in range(100)]  # 25 failures
    assert uptime_percent(results, NOW - timedelta(days=1)) == 75.0
    assert uptime_percent(results, NOW + timedelta(minutes=1)) is None


def test_daily_bars_fill_missing_days():
    results = [(NOW, True), (NOW, False), (NOW - timedelta(days=2), True)]
    bars = daily_bars(results, days=3, today=date(2026, 12, 12))
    assert [b["date"] for b in bars] == ["2026-12-10", "2026-12-11", "2026-12-12"]
    assert [b["uptime"] for b in bars] == [100.0, None, 50.0]


def test_average_ignores_missing():
    assert average([100, None, 200]) == 150.0
    assert average([None]) is None


def test_downsample_limits_points():
    points = [{"t": str(i), "response_ms": float(i), "is_up": True} for i in range(1000)]
    out = downsample(points, 100)
    assert len(out) <= 100
    assert out[-1]["t"] == "999"


def test_format_duration():
    assert format_duration(42) == "42s"
    assert format_duration(300) == "5m"
    assert format_duration(3600 + 120) == "1h 2m"
    assert format_duration(86400 * 2 + 3600) == "2d 1h"
