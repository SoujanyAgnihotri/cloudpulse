"""CloudPulse – Azure Functions app (Python v2 programming model).

HTTP API (public)
  GET    /api/health
  POST   /api/check                          instant check, nothing stored
  POST   /api/monitors                       start watching a URL
  GET    /api/status/{slug}                  data for the public status page
  GET    /api/status/{slug}/badge.svg        README uptime badge

HTTP API (needs the secret manage token in the X-Manage-Token header)
  GET | PATCH | DELETE  /api/monitors/{id}
  POST   /api/monitors/{id}/alerts
  DELETE /api/monitors/{id}/alerts/{channel_id}
  POST   /api/alerts/verify                  confirm an email alert (token from email)

Background
  scheduler  (timer, every minute)  -> puts due monitors on the "checks" queue
  checker    (queue "checks")       -> runs the check, saves it, opens/closes incidents
  notifier   (queue "alerts")       -> sends down/up alerts
  cleanup    (timer, daily)         -> deletes old check results
"""

from __future__ import annotations

import json
import logging
import re
import secrets
from datetime import datetime, timedelta
from typing import List
from urllib.parse import urlsplit

import azure.functions as func
from sqlalchemy import delete, func as sql, select

from cloudpulse import config, notify, stats
from cloudpulse.checker import CheckResult, run_check
from cloudpulse.db import (
    AlertChannel,
    CheckRecord,
    Incident,
    Monitor,
    RateLimit,
    hash_client,
    hash_secret,
    hit_rate_limit,
    open_incident,
    session_scope,
    utcnow,
)
from cloudpulse.incidents import OPEN, RESOLVE, MonitorState, evaluate
from cloudpulse.safety import (
    UnsafeTargetError,
    normalize_url,
    resolve_and_validate,
    target_port,
    validate_email,
    validate_webhook_url,
)

app = func.FunctionApp(http_auth_level=func.AuthLevel.ANONYMOUS)
log = logging.getLogger("cloudpulse")

# Note: boolean filters use "== True" (not .is_(True)) so the SQL works on both SQLite and SQL Server.
STORAGE = "AzureWebJobsStorage"
CHECK_QUEUE = "checks"
ALERT_QUEUE = "alerts"


# --------------------------------------------------------------------------- helpers

def json_response(data, status: int = 200, cache: str = "no-store") -> func.HttpResponse:
    return func.HttpResponse(
        json.dumps(data, default=str),
        status_code=status,
        mimetype="application/json",
        headers={"Cache-Control": cache},
    )


def error(status: int, message: str) -> func.HttpResponse:
    return json_response({"error": message}, status)


def read_json(req: func.HttpRequest) -> dict:
    try:
        body = req.get_json()
    except ValueError:
        return {}
    return body if isinstance(body, dict) else {}


def client_ip(req: func.HttpRequest) -> str:
    """Best-effort visitor IP (Azure puts it in X-Forwarded-For, sometimes with a port)."""
    forwarded = req.headers.get("x-forwarded-for", "")
    ip = forwarded.split(",")[0].strip() if forwarded else req.headers.get("x-client-ip", "unknown")
    if ip.startswith("["):  # [IPv6]:port
        return ip[1:].split("]")[0]
    if ip.count(":") == 1:  # IPv4:port
        return ip.split(":")[0]
    return ip or "unknown"


def iso(dt: datetime | None) -> str | None:
    return dt.isoformat(timespec="seconds") + "Z" if dt else None


def make_slug(url: str) -> str:
    host = urlsplit(url).hostname or "site"
    base = re.sub(r"[^a-z0-9]+", "-", host.lower()).strip("-")[:50] or "site"
    return f"{base}-{secrets.token_hex(3)}"


def links(monitor: Monitor, token: str | None = None) -> dict:
    data = {
        "status_url": f"{config.PUBLIC_BASE_URL}/s/{monitor.slug}",
        "badge_url": f"{config.PUBLIC_BASE_URL}/api/status/{monitor.slug}/badge.svg",
    }
    if token:
        data["manage_url"] = f"{config.PUBLIC_BASE_URL}/manage.html?id={monitor.id}&token={token}"
    return data


def channel_view(ch: AlertChannel) -> dict:
    target = ch.target
    if ch.kind != "email":  # never echo full webhook secrets back
        target = target[:40] + "…"
    return {"id": ch.id, "kind": ch.kind, "target": target, "verified": ch.verified}


def monitor_view(m: Monitor, channels: list[AlertChannel] | None = None) -> dict:
    data = {
        "id": m.id,
        "slug": m.slug,
        "name": m.name,
        "url": m.url,
        "interval_seconds": m.interval_seconds,
        "is_active": m.is_active,
        "status": m.status if m.is_active else "paused",
        "last_checked_at": iso(m.last_checked_at),
        "created_at": iso(m.created_at),
        **links(m),
    }
    if channels is not None:
        data["alerts"] = [channel_view(c) for c in channels]
    return data


def authorised_monitor(session, req: func.HttpRequest) -> Monitor | None:
    """Look up the monitor and check the secret manage token."""
    monitor = session.get(Monitor, req.route_params.get("monitor_id", ""))
    token = req.headers.get("x-manage-token", "")
    if monitor is None or not token:
        return None
    if not secrets.compare_digest(hash_secret(token), monitor.manage_token_hash):
        return None
    return monitor


# --------------------------------------------------------------------------- public API

@app.route(route="health", methods=["GET"])
def health(req: func.HttpRequest) -> func.HttpResponse:
    return json_response({"ok": True, "region": config.REGION, "version": "0.1.0"})


@app.route(route="check", methods=["POST"])
def instant_check(req: func.HttpRequest) -> func.HttpResponse:
    url = read_json(req).get("url")
    if not url:
        return error(400, "Please enter a URL.")

    with session_scope() as s:
        allowed = hit_rate_limit(s, f"check:{hash_client(client_ip(req))}", config.INSTANT_CHECKS_PER_MINUTE, 60)
    if not allowed:
        return error(429, "Too many checks. Please wait a minute and try again.")

    try:
        result = run_check(url)
    except UnsafeTargetError as exc:
        return error(400, str(exc))
    return json_response(result.to_dict())


@app.route(route="monitors", methods=["POST"])
@app.queue_output(arg_name="checks", queue_name=CHECK_QUEUE, connection=STORAGE)
def create_monitor(req: func.HttpRequest, checks: func.Out[str]) -> func.HttpResponse:
    body = read_json(req)
    try:
        url = normalize_url(body.get("url", ""))
        resolve_and_validate(urlsplit(url).hostname or "", target_port(url), allow_private=config.ALLOW_PRIVATE_TARGETS)
    except UnsafeTargetError as exc:
        return error(400, str(exc))
    except LookupError as exc:
        return error(400, str(exc))

    name = str(body.get("name") or urlsplit(url).hostname or url).strip()[:120]
    creator = hash_client(client_ip(req))

    with session_scope() as s:
        if not hit_rate_limit(s, f"create:{creator}", config.MONITOR_CREATES_PER_HOUR, 3600):
            return error(429, "You've added a lot of sites recently. Please try again in an hour.")
        active = s.scalar(
            select(sql.count()).select_from(Monitor).where(Monitor.creator_hash == creator, Monitor.is_active == True)
        )
        if active >= config.MAX_MONITORS_PER_CLIENT:
            return error(403, f"You can watch up to {config.MAX_MONITORS_PER_CLIENT} sites. Remove one to add another.")

        slug = make_slug(url)
        while s.scalar(select(Monitor.id).where(Monitor.slug == slug)):
            slug = make_slug(url)

        token = secrets.token_urlsafe(24)
        now = utcnow()
        monitor = Monitor(
            slug=slug,
            name=name,
            url=url,
            interval_seconds=config.DEFAULT_INTERVAL_SECONDS,
            next_check_at=now + timedelta(seconds=config.DEFAULT_INTERVAL_SECONDS),
            manage_token_hash=hash_secret(token),
            creator_hash=creator,
        )
        s.add(monitor)
        s.flush()
        data = {**monitor_view(monitor), **links(monitor, token)}

    checks.set(json.dumps({"monitor_id": data["id"]}))  # first check right away
    return json_response(data, 201)


@app.route(route="status/{slug}", methods=["GET"])
def status_page(req: func.HttpRequest) -> func.HttpResponse:
    slug = req.route_params.get("slug", "")
    now = utcnow()
    with session_scope() as s:
        monitor = s.scalar(select(Monitor).where(Monitor.slug == slug))
        if monitor is None:
            return error(404, "Status page not found.")

        rows = s.execute(
            select(CheckRecord.checked_at, CheckRecord.is_up, CheckRecord.response_ms)
            .where(CheckRecord.monitor_id == monitor.id, CheckRecord.checked_at >= now - timedelta(days=30))
            .order_by(CheckRecord.checked_at)
        ).all()
        latest = s.scalars(
            select(CheckRecord).where(CheckRecord.monitor_id == monitor.id).order_by(CheckRecord.checked_at.desc()).limit(1)
        ).first()
        incidents = s.scalars(
            select(Incident).where(Incident.monitor_id == monitor.id).order_by(Incident.started_at.desc()).limit(10)
        ).all()

        pairs = [(r.checked_at, r.is_up) for r in rows]
        recent = [
            {"t": iso(r.checked_at), "response_ms": r.response_ms, "is_up": r.is_up}
            for r in rows
            if r.checked_at >= now - timedelta(hours=24)
        ]
        data = {
            "monitor": monitor_view(monitor),
            "uptime": {
                "24h": stats.uptime_percent(pairs, now - timedelta(hours=24)),
                "7d": stats.uptime_percent(pairs, now - timedelta(days=7)),
                "30d": stats.uptime_percent(pairs, now - timedelta(days=30)),
            },
            "avg_response_ms_24h": stats.average([p["response_ms"] for p in recent]),
            "response_times_24h": stats.downsample(recent, 288),
            "daily": stats.daily_bars(pairs, 30, now.date()),
            "latest": None if latest is None else {
                "checked_at": iso(latest.checked_at),
                "is_up": latest.is_up,
                "status_code": latest.status_code,
                "response_ms": latest.response_ms,
                "ssl_days_left": latest.ssl_days_left,
                "error": latest.error,
                "region": latest.region,
            },
            "incidents": [
                {
                    "started_at": iso(i.started_at),
                    "resolved_at": iso(i.resolved_at),
                    "cause": i.cause,
                    "duration": stats.format_duration(((i.resolved_at or now) - i.started_at).total_seconds()),
                    "ongoing": i.resolved_at is None,
                }
                for i in incidents
            ],
        }
    return json_response(data, cache="public, max-age=30")


@app.route(route="status/{slug}/badge.svg", methods=["GET"])
def badge(req: func.HttpRequest) -> func.HttpResponse:
    slug = req.route_params.get("slug", "")
    now = utcnow()
    with session_scope() as s:
        monitor = s.scalar(select(Monitor).where(Monitor.slug == slug))
        value = None
        if monitor is not None:
            pairs = s.execute(
                select(CheckRecord.checked_at, CheckRecord.is_up)
                .where(CheckRecord.monitor_id == monitor.id, CheckRecord.checked_at >= now - timedelta(days=7))
            ).all()
            value = stats.uptime_percent([(r.checked_at, r.is_up) for r in pairs], now - timedelta(days=7))

    if value is None:
        text, colour = "no data", "#9f9f9f"
    else:
        text = f"{value:g}%"
        colour = "#2ea44f" if value >= 99 else "#dfb317" if value >= 95 else "#e05d44"
    left_w, right_w = 54, 8 + 7 * len(text)
    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="{left_w + right_w}" height="20" role="img" aria-label="uptime: {text}">
<rect width="{left_w}" height="20" fill="#555"/><rect x="{left_w}" width="{right_w}" height="20" fill="{colour}"/>
<g fill="#fff" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11" text-anchor="middle">
<text x="{left_w / 2}" y="14">uptime</text><text x="{left_w + right_w / 2}" y="14">{text}</text></g></svg>"""
    return func.HttpResponse(svg, mimetype="image/svg+xml", headers={"Cache-Control": "public, max-age=300"})


# --------------------------------------------------------------------------- manage API

@app.route(route="monitors/{monitor_id}", methods=["GET", "PATCH", "DELETE"])
def manage_monitor(req: func.HttpRequest) -> func.HttpResponse:
    with session_scope() as s:
        monitor = authorised_monitor(s, req)
        if monitor is None:
            return error(404, "Monitor not found, or this manage link is not valid.")

        if req.method == "DELETE":
            for model in (AlertChannel, Incident, CheckRecord):
                s.execute(delete(model).where(model.monitor_id == monitor.id))
            s.delete(monitor)
            return func.HttpResponse(status_code=204)

        if req.method == "PATCH":
            body = read_json(req)
            if "name" in body:
                name = str(body["name"] or "").strip()[:120]
                if not name:
                    return error(400, "Name can't be empty.")
                monitor.name = name
            if "interval_seconds" in body:
                interval = body["interval_seconds"]
                if interval not in config.ALLOWED_INTERVALS:
                    return error(400, f"Interval must be one of {config.ALLOWED_INTERVALS} seconds.")
                monitor.interval_seconds = interval
            if "is_active" in body:
                monitor.is_active = bool(body["is_active"])
                if monitor.is_active:
                    monitor.next_check_at = utcnow()

        channels = s.scalars(select(AlertChannel).where(AlertChannel.monitor_id == monitor.id)).all()
        return json_response(monitor_view(monitor, list(channels)))


@app.route(route="monitors/{monitor_id}/alerts", methods=["POST"])
def add_alert(req: func.HttpRequest) -> func.HttpResponse:
    body = read_json(req)
    kind = str(body.get("kind", "")).lower()
    target = str(body.get("target", ""))

    with session_scope() as s:
        monitor = authorised_monitor(s, req)
        if monitor is None:
            return error(404, "Monitor not found, or this manage link is not valid.")
        count = s.scalar(select(sql.count()).select_from(AlertChannel).where(AlertChannel.monitor_id == monitor.id))
        if count >= config.MAX_ALERT_CHANNELS:
            return error(400, f"You can add up to {config.MAX_ALERT_CHANNELS} alert channels.")

        try:
            if kind == "email":
                target = validate_email(target)
            elif kind in ("discord", "slack"):
                target = validate_webhook_url(kind, target)
            else:
                return error(400, "Alert type must be email, discord or slack.")
        except UnsafeTargetError as exc:
            return error(400, str(exc))

        channel = AlertChannel(monitor_id=monitor.id, kind=kind, target=target)
        monitor_name = monitor.name

        try:
            if kind == "email":
                # Confirm the address first, so CloudPulse can't be used to spam strangers.
                token = secrets.token_urlsafe(24)
                channel.verify_token_hash = hash_secret(token)
                notify.send_email(
                    target,
                    f"Confirm CloudPulse alerts for {monitor_name}",
                    f"Someone asked CloudPulse to email this address when {monitor_name} goes down.\n\n"
                    f"Confirm here: {config.PUBLIC_BASE_URL}/verify.html?token={token}\n\n"
                    "If this wasn't you, ignore this email and nothing will be sent.",
                )
            else:
                notify.send(kind, target, "CloudPulse alerts connected",
                            f"You'll get a message here when {monitor_name} goes down or comes back up.")
                channel.verified = True
        except Exception:
            log.exception("Could not deliver alert setup message")
            return error(502, "We couldn't deliver a test message to that address. Please check it and try again.")

        s.add(channel)
        s.flush()
        return json_response(channel_view(channel), 201)


@app.route(route="monitors/{monitor_id}/alerts/{channel_id}", methods=["DELETE"])
def remove_alert(req: func.HttpRequest) -> func.HttpResponse:
    with session_scope() as s:
        monitor = authorised_monitor(s, req)
        if monitor is None:
            return error(404, "Monitor not found, or this manage link is not valid.")
        channel = s.get(AlertChannel, req.route_params.get("channel_id", ""))
        if channel is None or channel.monitor_id != monitor.id:
            return error(404, "Alert not found.")
        s.delete(channel)
    return func.HttpResponse(status_code=204)


@app.route(route="alerts/verify", methods=["POST"])
def verify_alert(req: func.HttpRequest) -> func.HttpResponse:
    token = str(read_json(req).get("token", ""))
    if not token:
        return error(400, "Missing confirmation token.")
    with session_scope() as s:
        channel = s.scalar(select(AlertChannel).where(AlertChannel.verify_token_hash == hash_secret(token)))
        if channel is None:
            return error(404, "This confirmation link is invalid or was already used.")
        channel.verified = True
        channel.verify_token_hash = None
        monitor = s.get(Monitor, channel.monitor_id)
        return json_response({"verified": True, "monitor": monitor.name if monitor else None})


# --------------------------------------------------------------------------- background work

@app.timer_trigger(schedule="0 * * * * *", arg_name="timer", run_on_startup=False, use_monitor=False)
@app.queue_output(arg_name="checks", queue_name=CHECK_QUEUE, connection=STORAGE)
def scheduler(timer: func.TimerRequest, checks: func.Out[List[str]]) -> None:
    """Every minute: queue a check for every monitor that is due."""
    now = utcnow()
    messages = []
    with session_scope() as s:
        due = s.scalars(
            select(Monitor)
            .where(Monitor.is_active == True, Monitor.next_check_at <= now)
            .order_by(Monitor.next_check_at)
            .limit(500)
        ).all()
        for monitor in due:
            monitor.next_check_at = now + timedelta(seconds=monitor.interval_seconds)
            messages.append(json.dumps({"monitor_id": monitor.id}))
    if messages:
        checks.set(messages)
    log.info("Scheduler queued %d checks", len(messages))


@app.queue_trigger(arg_name="msg", queue_name=CHECK_QUEUE, connection=STORAGE)
@app.queue_output(arg_name="alerts", queue_name=ALERT_QUEUE, connection=STORAGE)
def checker(msg: func.QueueMessage, alerts: func.Out[str]) -> None:
    """Run one check, store it, and open or close an incident if needed."""
    monitor_id = json.loads(msg.get_body().decode("utf-8"))["monitor_id"]

    with session_scope() as s:
        monitor = s.get(Monitor, monitor_id)
        if monitor is None or not monitor.is_active:
            return
        url = monitor.url

    # The network call happens outside any database transaction.
    try:
        result = run_check(url)
    except UnsafeTargetError as exc:
        result = CheckResult(url=url, error=str(exc))
    except Exception:
        log.exception("Checker crashed for %s", url)
        result = CheckResult(url=url, error="Internal checker error")

    alert = None
    now = utcnow()
    with session_scope() as s:
        monitor = s.get(Monitor, monitor_id)
        if monitor is None:
            return
        s.add(CheckRecord(
            monitor_id=monitor.id,
            checked_at=now,
            region=result.region,
            is_up=result.is_up,
            status_code=result.status_code,
            response_ms=result.response_ms,
            ssl_days_left=result.ssl_days_left,
            error=(result.error or None) and result.error[:300],
        ))

        incident = open_incident(s, monitor.id)
        state = MonitorState(monitor.status, monitor.consecutive_failures, incident is not None)
        new_state, action = evaluate(state, result.is_up, config.FAILURES_TO_OPEN_INCIDENT)
        monitor.status = new_state.status
        monitor.consecutive_failures = new_state.consecutive_failures
        monitor.last_checked_at = now

        if action == OPEN:
            cause = (result.error or "Unknown error")[:300]
            s.add(Incident(monitor_id=monitor.id, started_at=now, cause=cause))
            alert = {"type": "down", "monitor_id": monitor.id, "cause": cause, "at": iso(now)}
        elif action == RESOLVE and incident is not None:
            incident.resolved_at = now
            alert = {
                "type": "up",
                "monitor_id": monitor.id,
                "at": iso(now),
                "duration": stats.format_duration((now - incident.started_at).total_seconds()),
            }

    if alert:
        alerts.set(json.dumps(alert))


@app.queue_trigger(arg_name="msg", queue_name=ALERT_QUEUE, connection=STORAGE)
def notifier(msg: func.QueueMessage) -> None:
    """Send a down/up alert to every confirmed channel of the monitor."""
    event = json.loads(msg.get_body().decode("utf-8"))
    with session_scope() as s:
        monitor = s.get(Monitor, event["monitor_id"])
        if monitor is None:
            return
        channels = [(c.kind, c.target) for c in s.scalars(
            select(AlertChannel).where(AlertChannel.monitor_id == monitor.id, AlertChannel.verified == True)
        )]
        name, url, page = monitor.name, monitor.url, links(monitor)["status_url"]

    if event["type"] == "down":
        subject = f"🔴 {name} is DOWN"
        text = f"{url}\nReason: {event['cause']}\nSince: {event['at']}\nStatus page: {page}"
    else:
        subject = f"🟢 {name} is back UP"
        text = f"{url}\nIt was down for {event['duration']}.\nStatus page: {page}"

    for kind, target in channels:
        try:
            notify.send(kind, target, subject, text)
        except Exception:  # one broken channel must not stop the others
            log.exception("Failed to send %s alert for %s", kind, name)


@app.timer_trigger(schedule="0 15 3 * * *", arg_name="timer", run_on_startup=False, use_monitor=False)
def cleanup(timer: func.TimerRequest) -> None:
    """Daily: delete old check results and stale rate-limit rows."""
    now = utcnow()
    with session_scope() as s:
        s.execute(delete(CheckRecord).where(CheckRecord.checked_at < now - timedelta(days=config.RETENTION_DAYS)))
        s.execute(delete(RateLimit).where(RateLimit.window_start < now - timedelta(days=1)))
    log.info("Cleanup finished")
