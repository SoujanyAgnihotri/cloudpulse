"""Sends alerts by email (Azure Communication Services), Discord or Slack."""

from __future__ import annotations

import logging

import httpx

from . import config
from .safety import validate_webhook_url

log = logging.getLogger("cloudpulse.notify")


def send_email(to: str, subject: str, text: str) -> None:
    if not (config.ACS_CONNECTION_STRING and config.ACS_SENDER_ADDRESS):
        # Local development: no email service configured, so print it instead.
        log.warning("DEV EMAIL (not sent)\nTo: %s\nSubject: %s\n\n%s", to, subject, text)
        return

    from azure.communication.email import EmailClient  # imported lazily: only needed in the cloud

    client = EmailClient.from_connection_string(config.ACS_CONNECTION_STRING)
    message = {
        "senderAddress": config.ACS_SENDER_ADDRESS,
        "recipients": {"to": [{"address": to}]},
        "content": {"subject": subject, "plainText": text},
    }
    client.begin_send(message).result()


def send_webhook(kind: str, url: str, text: str) -> None:
    url = validate_webhook_url(kind, url)  # re-check before every call
    payload = {"content": text} if kind == "discord" else {"text": text}
    response = httpx.post(url, json=payload, timeout=10, follow_redirects=False)
    response.raise_for_status()


def send(kind: str, target: str, subject: str, text: str) -> None:
    if kind == "email":
        send_email(target, subject, text)
    elif kind in ("discord", "slack"):
        send_webhook(kind, target, f"**{subject}**\n{text}" if kind == "discord" else f"*{subject}*\n{text}")
    else:
        raise ValueError(f"Unknown alert kind {kind!r}")
