"""Mailbox code retrieval through the Amazing API."""

import os
import re
import json
import time
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime

import requests
from bs4 import BeautifulSoup


def _date(message):
    raw = message.get("head", {}).get("mailDate", "")

    try:
        value = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except (ValueError, TypeError, AttributeError):
        value = parsedate_to_datetime(raw)

    if value.tzinfo is None:
        offset = float(
            os.getenv("MAILBOX_API_UTC_OFFSET_HOURS", "8")
        )
        value = value.replace(
            tzinfo=timezone(timedelta(hours=offset))
        )

    return value.astimezone(timezone.utc)


def extract(payload, kind, now=None):
    if kind not in ("signin", "verification"):
        return None, "Invalid code type."

    if not isinstance(payload, dict) or payload.get("status") is not True:
        return None, "Mailbox provider could not retrieve messages."

    messages = payload.get("datas")

    if not isinstance(messages, list):
        return None, "Unexpected mailbox response."

    pattern = (
        r"\bsign[\s-]?in\s+code\b"
        if kind == "signin"
        else r"\bverification\s+code\b"
    )

    matched = [
        message
        for message in messages
        if isinstance(message, dict)
        and re.search(
            pattern,
            str(message.get("title", "")),
            re.I,
        )
    ]

    if not matched:
        return None, "No matching email found. Request a new code."

    try:
        latest = max(matched, key=_date)
        age = (now or datetime.now(timezone.utc)) - _date(latest)

        if age > timedelta(minutes=15):
            return None, "Code expired. Please send a new one."

        if age < -timedelta(minutes=1):
            return None, "Check the mailbox timezone."

    except (ValueError, TypeError, AttributeError, OverflowError):
        return None, "Could not determine the newest email."

    soup = BeautifulSoup(
        str(latest.get("body", "")),
        "html.parser",
    )

    for tag in soup(["script", "style"]):
        tag.decompose()

    text = soup.get_text(" ", strip=True)
    size = 4 if kind == "signin" else 6

    digits = (
        r"([0-9](?:[\s\u200b]*[0-9]){%d})(?![\s\u200b]*[0-9])"
        % (size - 1)
    )

    labels = (
        r"(?:enter\s+this\s+code\s+to\s+sign\s+in"
        r"|your\s+sign[ -]?in\s+code|code)"
        if kind == "signin"
        else
        r"(?:your\s+verification\s+code|verification\s+code|code)"
    )

    matches = re.findall(
        labels + r"\s*(?:is\s*)?[:：-]?\s*" + digits,
        text,
        re.I,
    )

    candidates = {
        re.sub(r"[^0-9]", "", value)
        for value in matches
    }

    if not candidates:
        for block in soup.find_all([
            "p", "div", "td", "span",
            "strong", "b", "h1", "h2",
        ]):
            value = block.get_text(" ", strip=True)

            if re.fullmatch(r"[0-9\s\u200b]+", value):
                normalized = re.sub(r"[^0-9]", "", value)

                if len(normalized) == size:
                    candidates.add(normalized)

    if len(candidates) != 1:
        return None, "Could not identify a unique code."

    return candidates.pop(), None


def retrieve(address, password, kind, fallback=None):
    address = address.strip().lower()

    base = os.getenv(
        "AMAZING_BASE_URL", ""
    ).strip().rstrip("/")

    token = os.getenv("AMAZING_API_KEY", "").strip()

    if not base or not token:
        return None, "Amazing API is not configured."

    if not re.fullmatch(
        r"https://[a-zA-Z0-9.-]+(?::[0-9]{1,5})?",
        base,
    ):
        return None, "Invalid Amazing API URL."

    if not address or not password:
        return None, "Email and password are required."

    if kind not in ("signin", "verification"):
        return None, "Invalid code type."

    for attempt in range(2):
        result, retryable = _fetch_once(
            base, token, address, password, kind
        )

        if not retryable or attempt == 1:
            return result

        time.sleep(2)


def _fetch_once(base, token, address, password, kind):
    try:
        with requests.post(
            base + "/api/mailbox/messages",
            params={"num": "20"},
            headers={
                "Authorization": "Bearer " + token,
            },
            json={
                "email": address,
                "password": password,
            },
            timeout=(5, 30),
            allow_redirects=False,
            stream=True,
        ) as response:

            if response.status_code == 401:
                return (
                    None,
                    "Amazing API authentication failed.",
                ), False

            if response.status_code in (400, 403, 404):
                return (
                    None,
                    "Incorrect email or password, "
                    "or mailbox unavailable.",
                ), False

            if response.status_code != 200:
                return (
                    None,
                    "Amazing API is unavailable.",
                ), response.status_code in (502, 503, 504)

            data = bytearray()

            for chunk in response.iter_content(65536):
                data.extend(chunk)

                if len(data) > 4 * 1024 * 1024:
                    return (
                        None,
                        "Mailbox response is too large.",
                    ), False

        payload = json.loads(data)

        if not isinstance(payload, dict):
            return None, "Unexpected Amazing API response."

        messages = payload.get("messages")

        if not isinstance(messages, list):
            return (
                None,
                "Unexpected Amazing mailbox response.",
            ), False

        normalized = []

        for message in messages:
            if not isinstance(message, dict):
                continue

            normalized.append({
                "title": message.get(
                    "subject",
                    message.get("title", ""),
                ),
                "head": {
                    "mailDate": message.get("date", ""),
                },
                "body": message.get("body", ""),
            })

        return extract(
            {
                "status": True,
                "datas": normalized,
            },
            kind,
        ), False

    except requests.Timeout:
        return (
            None,
            "Amazing API timed out.",
        ), True

    except (
        requests.RequestException,
        ValueError,
        TypeError,
    ):
        return (
            None,
            "Amazing API request failed.",
        ), False
