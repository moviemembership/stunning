"""Optional mailbox API routing. Credentials are read only from a secret file."""
import os
import re
import hmac
import time
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit, parse_qsl, urlencode, urlunsplit
import requests
from bs4 import BeautifulSoup

def _entry(address):
    path = os.getenv("MAILBOX_API_ACCOUNTS_FILE", "/etc/secrets/mailbox_api_accounts.txt")
    try:
        with open(path, encoding="utf-8-sig") as f:
            lines = f.readlines()
    except FileNotFoundError:
        return None
    matches = []
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        identity, sep, url = line.partition(",")
        email, divider, password = identity.partition("----")
        if email.strip().lower() == address.strip().lower():
            if not sep or not divider or not password or not url.strip():
                raise ValueError("Invalid account configuration")
            matches.append((password, url.strip()))
    if len(matches) > 1:
        raise ValueError("Duplicate account configuration")
    return matches[0] if matches else None

def _url(raw, address):
    p = urlsplit(raw)
    if p.scheme != "https" or p.netloc != "www.ruoanzhu.com" or p.path != "/tools/emailApi2/getContent":
        raise ValueError("Unsupported API URL")
    pairs = parse_qsl(p.query, keep_blank_values=True)
    values = dict(pairs)
    if values.get("email", "").lower() != address.strip().lower() or not values.get("pwd"):
        raise ValueError("API account mismatch")
    # Keep the configured route and mailbox options. Request structured messages.
    values.update(htmlOut="0", num="20")
    return urlunsplit((p.scheme, p.netloc, p.path, urlencode(values), ""))

def _date(message):
    raw = message.get("head", {}).get("mailDate", "")
    try:
        value = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except (ValueError, TypeError):
        value = parsedate_to_datetime(raw)
    if value.tzinfo is None:
        # Provider samples omit the zone. Default to UTC+8, configurable on Render.
        offset = float(os.getenv("MAILBOX_API_UTC_OFFSET_HOURS", "8"))
        value = value.replace(tzinfo=timezone(timedelta(hours=offset)))
    return value.astimezone(timezone.utc)


def extract(payload, kind, now=None):
    if not isinstance(payload, dict) or payload.get("status") is not True:
        return None, "Mailbox provider could not retrieve messages. Please try again later."
    messages = payload.get("datas")
    if not isinstance(messages, list):
        return None, "Unexpected mailbox response."
    pattern = r"\bsign[\s-]*in\s+code\b" if kind == "signin" else r"\bverification\s+code\b"
    matched = [m for m in messages if isinstance(m, dict) and
               re.search(pattern, str(m.get("title", "")), re.I)]
    if not matched:
        return None, "No matching email found. Request a new code and try again."
    try:
        latest = max(matched, key=_date)
        age = (now or datetime.now(timezone.utc)) - _date(latest)
        if age > timedelta(minutes=15):
            return None, "Code expired. Please send a new one."
        if age < -timedelta(minutes=1):
            return None, "Email timestamp is in the future. Please check the mailbox timezone."
    except (ValueError, TypeError, AttributeError, OverflowError):
        return None, "Could not determine the newest email."
    soup = BeautifulSoup(str(latest.get("body", "")), "html.parser")
    for tag in soup(["script", "style"]):
        tag.decompose()
    text = soup.get_text(" ", strip=True)
    size = 4 if kind == "signin" else 6
    # Match a full code, including spaces between digits, beside its label.
    digits = r"([0-9](?:[\s\u200b]*[0-9]){%d})(?![\s\u200b]*[0-9])" % (size - 1)
    labels = (r"(?:enter\s+this\s+code\s+to\s+sign\s+in|your\s+sign[ -]?in\s+code|code)"
              if kind == "signin" else
              r"(?:your\s+verification\s+code|verification\s+code|code)")
    matches = re.findall(labels + r"\s*(?:is\s*)?[:：-]?\s*" + digits, text, re.I)
    candidates = {re.sub(r"[^0-9]", "", value) for value in matches}
    if not candidates:
        # Only whole HTML text blocks can be fallback codes. Do not scan phone/address text.
        for block in soup.find_all(["p", "div", "td", "span", "strong", "b", "h1", "h2"]):
            value = block.get_text(" ", strip=True)
            if re.fullmatch(r"[0-9\s\u200b]+", value):
                normalized = re.sub(r"[^0-9]", "", value)
                if len(normalized) == size:
                    candidates.add(normalized)
    if len(candidates) != 1:
        return None, "Could not identify a unique code in the newest matching email."
    return candidates.pop(), None


def retrieve(address, password, kind, fallback):
    try:
        entry = _entry(address)
    except (OSError, ValueError):
        return None, "Mailbox account configuration is unavailable."
    if entry is None:
        return fallback(address, password)
    expected, raw_url = entry
    if not hmac.compare_digest(expected.encode(), password.encode()):
        return None, "Incorrect email or password."
    try:
        url = _url(raw_url, address)
    except ValueError:
        return None, "Mailbox account configuration is unavailable."
    for attempt in range(2):
        result, retryable = _fetch_once(url, kind)
        if not retryable or attempt == 1:
            return result
        time.sleep(2)

def _fetch_once(url, kind):
    try:
        # One bounded retry is managed by retrieve. Never follow redirects.
        with requests.get(url, timeout=(5, 30), allow_redirects=False, stream=True) as response:
            if response.status_code != 200:
                return (None, "Mailbox provider is unavailable. Please try again later."), response.status_code in {502, 503, 504}
            data = bytearray()
            for chunk in response.iter_content(65536):
                data.extend(chunk)
                if len(data) > 4 * 1024 * 1024:
                    return (None, "Mailbox response is too large."), False
            import json
            payload = json.loads(data)
        result = extract(payload, kind)
        return result, isinstance(payload, dict) and payload.get("status") is False
    except requests.Timeout:
        return (None, "Mailbox request timed out. Please try again later."), True
    except (requests.RequestException, ValueError, TypeError):
        # Never expose exception strings containing credential-bearing URLs.
        return (None, "Mailbox request failed or timed out. Please try again later."), False
