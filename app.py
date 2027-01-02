import os
import threading
os.environ["PLAYWRIGHT_BROWSERS_PATH"] = "0"
from playwright.sync_api import sync_playwright
from playwright.async_api import async_playwright
import asyncio
import re
from datetime import datetime, timedelta, timezone, UTC
from flask import Flask, request, render_template, redirect, session, jsonify, send_from_directory, send_file
from werkzeug.security import generate_password_hash, check_password_hash
from email_validator import validate_email, EmailNotValidError
import smtplib, ssl, secrets, time
from email.message import EmailMessage
import imaplib, email, re as _re
import requests
from bs4 import BeautifulSoup
import pathlib
import hashlib
import os, imaplib, email, json
from flask import abort
import socket
from urllib.parse import quote
# Standard-library helpers for the integrated provider and temporary code cache.
import base64
import hmac
import sqlite3
import string
import tempfile
from contextlib import contextmanager
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
from urllib.parse import urlsplit, urljoin
from mailbox_api import retrieve as retrieve_mailbox_api
socket.setdefaulttimeout(12)  # global timeout for IMAP socket

EMAIL_PEEK_TOKEN = os.environ.get("EMAIL_PEEK_TOKEN")
REPLACEMENT_FILE = os.getenv("REPLACEMENTS_FILE", "/etc/secrets/replacements.txt")

XX39_ACCOUNTS_FILE = os.getenv("XX39_ACCOUNTS_FILE", "/etc/secrets/xx39_accounts.txt")

CLICK_COUNT_FILE = os.getenv("CLICK_COUNT_FILE", "/var/data/shopee_clicks.json")

SIGNIN_URL = "https://yzmen.4knaifei.cn"

signin_playwright = None
signin_browser = None
signin_lock = threading.Lock()
signin_request_count = 0

OUTLOOK_URL = "https://yz.naifei.store/#/login"

AUTO_SIGNIN_URL = "https://yzmen.4knaifei.cn"

#------------ PAYMENT GATEWAY-------------

TOYYIBPAY_SANDBOX_SECRET_KEY = os.environ.get("SANDBOX_SERCET_CODE")
TOYYIBPAY_SANDBOX_CATEGORY_CODE = os.environ.get("SANDBOX_CATEGORY_CODE")
TOYYIBPAY_SANDBOX_BASE = "https://dev.toyyibpay.com"

# ---------------- CONFIG ----------------

IMAP_HOST = "mail.mantapnet.com"
ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL")
ADMIN_PASS = os.environ.get("ADMIN_PASS")

# ---------------- FLASK APP ----------------
app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY", "devkey")  # required for session

# ---------------- TEMPORARY API CODE CACHE ----------------
_api_cache_lock = threading.Lock()
_api_cache_started_pid = None

def api_cache_path():
    return os.getenv("API_CODE_CACHE_DB", os.path.join(tempfile.gettempdir(), "mantapnet-api-codes.sqlite3"))

@contextmanager
def api_cache_connect():
    db = sqlite3.connect(api_cache_path(), timeout=5)
    db.execute("PRAGMA secure_delete=ON")
    db.execute("CREATE TABLE IF NOT EXISTS codes (account TEXT, kind TEXT, code TEXT, sent REAL, expires REAL, PRIMARY KEY(account,kind))")
    try:
        with db:
            yield db
    finally:
        db.close()

def api_cache_message_time(raw):
    if isinstance(raw, (float, int)) or (isinstance(raw,str) and raw.isdigit()):
        value = float(raw)
        return value / 1000 if value > 100000000000 else value
    if not isinstance(raw,str) or not raw.strip():
        raise ValueError("Missing email timestamp")
    try:
        dt = datetime.fromisoformat(raw.replace("Z","+00:00"))
    except ValueError:
        dt = parsedate_to_datetime(raw)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone(timedelta(hours=float(os.getenv("FOURK_EMAIL_UTC_OFFSET_HOURS","8")))))
    return dt.timestamp()

def api_cache_purge(now=None):
    with api_cache_connect() as db:
        db.execute("DELETE FROM codes WHERE expires <= ?", (time.time() if now is None else now,))

def _api_cache_cleaner():
    while True:
        time.sleep(1)
        try:
            api_cache_purge()
        except (sqlite3.Error, OSError):
            pass

def api_cache_start_cleanup():
    global _api_cache_started_pid
    with _api_cache_lock:
        if _api_cache_started_pid != os.getpid():
            threading.Thread(target=_api_cache_cleaner, daemon=True, name="code-cache-cleanup").start()
            _api_cache_started_pid = os.getpid()

def api_cache_save(account, kind, code, sent, now=None):
    now = time.time() if now is None else now
    if sent > now + 60 or sent + 900 <= now:
        return False
    # Never extend expiry when the same email is fetched again.
    with api_cache_connect() as db:
        db.execute("DELETE FROM codes WHERE expires <= ?", (now,))
        db.execute("""INSERT INTO codes VALUES (?,?,?,?,?)
            ON CONFLICT(account,kind) DO UPDATE SET code=excluded.code,
            sent=excluded.sent, expires=excluded.expires WHERE excluded.sent > codes.sent""",
            (account,kind,code,sent,sent+900))
    return True

def api_cache_get(account, kind, now=None):
    now = time.time() if now is None else now
    with api_cache_connect() as db:
        db.execute("DELETE FROM codes WHERE expires <= ?", (now,))
        row = db.execute("SELECT code,sent,expires FROM codes WHERE account=? AND kind=? AND expires>?",(account,kind,now)).fetchone()
    return dict(code=row[0],email_time=datetime.fromtimestamp(row[1],timezone.utc).isoformat(),
                expires_at=datetime.fromtimestamp(row[2],timezone.utc).isoformat(),source="database") if row else None

# ---------------- HOUSEHOLD API LINK RESOLVER ----------------
HOUSEHOLD_NO_CODE = "No code received. Please make sure you have already sent the email."
HOUSEHOLD_EXPIRED = (
    "this link is no longer valid", "link is no longer valid",
    "please request again on the original device", "link has expired",
    "code has expired", "此链接已失效", "链接已失效", "请在原设备上重新请求",
    "已过期", "este enlace ya no es válido", "este enlace ya no es valido",
)
class HouseholdPageText(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts, self.links, self.hidden = [], [], 0
    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self.hidden += 1
        if tag == "a":
            self.links.extend(v for k,v in attrs if k == "href" and v)
    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self.hidden = max(0, self.hidden - 1)
    def handle_data(self, text):
        if not self.hidden and text.strip():
            self.parts.append(text.strip())

class HouseholdCodeElement(HTMLParser):
    """Read the same OTP element used by the existing customer helper."""
    def __init__(self):
        super().__init__()
        self.depth = 0
        self.parts = []
        self.codes = []
    def handle_starttag(self, tag, attrs):
        if self.depth:
            if tag not in ("br", "img", "input", "hr", "meta", "link", "wbr"):
                self.depth += 1
        elif dict(attrs).get("data-uia") == "travel-verification-otp":
            self.depth = 1
            self.parts = []
    def handle_endtag(self, tag):
        if self.depth and tag not in ("br", "img", "input", "hr", "meta", "link", "wbr"):
            self.depth -= 1
            if self.depth == 0:
                self.codes.append("".join(self.parts).strip())
    def handle_data(self, text):
        if self.depth:
            self.parts.append(text)

def household_allowed_url(url):
    p = urlsplit(url)
    host = (p.hostname or "").lower()
    return (p.scheme == "https" and not p.username and not p.password and
            p.port in (None,443) and
            (host == "netflix.com" or host.endswith(".netflix.com") or
             host == "yzm.4knaifei.cn"))

def household_read_code(html):
    page = HouseholdPageText()
    page.feed(html)
    text = " ".join(page.parts)
    if any(phrase in text.lower() for phrase in HOUSEHOLD_EXPIRED):
        return None, HOUSEHOLD_NO_CODE
    otp = HouseholdCodeElement()
    otp.feed(html)
    if otp.codes:
        values = {"".join(v.split()) for v in otp.codes}
        if len(values) == 1 and re.fullmatch(r"[0-9]{4}", next(iter(values))):
            return values.pop(), None
        return None, "The household code element did not contain one valid four-digit code."
    labeled = set(re.findall(r"(?:code|验证码|驗證碼)\s*(?:is\s*)?[:：-]?\s*([0-9]{4})(?![0-9])", text, re.I))
    numbers = labeled or {p for p in page.parts if re.fullmatch(r"[0-9]{4}",p)}
    if len(numbers) == 1:
        return numbers.pop(), None
    return None, HOUSEHOLD_NO_CODE

def household_resolve_link(value):
    if not isinstance(value,str):
        return None, "The provider returned an unsupported household link."
    if any(p in value.lower() for p in HOUSEHOLD_EXPIRED):
        return None, HOUSEHOLD_NO_CODE
    page = HouseholdPageText()
    page.feed(value)
    links = page.links or re.findall(r"https://[^\s<>\"']+",value)
    links = list(dict.fromkeys(links))
    if len(links) != 1:
        return None, "The provider did not return one identifiable household link."
    url = links[0]
    try:
        with requests.Session() as session:
            for _ in range(4):
                if not household_allowed_url(url):
                    return None, "Household link domain is unsupported. Check the provider link format."
                with session.get(url,headers={"User-Agent": "Mozilla/5.0"},timeout=(4,10),allow_redirects=False,stream=True) as response:
                    if response.status_code in (301,302,303,307,308):
                        target = response.headers.get("Location")
                        if not target:
                            break
                        url = urljoin(url,target)
                        continue
                    if response.status_code in (404,410):
                        return None, HOUSEHOLD_NO_CODE
                    if response.status_code != 200:
                        return None, "Household page is temporarily unavailable. Please try again."
                    content=bytearray()
                    for chunk in response.iter_content(65536):
                        content.extend(chunk)
                        if len(content)>2*1024*1024:
                            return None, "Household page response is too large."
                    return household_read_code(content.decode(response.encoding or "utf-8",errors="replace"))
    except (requests.RequestException,ValueError):
        return None, "Could not load the household page. Please try again."
    return None, "The household link redirected too many times."

# ---------------- SHARED FOURK CODE API / API TEST ROUTE ----------------
FOURK_API_URL = "https://yzm.4knaifei.cn/index/api"

MAX_LOOKUP_ATTEMPTS = 3
LOOKUP_RETRY_DELAY_SECONDS = 2.5


class ProviderHTTPError(ValueError):
    def __init__(self, status_code):
        self.status_code = status_code
        super().__init__("Provider returned HTTP " + str(status_code))

def php_json(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":")).replace("/", "\\/")

def signed_payload(cdk, api_type, platform, key, secret, timestamp=None, nonce=None):
    params = dict(apiType=api_type, ptType=platform, email=[cdk], appKey=key,
                  timestamp=int(time.time()) if timestamp is None else timestamp,
                  nonce=nonce or "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(10)))
    values = [php_json(v) if isinstance(v, list) else str(v)
              for _, v in sorted(params.items())]
    params["sign"] = hashlib.md5(("".join(values) + secret).encode("utf-8")).hexdigest()
    return params

def query_provider(payload):
    with requests.post(FOURK_API_URL, json=payload, timeout=(5, 50), allow_redirects=False, stream=True) as response:
        if response.status_code != 200:
            raise ProviderHTTPError(response.status_code)
        data = bytearray()
        for chunk in response.iter_content(65536):
            data.extend(chunk)
            if len(data) > 2 * 1024 * 1024:
                raise ValueError("Provider response exceeded the size limit.")
        return json.loads(data)

def field(mapping, name):
    """Accept capitalization differences, but reject conflicting duplicate fields."""
    if not isinstance(mapping, dict):
        return None
    values = [v for k, v in mapping.items() if str(k).casefold() == name.casefold()]
    if len(values) > 1 and any(v != values[0] for v in values[1:]):
        raise ValueError("Conflicting response fields")
    return values[0] if values else None

def numeric_status(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and re.fullmatch(r"-?[0-9]+", value.strip()):
        return int(value.strip())
    return None

def response_structure(value, depth=0):
    """Show schema only. Suppress arbitrary keys that might contain account data."""
    if depth >= 6:
        return type(value).__name__
    if isinstance(value, dict):
        known = {"code", "result", "list", "data", "status", "message", "msg",
                 "email", "email_time", "pt", "count", "total", "items", "rows"}
        return {
            (str(k) if str(k).lower() in known else "field_%d" % i):
            response_structure(v, depth + 1)
            for i, (k, v) in enumerate(list(value.items())[:20])
        }
    if isinstance(value, list):
        return {"type": "list", "sample_shapes": [response_structure(v, depth + 1) for v in value[:2]]}
    if isinstance(value, str):
        try:
            nested = json.loads(value)
            if isinstance(nested, (dict, list)):
                return {"type": "JSON string", "structure": response_structure(nested, depth + 1)}
        except (ValueError, TypeError):
            pass
    return type(value).__name__

def provider_error_message(data):
    if not isinstance(data, dict):
        return ""
    rows = field(field(data, "result"), "list")
    if isinstance(rows, dict):
        rows = list(rows.values())
    messages = []
    for row in rows if isinstance(rows, list) else []:
        if isinstance(row, dict) and numeric_status(field(row, "status")) != 1:
            message = field(row, "message") or field(row, "msg")
            if isinstance(message, str):
                messages.append(message[:1000])
    if not messages:
        message = field(data, "message") or field(data, "msg")
        if isinstance(message, str):
            messages.append(message[:1000])
    return " | ".join(messages[:3])

def redact_diagnostic(text, sensitive_values):
    for value in sorted((v for v in sensitive_values if v), key=len, reverse=True):
        text = text.replace(value, "[redacted]")
    text = re.sub(r"https?://[^\s]+", "[URL redacted]", text)
    text = re.sub(r"[^\s,;]+@[^\s,;]+", "[email redacted]", text)
    return text

def no_code_found_message(kind):
    """Customer-friendly missing-code message for each API lookup type."""
    labels = {"signin": "sign-in", "verification": "verification"}
    if kind in labels:
        return (
            f"No {labels[kind]} code was found. "
            "Please make sure you sent the email and try again."
        )
    return "No valid code was returned."


def select_codes(data, kind):
    size = 4 if kind == "signin" else 6
    if not isinstance(data, dict):
        return None, "Unexpected API response. Expected a JSON object."
    status = numeric_status(field(data, "code"))
    if status is None:
        return None, "Unexpected API response. Missing or invalid code status field."
    if status != 0:
        return None, "Provider returned error code %s." % status
    envelope = field(data, "result")
    rows = field(envelope, "list")
    if isinstance(rows, dict):
        rows = list(rows.values())
    if not isinstance(rows, list):
        return None, "API reported success, but result.list has an unsupported format."
    if not rows:
        return None, no_code_found_message(kind)
    selected = []
    statuses = []
    unsupported_result = False
    for row in rows:
        if not isinstance(row, dict):
            continue
        status = numeric_status(field(row, "status"))
        statuses.append(status)
        if status != 1:
            continue
        value = field(row, "result")
        if isinstance(value, bool) or not isinstance(value, (str, int)):
            unsupported_result = True
            continue
        text = str(value).strip()
        if re.fullmatch(r"[0-9]{%d}" % size, text):
            codes = {text}
        else:
            codes = set(re.findall(r"code\s*(?:is\s*)?[:：-]?\s*([0-9]{%d})(?![0-9])" % size, text, re.I))
        if len(codes) == 1:
            selected.append({"code": codes.pop(), "email_time": field(row, "email_time")})
    if selected:
        return selected, None
    if -1 in statuses:
        return None, "Email or password incorrect. Please check and try again."
    if 0 in statuses and 1 not in statuses:
        return None, no_code_found_message(kind)
    if unsupported_result:
        return None, no_code_found_message(kind)
    if 1 not in statuses:
        return None, "Provider returned an unknown account status."
    return None, no_code_found_message(kind)

def household_selection(data):
    if numeric_status(field(data, "code")) != 0:
        return None, "Provider could not retrieve the household link."
    rows = field(field(data, "result"), "list")
    if isinstance(rows, dict):
        rows = list(rows.values())
    if not isinstance(rows, list) or not rows:
        return None, HOUSEHOLD_NO_CODE
    successful = [r for r in rows if numeric_status(field(r, "status")) == 1]
    if not successful:
        return None, HOUSEHOLD_NO_CODE
    if len(successful) != 1:
        return None, "The provider returned multiple household entries. A single destination is required."
    code, error = household_resolve_link(field(successful[0], "result"))
    return ([{"code": code, "source": "household page"}], None) if code else (None, error)

def cache_account_key(email, password, platform):
    # Preserve the existing account/credential/platform binding.
    identity = json.dumps(
        [platform, email.strip().lower(), password],
        separators=(",", ":")
    )
    return hmac.new(
        os.environ["FOURK_APP_SECRET"].encode(),
        identity.encode(),
        hashlib.sha256
    ).hexdigest()


def select_fresh_and_cache(raw_data, kind, email, password, platform):
    """Validate API results and cache fresh codes without reading cached codes."""
    account = cache_account_key(email, password, platform)
    direct, original_error = select_codes(raw_data, kind)
    candidates = {}

    for option in ("signin", "verification"):
        found, _ = select_codes(raw_data, option)
        if found:
            candidates[option] = found

    if not candidates:
        return None, original_error

    api_cache_start_cleanup()
    fresh = []
    missing_time = False

    for option, items in candidates.items():
        for item in items:
            try:
                sent = api_cache_message_time(item["email_time"])
            except (ValueError, TypeError, OverflowError):
                missing_time = True
                continue

            # save() validates the original timestamp and the 15-minute TTL.
            if api_cache_save(account, option, item["code"], sent):
                if option == kind:
                    fresh.append((sent, item))

    if fresh:
        _, newest = max(fresh, key=lambda entry: entry[0])
        return [newest], None

    if direct:
        if missing_time:
            return None, "The API omitted a valid email time. Please send a new code."
        return None, "Code expired. Please send a new one."

    return None, original_error or no_code_found_message(kind)


def final_cached_code(email, password, kind, platform):
    """Read only the matching account and code type after all API retries."""
    if kind not in ("signin", "verification"):
        return []

    account = cache_account_key(email, password, platform)
    api_cache_start_cleanup()
    found = api_cache_get(account, kind)

    # get() already filters expired entries; verify the required length too.
    return valid_lookup_codes([found], kind) if found else []


def required_code_length(kind):
    # Match the existing select_codes() and household_read_code() rules.
    return 6 if kind == "verification" else 4


def valid_lookup_codes(data, kind):
    if not isinstance(data, list):
        return []
    size = required_code_length(kind)
    return [
        str(entry["code"])
        for entry in data
        if isinstance(entry, dict)
        and re.fullmatch(r"[0-9]{%d}" % size, str(entry.get("code", "")))
    ]


def permanent_provider_error(raw_data):
    """Don't repeat invalid-account or denied/rate-limited requests."""
    if not isinstance(raw_data, dict):
        return False

    try:
        if numeric_status(field(raw_data, "code")) in (401, 403, 429):
            return True

        rows = field(field(raw_data, "result"), "list")
        if isinstance(rows, dict):
            rows = list(rows.values())
        statuses = [
            numeric_status(field(row, "status"))
            for row in rows
            if isinstance(row, dict)
        ] if isinstance(rows, list) else []

        return bool(statuses) and all(status == -1 for status in statuses)
    except ValueError:
        return False


def household_response_summary(data):
    status = numeric_status(field(data, "code"))
    if status is None:
        return "Unexpected response. No API status."
    if status != 0:
        return "The provider reported an API error."
    rows = field(field(data, "result"), "list")
    if isinstance(rows, dict):
        rows = list(rows.values())
    if not isinstance(rows, list):
        return "API success. Unexpected account list format."
    if not rows:
        return "API success. No account entries returned."
    notes = []
    for row in rows[:5]:
        state = numeric_status(field(row, "status"))
        label = {1: "1 (data)", 0: "0 (no data)", -1: "-1 (account or CDK error)"}.get(state, "unknown")
        value = field(row, "result")
        if value is None or value == "":
            detail = "No result value."
        elif not isinstance(value, str):
            detail = "Unexpected result type. Link presence unknown."
        elif re.search(r"https?://[^/\s<>]+", value, re.I):
            detail = "Link detected in the result. It was not opened."
        else:
            detail = "Text returned without a recognizable HTTP link."
        notes.append("Account status " + label + ". " + detail)
    return "API success. " + " ".join(notes)

def lookup_codes_with_retry(email, password, kind, platform):
    """Make at most three fresh attempts, stopping after a valid code."""
    if not all(os.getenv(k) for k in ("FOURK_APP_KEY", "FOURK_APP_SECRET")):
        return [], "Service is not configured. Please contact support."
    # Household API type 2 takes the email alone, unlike sign-in/verification.
    if kind == "2":
        password = ""
    if (kind not in ("signin", "verification", "2") or "@" not in email
            or (kind != "2" and not password) or len(email) > 254 or len(password) > 1024
            or any(c in email + password for c in "\r\n")):
        return [], "Invalid account input."

    final_error = no_code_found_message(kind)

    for attempt in range(1, MAX_LOOKUP_ATTEMPTS + 1):
        try:
            # Each attempt needs its own fresh timestamp, nonce and signature.
            payload = signed_payload(
                email if kind == "2" else email + "----" + password,
                2 if kind == "2" else 1,
                platform,
                os.environ["FOURK_APP_KEY"],
                os.environ["FOURK_APP_SECRET"]
            )
            raw_data = query_provider(payload)

            if kind == "2":
                data, error = household_selection(raw_data)
            else:
                data, error = select_fresh_and_cache(
                    raw_data, kind, email, password, platform
                )

            codes = valid_lookup_codes(data, kind)
            if not error and codes:
                return codes, None

            final_error = error or (
                no_code_found_message(kind)
                if kind in ("signin", "verification")
                else "No valid 4-digit code was returned."
            )

            if permanent_provider_error(raw_data):
                return [], final_error

            # Don't automatically retry a denied or ambiguous household URL.
            # The existing resolver may also use this general error for HTTP 429.
            if kind == "2" and any(
                text in final_error.lower()
                for text in (
                    "domain is unsupported",
                    "multiple household entries",
                    "unsupported household link",
                    "did not return one identifiable household link",
                    "response is too large",
                    "redirected too many times",
                    "temporarily unavailable"
                )
            ):
                return [], final_error

        except ProviderHTTPError as exc:
            final_error = "The API is currently unavailable. Please try again."
            if exc.status_code == 429:
                return [], "Too many requests. Please wait before trying again."
            if exc.status_code not in (408,) and not 500 <= exc.status_code < 600:
                return [], "The provider rejected the request. Please check your account details."

        except sqlite3.Error:
            return [], "The code cache is unavailable. Please try again later."

        except requests.RequestException:
            final_error = "API connection failed or timed out."

        except (ValueError, TypeError, AttributeError):
            final_error = "The API returned an unexpected response."

        if attempt < MAX_LOOKUP_ATTEMPTS:
            time.sleep(LOOKUP_RETRY_DELAY_SECONDS)

    # Only an exhausted retry sequence reaches this point. Explicit account,
    # authorization and rate-limit failures above return without cache fallback.
    if kind in ("signin", "verification"):
        try:
            cached_codes = final_cached_code(email, password, kind, platform)
            if cached_codes:
                return cached_codes, None
        except sqlite3.Error:
            return [], "The code cache is unavailable. Please try again later."

    return [], final_error


@app.after_request
def private_response(response):
    # Former standalone Flask app's headers must not affect other routes.
    if request.endpoint != "test_page" and not (
        request.endpoint == "get_code" and request.method == "POST"
    ):
        return response
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Content-Type-Options"] = "nosniff"
    # Preserve the existing get-code page's own JavaScript and layout.
    if request.endpoint != "test_page":
        return response
    nonce = secrets.token_urlsafe(24)
    if response.mimetype == "text/html":
        html = response.get_data(as_text=True)
        html = re.sub(r"<script(?=[\s>])", '<script nonce="' + nonce + '"', html)
        response.set_data(html)
    handlers = ("toggleMenu()", "closePopup()")
    hashes = " ".join("'sha256-" + base64.b64encode(hashlib.sha256(h.encode()).digest()).decode() + "'" for h in handlers)
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self' 'nonce-" + nonce + "' 'unsafe-hashes' " + hashes +
        "; img-src 'self' https://raw.githubusercontent.com data:; style-src 'self' 'unsafe-inline'; "
        "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
    return response

def lookup_household_with_password(email, password):
    kind, platform = "2", "netflix"
    """Make at most three fresh attempts, stopping after a valid code."""
    if not all(os.getenv(k) for k in ("FOURK_APP_KEY", "FOURK_APP_SECRET")):
        return [], "Service is not configured. Please contact support."
    # Household API type 2 takes the email alone, unlike sign-in/verification.
    if (kind not in ("signin", "verification", "2") or "@" not in email
            or not password or len(email) > 254 or len(password) > 1024
            or any(c in email + password for c in "\r\n")):
        return [], "Invalid account input."

    final_error = no_code_found_message(kind)

    for attempt in range(1, MAX_LOOKUP_ATTEMPTS + 1):
        try:
            # Each attempt needs its own fresh timestamp, nonce and signature.
            payload = signed_payload(
                email + "----" + password,
                2 if kind == "2" else 1,
                platform,
                os.environ["FOURK_APP_KEY"],
                os.environ["FOURK_APP_SECRET"]
            )
            raw_data = query_provider(payload)

            if kind == "2":
                data, error = household_selection(raw_data)
            else:
                data, error = select_fresh_and_cache(
                    raw_data, kind, email, password, platform
                )

            codes = valid_lookup_codes(data, kind)
            if not error and codes:
                return codes, None

            final_error = error or (
                no_code_found_message(kind)
                if kind in ("signin", "verification")
                else "No valid 4-digit code was returned."
            )

            if permanent_provider_error(raw_data):
                return [], final_error

            # Don't automatically retry a denied or ambiguous household URL.
            # The existing resolver may also use this general error for HTTP 429.
            if kind == "2" and any(
                text in final_error.lower()
                for text in (
                    "domain is unsupported",
                    "multiple household entries",
                    "unsupported household link",
                    "did not return one identifiable household link",
                    "response is too large",
                    "redirected too many times",
                    "temporarily unavailable"
                )
            ):
                return [], final_error

        except ProviderHTTPError as exc:
            final_error = "The API is currently unavailable. Please try again."
            if exc.status_code == 429:
                return [], "Too many requests. Please wait before trying again."
            if exc.status_code not in (408,) and not 500 <= exc.status_code < 600:
                return [], "The provider rejected the request. Please check your account details."

        except sqlite3.Error:
            return [], "The code cache is unavailable. Please try again later."

        except requests.RequestException:
            final_error = "API connection failed or timed out."

        except (ValueError, TypeError, AttributeError):
            final_error = "The API returned an unexpected response."

        if attempt < MAX_LOOKUP_ATTEMPTS:
            time.sleep(LOOKUP_RETRY_DELAY_SECONDS)

    # Only an exhausted retry sequence reaches this point. Explicit account,
    # authorization and rate-limit failures above return without cache fallback.
    if kind in ("signin", "verification"):
        try:
            cached_codes = final_cached_code(email, password, kind, platform)
            if cached_codes:
                return cached_codes, None
        except sqlite3.Error:
            return [], "The code cache is unavailable. Please try again later."

    return [], final_error

def lookup_household_with_expiry(email, password):
    kind, platform = "2", "netflix"
    """Make at most three fresh attempts, stopping after a valid code."""
    if not all(os.getenv(k) for k in ("FOURK_APP_KEY", "FOURK_APP_SECRET")):
        return [], "Service is not configured. Please contact support."
    try:
        validate_email(email, check_deliverability=False)
    except EmailNotValidError:
        return [], "Please enter a complete, valid email address."

    if (kind not in ("signin", "verification", "2") or "@" not in email
            or not password or len(email) > 254 or len(password) > 1024
            or any(c in email + password for c in "\r\n")):
        return [], "Invalid account input."

    final_error = no_code_found_message(kind)

    for attempt in range(1, MAX_LOOKUP_ATTEMPTS + 1):
        try:
            # Each attempt needs its own fresh timestamp, nonce and signature.
            payload = signed_payload(
                email + "----" + password,
                2 if kind == "2" else 1,
                platform,
                os.environ["FOURK_APP_KEY"],
                os.environ["FOURK_APP_SECRET"]
            )
            raw_data = query_provider(payload)
            provider_status = numeric_status(field(raw_data, "code"))
            if provider_status is None:
                return [], "Unexpected provider response. Please try again later."
            if provider_status != 0:
                return [], "The provider could not process the request. Please try again later."
            rows = field(field(raw_data, "result"), "list")
            if isinstance(rows, dict):
                rows = list(rows.values())
            if not isinstance(rows, list):
                return [], "Unexpected provider response. Please try again later."
            statuses = [numeric_status(field(row, "status")) for row in rows]
            if -1 in statuses:
                return [], "Please check your email and password. The provider could not find a matching account or email."
            if not rows or (0 in statuses and 1 not in statuses):
                return [], "No code received. Please make sure you have already sent the household email."
            if 1 not in statuses:
                return [], "Unexpected account status. Please try again later."
            age = test_household_age(raw_data)
            if age == "expired":
                return [], "No code was found. Please send a new email."
            if age == "unknown":
                return [], "The email timestamp could not be verified. Please send a new household email and try again."

            if kind == "2":
                data, error = household_selection(raw_data)
            else:
                data, error = select_fresh_and_cache(
                    raw_data, kind, email, password, platform
                )

            codes = valid_lookup_codes(data, kind)
            if not error and codes:
                return codes, None

            final_error = error or (
                no_code_found_message(kind)
                if kind in ("signin", "verification")
                else "No valid 4-digit code was returned."
            )

            if permanent_provider_error(raw_data):
                return [], final_error

            # Don't automatically retry a denied or ambiguous household URL.
            # The existing resolver may also use this general error for HTTP 429.
            if kind == "2" and any(
                text in final_error.lower()
                for text in (
                    "domain is unsupported",
                    "multiple household entries",
                    "unsupported household link",
                    "did not return one identifiable household link",
                    "response is too large",
                    "redirected too many times",
                    "temporarily unavailable"
                )
            ):
                return [], final_error

        except ProviderHTTPError as exc:
            final_error = "The API is currently unavailable. Please try again."
            if exc.status_code == 429:
                return [], "Too many requests. Please wait before trying again."
            if exc.status_code not in (408,) and not 500 <= exc.status_code < 600:
                return [], "The provider rejected the request. Please check your account details."

        except sqlite3.Error:
            return [], "The code cache is unavailable. Please try again later."

        except requests.RequestException:
            final_error = "API connection failed or timed out."

        except (ValueError, TypeError, AttributeError):
            final_error = "The API returned an unexpected response."

        if attempt < MAX_LOOKUP_ATTEMPTS:
            time.sleep(LOOKUP_RETRY_DELAY_SECONDS)

    # Only an exhausted retry sequence reaches this point. Explicit account,
    # authorization and rate-limit failures above return without cache fallback.
    if kind in ("signin", "verification"):
        try:
            cached_codes = final_cached_code(email, password, kind, platform)
            if cached_codes:
                return cached_codes, None
        except sqlite3.Error:
            return [], "The code cache is unavailable. Please try again later."

    return [], final_error

def test_household_age(data, now=None):
    """Returns expired, fresh or unknown without opening a link."""
    from urllib.parse import urlsplit, parse_qs
    import html
    import math
    now = time.time() if now is None else now
    rows = field(field(data, "result"), "list")
    if isinstance(rows, dict):
        rows = list(rows.values())
    if not isinstance(rows, list):
        return "unknown"
    rows = [r for r in rows if numeric_status(field(r, "status")) == 1]
    if len(rows) != 1:
        return "unknown"
    row = rows[0]
    raw = field(row, "email_time")
    if raw is None or raw == "":
        value = field(row, "result")
        if not isinstance(value, str):
            return "unknown"
        links = re.findall(r"https://[^\s<>\"']+", html.unescape(value))
        if len(links) != 1:
            return "unknown"
        query = parse_qs(urlsplit(links[0]).query)
        values = [v for k, vals in query.items() if k.lower() in
                  ("issued_at", "created_at", "timestamp") for v in vals]
        if len(values) != 1:
            return "unknown"
        raw = values[0]
    try:
        stamp = api_cache_message_time(raw)
        if not math.isfinite(stamp) or stamp <= 0 or stamp > now:
            return "unknown"
        return "expired" if now - stamp > 900 else "fresh"
    except (ValueError, TypeError, OverflowError, AttributeError):
        return "unknown"

def inspect_household_response(email, password):
    try:
        payload = signed_payload(email + "----" + password, 2, "netflix", os.environ["FOURK_APP_KEY"], os.environ["FOURK_APP_SECRET"])
        data = query_provider(payload)
        age = test_household_age(data)
        if age == "expired":
            return "No code was found. The email or link timestamp is over 15 minutes old. Please send a new email."
        note = ("Timestamp is within 15 minutes." if age == "fresh" else
                "No readable issuance timestamp. Expiry could not be determined.")
        return household_response_summary(data) + " " + note
    except (requests.RequestException, ProviderHTTPError, ValueError, TypeError, AttributeError):
        return "Unable to read the API response. Link status unknown."

def validate_amazing_alias(address, password):
    base = os.getenv("AMAZING_BASE_URL", "").strip().rstrip("/")
    token = os.getenv("AMAZING_API_KEY", "").strip()
    if not token or not re.fullmatch(r"https://[a-zA-Z0-9.-]+(?::[0-9]{1,5})?", base):
        return False, "Configure AMAZING_BASE_URL and AMAZING_API_KEY on Mantapnet."
    if (len(address) > 254 or not re.fullmatch(r"[^@\s]+[+][^@\s]+@[^@\s]+", address)
            or not 1 <= len(password) <= 128):
        return False, "Enter a registered email alias and its password."
    try:
        response = requests.post(
            base + "/api/mailbox/validate",
            headers={"Authorization": "Bearer " + token},
            json={"email": address, "password": password},
            timeout=(4, 10), allow_redirects=False,
        )
        if response.status_code == 401:
            return False, "Amazing rejected the API key."
        if response.status_code == 404 and not response.headers.get("Content-Type", "").startswith("application/json"):
            return False, "Check the Amazing URL and deploy the validation endpoint."
        if response.status_code in (400, 403, 404):
            return False, "Check the alias, password and API key permissions."
        if response.status_code == 200 and response.json() == {"valid": True}:
            return True, "Amazing confirmed the alias and password."
    except (requests.RequestException, ValueError):
        return False, "Could not verify the alias. Check the Amazing service and try again."
    return False, "Unexpected response from Amazing."


@app.route("/api-test", methods=["GET", "POST"], strict_slashes=False)
def test_page():
    key = os.getenv("API_TEST_ACCESS_KEY", "")

    if not key.strip():
        return "Not found", 404

    auth = request.authorization

    if (
        not auth
        or auth.type != "basic"
        or auth.username != "admin"
        or not secrets.compare_digest(
            (auth.password or "").encode(), key.encode()
        )
    ):
        return "Admin access required", 401, {
            "WWW-Authenticate": 'Basic realm="Mantapnet diagnostics"'
        }

    alias_email = ""
    alias_result = None

    if request.method == "POST":
        alias_email = request.form.get(
            "alias_email", ""
        ).strip().lower()

        password = request.form.get("alias_password", "")
        base = os.getenv("AMAZING_BASE_URL", "").strip().rstrip("/")
        token = os.getenv("AMAZING_API_KEY", "").strip()

        if not token or not re.fullmatch(
            r"https://[a-zA-Z0-9.-]+(?::[0-9]{1,5})?", base
        ):
            alias_result = False, "Amazing API is not configured."

        elif (
            len(alias_email) > 254
            or not re.fullmatch(
                r"[^@\s]+[+][^@\s]+@[^@\s]+", alias_email
            )
            or not 1 <= len(password) <= 128
        ):
            alias_result = False, "Enter a registered alias and password."

        else:
            try:
                with requests.post(
                    base + "/api/mailbox/messages",
                    params={
                        "email": alias_email,
                        "num": "20",
                        "htmlOut": "0",
                    },
                    headers={"Authorization": "Bearer " + token},
                    json={
                        "email": alias_email,
                        "password": password,
                    },
                    timeout=(5, 45),
                    allow_redirects=False,
                ) as response:

                    if response.status_code == 401:
                        alias_result = False, "Invalid Amazing API key."

                    elif response.status_code == 403:
                        alias_result = False, "Alias or password rejected."

                    elif response.status_code == 404:
                        alias_result = False, "Mailbox not connected or endpoint missing."

                    elif response.status_code != 200:
                        alias_result = False, (
                            f"Amazing returned HTTP {response.status_code}."
                        )

                    else:
                        data = response.json()
                        messages = data.get("messages")

                        if isinstance(messages, list):
                            alias_result = True, (
                                f"Amazing connected. "
                                f"Retrieved {len(messages)} messages."
                            )
                        else:
                            alias_result = False, "Unexpected Amazing response."

            except (requests.RequestException, ValueError, AttributeError):
                alias_result = False, "Could not connect to Amazing."

    return render_template(
        "api_test.html",
        alias_email=alias_email,
        alias_result=alias_result,
        configured=bool(
            os.getenv("AMAZING_BASE_URL")
            and os.getenv("AMAZING_API_KEY")
        ),
        report=None,
        error=None,
        codes=[],
        kind="signin",
        email="",
    )

# ---------------- HELPERS ----------------
def imap_connect():
    m = imaplib.IMAP4_SSL(IMAP_HOST)
    m.login(ADMIN_EMAIL, ADMIN_PASS)
    m.select("INBOX")
    return m

def imap_uid_safe(mail, *args, retries=2):
    """
    Run mail.uid(...) with auto-reconnect on EOF/abort.
    Returns (mail, (status, data)) so you always keep the newest connection.
    """
    last_err = None
    for attempt in range(retries + 1):
        try:
            return mail, mail.uid(*args)
        except (imaplib.IMAP4.abort, imaplib.IMAP4.error, OSError) as e:
            last_err = e
            if attempt >= retries:
                raise
            try:
                mail.logout()
            except Exception:
                pass
            mail = imap_connect()
    raise last_err

def imap_call(mail, fn, *args, retries=3):
    """
    fn: "uid" or "noop"
    returns (mail, result)
    """
    last = None
    for _ in range(retries):
        try:
            if fn == "uid":
                return mail, mail.uid(*args)
            if fn == "noop":
                return mail, mail.noop()
            raise ValueError("bad fn")
        except (imaplib.IMAP4.abort, imaplib.IMAP4.error, OSError) as e:
            last = e
            try:
                mail.logout()
            except Exception:
                pass
            mail = imap_connect()
    raise last

def _extract_email_body(msg):
    """Extracts readable content from email (text/plain or text/html)."""
    try:
        if msg.is_multipart():
            for part in msg.walk():
                if part.get_content_type() in ("text/plain", "text/html"):
                    payload = part.get_payload(decode=True)
                    return payload.decode(errors="ignore") if isinstance(payload, (bytes, bytearray)) else str(payload)
        else:
            payload = msg.get_payload(decode=True)
            return payload.decode(errors="ignore") if isinstance(payload, (bytes, bytearray)) else str(payload)
    except Exception:
        return ""

def get_mantapnet_email_code(
    entered_email,
    subjects,
    digits,
    max_age_minutes=25
):
    """
    Search the Mantapnet inbox for the newest email matching:
    - one of the supplied subjects
    - the entered Mantapnet email inside the message
    - a code with the requested number of digits

    Returns:
        (code, error)
    """
    entered_email = (entered_email or "").strip().lower()

    if not entered_email.endswith("@mantapnet.com"):
        return None, "Please enter a valid @mantapnet.com email."

    mail = None

    try:
        mail = imap_connect()

        since_date = (
            datetime.now(UTC) - timedelta(days=1)
        ).strftime("%d-%b-%Y")

        all_uids = []

        # Search each possible English/Malay subject separately.
        for subject in subjects:
            criteria = (
                f'(SINCE {since_date} '
                f'TO "{entered_email}" '
                f'SUBJECT "{subject}")'
            )

            mail, (status, data) = imap_uid_safe(
                mail,
                "search",
                None,
                criteria
            )

            if (
                status == "OK"
                and data
                and data[0]
            ):
                all_uids.extend(data[0].split())

        # Remove duplicate UIDs while preserving order.
        unique_uids = list(dict.fromkeys(all_uids))

        if not unique_uids:
            return None, "No recent code email found."

        cutoff = (
            datetime.now(UTC)
            - timedelta(minutes=max_age_minutes)
        )

        code_pattern = re.compile(
            rf"\b\d{{{digits}}}\b"
        )

        # Search newest emails first.
        for index, uid in enumerate(
            reversed(unique_uids[-100:]),
            start=1
        ):
            # Keep IMAP connection alive.
            if index % 8 == 0:
                try:
                    mail.noop()
                except Exception:
                    mail = imap_connect()

            # Read Date and Subject first.
            mail, (header_status, header_data) = (
                imap_uid_safe(
                    mail,
                    "fetch",
                    uid,
                    (
                        "(BODY.PEEK[HEADER.FIELDS "
                        "(DATE SUBJECT TO FROM)])"
                    )
                )
            )

            if (
                header_status != "OK"
                or not header_data
                or not header_data[0]
            ):
                continue

            message_header = email.message_from_bytes(
                header_data[0][1]
            )

            date_tuple = email.utils.parsedate_tz(
                message_header.get("Date")
            )

            if date_tuple:
                sent_utc = datetime.fromtimestamp(
                    email.utils.mktime_tz(date_tuple),
                    tz=UTC
                )

                if sent_utc < cutoff:
                    continue

            # Read full email so HTML/plain messages both work.
            mail, (body_status, body_data) = (
                imap_uid_safe(
                    mail,
                    "fetch",
                    uid,
                    "(BODY.PEEK[])"
                )
            )

            if (
                body_status != "OK"
                or not body_data
                or not body_data[0]
            ):
                continue

            message = email.message_from_bytes(
                body_data[0][1]
            )
            
            body = _extract_email_body(message) or ""
            
            to_header = (
                message.get("To")
                or message_header.get("To")
                or ""
            ).lower()
            
            if entered_email not in to_header:
                continue
            
            readable_body = BeautifulSoup(
                body,
                "html.parser"
            ).get_text(" ")
            
            match = code_pattern.search(readable_body)
            
            if match:
                return match.group(0), None

        return (
            None,
            f"No recent {digits}-digit code found for this "
            f"email. Request a new code and try again within "
            f"{max_age_minutes} minutes."
        )

    except Exception as exc:
        app.logger.exception(
            "Mantapnet email code error: %s",
            exc
        )

        return None, (
            "Unable to check the mailbox right now. "
            "Please try again."
        )

    finally:
        if mail:
            try:
                mail.logout()
            except Exception:
                pass

def get_mantapnet_signin_code(entered_email):
    return get_mantapnet_email_code(
        entered_email=entered_email,
        subjects=[
            "Your sign-in code",
            "Kod daftar masuk anda"
        ],
        digits=4,
        max_age_minutes=25
    )


def get_mantapnet_verification_code(entered_email):
    return get_mantapnet_email_code(
        entered_email=entered_email,
        subjects=[
            "Your verification code",
            "Kod pengesahan anda"
        ],
        digits=6,
        max_age_minutes=25
    )

# ---------------- SIGN IN CODE BROWSERS ----------------#

# ---------------- HOME ----------------
@app.after_request
def optimize_public_pages(response):
    # Only compress public, read-only HTML. Leave private results and ranges alone.
    if (request.endpoint in {"index", "get_code", "instructions", "signin_guide", "verification_guide", "use_password_picture"}
            and request.method in {"GET", "HEAD"} and response.status_code == 200
            and response.mimetype == "text/html" and not response.is_streamed
            and "Content-Encoding" not in response.headers):
        response.vary.add("Accept-Encoding")
        if request.accept_encodings["gzip"] > 0:
            import gzip
            body = response.get_data()
            if len(body) > 1024:
                response.set_data(gzip.compress(body, compresslevel=5, mtime=0))
                response.headers["Content-Encoding"] = "gzip"
    return response


@app.route("/")
def index():
    return render_template("home.html")

# ---------------- SIGN-IN CODE (4-digit) ----------------
@app.route("/sign-in-code", methods=["GET", "POST"])
def redeem():
    code = None
    error = None
    entered = ""

    if request.method == "POST":
        entered = (request.form.get("email") or "").strip().lower()

        try:
            mail = imap_connect()

            since_1day = (datetime.now(UTC) - timedelta(days=1)).strftime("%d-%b-%Y")
            crit = (
                f'(SINCE {since_1day} '
                f'(OR SUBJECT "Your sign-in code" SUBJECT "Kod daftar masuk anda"))'
            )

            mail, (status, data) = imap_uid_safe(mail, "search", None, crit)
            if status != "OK" or not data or not data[0]:
                error = "No recent sign-in email found."
            else:
                uids = data[0].split()
                cutoff = datetime.now(UTC) - timedelta(minutes=25)

                for idx, uid in enumerate(reversed(uids[-60:]), start=1):
                    # keep IMAP alive
                    if idx % 8 == 0:
                        try:
                            mail.noop()
                        except Exception:
                            mail = imap_connect()

                    # fetch header first
                    mail, (st_hdr, hdr) = imap_uid_safe(
                        mail,
                        "fetch",
                        uid,
                        "(BODY.PEEK[HEADER.FIELDS (DATE)])"
                    )
                    if st_hdr != "OK" or not hdr or not hdr[0]:
                        continue

                    msg_hdr = email.message_from_bytes(hdr[0][1])
                    dt_tuple = email.utils.parsedate_tz(msg_hdr.get("Date"))
                    if dt_tuple:
                        sent_utc = datetime.fromtimestamp(
                            email.utils.mktime_tz(dt_tuple), tz=UTC
                        )
                        if sent_utc < cutoff:
                            continue  # ❗ DO NOT break

                    # 🔥 fetch ONLY first 4KB of text (no EOF)
                    mail, (st_body, body_data) = imap_uid_safe(
                        mail,
                        "fetch",
                        uid,
                        "(BODY.PEEK[TEXT]<0.4096>)"
                    )
                    if st_body != "OK" or not body_data or not body_data[0]:
                        continue

                    snippet = body_data[0][1].decode(
                        "utf-8", errors="ignore"
                    )

                    if entered in snippet.lower():
                        m = _re.search(r"\b\d{4}\b", snippet)
                        if m:
                            code = m.group(0)
                            break

                if not code:
                    error = (
                        "No recent sign-in email found for this address. "
                        "Request a new code and try again within 25 minutes."
                    )

            try:
                mail.logout()
            except Exception:
                pass

        except Exception as e:
            error = f"Error: {e}"

    return render_template(
        "sign_in_code.html",
        email=entered if request.method == "POST" else "",
        code=code,
        error=error
    )

# =========================================================
# SHARED SIGN-IN / VERIFICATION HELPERS
# =========================================================

EXPIRED_CDK_ERROR = (
    "This email has expired and can no longer retrieve a code. "
    "Please contact customer service for a replacement account."
)

INCORRECT_ACCOUNT_ERROR = (
    "Email or Password incorrect. Please check and try again."
)




def text_has_expired_cdk(text):
    normalized = " ".join((text or "").lower().split())

    expired_messages = (
        "cdk has expired",
        "cdk expired",
        "cdk已过期",
        "cdk 已过期",
    )

    return any(message in normalized for message in expired_messages)


def text_has_invalid_cdk(text):
    normalized = " ".join((text or "").lower().split())

    invalid_messages = (
        "cdk does not exist",
        "cdk not exist",
    )

    return any(message in normalized for message in invalid_messages)


async def safe_body_text(page):
    try:
        return await page.locator("body").inner_text()
    except Exception:
        return ""


GMT8 = timezone(timedelta(hours=8))


async def wait_until_account_page_ready(page, timeout_seconds=20):
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        body_text = await safe_body_text(page)
        body_lower = " ".join(body_text.lower().split())
        if text_has_invalid_cdk(body_text):
            return False, INCORRECT_ACCOUNT_ERROR
        if text_has_expired_cdk(body_text):
            return False, EXPIRED_CDK_ERROR
        if "click replace" in body_lower:
            try:
                replace_button = page.locator(
                    'button:visible:has-text("Click Replace")'
                )
                if await replace_button.count() > 0:
                    return True, None
            except Exception:
                pass
        await page.wait_for_timeout(250)
    return False, "Unable to verify account. Please try again."


async def open_cdk_account(
    page,
    account_email,
    account_password
):
    cdk_password = build_cdk_password(
        account_email,
        account_password
    )

    login_value = (
        f"{account_email}----"
        f"{cdk_password}"
    )

    app.logger.info(
        "Opening CDK account: %s "
        "XX39=%s",
        account_email,
        cdk_password != account_password
    )

    await page.goto(
        "https://yzmen.4knaifei.cn//#/login",
        wait_until="domcontentloaded",
        timeout=45000,
    )

    login_input = (
        page.locator(
            "input:visible"
        ).first
    )

    await login_input.wait_for(
        state="visible",
        timeout=20000
    )

    await login_input.fill(
        login_value
    )

    exchange_clicked = False

    for label in (
        "Exchange",
        "兑换",
        "Redeem",
        "Submit",
        "Login"
    ):
        try:
            button = page.get_by_role(
                "button",
                name=re.compile(
                    rf"^{re.escape(label)}$",
                    re.I
                ),
            ).first

            if (
                await button.count() > 0
                and await button.is_visible()
            ):
                await button.click(
                    timeout=10000,
                    force=True
                )

                exchange_clicked = True
                break

        except Exception:
            continue

    if not exchange_clicked:
        try:
            buttons = page.locator(
                "button:visible"
            )

            if await buttons.count() > 0:
                await buttons.last.click(
                    timeout=10000,
                    force=True
                )

                exchange_clicked = True

        except Exception:
            pass

    if not exchange_clicked:
        return False, (
            "Unable to click Exchange. "
            "Please try again."
        )

    return await wait_until_account_page_ready(
        page,
        timeout_seconds=20
    )


async def click_replace_and_hint_ok(page):
    """
    Click Replace once.

    If the Hint modal appears:
        click OK.

    If the Hint modal does NOT appear:
        continue anyway and let wait_for_replace_result()
        decide whether the request succeeded or failed.
    """

    try:
        replace_buttons = page.locator(
            'button:visible:has-text("Click Replace")'
        )

        count = await replace_buttons.count()

        if count == 0:
            return False, (
                "Unable to find the Replace button. "
                "Please try again."
            )

        replace_button = replace_buttons.last

        await replace_button.scroll_into_view_if_needed()

        app.logger.info(
            "Clicking Replace once."
        )

        try:
            await replace_button.click(
                timeout=5000
            )

        except Exception:
            await replace_button.click(
                timeout=5000,
                force=True,
            )

    except Exception as exc:

        app.logger.exception(
            "Unable to click Replace: %s",
            exc,
        )

        return False, (
            "Unable to click Replace. "
            "Please try again."
        )


    # -------------------------------------------------
    # Wait briefly for Hint modal
    # -------------------------------------------------

    hint_modal = page.locator(
        ".ant-modal-confirm"
    ).filter(
        has_text=re.compile(
            r"Hint|Please click to obtain",
            re.I,
        )
    ).last


    try:

        await hint_modal.wait_for(
            state="visible",
            timeout=5000,
        )

        app.logger.info(
            "Hint modal appeared."
        )


    except Exception:

        # IMPORTANT:
        # No Hint is NOT treated as failure anymore.
        app.logger.warning(
            "Hint modal did not appear. "
            "Continuing to wait for Replace result."
        )

        return True, None


    # -------------------------------------------------
    # Hint appeared -> click OK
    # -------------------------------------------------

    try:

        ok_button = hint_modal.locator(
            "button"
        ).filter(
            has_text=re.compile(
                r"^OK$",
                re.I
            )
        ).last

        await ok_button.wait_for(
            state="visible",
            timeout=5000,
        )

        await ok_button.click(
            timeout=5000,
        )

        app.logger.info(
            "Hint OK clicked successfully."
        )

        await page.wait_for_timeout(300)

        return True, None


    except Exception as exc:

        app.logger.warning(
            "Normal Hint OK click failed: %s",
            exc,
        )

        # JavaScript fallback
        try:

            clicked = await hint_modal.evaluate("""
                modal => {

                    const buttons =
                        Array.from(
                            modal.querySelectorAll("button")
                        );

                    const okButton =
                        buttons.find(button => {

                            const text = (
                                button.innerText ||
                                button.textContent ||
                                ""
                            ).trim();

                            return text === "OK";
                        });

                    if (!okButton) {
                        return false;
                    }

                    okButton.click();

                    return true;
                }
            """)

            if clicked:

                app.logger.info(
                    "Hint OK clicked using JS fallback."
                )

                await page.wait_for_timeout(300)

                return True, None


        except Exception as js_exc:

            app.logger.warning(
                "JavaScript Hint OK click failed: %s",
                js_exc,
            )


        # Even if Hint appeared but OK could not be clicked,
        # continue to result detection.
        app.logger.warning(
            "Unable to click Hint OK. "
            "Continuing to wait for Replace result."
        )

        return True, None

async def get_top_history_signature(page):
    """
    Return the newest History row as:
        (code, collection_time)
    """
    try:
        rows = page.locator("table tbody tr")

        if await rows.count() == 0:
            return None, None

        first_row = rows.first
        cells = first_row.locator("td")

        if await cells.count() < 2:
            return None, None

        code_text = (await cells.nth(0).inner_text()).strip()
        time_text = (await cells.nth(1).inner_text()).strip()

        return code_text, time_text

    except Exception as exc:
        app.logger.warning(
            "Unable to read top History row: %s",
            exc,
        )
        return None, None


async def wait_for_replace_result(
    page,
    previous_history=None,
    timeout_seconds=30,
):
    """
    Detect the result after Click Replace -> OK.

    Returns:
        success
        no_more
        expired
        invalid
        timeout
    """
    deadline = time.monotonic() + timeout_seconds

    previous_history = previous_history or (
        None,
        None,
    )

    while time.monotonic() < deadline:
        notification_texts = []

        selectors = [
            ".ant-message-notice-content",
            ".ant-message-notice",
            ".ant-notification-notice",
            ".ant-notification-notice-message",
            ".ant-notification-notice-description",
            "[role='alert']",
        ]

        for selector in selectors:
            try:
                elements = page.locator(selector)
                count = await elements.count()

                for index in range(count):
                    element = elements.nth(index)

                    try:
                        text = (
                            await element.inner_text()
                        ).strip()

                        if text:
                            notification_texts.append(text)

                    except Exception:
                        continue

            except Exception:
                continue

        body_text = await safe_body_text(page)

        combined_text = " ".join(
            notification_texts + [body_text]
        )

        normalized = " ".join(
            combined_text.lower().split()
        )

        # Expired account after Replace -> OK
        if text_has_expired_cdk(combined_text):
            return "expired"

        # Invalid login/CDK
        if text_has_invalid_cdk(combined_text):
            return "invalid"

        # No more verification codes remain
        if (
            "we have not received the latest verification code"
            in normalized
            or "not received the latest verification code"
            in normalized
            or "未收到最新验证码" in normalized
            or "没有收到最新验证码" in normalized
        ):
            return "no_more"

        # Successful retrieval
        if (
            "successfully obtained verification code"
            in normalized
            or "verification code obtained successfully"
            in normalized
            or "成功获取验证码" in normalized
            or "验证码获取成功" in normalized
        ):
            return "success"

        # Fallback: newest history row changed
        current_history = await get_top_history_signature(
            page
        )

        if (
            current_history != (None, None)
            and current_history != previous_history
        ):
            return "success"

        await page.wait_for_timeout(500)

    try:
        timestamp = int(time.time())
        screenshot_path = (
            f"/tmp/replace_result_timeout_{timestamp}.png"
        )

        await page.screenshot(
            path=screenshot_path,
            full_page=True,
        )

        app.logger.error(
            "Replace result timeout. Previous history=%r "
            "Current history=%r URL=%s Screenshot=%s",
            previous_history,
            await get_top_history_signature(page),
            page.url,
            screenshot_path,
        )
    except Exception:
        pass

    return "timeout"

async def retrieve_target_code(
    page,
    digits,
    max_clicks=10,
    max_age_minutes=15,
):
    """
    Retrieve the requested code type.

    For 4-digit Sign-In:
    - if a new 4-digit code appears, return it immediately
    - if a new 6-digit code appears, click Replace again
    - if no new result / timeout, check History for a 4-digit code
      within max_age_minutes

    For 6-digit Verification:
    - if a new 6-digit code appears, return it immediately
    - if a new 4-digit code appears, click Replace again
    - if no new result / timeout, check History for a 6-digit code
      within max_age_minutes
    """

    started_at = time.monotonic()

    for attempt in range(max_clicks):
        previous_history = await get_top_history_signature(page)

        attempt_started = time.monotonic()

        app.logger.info(
            "Target %s-digit Replace attempt %s started. "
            "Total elapsed=%.2fs Previous history=%r",
            digits,
            attempt + 1,
            attempt_started - started_at,
            previous_history,
        )

        clicked, click_error = await click_replace_and_hint_ok(page)

        if not clicked:
            app.logger.info(
                "Replace attempt %s failed before result wait. "
                "Total elapsed=%.2fs Error=%s",
                attempt + 1,
                time.monotonic() - started_at,
                click_error,
            )
            return None, click_error

        wait_started = time.monotonic()

        result = await wait_for_replace_result(
            page,
            previous_history=previous_history,
            timeout_seconds=45,
        )

        wait_finished = time.monotonic()

        app.logger.info(
            "Target %s-digit Replace attempt %s result=%s "
            "Result wait=%.2fs Attempt total=%.2fs Overall total=%.2fs",
            digits,
            attempt + 1,
            result,
            wait_finished - wait_started,
            wait_finished - attempt_started,
            wait_finished - started_at,
        )

        if result == "expired":
            return None, EXPIRED_CDK_ERROR

        if result == "invalid":
            return None, INCORRECT_ACCOUNT_ERROR

        # If Replace reported success, give History a short moment
        # to update, then inspect the newest row.
        if result == "success":
            await page.wait_for_timeout(500)

            current_history = await get_top_history_signature(page)
            new_code, new_time = current_history

            if (
                current_history != (None, None)
                and current_history != previous_history
                and re.fullmatch(r"\d{4}|\d{6}", new_code or "")
            ):
                if len(new_code) == digits:
                    app.logger.info(
                        "Correct %s-digit code appeared: %s from %s",
                        digits,
                        new_code,
                        new_time,
                    )
                    return new_code, None

                app.logger.info(
                    "Wrong code type appeared: got %s-digit code %s "
                    "while requesting %s-digit. Clicking Replace again.",
                    len(new_code),
                    new_code,
                    digits,
                )
                continue

            # Success message appeared but History did not update yet.
            # Check for the requested code in recent History before retrying.
            history_code, history_time = await get_latest_code_from_history(
                page,
                digits=digits,
                max_age_minutes=max_age_minutes,
            )

            if history_code:
                app.logger.info(
                    "Returning %s-digit history code %s from %s",
                    digits,
                    history_code,
                    history_time,
                )
                return history_code, None

            continue

        # If there is no more code, or the Replace result timed out,
        # fall back to recent History instead of returning an error first.
        if result in ("no_more", "timeout"):
            history_code, history_time = await get_latest_code_from_history(
                page,
                digits=digits,
                max_age_minutes=max_age_minutes,
            )

            if history_code:
                app.logger.info(
                    "Returning %s-digit history code %s from %s "
                    "after Replace result=%s",
                    digits,
                    history_code,
                    history_time,
                    result,
                )
                return history_code, None

            if digits == 4:
                return (
                    None,
                    "No recent 4-digit sign-in code was found. "
                    "Please request a new sign-in code and try again.",
                )

            return (
                None,
                "No recent 6-digit verification code was found. "
                "Please request a new verification code and try again.",
            )

        # Any unexpected result: still try recent History first.
        history_code, history_time = await get_latest_code_from_history(
            page,
            digits=digits,
            max_age_minutes=max_age_minutes,
        )

        if history_code:
            return history_code, None

        if digits == 4:
            return (
                None,
                "No recent 4-digit sign-in code was found. "
                "Please request a new sign-in code and try again.",
            )

        return (
            None,
            "No recent 6-digit verification code was found. "
            "Please request a new verification code and try again.",
        )

    # Too many opposite-type codes: one final History fallback.
    history_code, history_time = await get_latest_code_from_history(
        page,
        digits=digits,
        max_age_minutes=max_age_minutes,
    )

    if history_code:
        app.logger.info(
            "Returning %s-digit history code %s from %s "
            "after max Replace attempts",
            digits,
            history_code,
            history_time,
        )
        return history_code, None

    if digits == 4:
        return (
            None,
            "No recent 4-digit sign-in code was found. "
            "Please request a new sign-in code and try again.",
        )

    return (
        None,
        "No recent 6-digit verification code was found. "
        "Please request a new verification code and try again.",
    )


def parse_history_time(time_text):
    try:
        return datetime.strptime(
            (time_text or "").strip(),
            "%Y-%m-%d %H:%M:%S",
        ).replace(tzinfo=GMT8)
    except (TypeError, ValueError):
        return None


async def get_latest_code_from_history(page, digits, max_age_minutes=15):
    now_gmt8 = datetime.now(GMT8)
    max_age_seconds = max_age_minutes * 60
    try:
        rows = page.locator("table tbody tr")
        row_count = await rows.count()
        app.logger.info("History row count: %s", row_count)
        for index in range(row_count):
            row = rows.nth(index)
            cells = row.locator("td")
            if await cells.count() < 2:
                continue
            code_text = (await cells.nth(0).inner_text()).strip()
            time_text = (await cells.nth(1).inner_text()).strip()
            collected_at = parse_history_time(time_text)
            if not collected_at:
                continue
            age_seconds = (now_gmt8 - collected_at).total_seconds()
            app.logger.info(
                "History row %s: code=%r time=%r age=%s",
                index, code_text, time_text, age_seconds
            )
            if age_seconds < -120:
                continue
            if age_seconds > max_age_seconds:
                break
            if re.fullmatch(rf"\d{{{digits}}}", code_text):
                return code_text, time_text
        return None, None
    except Exception as exc:
        app.logger.exception("Unable to read code history: %s", exc)
        return None, None

# =========================================================
# 4-DIGIT SIGN-IN CODE
# =========================================================

def get_auto_sign_in_code(account_email, account_password):
    return asyncio.run(
        _get_auto_sign_in_code_async(
            account_email,
            account_password,
        )
    )


async def _get_auto_sign_in_code_async(
    account_email,
    account_password,
):
    account_email = (account_email or "").strip()
    account_password = (account_password or "").strip()

    if not account_password:
        return None, "Please enter both email and password."
    real_password = account_password

    async with async_playwright() as playwright:
        browser = await playwright.chromium.launch(
            headless=True,
            args=[
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--disable-blink-features=AutomationControlled",
            ],
        )
        try:
            context = await browser.new_context(
                viewport={"width": 1400, "height": 900},
                locale="en-US",
            )
            page = await context.new_page()
            page.set_default_timeout(30000)

            opened, open_error = await open_cdk_account(
                page, account_email, real_password
            )
            if not opened:
                return None, open_error

            return await retrieve_target_code(
                page,
                digits=4,
                max_clicks=10,
                max_age_minutes=15,
            )
        except Exception as exc:
            app.logger.exception("Sign-in code system error: %s", exc)
            return None, "System is busy or timed out. Please try again."
        finally:
            await browser.close()

# ---------------- OUTLOOK HOUSEHOLD CODE ----------------#

def get_outlook_household_code(user_email):
    return asyncio.run(_get_outlook_household_code_async(user_email))


async def _get_outlook_household_code_async(user_email):
    """
    Outlook / Hotmail household-code retrieval.

    The external site can load in English, Chinese, or Spanish.
    """

    user_email = (user_email or "").strip()

    async with async_playwright() as p:
        browser = await p.chromium.launch(
            headless=True,
            args=[
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--disable-blink-features=AutomationControlled",
            ],
        )

        try:
            context = await browser.new_context(
                viewport={"width": 1800, "height": 900},
                locale="en-US",
            )

            page = await context.new_page()
            page.set_default_timeout(30000)

            await page.goto(
                OUTLOOK_URL,
                wait_until="domcontentloaded",
                timeout=60000,
            )

            email_input = page.locator("input:visible").first

            await email_input.wait_for(
                state="visible",
                timeout=30000,
            )

            await email_input.fill(user_email)

            query_clicked = False

            query_names = (
                "Query verification code",
                "Get verification code",
                "Query",
                "Consulta",
                "Consultar",
                "查询验证码",
                "查询",
            )

            for button_name in query_names:
                try:
                    button = page.get_by_role(
                        "button",
                        name=button_name,
                        exact=True,
                    ).first

                    if (
                        await button.count() > 0
                        and await button.is_visible()
                    ):
                        await button.click(
                            timeout=10000,
                            force=True,
                        )

                        query_clicked = True
                        break

                except Exception:
                    continue

            if not query_clicked:
                try:
                    buttons = page.locator(
                        "button:visible"
                    )

                    button_count = (
                        await buttons.count()
                    )

                    for index in range(
                        button_count
                    ):
                        button = buttons.nth(
                            index
                        )

                        try:
                            button_text = (
                                await button.inner_text()
                            ).strip()

                            if button_text:
                                await button.click(
                                    timeout=10000,
                                    force=True,
                                )

                                query_clicked = True
                                break

                        except Exception:
                            continue

                except Exception:
                    pass

            if not query_clicked:
                return None, (
                    "Unable to query the household code. "
                    "Please try again."
                )


            # ==========================================
            # WAIT FOR RESULT MODAL
            # ==========================================

            deadline = (
                time.monotonic() + 20
            )

            confirm_button = None

            no_code_messages = (
                "the email verification code data has not been obtained yet",
                "verification code data has not been obtained",
                "has not been obtained",
                "尚未获取到邮箱验证码数据",
                "未获取到邮箱验证码数据",
                "no se han obtenido datos del código de verificación del correo electrónico",
                "no se han obtenido datos del codigo de verificacion del correo electronico",
                "no se han obtenido datos del código de verificación",
                "no se han obtenido datos del codigo de verificacion",
            )

            expired_messages = (
                "verification code has expired",
                "code has expired",
                "邮箱验证码已过期",
                "验证码已过期",
                "已过期",
                "ha caducado",
                "caducado",
                "expirado",
            )

            confirm_texts = {
                "OK",
                "Confirm",
                "Yes",
                "确定",
                "確認",
                "确认",
                "Aceptar",
                "Confirmar",
                "Sí",
                "Si",
            }

            while (
                time.monotonic()
                < deadline
            ):

                body_text = (
                    await safe_body_text(
                        page
                    )
                )

                normalized = " ".join(
                    (
                        body_text or ""
                    ).lower().split()
                )

                if any(
                    message in normalized
                    for message
                    in no_code_messages
                ):
                    return None, (
                        "No household code found. "
                        "Please send the household "
                        "code email first and try again."
                    )

                if any(
                    message in normalized
                    for message
                    in expired_messages
                ):
                    return None, (
                        "The household code has expired. "
                        "Please send a new household code "
                        "and try again."
                    )

                modal_selectors = (
                    ".ant-modal-confirm:visible",
                    ".ant-modal:visible",
                    ".ant-modal-content:visible",
                )

                found_confirm = False

                for modal_selector in (
                    modal_selectors
                ):
                    try:
                        modals = (
                            page.locator(
                                modal_selector
                            )
                        )

                        modal_count = (
                            await modals.count()
                        )

                        for modal_index in reversed(
                            range(modal_count)
                        ):
                            modal = modals.nth(
                                modal_index
                            )

                            if not await modal.is_visible():
                                continue

                            buttons = modal.locator(
                                "button:visible"
                            )

                            button_count = (
                                await buttons.count()
                            )

                            for button_index in reversed(
                                range(button_count)
                            ):
                                button = buttons.nth(
                                    button_index
                                )

                                try:
                                    button_text = (
                                        await button.inner_text()
                                    ).strip()

                                    if (
                                        button_text
                                        in confirm_texts
                                    ):
                                        confirm_button = (
                                            button
                                        )

                                        found_confirm = (
                                            True
                                        )

                                        break

                                except Exception:
                                    continue

                            if found_confirm:
                                break

                        if found_confirm:
                            break

                    except Exception:
                        continue

                if found_confirm:
                    break

                await page.wait_for_timeout(
                    200
                )


            if confirm_button is None:

                try:
                    timestamp = int(
                        time.time()
                    )

                    screenshot_path = (
                        f"/tmp/"
                        f"household_result_not_found_"
                        f"{timestamp}.png"
                    )

                    await page.screenshot(
                        path=screenshot_path,
                        full_page=True,
                    )

                    app.logger.error(
                        "Household result not detected. "
                        "URL=%s Screenshot=%s",
                        page.url,
                        screenshot_path,
                    )

                except Exception:
                    pass

                return None, (
                    "The household code service "
                    "did not return a result. "
                    "Please try again."
                )


            # ==========================================
            # CLICK OK AND CONFIRM THAT SOMETHING CHANGED
            # ==========================================

            pages_before = list(
                context.pages
            )

            url_before = page.url

            try:
                await confirm_button.click(
                    timeout=10000,
                    force=True,
                )

                app.logger.info(
                    "Household OK clicked."
                )

            except Exception as exc:

                app.logger.warning(
                    "Normal household OK click failed: %s",
                    exc,
                )

                try:
                    clicked = (
                        await confirm_button.evaluate(
                            """
                            button => {
                                button.click();
                                return true;
                            }
                            """
                        )
                    )

                    if clicked:
                        app.logger.info(
                            "Household OK clicked "
                            "using JS fallback."
                        )

                except Exception as js_exc:

                    app.logger.exception(
                        "Household OK JS fallback "
                        "failed: %s",
                        js_exc,
                    )

                    return None, (
                        "Unable to confirm the "
                        "household code request. "
                        "Please try again."
                    )


            # ==========================================
            # WAIT UNTIL MODAL CLOSES / PAGE CHANGES
            # ==========================================

            change_deadline = (
                time.monotonic() + 15
            )

            while (
                time.monotonic()
                < change_deadline
            ):

                # New tab opened
                if (
                    len(context.pages)
                    > len(pages_before)
                ):
                    app.logger.info(
                        "Household result "
                        "opened in new page."
                    )

                    break

                # Same page navigated
                if page.url != url_before:
                    app.logger.info(
                        "Household result "
                        "navigated to %s",
                        page.url,
                    )

                    break

                # Modal disappeared
                try:
                    if not await confirm_button.is_visible():
                        app.logger.info(
                            "Household modal closed."
                        )

                        break

                except Exception:
                    break

                await page.wait_for_timeout(
                    200
                )


            await page.wait_for_timeout(
                1500
            )


            # ==========================================
            # DETERMINE RESULT PAGE
            # ==========================================

            current_pages = context.pages

            if (
                len(current_pages)
                > len(pages_before)
            ):
                code_page = (
                    current_pages[-1]
                )

            else:
                code_page = page


            # ==========================================
            # ALLOW RESULT PAGE TO LOAD
            # ==========================================

            try:
                await code_page.wait_for_load_state(
                    "domcontentloaded",
                    timeout=30000,
                )

            except Exception:
                pass

            await code_page.wait_for_timeout(
                1200
            )


            # ==========================================
            # READ RESULT
            # ==========================================

            full_text = (
                await safe_body_text(
                    code_page
                )
            )

            full_url = code_page.url

            full_normalized = " ".join(
                (
                    full_text or ""
                ).lower().split()
            )

            result_expired_messages = (
                "this link is no longer valid",
                "please request again on the original device",
                "link is no longer valid",
                "此链接已失效",
                "链接已失效",
                "请在原设备上重新请求",
                "este enlace ya no es válido",
                "este enlace ya no es valido",
            )

            if any(
                message
                in full_normalized
                for message
                in result_expired_messages
            ):
                return None, (
                    "Link was expired. "
                    "Please resend the household "
                    "code and try again."
                )


            # ==========================================
            # FIND 4-DIGIT HOUSEHOLD CODE
            # ==========================================

            match = re.search(
                r"\b\d{4}\b",
                f"{full_text} {full_url}",
            )

            if match:
                code = match.group(0)

                app.logger.info(
                    "Household code found: %s",
                    code,
                )

                return code, None


            # ==========================================
            # DEBUG IF RESULT STILL NOT FOUND
            # ==========================================

            try:
                timestamp = int(
                    time.time()
                )

                screenshot_path = (
                    f"/tmp/"
                    f"household_code_not_found_"
                    f"{timestamp}.png"
                )

                await code_page.screenshot(
                    path=screenshot_path,
                    full_page=True,
                )

                app.logger.error(
                    "Household result opened but "
                    "no 4-digit code found. "
                    "URL=%s Screenshot=%s",
                    full_url,
                    screenshot_path,
                )

            except Exception:
                pass


            return None, (
                "Code page opened, but no "
                "4-digit household code was found."
            )


        except Exception as exc:

            app.logger.exception(
                "Household code system error: %s",
                exc,
            )

            return None, (
                "System is busy or timed out. "
                "Please try again."
            )


        finally:
            await browser.close()

# =========================================================
# 6-DIGIT VERIFICATION CODE
# =========================================================

def get_verification_code(account_email, account_password):
    return asyncio.run(
        _get_verification_code_async(
            account_email,
            account_password,
        )
    )


async def _get_verification_code_async(
    account_email,
    account_password,
):
    account_email = (account_email or "").strip()
    account_password = (account_password or "").strip()

    if not account_password:
        return None, "Please enter both email and password."
    real_password = account_password

    async with async_playwright() as playwright:
        browser = await playwright.chromium.launch(
            headless=True,
            args=[
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--disable-blink-features=AutomationControlled",
            ],
        )
        try:
            context = await browser.new_context(
                viewport={"width": 1400, "height": 900},
                locale="en-US",
            )
            page = await context.new_page()
            page.set_default_timeout(30000)

            opened, open_error = await open_cdk_account(
                page, account_email, real_password
            )
            if not opened:
                return None, open_error

            return await retrieve_target_code(
                page,
                digits=6,
                max_clicks=10,
                max_age_minutes=15,
            )
        except Exception as exc:
            app.logger.exception("Verification code system error: %s", exc)
            return None, "System is busy or timed out. Please try again."
        finally:
            await browser.close()

# ---------------- HOUSEHOLD CODE ----------------
def _extract_code_from_verification_link(url: str):
    """Follow Netflix 'Temporary Access Code' link and get the OTP."""
    try:
        headers = {"User-Agent": "Mozilla/5.0"}
        res = requests.get(url, headers=headers, timeout=10)
        res.raise_for_status()
        soup = BeautifulSoup(res.text, "html.parser")

        if soup.find("div", class_="title", string="This link is no longer valid"):
            return None, "This code has expired. Please re-request on the original device (redeem within 15 minutes)."

        code_div = soup.find("div", {"data-uia": "travel-verification-otp"})
        if code_div and code_div.text.strip():
            return code_div.text.strip(), None

        return None, "Unable to fetch code. Make sure you redeem within 15 minutes."
    except Exception as e:
        app.logger.error("Verification link error: %s", e)
        return None, "Unable to access the verification link. Try again later."

def household_code_from_mailbox(entered):
    """Reuse the existing Mantapnet IMAP household lookup."""
    entered = (entered or "").strip().lower()
    if not entered.endswith("@mantapnet.com"):
        return None, "Please enter an @mantapnet.com email."
    code, error = None, None
    mail = None
    try:
        mail = imaplib.IMAP4_SSL(IMAP_HOST)
        mail.login(ADMIN_EMAIL, ADMIN_PASS)
        mail.select("inbox")

        since_str = (datetime.utcnow() - timedelta(days=1)).strftime("%d-%b-%Y")
        mail, (s1, d1) = imap_uid_safe(mail,"search", None, f'(SINCE {since_str} SUBJECT "temporary access code")')
        mail, (s2, d2) = imap_uid_safe(mail,"search", None, f'(SINCE {since_str} SUBJECT "Kod akses sementara")')

        ids1 = d1[0].split() if s1 == "OK" and d1 and d1[0] else []
        ids2 = d2[0].split() if s2 == "OK" and d2 and d2[0] else []
        all_ids = ids1 + ids2

        if not all_ids:
            error = "No recent 'Temporary Access Code' emails found."
        else:
            matched_uid = None
            cutoff = datetime.now(UTC) - timedelta(minutes=20)   # a bit wider window
            entered_l = entered.lower()

            # look at up to last 200 (safer if inbox busy)
            for uid in reversed(all_ids[-200:]):
                mail, (st_hdr, hdr) = imap_uid_safe(mail,"fetch", uid, '(BODY.PEEK[HEADER.FIELDS (DATE SUBJECT TO FROM)])')
                if st_hdr != "OK" or not hdr or not hdr[0]:
                    continue

                msg_hdr = email.message_from_bytes(hdr[0][1])

                # Parse header date -> aware UTC
                dt_tuple = email.utils.parsedate_tz(msg_hdr.get("Date"))
                if dt_tuple:
                    sent_utc = datetime.fromtimestamp(email.utils.mktime_tz(dt_tuple), tz=UTC)
                    # don't BREAK on older mail; just skip and continue
                    if sent_utc < cutoff:
                        continue

                # Fetch full body once and extract
                mail, (st_body, body_data) = imap_uid_safe(mail,"fetch", uid, "(BODY.PEEK[])")
                if st_body != "OK" or not body_data or not body_data[0]:
                    continue

                body = _extract_email_body(email.message_from_bytes(body_data[0][1])) or ""
                if entered_l in body.lower():
                    matched_uid = uid
                    break

            if matched_uid:
                mail, (st_full, full_data) = imap_uid_safe(mail,"fetch", matched_uid, "(BODY.PEEK[])")
                if st_full == "OK" and full_data and full_data[0]:
                    full_msg = email.message_from_bytes(full_data[0][1])
                    body = _extract_email_body(full_msg) or ""

                    m = _re.search(r'https?://[^\s"<>\]]+', body)
                    link = m.group(0) if m else None

                    if link:
                        code, err = _extract_code_from_verification_link(link)
                        if err:
                            error = err
                    else:
                        error = "No verification link found in the email."
                else:
                    error = "Unable to read the matched email."
            else:
                error = "No matching email found for that address within the last 15 minutes."

    except Exception as e:
        app.logger.warning("Mantapnet household lookup failed (%s)", type(e).__name__)
        error = "System is busy or timed out. Please try again."
    finally:
        if mail is not None:
            try:
                mail.logout()
            except Exception:
                pass

    return code, error


@app.route("/household-code", methods=["GET", "POST"])
def household_code():
    entered = ""
    code, error = None, None
    if request.method == "POST":
        entered = (request.form.get("email") or "").strip().lower()
        code, error = household_code_from_mailbox(entered)
    return render_template("household_code.html", email=entered,
                           code=code, error=error)



def should_append_xx39(
    account_email,
    account_password
):
    """
    Return True only when BOTH the email and password
    exactly match an entry in xx39_accounts.txt.

    Format:
        email----password
    """

    account_email = (
        account_email or ""
    ).strip().lower()

    account_password = (
        account_password or ""
    ).strip()

    try:
        if not os.path.exists(
            XX39_ACCOUNTS_FILE
        ):
            return False

        with open(
            XX39_ACCOUNTS_FILE,
            "r",
            encoding="utf-8"
        ) as file:

            for raw_line in file:
                line = raw_line.strip()

                if (
                    not line
                    or "----" not in line
                ):
                    continue

                listed_email, listed_password = (
                    line.split("----", 1)
                )

                listed_email = (
                    listed_email
                    .strip()
                    .lower()
                )

                listed_password = (
                    listed_password
                    .strip()
                )

                if (
                    listed_email
                    == account_email
                    and
                    listed_password
                    == account_password
                ):
                    return True

    except Exception as exc:
        app.logger.exception(
            "Unable to read XX39 account list: %s",
            exc
        )

    return False

def build_cdk_password(
    account_email,
    account_password
):
    account_password = (
        account_password or ""
    ).strip()

    if should_append_xx39(
        account_email,
        account_password
    ):
        return account_password + "XX39"

    return account_password


def load_replacements():
    """Load replacement mappings from the secret file into a dict."""
    mapping = {}
    try:
        if os.path.exists(REPLACEMENT_FILE):
            with open(REPLACEMENT_FILE, "r", encoding="utf-8") as f:
                for raw in f:
                    line = raw.strip()
                    if not line or "----" not in line:
                        continue
                    old, new = line.split("----", 1)
                    mapping[old.strip().lower()] = new.strip()
    except Exception as e:
        app.logger.exception("Error reading replacements file: %s", e)
    return mapping

@app.route("/replace-email", methods=["GET", "POST"])
def replace_email():
    """
    User enters a non-working email. If a replacement exists in the server-side
    file it is returned. Otherwise show a friendly message.
    """
    result = None
    error = None
    entered = ""

    if request.method == "POST":
        entered = (request.form.get("email") or "").strip()
        if not entered:
            error = "Please enter an email address."
        else:
            # optional validation — don't block if invalid
            try:
                validate_email(entered)
            except EmailNotValidError:
                app.logger.info("replace-email: non-validated address entered: %s", entered)

            # HOT-RELOAD the mapping each request (so secret file edits apply)
            mapping = load_replacements()
            repl = mapping.get(entered.lower())

            if repl:
                result = {"found": True, "replacement": repl}
            else:
                result = {"found": False}

    return render_template("replace_email.html", email=entered, result=result, error=error)

@app.route("/fon.png")
def fon_link():
  external_url = "https://github.com/moviemembership/redeem-app/blob/485881a153a2ebc785e524b94f5a7d9fe232b157/fon.png?raw=true"
  return redirect(external_url)

@app.route("/tv.png")
def tv_link():
  external_url = "https://github.com/moviemembership/redeem-app/blob/main/tv.png?raw=true"
  return redirect(external_url)

def _fmt_date(dt_str):
    try:
        tup = email.utils.parsedate_to_datetime(dt_str)
        return tup.strftime("%Y-%m-%d %H:%M")
    except Exception:
        return dt_str or ""

@app.route("/view-mails", methods=["GET", "POST"])
def view_mails():
    """
    Admin-only page to preview the last 10 full HTML emails for a given address.
    Not linked publicly — accessible only by direct link.
    """
    """
    Hidden page: only accessible with a correct token in the URL.
    Example: https://yourapp/peek-inbox?token=XXXX
    """
    token = request.args.get("token", "")
    if not EMAIL_PEEK_TOKEN or token != EMAIL_PEEK_TOKEN:
        abort(404)  # do not reveal page existence
        
    entered = request.form.get("email", "").strip() if request.method == "POST" else ""
    rows, error = [], None

    if request.method == "POST" and entered:
        try:
            mail = imaplib.IMAP4_SSL(IMAP_HOST)
            mail.login(ADMIN_EMAIL, ADMIN_PASS)
            mail.select("inbox")

            # Search by TO field only (fast and precise)
            search_crit = f'(TO "{entered}")'
            mail, (status, data) = imap_uid_safe(mail,"search", None, search_crit)
            uids = data[0].split() if status == "OK" and data and data[0] else []

            if not uids:
                error = f"No emails found sent to {entered}"
            else:
                # Get last 10 only
                for uid in reversed(uids[-10:]):
                    mail, (st, fetched) = imap_uid_safe(mail,"fetch", uid, "(BODY.PEEK[])")
                    if st != "OK" or not fetched or not fetched[0]:
                        continue

                    msg = email.message_from_bytes(fetched[0][1])
                    subj_raw = email.header.decode_header(msg.get("Subject", "")) or [("", None)]
                    subject = ""
                    for s, enc in subj_raw:
                        try:
                            subject += s.decode(enc or "utf-8", errors="ignore") if isinstance(s, bytes) else str(s)
                        except Exception:
                            subject += str(s)

                    date_ = msg.get("Date", "")
                    # extract HTML or plain body
                    body = ""
                    if msg.is_multipart():
                        for part in msg.walk():
                            ctype = part.get_content_type()
                            disp = str(part.get("Content-Disposition"))
                            if "attachment" in disp:
                                continue
                            if ctype == "text/html":
                                body = part.get_payload(decode=True).decode("utf-8", errors="ignore")
                                break
                            elif ctype == "text/plain" and not body:
                                body = part.get_payload(decode=True).decode("utf-8", errors="ignore")
                    else:
                        body = msg.get_payload(decode=True).decode("utf-8", errors="ignore")

                    rows.append({
                        "subject": subject.strip() or "(no subject)",
                        "date": date_,
                        "body": body
                    })
            mail.logout()
        except Exception as e:
            error = f"Error: {e}"

    return render_template("view_mails.html", email=entered, rows=rows, error=error)

def _read_click_count() -> int:
    try:
        if os.path.exists(CLICK_COUNT_FILE):
            with open(CLICK_COUNT_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                return int(data.get("total", 0))
    except Exception:
        pass
    return 0

def _write_click_count(total: int) -> None:
    try:
        os.makedirs(os.path.dirname(CLICK_COUNT_FILE), exist_ok=True)
        with open(CLICK_COUNT_FILE, "w", encoding="utf-8") as f:
            json.dump({"total": int(total)}, f)
    except Exception:
        pass

@app.post("/track/shopee-click")
def track_shopee_click():
    total = _read_click_count() + 1
    _write_click_count(total)
    return jsonify({"ok": True, "total": total})

@app.route('/google0dae518ec9a0e9f1.html')
def google_verify():
    return send_from_directory('.', 'google0dae518ec9a0e9f1.html')

@app.route("/unable-to-log-in")
def unable_to_log_in():
    return render_template("unable_to_log_in.html")

@app.route("/outlook-code", methods=["GET", "POST"])
def outlook_code():
    code = None
    error = None
    entered = ""

    if request.method == "POST":
        entered = (request.form.get("email") or "").strip()
        code, error = get_outlook_household_code(entered)

    return render_template(
        "outlook.html",
        email=entered if request.method == "POST" else "",
        code=code,
        error=error
    )

@app.route("/sign-in-code-auto", methods=["GET", "POST"])
def sign_in_code_auto():
    code = None
    error = None
    entered_email = ""
    entered_password = ""

    if request.method == "POST":
        entered_email = (request.form.get("email") or "").strip()
        entered_password = (request.form.get("password") or "").strip()

        if not entered_email or not entered_password:
            error = "Please enter both email and password."
        else:
            code, error = get_signin_with_mailbox_api(entered_email, entered_password)

    return render_template(
        "sign_in_auto.html",
        email=entered_email,
        password=entered_password,
        code=code,
        error=error
    )

@app.route("/verification-code", methods=["GET", "POST"])
def verification_code():
    code = None
    error = None
    entered_email = ""
    entered_password = ""

    if request.method == "POST":
        entered_email = (request.form.get("email") or "").strip()
        entered_password = (request.form.get("password") or "").strip()

        if not entered_email or not entered_password:
            error = "Please enter both email and password."
        else:
            try:
                code, error = get_verification_with_mailbox_api(
                    entered_email,
                    entered_password
                )
            except Exception as e:
                print("VERIFICATION ERROR:", str(e))
                error = "System is busy or timed out. Please try again."

    return render_template(
        "verification_code.html",
        email=entered_email,
        password=entered_password,
        code=code,
        error=error
    )

@app.route("/debug/<name>")
def debug_image(name):
    try:
        return send_file(f"/tmp/{name}.png", mimetype="image/png")
    except Exception as e:
        return f"Debug image not found: {str(e)}"

@app.route('/test/<path:filename>')  # Compatibility for old bookmarks and cached pages.
@app.route('/images/<path:filename>')
def static_files(filename):
    response = send_from_directory('images', filename, max_age=86400)
    if re.fullmatch(r'[\w-]+-[a-f0-9]{12}\.(webp|png)', filename):
        response.cache_control.max_age = 31536000
        response.cache_control.immutable = True
    return response

@app.route("/instructions")
def instructions():
    return render_template("instructions.html")

@app.route("/profile-compare")
def profile_compare():
    return render_template("profile_compare.html")

@app.route("/profile-comparision")
def profile_comparison():
    return render_template("profile_comparision.html")

@app.errorhandler(404)
def page_not_found(e):
    return render_template("404.html"), 404

@app.route("/superlink")
def telegram():
    return render_template("superlink.html")

@app.route("/netflix-private-profile")
def netflix_private_profile():
    return render_template("product_private_profile.html")

@app.route("/test-private-profile")
def test_private_profile():
    return render_template("test_private_profile.html")


@app.route("/test-private-profile-pay", methods=["POST"])
def test_private_profile_pay():
    name = request.form.get("name", "Customer")
    email = request.form.get("email", "test@example.com")
    phone = request.form.get("phone", "0123456789")
    quantity = int(request.form.get("quantity", 1))

    price_per_unit = 15.90
    total_rm = price_per_unit * quantity
    total_cent = int(total_rm * 100)

    order_id = f"TESTPP{int(time.time())}"

    bill_data = {
        "userSecretKey": TOYYIBPAY_SANDBOX_SECRET_KEY,
        "categoryCode": TOYYIBPAY_SANDBOX_CATEGORY_CODE,
        "billName": "Private Profile",
        "billDescription": f"Netflix Private Profile x{quantity}",
        "billPriceSetting": 1,
        "billPayorInfo": 1,
        "billAmount": total_cent,
        "billReturnUrl": "https://mantapnet.my/test-payment-return",
        "billCallbackUrl": "https://mantapnet.my/test-payment-callback",
        "billExternalReferenceNo": order_id,
        "billTo": name,
        "billEmail": email,
        "billPhone": phone,
        "billSplitPayment": 0,
        "billSplitPaymentArgs": "",
        "billPaymentChannel": 0,
        "billContentEmail": "Thank you for testing Mantapnet payment.",
        "billChargeToCustomer": 1,
        "billExpiryDays": 1
    }

    response = requests.post(
        f"{TOYYIBPAY_SANDBOX_BASE}/index.php/api/createBill",
        data=bill_data,
        timeout=20
    )

    result = response.json()

    if result and "BillCode" in result[0]:
        bill_code = result[0]["BillCode"]
        return redirect(f"{TOYYIBPAY_SANDBOX_BASE}/{bill_code}")

    return f"Unable to create sandbox bill: {result}"


@app.route("/test-payment-return")
def test_payment_return():
    return render_template("test_payment_return.html")


@app.route("/test-payment-callback", methods=["POST"])
def test_payment_callback():
    data = request.form.to_dict()
    print("TOYYIBPAY SANDBOX CALLBACK:", data)
    return "OK"

@app.route("/test-private-profile-checkout", methods=["POST"])
def private_profile_checkout():
    quantity = int(request.form.get("quantity", 1))
    total = quantity * 15.90

    return render_template(
        "test_private_profile_checkout.html",
        quantity=quantity,
        total=total
    )

def get_provider_code(address, password, kind):
    """Shared customer-facing API lookup; preserve existing password/CDK rules."""
    if kind == "household":
        if not password:
            return None, "Please enter both email and password."
        cdk_password = build_cdk_password(address, password)
        codes, error = lookup_household_with_expiry(address, cdk_password)
    else:
        if not password:
            return None, "Please enter both email and password."
        cdk_password = build_cdk_password(address, password)
        codes, error = lookup_codes_with_retry(address, cdk_password, kind, "netflix")
    return (codes[0], None) if codes else (None, error)


def get_customer_code(address, password, kind):
    # Mantapnet addresses continue to use their own IMAP mailbox.
    if address.lower().endswith("@mantapnet.com"):
        methods = {
            "signin": get_mantapnet_signin_code,
            "verification": get_mantapnet_verification_code,
            "household": household_code_from_mailbox,
        }
        return methods[kind](address)

    if kind in ("signin", "verification"):
        if not password:
            return None, "Please enter both email and password."
        # The existing mailbox API checks the secret-file list first.
        # This fallback is called ONLY for emails not listed in it.
        return retrieve_mailbox_api(
            address, password, kind,
            lambda email, pwd: get_provider_code(email, pwd, kind)
        )

    # The mailbox API supports sign-in and verification, not household.
    # Preserve the pre-existing household lookup for those listed accounts.
    try:
        mailbox_entry = mailbox_api_entry(address)
    except (OSError, ValueError):
        return None, "Mailbox account configuration is unavailable."
    if mailbox_entry is not None:
        # If a password was supplied, reject a mismatch; the old household
        # route already supported the email-only flow for these accounts.
        if password and not hmac.compare_digest(mailbox_entry[0].encode(), password.encode()):
            return None, "Incorrect email or password."
        return get_outlook_household_code(address)

    return get_provider_code(address, password, "household")


@app.route("/get-code", methods=["GET", "POST"])
def get_code():
    valid_types = {"signin", "verification", "household"}
    selected = request.args.get("type", "signin")
    if selected not in valid_types:
        selected = "signin"

    email_value = ""
    password_value = ""
    code = None
    error = None

    if request.method == "POST":
        selected = request.form.get("code_type", "signin")
        email_value = (request.form.get("email") or "").strip()
        password_value = (request.form.get("password") or "").strip()

        if selected not in valid_types:
            selected = "signin"
            error = "Invalid code type."
        elif "@" not in email_value:
            error = "Please enter the account email."
        elif selected == "household" and not password_value:
            error = "Please enter both email and password."
        elif (len(email_value) > 254 or len(password_value) > 1024
              or any(c in email_value + password_value for c in "\r\n")):
            error = "Invalid account input."
        else:
            try:
                code, error = get_customer_code(email_value, password_value, selected)
            except Exception as exc:
                # Don't expose provider response data, passwords or links in logs.
                app.logger.warning("Get Code lookup failed (%s)", type(exc).__name__)
                error = "System is busy or timed out. Please try again."

    return render_template(
        "get_code.html",
        selected=selected,
        email=email_value,
        password=password_value,
        code=code,
        error=error
    )


# =========================================================
# SHORT CODE GUIDE PAGES
# =========================================================

@app.route("/video/<path:filename>")
def video_files(filename):
    return send_from_directory(
        "video", filename, max_age=86400
    )


@app.route("/s")
def signin_guide():
    return render_template(
        "signin_guide.html"
    )


@app.route("/v")
def verification_guide():
    return render_template(
        "verification_guide.html"
    )

@app.route("/p")
def use_password_picture():
    return render_template("use_password.html")

# ---------------- MAIN ----------------


def get_signin_with_mailbox_api(address, password):
    return retrieve_mailbox_api(address, password, "signin", get_auto_sign_in_code)

def get_verification_with_mailbox_api(address, password):
    return retrieve_mailbox_api(address, password, "verification", get_verification_code)

if __name__ == "__main__":
    app.run(debug=True)
