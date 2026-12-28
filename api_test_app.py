import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import string
import time
import sqlite3
import code_cache
import household_api
from flask import Flask, render_template, request
import requests

app = Flask(__name__)
URL = "https://yzm.4knaifei.cn/index/api"

MAX_LOOKUP_ATTEMPTS = 5
LOOKUP_RETRY_DELAY_SECONDS = 1.0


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
    with requests.post(URL, json=payload, timeout=(5, 50), allow_redirects=False, stream=True) as response:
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
        return None, "API query succeeded, but no account entries were returned."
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
        return None, "Provider account status -1: email does not exist or the CDK is incorrect."
    if 0 in statuses and 1 not in statuses:
        return None, "Provider account status 0: no data available. Send a new code and try again."
    if unsupported_result:
        return None, "Provider account status 1, but the code result field is missing or unsupported."
    if 1 not in statuses:
        return None, "Provider returned an unknown account status."
    return None, "API query succeeded, but no matching %s-digit code was returned." % size

def household_selection(data):
    if numeric_status(field(data, "code")) != 0:
        return None, "Provider could not retrieve the household link."
    rows = field(field(data, "result"), "list")
    if isinstance(rows, dict):
        rows = list(rows.values())
    if not isinstance(rows, list) or not rows:
        return None, household_api.NO_CODE
    successful = [r for r in rows if numeric_status(field(r, "status")) == 1]
    if not successful:
        return None, household_api.NO_CODE
    if len(successful) != 1:
        return None, "The provider returned multiple household entries. A single destination is required."
    code, error = household_api.resolve_link(field(successful[0], "result"))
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

    code_cache.start_cleanup()
    fresh = []
    missing_time = False

    for option, items in candidates.items():
        for item in items:
            try:
                sent = code_cache.message_time(item["email_time"])
            except (ValueError, TypeError, OverflowError):
                missing_time = True
                continue

            # save() validates the original timestamp and the 15-minute TTL.
            if code_cache.save(account, option, item["code"], sent):
                if option == kind:
                    fresh.append((sent, item))

    if fresh:
        _, newest = max(fresh, key=lambda entry: entry[0])
        return [newest], None

    if direct:
        if missing_time:
            return None, "The API omitted a valid email time. Please send a new code."
        return None, "Code expired. Please send a new one."

    return None, original_error or (
        "No unexpired %d-digit code was returned." % required_code_length(kind)
    )


def final_cached_code(email, password, kind, platform):
    """Read only the matching account and code type after all API retries."""
    if kind not in ("signin", "verification"):
        return []

    account = cache_account_key(email, password, platform)
    code_cache.start_cleanup()
    found = code_cache.get(account, kind)

    # get() already filters expired entries; verify the required length too.
    return valid_lookup_codes([found], kind) if found else []


def required_code_length(kind):
    # Match the existing select_codes() and household_api.read_code() rules.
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


def lookup_codes_with_retry(email, password, kind, platform):
    """Make at most three fresh attempts, stopping after a valid code."""
    final_error = "No valid code was returned."
    required = required_code_length(kind)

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
                "No valid %d-digit code was returned." % required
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
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Content-Type-Options"] = "nosniff"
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

@app.route("/", methods=["GET", "POST"])
@app.route("/api-test", methods=["GET", "POST"])
def test_page():
    configured = all(os.getenv(k) for k in ("FOURK_APP_KEY", "FOURK_APP_SECRET"))
    error = None
    codes = []
    requested_kind = request.form.get("api_type", request.args.get("type", "signin"))
    kind = requested_kind if requested_kind in ("signin", "verification", "2") else "signin"

    if request.method == "POST":
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        platform = "netflix"

        if not configured:
            error = "Service is not configured. Please contact support."
        elif requested_kind not in ("signin", "verification", "2") or "@" not in email or not password:
            error = "Enter an account and choose a supported lookup."
        elif len(email) > 254 or len(password) > 1024 or any(c in email + password for c in "\r\n"):
            error = "Invalid account input."
        else:
            codes, error = lookup_codes_with_retry(
                email, password, kind, platform
            )

    return render_template(
        "api_test.html",
        configured=configured,
        error=error,
        codes=codes,
        kind=kind,
        email=request.form.get("email", "")
    )


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.getenv("PORT", "5056")), debug=False)

