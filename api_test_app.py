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
            raise ValueError("Provider returned HTTP " + str(response.status_code))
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

def cached_selection(raw_data, kind, email, password, platform):
    # Bind cached entries to the submitted CDK and platform, without storing credentials.
    identity = json.dumps([platform, email.strip().lower(), password], separators=(",", ":"))
    account = hmac.new(os.environ["FOURK_APP_SECRET"].encode(), identity.encode(), hashlib.sha256).hexdigest()
    direct, original_error = select_codes(raw_data, kind)
    candidates = {}
    for option in ("signin", "verification"):
        found, _ = select_codes(raw_data, option)
        if found:
            candidates[option] = found
    if not candidates:
        # No cache fallback for invalid CDKs, provider errors or unrecognized payloads.
        return direct, original_error
    code_cache.start_cleanup()
    missing_time = False
    for option, items in candidates.items():
        for item in items:
            try:
                sent = code_cache.message_time(item["email_time"])
            except (ValueError, TypeError, OverflowError):
                missing_time = True
                continue
            code_cache.save(account, option, item["code"], sent)
    found = code_cache.get(account, kind)
    if found:
        if direct and any(item["code"] == found["code"] for item in direct):
            found["source"] = "API"
        return [found], None
    if missing_time:
        return None, "No cached code is available. The API omitted a valid email time, so its code could not be cached safely."
    if direct:
        return None, "Code expired. Please send a new one."
    return None, "No unexpired %s-digit code is stored. Please send a new one." % (4 if kind == "signin" else 6)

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
    error = result = elapsed = None
    kind = request.form.get("api_type", request.args.get("type", "signin"))
    if kind not in ("signin", "verification", "2"):
        kind = "signin"
    if request.method == "POST":
        if not configured:
            error = "Service is not configured. Please contact support."
        else:
            email = request.form.get("email", "").strip()
            password = request.form.get("password", "")
            kind = request.form.get("api_type", "")
            platform = "netflix"
            if kind not in ("signin", "verification", "2") or platform != "netflix" or "@" not in email or not password:
                error = "Enter an account and choose a supported lookup."
            elif len(email) > 254 or len(password) > 1024 or any(c in email + password for c in "\r\n"):
                error = "Invalid account input."
            else:
                started = time.monotonic()
                try:
                    payload = signed_payload(email + "----" + password, (2 if kind == "2" else 1), platform,
                                             os.environ["FOURK_APP_KEY"], os.environ["FOURK_APP_SECRET"])
                    data = query_provider(payload)
                    if kind != "2":
                        raw_data = data
                        data, error = cached_selection(data, kind, email, password, platform)
                        if error:
                            message = provider_error_message(raw_data)
                            if message:
                                message = redact_diagnostic(message, [
                                    os.environ["FOURK_APP_SECRET"], os.environ["FOURK_APP_KEY"],
                                    email, password,
                                    payload["sign"]])
                                error += " Provider message: " + message
                            data = {"response_structure": response_structure(raw_data)}
                    if kind == "2":
                        data, error = household_selection(data)
                    result = json.dumps(data, ensure_ascii=False, indent=2) if data is not None else ""
                    for value in (os.environ["FOURK_APP_SECRET"], os.environ["FOURK_APP_KEY"],
                                  email + "----" + password, password):
                        result = result.replace(value, "[redacted]")
                except sqlite3.Error:
                    error = "The code cache is unavailable. Please try again later."
                except requests.RequestException:
                    error = "API connection failed or timed out. No automatic retry was sent."
                except (ValueError, TypeError, AttributeError):
                    error = "The API returned an unexpected response."
                elapsed = round(time.monotonic() - started, 2)
    codes = []
    if result and not error:
        try:
            parsed = json.loads(result)
            if isinstance(parsed, list):
                codes = [entry["code"] for entry in parsed if isinstance(entry, dict) and re.fullmatch(r"[0-9]{4}|[0-9]{6}", str(entry.get("code", "")))]
        except (ValueError, TypeError):
            pass
    return render_template("api_test.html", configured=configured, error=error, codes=codes,
                           kind=kind, email=request.form.get("email", ""))

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.getenv("PORT", "5056")), debug=False)

