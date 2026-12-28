import hashlib
import hmac
import json
import os
import secrets
import string
import time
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

@app.after_request
def private_response(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    return response

@app.route("/", methods=["GET", "POST"])
@app.route("/api-test", methods=["GET", "POST"])
def test_page():
    configured = all(os.getenv(k) for k in ("FOURK_APP_KEY", "FOURK_APP_SECRET", "API_TEST_ACCESS_KEY"))
    error = result = elapsed = None
    if request.method == "POST":
        if not configured:
            error = "Configure the three server environment variables before testing."
        elif not hmac.compare_digest(request.form.get("access_key", "").encode(), os.environ["API_TEST_ACCESS_KEY"].encode()):
            error = "Incorrect test access key."
        else:
            email = request.form.get("email", "").strip()
            password = request.form.get("password", "")
            kind = request.form.get("api_type", "")
            platform = request.form.get("platform", "")
            if kind not in ("1", "2") or platform not in ("netflix", "disney") or "@" not in email or not password:
                error = "Enter an account and choose a supported lookup."
            elif len(email) > 254 or len(password) > 1024 or any(c in email + password for c in "\r\n"):
                error = "Invalid account input."
            else:
                started = time.monotonic()
                try:
                    payload = signed_payload(email + "----" + password, int(kind), platform,
                                             os.environ["FOURK_APP_KEY"], os.environ["FOURK_APP_SECRET"])
                    data = query_provider(payload)
                    # Display escaped JSON for schema inspection. Never render returned HTML or follow links.
                    result = json.dumps(data, ensure_ascii=False, indent=2)
                    for value in (os.environ["FOURK_APP_SECRET"], os.environ["FOURK_APP_KEY"],
                                  email + "----" + password, password):
                        result = result.replace(value, "[redacted]")
                except requests.RequestException:
                    error = "API connection failed or timed out. No automatic retry was sent."
                except (ValueError, TypeError):
                    error = "The API returned an unexpected response."
                elapsed = round(time.monotonic() - started, 2)
    return render_template("api_test.html", configured=configured, error=error, result=result, elapsed=elapsed)

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.getenv("PORT", "5056")), debug=False)
