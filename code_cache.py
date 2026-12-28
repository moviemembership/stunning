"""Short-lived SQLite code cache, shared by workers on the same machine."""
from contextlib import contextmanager
import os
import sqlite3
import tempfile
import threading
import time
from datetime import datetime, timezone, timedelta
from email.utils import parsedate_to_datetime

_lock = threading.Lock()
_started_pid = None

def path():
    return os.getenv("API_CODE_CACHE_DB", os.path.join(tempfile.gettempdir(), "mantapnet-api-codes.sqlite3"))

@contextmanager
def connect():
    db = sqlite3.connect(path(), timeout=5)
    db.execute("PRAGMA secure_delete=ON")
    db.execute("CREATE TABLE IF NOT EXISTS codes (account TEXT, kind TEXT, code TEXT, sent REAL, expires REAL, PRIMARY KEY(account,kind))")
    try:
        with db:
            yield db
    finally:
        db.close()

def message_time(raw):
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

def purge(now=None):
    with connect() as db:
        db.execute("DELETE FROM codes WHERE expires <= ?", (time.time() if now is None else now,))

def _cleaner():
    while True:
        time.sleep(1)
        try:
            purge()
        except (sqlite3.Error, OSError):
            pass

def start_cleanup():
    global _started_pid
    with _lock:
        if _started_pid != os.getpid():
            threading.Thread(target=_cleaner, daemon=True, name="code-cache-cleanup").start()
            _started_pid = os.getpid()

def save(account, kind, code, sent, now=None):
    now = time.time() if now is None else now
    if sent > now + 60 or sent + 900 <= now:
        return False
    # Never extend expiry when the same email is fetched again.
    with connect() as db:
        db.execute("DELETE FROM codes WHERE expires <= ?", (now,))
        db.execute("""INSERT INTO codes VALUES (?,?,?,?,?)
            ON CONFLICT(account,kind) DO UPDATE SET code=excluded.code,
            sent=excluded.sent, expires=excluded.expires WHERE excluded.sent > codes.sent""",
            (account,kind,code,sent,sent+900))
    return True

def get(account, kind, now=None):
    now = time.time() if now is None else now
    with connect() as db:
        db.execute("DELETE FROM codes WHERE expires <= ?", (now,))
        row = db.execute("SELECT code,sent,expires FROM codes WHERE account=? AND kind=? AND expires>?",(account,kind,now)).fetchone()
    return dict(code=row[0],email_time=datetime.fromtimestamp(row[1],timezone.utc).isoformat(),
                expires_at=datetime.fromtimestamp(row[2],timezone.utc).isoformat(),source="database") if row else None
