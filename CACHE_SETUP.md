# API test code cache update

Replace api_test_app.py and templates/api_test.html. Add code_cache.py beside api_test_app.py.
Keep the existing app.py DispatcherMiddleware mount and Render start command.

Every code lookup still calls the API first.
Any recognized four-digit or six-digit result is stored separately.
If the requested length is absent, a cached result of that length is returned.
Invalid account responses and provider failures do not expose cached codes.

Expiry is 15 minutes after the provider's email_time. Repeated fetches do not refresh it.
Missing or invalid timestamps prevent caching. Timestamps without a timezone are interpreted
as UTC+8. Set FOURK_EMAIL_UTC_OFFSET_HOURS if the provider uses a different offset.
Expired entries cannot be returned. A background cleanup checks every second while running.
If the service is stopped, cleanup resumes when it starts serving code lookups again.

SQLite is included with Python. No new package or paid database is required.
The default file is in the system temporary directory. It is shared across Gunicorn workers
on one Render instance, but is lost on redeploy/replacement and is not shared between instances.
For an existing persistent disk, optionally set API_CODE_CACHE_DB to a file in its mounted
directory. The parent directory must already exist. Do not put the database in static files.

The cache stores codes and timestamps, keyed by an HMAC of platform, email and submitted
password. Raw account passwords and email addresses are not stored in the database.
Changing the provider application secret invalidates existing cache lookups.

Tests cover both lookup directions, API-first behavior, account isolation, expiry boundaries,
repeated old results, newer-result preservation and deletion without new requests.
Run python test_cache.py locally. Live provider validation still requires deployed credentials.
