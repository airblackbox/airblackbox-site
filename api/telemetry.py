"""
AIR Blackbox - Usage ping receiver

POST /api/telemetry, called by the air-blackbox command line tool
(air_blackbox/telemetry.py). No page on this site links to it, so it looks
unused from here. It is not: deleting it silently loses every ping.

Keeps only the fields listed on /privacy. Anything else is dropped, and the
sender's IP address is never read or stored.

Also answers /api/trick (the "Trick our AI" page) by handing it to _trick.py.
The hosting plan's 12 functions are all in use, so the two share this one.

Redis keys (the counters keep the names the first version used):
- pings:{day}          individual pings, deleted after 90 days
- unique_users:{day}   distinct installs that day, deleted after 90 days
- unique_users         distinct installs overall (a count, not a list of IDs)
- daily:{day}, cmd:{command}, os:{os}, py:{version}   running totals
"""

import importlib.util
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlparse

import redis as redis_lib

REDIS_URL = os.environ.get("REDIS_URL", "")
MAX_BODY = 4096
KEEP_SECONDS = 90 * 24 * 3600
MAX_PINGS_PER_DAY = 5000  # the endpoint is public, so cap what it can store

# Anything unknown is counted as "other", so nobody can fill Redis with keys.
COMMANDS = {"comply", "demo", "discover", "export", "init", "replay"}
SYSTEMS = {"Linux", "Darwin", "Windows"}

UUID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
SAFE_TEXT = re.compile(r"[A-Za-z0-9._+-]{1,64}")
COUNTS = ("python_files", "checks_passing", "checks_warning", "checks_failing", "total_checks")
TEXTS = ("version", "python_version", "os_version", "arch")

_redis_client = None
_trick = None


def _get_redis():
    global _redis_client
    if _redis_client is None and REDIS_URL:
        # The tool gives up after 3 seconds, so fail before it does.
        _redis_client = redis_lib.from_url(
            REDIS_URL, decode_responses=True,
            socket_timeout=2, socket_connect_timeout=2,
        )
    return _redis_client


def clean_event(data):
    """Return only the documented fields, or None if this is not a ping."""
    if not isinstance(data, dict):
        return None
    anon_id, command = data.get("anonymous_id"), data.get("command")
    if not isinstance(anon_id, str) or not UUID.fullmatch(anon_id):
        return None
    if not isinstance(command, str) or not command:
        return None
    event = {
        "anonymous_id": anon_id,
        "command": command if command in COMMANDS else "other",
        "os": data.get("os") if data.get("os") in SYSTEMS else "other",
    }
    for name in COUNTS:
        value = data.get(name)
        if type(value) is int and 0 <= value <= 10_000_000:
            event[name] = value
    for name in TEXTS:
        value = data.get(name)
        if isinstance(value, str) and SAFE_TEXT.fullmatch(value):
            event[name] = value
    return event


def store_event(r, event):
    now = time.gmtime()
    day = time.strftime("%Y-%m-%d", now)
    event = dict(event, received_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", now))
    python = re.match(r"3\.\d{1,2}(?=\.|$)", event.get("python_version", ""))

    p = r.pipeline()
    p.lpush(f"pings:{day}", json.dumps(event))
    p.ltrim(f"pings:{day}", 0, MAX_PINGS_PER_DAY - 1)
    p.expire(f"pings:{day}", KEEP_SECONDS)
    p.pfadd(f"unique_users:{day}", event["anonymous_id"])
    p.expire(f"unique_users:{day}", KEEP_SECONDS)
    p.pfadd("unique_users", event["anonymous_id"])
    p.incr(f"daily:{day}")
    p.incr(f"cmd:{event['command']}")
    p.incr(f"os:{event['os']}")
    p.incr(f"py:{python.group(0) if python else 'other'}")
    p.execute()


def _is_trick(path):
    """True for the address the page uses and for the one vercel.json turns it into."""
    url = urlparse(path)
    return url.path.rstrip("/") == "/api/trick" or parse_qs(url.query).get("to") == ["trick"]


def _get_trick():
    # Loaded on first use, so usage pings don't wait for it.
    global _trick
    if _trick is None:
        spec = importlib.util.spec_from_file_location(
            "_trick", os.path.join(os.path.dirname(os.path.abspath(__file__)), "_trick.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _trick = module
    return _trick


class handler(BaseHTTPRequestHandler):

    def do_GET(self):
        if _is_trick(self.path):
            return self._reply(*_get_trick().answer(_get_redis(), "GET", self.headers, None))
        self._reply(405, {"error": "Send a POST."})

    def do_POST(self):
        if _is_trick(self.path):
            return self._reply(*_get_trick().answer(_get_redis(), "POST", self.headers, self.rfile.read))
        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            length = 0
        if not 0 < length <= MAX_BODY:
            return self._reply(400, {"error": "Send a small JSON body."})
        try:
            event = clean_event(json.loads(self.rfile.read(length)))
        except (ValueError, RecursionError):
            event = None
        if event is None:
            return self._reply(400, {"error": "Not a usage ping."})

        r = _get_redis()
        if not r:
            print("[TELEMETRY] REDIS_URL is not set, ping lost")
            return self._reply(503, {"error": "Storage unavailable."})
        try:
            store_event(r, event)
        except redis_lib.RedisError as e:
            # The tool ignores errors, so the server log is the only place this shows.
            print(f"[TELEMETRY] could not store ping: {type(e).__name__}")
            return self._reply(503, {"error": "Storage unavailable."})
        self._reply(200, {"ok": True})

    def log_message(self, *args):
        pass  # the default log line includes the sender's address

    def _reply(self, status, data):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(json.dumps(data).encode("utf-8"))
