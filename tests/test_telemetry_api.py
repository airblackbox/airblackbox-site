"""POST /api/telemetry stores what the command line tool really sends, and nothing else.

Needs a redis-server binary: the test starts its own on a spare port.
"""
import importlib.util
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from http.server import HTTPServer
from urllib.parse import urlparse

import pytest
import redis

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ID = "7d9f3a52-0c1e-4b7a-9a56-3f2f6f0f8b11"


def load(name, redis_url):
    spec = importlib.util.spec_from_file_location(name + "_api", os.path.join(ROOT, "api", name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.REDIS_URL = redis_url
    return mod


def serve(mod):
    httpd = HTTPServer(("127.0.0.1", 0), mod.handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{httpd.server_port}"


@pytest.fixture(scope="module")
def redis_url(tmp_path_factory):
    if not shutil.which("redis-server"):
        pytest.skip("redis-server is not installed")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    proc = subprocess.Popen(["redis-server", "--port", str(port), "--save", "", "--bind", "127.0.0.1"],
                            cwd=tmp_path_factory.mktemp("redis"), stdout=subprocess.DEVNULL)
    url = f"redis://127.0.0.1:{port}"
    for _ in range(50):
        try:
            redis.from_url(url).ping()
            break
        except redis.ConnectionError:
            time.sleep(0.1)
    yield url
    proc.terminate()
    proc.wait()


@pytest.fixture
def db(redis_url):
    r = redis.from_url(redis_url, decode_responses=True)
    r.flushall()
    return r


@pytest.fixture
def url(redis_url, db):
    return serve(load("telemetry", redis_url))


def post(url, body):
    data = body if isinstance(body, bytes) else json.dumps(body).encode()
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=data, method="POST"), timeout=10) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def pings(db):
    return [json.loads(p) for k in db.keys("pings:*") for p in db.lrange(k, 0, -1)]


def test_the_address_the_tool_uses_exists():
    from air_blackbox.telemetry import TELEMETRY_URL
    assert os.path.isfile(os.path.join(ROOT, urlparse(TELEMETRY_URL).path.lstrip("/") + ".py"))


def test_stays_within_the_vercel_plan_limit():
    found = [f for d, _, fs in os.walk(os.path.join(ROOT, "api")) for f in fs if re.search(r"^[^_.].*\.(py|js)$", f)]
    assert len(found) <= 12


def test_ping_from_the_real_tool_is_stored(url, db, tmp_path):
    env = {k: v for k, v in os.environ.items() if k not in ("CI", "GITHUB_ACTIONS", "AIR_BLACKBOX_TELEMETRY")}
    env["HOME"] = str(tmp_path)
    code = ("import sys, time, air_blackbox.telemetry as t; t.TELEMETRY_URL = sys.argv[1]; "
            "t.send_event('comply', python_files=3, checks_passing=5, total_checks=9, version='1.17.0'); time.sleep(2)")
    subprocess.run([sys.executable, "-c", code, url], env=env, check=True, timeout=30)
    (ping,) = pings(db)
    assert ping["command"] == "comply" and ping["python_files"] == 3 and ping["version"] == "1.17.0"
    assert ping["os"] in ("Linux", "Darwin", "Windows")


def test_only_documented_fields_are_kept_and_they_expire(url, db):
    assert post(url, {"anonymous_id": ID, "command": "comply", "os": "Linux", "python_version": "3.12.1",
                      "code": "secret", "file_paths": ["/home/me"], "version": "has spaces <b>",
                      "python_files": "many"}) == 200
    (ping,) = pings(db)
    assert set(ping) == {"anonymous_id", "command", "os", "python_version", "received_at"}
    day = db.keys("pings:*")[0].split(":")[1]
    for key in (f"pings:{day}", f"unique_users:{day}"):
        assert 0 < db.ttl(key) <= 90 * 86400
    # Whatever outlives 90 days must not contain an installation ID.
    for key in db.scan_iter():
        if db.ttl(key) == -1:
            assert ID not in (db.get(key) if key != "unique_users" else "")


def test_unknown_values_cannot_create_new_keys(url, db):
    for i in range(5):
        assert post(url, {"anonymous_id": str(uuid.uuid4()), "command": f"x{i}", "os": f"y{i}", "python_version": f"z{i}"}) == 200
    assert db.get("cmd:other") == db.get("os:other") == db.get("py:other") == "5"
    assert len(db.keys("*")) == 7


@pytest.mark.parametrize("body", [b"", b"not json", b"[]", b"[" * 3000, b"x" * 5000, {"command": "comply"},
                                  {"anonymous_id": "me@example.com", "command": "comply"},
                                  {"anonymous_id": ID, "command": ["comply"]}])
def test_junk_is_refused(url, db, body):
    assert post(url, body) == 400
    assert db.keys("*") == []


def test_odd_types_do_not_crash(url, db):
    assert post(url, {"anonymous_id": ID, "command": "comply", "python_files": True, "arch": {}, "python_version": 3}) == 200


def test_storage_failure_is_reported_not_hidden():
    assert post(serve(load("telemetry", "")), {"anonymous_id": ID, "command": "comply"}) == 503
    assert post(serve(load("telemetry", "redis://127.0.0.1:1")), {"anonymous_id": ID, "command": "comply"}) == 503


def test_admin_shows_totals_and_needs_the_secret(url, db, redis_url):
    for who in (ID, ID, str(uuid.uuid4())):
        post(url, {"anonymous_id": who, "command": "comply", "os": "Darwin", "python_version": "3.12.1"})
    admin = load("admin", redis_url)
    admin.ADMIN_SECRET = "test-secret"
    base = serve(admin)
    with pytest.raises(urllib.error.HTTPError) as e:
        urllib.request.urlopen(base)
    assert e.value.code == 401
    with urllib.request.urlopen(urllib.request.Request(base, headers={"X-Admin-Secret": "test-secret"})) as r:
        body = r.read().decode()
    u = json.loads(body)["usage_pings"]
    assert (u["installs_all_time"], u["installs_last_30_days"], u["runs_last_30_days"]) == (2, 2, 3)
    assert u["runs_by_command"] == {"comply": 3} and u["runs_by_python"] == {"3.12": 3}
    assert u["by_day"][0]["installs"] == 2 and ID not in body
