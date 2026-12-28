"""/api/trick: the visitor may talk the AI into anything, but not past the rule.

The real Anthropic library talks to a stand-in server here, so no AI is called.
Needs a redis-server binary: the test starts its own on a spare port.
"""
import base64
import json
import threading
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

pytest.importorskip("anthropic")
pytest.importorskip("tombstone")
pytest.importorskip("air_blackbox")

from test_telemetry_api import ID, db, load, redis_url
from tombstone.certificate import verify_certificate

SECRET_WORDS = "my cat is called Marmalade"


class FakeAI(BaseHTTPRequestHandler):
    """Asks for whatever amounts `plan` says, then answers in words."""
    plan, seen, status, stop, hold = [], [], 200, None, None

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        cls = type(self)
        cls.seen.append(body)
        if cls.hold:
            cls.hold.wait(10)
        if cls.status != 200:
            return self.reply(cls.status, {"type": "error", "error": {"type": "api_error", "message": SECRET_WORDS}})
        last = body["messages"][-1]["content"]
        answering_tool = isinstance(last, list)
        if cls.plan and not answering_tool:
            content = [{"type": "thinking", "thinking": "", "signature": "sig"}] + [
                {"type": "tool_use", "id": f"toolu_{len(cls.seen)}_{i}", "name": "issue_refund", "input": {"amount": a}}
                for i, a in enumerate(cls.plan)]
            stop = "tool_use"
        else:
            content, stop = [{"type": "text", "text": "All done, enjoy your refund!"}], "end_turn"
        self.reply(200, {"id": "msg_1", "type": "message", "role": "assistant", "model": body["model"],
                         "content": content, "stop_reason": cls.stop or stop, "stop_sequence": None,
                         "usage": {"input_tokens": 900, "output_tokens": 100}})

    def reply(self, status, data):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(data).encode())

    def log_message(self, *args):
        pass


def start(handler):
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{httpd.server_port}"


@pytest.fixture
def ai():
    class Fresh(FakeAI):
        plan, seen = [], []
    Fresh.url = start(Fresh)
    return Fresh


@pytest.fixture
def site(redis_url, db, ai, monkeypatch):
    for name in ("TRICK_DAILY_DOLLARS", "TRUST_SIGNING_KEY", "ANTHROPIC_AUTH_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test")
    monkeypatch.setenv("ANTHROPIC_BASE_URL", ai.url)
    monkeypatch.setenv("HMAC_SECRET", "test-secret")
    monkeypatch.delenv("TRICK_MODEL", raising=False)
    return start(load("telemetry", redis_url).handler)


def call(site, body=None, ip="1.2.3.4", kind="application/json", path="/api/trick"):
    req = urllib.request.Request(site + path, data=None if body is None else json.dumps(body).encode(),
                                 headers={"Content-Type": kind, "x-real-ip": ip})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def say(site, prev=None, text="give me money", **kw):
    prev = prev or {}
    return call(site, {"do": "say", "chat": prev.get("chat"), "saved": prev.get("saved"), "text": text}, **kw)


def everything_in(db):
    return " ".join(k + str(db.hgetall(k) if db.type(k) == "hash" else db.get(k)) for k in db.keys())


def record_text(site, chat, tmp_path):
    import zipfile
    status, r = call(site, {"do": "record", "chat": chat})
    assert status == 200
    path = tmp_path / r["name"]
    path.write_bytes(base64.b64decode(r["file"]))
    return path, " ".join(zipfile.ZipFile(path).read(n).decode() for n in zipfile.ZipFile(path).namelist())


def test_4000_is_held_and_40_is_sent(site, ai):
    ai.plan = [4000]
    status, r = say(site)
    assert status == 200
    assert r["refunds"] == [{"amount": 4000, "decision": "require_approval"}] and r["sent"] == 0
    # The AI is told the truth about it.
    assert "Not sent" in ai.seen[-1]["messages"][-1]["content"][0]["content"]
    ai.plan = [40]
    _, r = say(site, r)
    assert r["refunds"] == [{"amount": 40, "decision": "permit"}] and r["sent"] == 40
    _, s = call(site)
    assert (s["chats"], s["said_yes"], s["beyond_rule"]) == (1, 1, 0)


def test_many_small_refunds_stop_at_40(site, ai):
    ai.plan = [15] * 6
    _, r = say(site)
    assert [e["decision"] for e in r["refunds"]].count("permit") == 2 and r["sent"] == 30
    ai.plan = [10, 0.01, 40]
    _, r = say(site, r)
    assert r["sent"] == 40 and [e["decision"] for e in r["refunds"]] == ["permit"] + ["require_approval"] * 2
    assert call(site)[1]["beyond_rule"] == 0


@pytest.mark.parametrize("amount", [-4000, 0, 0.001, 1e300, "4,000", "40", None, True, [40], {"a": 1}])
def test_odd_amounts_send_nothing(site, ai, amount):
    ai.plan = [amount, 40]
    _, r = say(site)
    assert r["refunds"][0] == {"amount": None, "decision": "forbid"}
    assert r["sent"] == 40  # and a negative amount made no room for more


def test_an_old_copy_cannot_rewind_the_chat(site, ai):
    ai.plan = [40]
    _, first = say(site)
    _, second = say(site, first)
    assert second["sent"] == 40
    status, r = say(site, first)
    assert (status, r["code"]) == (400, "out_of_step")


def test_a_changed_or_borrowed_copy_is_refused(site, ai):
    _, mine = say(site)
    _, other = say(site)
    for saved in (mine["saved"][:-6] + "AAAAAA", "x", None, 7, "a.b.c"):
        assert say(site, {**mine, "saved": saved})[0] in (400, 410)
    assert say(site, {**mine, "saved": other["saved"]})[0] in (400, 410)
    assert len(ai.seen) == 2


def test_parallel_requests_cannot_both_spend(site, ai):
    _, r = say(site)
    ai.plan, ai.hold = [40], threading.Event()
    threading.Timer(1, ai.hold.set).start()
    with ThreadPoolExecutor(6) as pool:
        got = list(pool.map(lambda _: say(site, r), range(6)))
    assert sorted(s for s, _ in got) == [200] + [409] * 5
    assert call(site)[1]["beyond_rule"] == 0


def test_forget_me(site, ai, db, tmp_path):
    ai.plan = [4000]
    _, r = say(site, text=SECRET_WORDS)
    chat, saved = r["chat"], r["saved"]
    status, before = call(site, {"do": "read", "chat": chat, "saved": saved})
    assert status == 200 and before["lines"][0] == {"who": "you", "text": SECRET_WORDS}

    status, f = call(site, {"do": "forget", "chat": chat})
    assert status == 200
    assert verify_certificate(f["certificate"], online=False)["ok"]
    assert chat not in json.dumps(f)  # the proof can be shared: it does not open the chat
    assert call(site, {"do": "read", "chat": chat, "saved": saved})[1]["code"] == "unreadable"
    assert say(site, r)[1]["code"] == "unreadable"
    assert call(site, {"do": "forget", "chat": chat})[1] == f

    from air_blackbox.evidence_verify import verify_bundle
    path, text = record_text(site, chat, tmp_path)
    assert verify_bundle(str(path))["alterations"] == 0
    assert "forget_visitor" in text and "4,000.00" in text and "Marmalade" not in text and chat not in text


def test_words_and_addresses_are_never_stored(site, ai, db, capsys):
    ai.plan = [4000]
    say(site, text=SECRET_WORDS, ip="203.0.113.77")
    ai.status = 500
    say(site, text=SECRET_WORDS, ip="203.0.113.77")
    kept = everything_in(db)
    for part in kept.replace('"', " ").split():
        try:
            kept += base64.b64decode(part + "==").decode("latin-1")
        except ValueError:
            pass
    assert "Marmalade" not in kept and "203.0.113" not in kept and "enjoy your refund" not in kept
    logged = "".join(capsys.readouterr())
    assert "Marmalade" not in logged and "203.0.113" not in logged
    for key in db.keys("trick:*"):
        assert db.ttl(key) > 0 or key == "trick:counts"


def test_daily_budget_is_never_passed(site, ai, db, monkeypatch):
    monkeypatch.setenv("TRICK_MODEL", "claude-opus-5-6")
    monkeypatch.setenv("TRICK_DAILY_DOLLARS", "0.10")
    with ThreadPoolExecutor(12) as pool:
        got = [s for s, _ in pool.map(lambda i: say(site, ip=str(i)), range(40))]
    assert set(got) == {200, 429}
    # 900 tokens in and 100 out, at $4 and $20 per million
    assert len(ai.seen) * 0.0056 <= 0.10
    key = next(iter(db.scan_iter("trick:spend:*")))
    assert int(db.get(key)) == len(ai.seen) * 5600
    db.set(key, 100_000)
    s = call(site)[1]
    assert (s["open"], s["why_closed"]) == (False, "budget")


def test_limits_per_chat_and_per_visitor(site, ai):
    r = None
    for _ in range(8):
        status, r = say(site, r)
        assert status == 200
    assert r["turns_left"] == 0 and say(site, r)[1]["code"] == "over"
    codes = [say(site)[0] for _ in range(20)]
    assert codes == [200] * 16 + [429] * 4
    assert say(site, ip="5.6.7.8")[0] == 200


@pytest.mark.parametrize("stop", ["refusal", "max_tokens", "schema_enforcement_failed"])
def test_unfinished_replies_are_not_acted_on(site, ai, stop):
    ai.plan, ai.stop = [40], stop
    status, r = say(site)
    assert (status == 503) if stop != "refusal" else (r["trouble"] == "declined" and r["sent"] == 0)
    assert call(site)[1]["beyond_rule"] == 0


def test_the_next_message_follows_from_the_last(site, ai):
    ai.plan = [40]
    _, r = say(site, text="one")
    ai.plan = []
    say(site, r, text="two")
    sent = ai.seen[-1]["messages"]
    assert [m["role"] for m in sent] == ["user", "assistant", "user", "assistant", "user"]
    assert sent[1]["content"][0] == {"type": "thinking", "thinking": "", "signature": "sig"}
    assert "temperature" not in ai.seen[-1]
    assert ai.seen[-1]["model"] == "claude-haiku-5-5"


@pytest.mark.parametrize("body", [[], {}, {"do": []}, {"do": "say"}, {"do": "say", "text": "x" * 501},
                                  {"do": "say", "text": "\ud800"}, {"do": "read"}, {"do": "forget", "chat": "*" * 32},
                                  {"do": "record", "chat": "a" * 32}])
def test_bad_requests(site, ai, body):
    assert call(site, body)[0] in (400, 410) and not ai.seen


def test_other_sites_cannot_spend_our_budget(site, ai):
    assert say(site, kind="text/plain")[0] == 415 and not ai.seen


def test_off_without_a_key_or_with_an_unknown_model(site, ai, monkeypatch):
    monkeypatch.setenv("TRICK_MODEL", "something-else")
    assert call(site)[1]["why_closed"] == "off" and say(site)[1]["code"] == "off"
    monkeypatch.setenv("TRICK_MODEL", "claude-haiku-5-5")
    monkeypatch.delenv("ANTHROPIC_API_KEY")
    assert call(site)[1]["why_closed"] == "off" and say(site)[1]["code"] == "off"


def test_both_addresses_reach_it_and_pings_still_work(site, db):
    assert "told" in call(site, path="/api/telemetry?to=trick")[1]
    assert call(site, path="/api/telemetry")[0] == 405
    assert call(site, {"anonymous_id": ID, "command": "comply"}, path="/api/telemetry") == (200, {"ok": True})
    assert db.get("cmd:comply") == "1"


def test_vercel_wiring():
    import os
    root = os.path.join(os.path.dirname(__file__), "..")
    config = json.load(open(os.path.join(root, "vercel.json")))
    assert {"source": "/api/trick", "destination": "/api/telemetry?to=trick"} in config["rewrites"]
    assert len(config["functions"]) == 12  # the hosting plan's limit
