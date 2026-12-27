"""Buying Pro builds a server, and nobody is told it is ready until it is.

Stripe, DigitalOcean, Cloudflare, the mail service and the new server are
stand-ins here. The webhook runs as a real HTTP server, and the script it gives
a new server is run by bash.
"""
import hashlib
import hmac
import importlib.util
import json
import os
import subprocess
import threading
import time
import urllib.error
import urllib.request
from http.server import HTTPServer

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SECRET = "whsec_test"


class Redis:
    def __init__(self):
        self.d = {}

    def set(self, k, v, nx=False, ex=None):
        if nx and k in self.d:
            return None
        self.d[k] = v
        return True


@pytest.fixture
def pro(monkeypatch):
    spec = importlib.util.spec_from_file_location("webhook_api", os.path.join(ROOT, "api", "webhook.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    m.STRIPE_WEBHOOK_SECRET, m.PRO_IMAGE_ID, m.OPERATOR_EMAIL = SECRET, "4242", "owner@example.com"
    m.mail, m.calls, m.meta, m.fail = [], [], {}, set()
    redis = Redis()
    monkeypatch.setattr(m, "_get_redis", lambda: redis)
    monkeypatch.setattr(m.time, "sleep", lambda s: None)

    def do(method, path, data=None):
        m.calls.append((method, path, data))
        if "droplet" in m.fail and method == "POST" and path == "droplets":
            raise Exception("DO API: 422 no capacity")
        nets = {"v4": [{"type": "public", "ip_address": "203.0.113.9"}]}
        return {"droplet": {"id": 77, "networks": nets}}

    def cf(method, path, data=None):
        m.calls.append((method, "dns", data))
        if "dns" in m.fail and method == "POST":
            raise Exception("DNS refused")
        return {"result": [{"id": "r1"}]}

    monkeypatch.setattr(m, "do_request", do)
    monkeypatch.setattr(m, "cf_request", cf)
    monkeypatch.setattr(m, "get_stripe_customer", lambda c: {"email": "buyer@example.com", "metadata": dict(m.meta)})
    monkeypatch.setattr(m, "update_stripe_customer", lambda c, d: m.meta.update(d))
    monkeypatch.setattr(m, "send_email", lambda to, subject, html: m.mail.append((to, subject, html)) or "mail" not in m.fail)
    monkeypatch.setattr(m, "check_server", lambda host, key: "not up" if "server" in m.fail else "")
    httpd = HTTPServer(("127.0.0.1", 0), m.handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    m.url = f"http://127.0.0.1:{httpd.server_port}"
    yield m
    httpd.shutdown()


def post(m, body, stripe=False, secret=SECRET):
    raw = json.dumps(body).encode()
    headers = {"Content-Type": "application/json"}
    if stripe:
        t = str(int(time.time()))
        headers["Stripe-Signature"] = f"t={t},v1=" + hmac.new(secret.encode(), t.encode() + b"." + raw, hashlib.sha256).hexdigest()
    try:
        with urllib.request.urlopen(urllib.request.Request(m.url, raw, headers)) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


def purchase(product="pro", company="Acme Hiring, Inc.", session="cs_1", paid="paid"):
    return {"type": "checkout.session.completed", "data": {"object": {
        "id": session, "customer": "cus_1", "payment_status": paid, "metadata": {"product": product} if product else {},
        "customer_details": {"email": "buyer@example.com"},
        "custom_fields": [{"key": "company", "text": {"value": company}}]}}}


def report(m, **changes):
    host = m.meta["subdomain"]
    return {"customer": "cus_1", "host": host, "token": m.server_token("cus_1", host), "server_ready": True,
            "gateway_key": "k" * 48, "jaeger_password": "p" * 24, **changes}


def built(m):
    return [c for c in m.calls if c[0] == "POST" and c[1] == "droplets"]


def to_buyer(m):
    return [s for to, s, _ in m.mail if to == "buyer@example.com"]


def test_a_purchase_ends_with_a_working_server_and_the_key(pro):
    code, r = post(pro, purchase(), stripe=True)
    assert code == 200 and r["status"] == "building"
    assert built(pro)[0][2]["image"] == 4242
    assert r["host"].startswith("acme-hiring-inc-") and r["host"].endswith(".airblackbox.ai")
    assert to_buyer(pro) == ["Your AIR Blackbox server is being built"]

    assert post(pro, report(pro)) == (200, {"status": "active"})
    to, subject, html = [x for x in pro.mail if "ready" in x[1] and x[0] == "buyer@example.com"][0]
    assert "k" * 48 in html and "p" * 24 in html and pro.meta["provision_status"] == "active"
    # The keys are in that one email and nowhere else.
    assert "k" * 48 not in json.dumps(pro.meta) + json.dumps([x for x in pro.mail if x[0] != "buyer@example.com"])


def test_stripe_repeating_itself_builds_one_server(pro):
    post(pro, purchase(), stripe=True)
    assert post(pro, purchase(), stripe=True)[1]["status"] == "duplicate"
    assert len(built(pro)) == 1


def test_not_ready_until_the_server_answers(pro):
    post(pro, purchase(), stripe=True)
    pro.fail.add("server")
    assert post(pro, report(pro))[0] == 503
    assert not any("ready" in s for s in to_buyer(pro))
    pro.fail.clear()
    assert post(pro, report(pro))[0] == 200
    before = len(pro.mail)
    assert post(pro, report(pro))[0] == 200 and len(pro.mail) == before


def test_a_key_that_could_not_be_emailed_is_sent_again(pro):
    post(pro, purchase(), stripe=True)
    pro.fail.add("mail")
    assert post(pro, report(pro))[0] == 503 and pro.meta["provision_status"] != "active"
    pro.fail.clear()
    assert post(pro, report(pro))[0] == 200


@pytest.mark.parametrize("broken", ["droplet", "dns"])
def test_a_failed_build_tells_us_and_the_buyer_and_leaves_nothing_behind(pro, broken):
    pro.fail.add(broken)
    assert post(pro, purchase(), stripe=True)[1]["status"] == "error"
    assert any(to == "owner@example.com" and "failed to build" in s for to, s, _ in pro.mail)
    assert to_buyer(pro) == ["We are setting up your AIR Blackbox server"]
    if broken == "dns":
        assert ("DELETE", "droplets/77", None) in pro.calls


def test_a_server_that_failed_its_setup_reaches_us_not_the_buyer(pro):
    post(pro, purchase(), stripe=True)
    assert post(pro, report(pro, server_ready=False))[1]["status"] == "failed"
    assert any("failed its setup" in s for to, s, _ in pro.mail if to == "owner@example.com")
    assert len(to_buyer(pro)) == 1


@pytest.mark.parametrize("changes", [{"token": "0" * 64}, {"token": ""}, {"host": "evil.airblackbox.ai"}, {"customer": "cus_2"}])
def test_nobody_else_can_report_for_a_server(pro, changes):
    post(pro, purchase(), stripe=True)
    n = len(pro.mail)
    assert post(pro, report(pro, **changes))[0] == 400 and len(pro.mail) == n


def test_junk_and_forged_events_are_refused(pro):
    assert post(pro, ["x"])[0] == 400
    assert post(pro, purchase(), stripe=True, secret="wrong")[0] == 400
    assert not pro.calls


@pytest.mark.parametrize("kw", [{"product": None}, {"product": "console"}, {"paid": "unpaid"}])
def test_other_payments_never_build_a_server(pro, kw):
    post(pro, purchase(**kw), stripe=True)
    assert not built(pro) and any(to == "owner@example.com" for to, _, _ in pro.mail)


@pytest.mark.parametrize("company", ["www", "mcp", "", "日本", "a.b/c; rm -rf /", "x" * 200])
def test_a_company_name_never_takes_our_addresses(pro, company):
    host = post(pro, purchase(company=company), stripe=True)[1]["host"]
    label = host[:-len(".airblackbox.ai")]
    assert len(label) <= 63 and label not in ("www", "mcp") and set(label) <= set("abcdefghijklmnopqrstuvwxyz0123456789-")
    assert not label.startswith("-")


def test_cancelling_keeps_the_records(pro):
    post(pro, purchase(), stripe=True)
    r = post(pro, {"type": "customer.subscription.deleted", "data": {"object": {"customer": "cus_1"}}}, stripe=True)[1]
    assert r["status"] == "switched off"
    assert not any(c[0] == "DELETE" for c in pro.calls)


@pytest.mark.parametrize("setup_ok", [True, False])
def test_the_script_a_new_server_runs(pro, tmp_path, setup_ok):
    """Run it for real, with the setup itself and the network replaced."""
    script = pro.setup_script("cus_1", "acme-1.airblackbox.ai")
    opt, root, bin_ = tmp_path / "opt", tmp_path / "root", tmp_path / "bin"
    for d in (opt, root, bin_):
        d.mkdir()
    (opt / "deploy-enterprise.sh").write_text(
        'echo "$AIR_DOMAIN" > domain\nprintf "GATEWAY_KEY=abc\\nJAEGER_PASSWORD=def\\n" > .env\n' + ("" if setup_ok else "exit 1\n"))
    # The first report is told to try again, as when the certificate is not there yet.
    (bin_ / "curl").write_text(f'#!/bin/bash\ncat >> {tmp_path}/sent; echo >> {tmp_path}/sent\n'
                               f'[ $(grep -c . {tmp_path}/sent) -ge 2 ] && printf 200 || printf 503\n')
    (bin_ / "sleep").write_text("#!/bin/bash\n")
    for f in bin_.iterdir():
        f.chmod(0o755)
    script = (script.replace("/var/log/air-setup.log", str(tmp_path / "log"))
              .replace("/opt/air-blackbox", str(opt)).replace("/root/", f"{root}/"))
    subprocess.run(["bash", "-c", script], env={"PATH": f"{bin_}:{os.environ['PATH']}"}, timeout=30)
    sent = [json.loads(x) for x in (tmp_path / "sent").read_text().split("\n") if x.strip()]
    assert (opt / "domain").read_text().strip() == "acme-1.airblackbox.ai"
    assert sent[0]["token"] == pro.server_token("cus_1", "acme-1.airblackbox.ai")
    if setup_ok:
        assert len(sent) == 2 and sent[1]["server_ready"] is True
        assert (sent[1]["gateway_key"], sent[1]["jaeger_password"]) == ("abc", "def")
        assert not (root / "report.json").exists()
    else:
        assert [s["server_ready"] for s in sent] == [False]
