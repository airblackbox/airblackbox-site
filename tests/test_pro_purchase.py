"""Buying Pro sends the install command, and tells the operator.

Stripe, Redis and the mail service are stand-ins. The webhook runs as a real
HTTP server and checks real signatures.
"""
import hashlib
import hmac
import importlib.util
import json
import os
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
    m.STRIPE_WEBHOOK_SECRET, m.OPERATOR_EMAIL = SECRET, "owner@example.com"
    m.mail, m.fail, m.redis = [], set(), Redis()
    monkeypatch.setattr(m, "_get_redis", lambda: m.redis)

    def send(to, subject, html):
        if to in m.fail or not to:
            return False
        m.mail.append((to, subject, html))
        return True

    monkeypatch.setattr(m, "send_email", send)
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


def mail_to(m, who):
    return [(subject, html) for to, subject, html in m.mail if to == who]


def test_a_buyer_gets_the_install_command_and_we_are_told(pro):
    assert post(pro, purchase(), stripe=True) == (200, {"status": "welcomed"})
    [(subject, html)] = mail_to(pro, "buyer@example.com")
    assert "bash deploy-enterprise.sh" in html and "github.com/airblackbox/airblackbox.git" in html
    [(subject, html)] = mail_to(pro, "owner@example.com")
    assert "Acme Hiring, Inc." in html and "buyer@example.com" in html


def test_stripe_repeating_itself_sends_one_welcome(pro):
    post(pro, purchase(), stripe=True)
    assert post(pro, purchase(), stripe=True)[1]["status"] == "duplicate"
    assert len(mail_to(pro, "buyer@example.com")) == 1
    pro.redis = None
    assert post(pro, purchase(session="cs_2"), stripe=True)[1]["status"] == "welcomed"


def test_we_hear_about_it_when_the_welcome_could_not_be_sent(pro):
    pro.fail.add("buyer@example.com")
    post(pro, purchase(), stripe=True)
    assert "NOT SENT" in mail_to(pro, "owner@example.com")[0][1]


def test_forged_events_are_refused(pro):
    assert post(pro, purchase())[0] == 400
    assert post(pro, purchase(), stripe=True, secret="wrong")[0] == 400
    assert not pro.mail


@pytest.mark.parametrize("kw", [{"product": None}, {"product": "console"}, {"paid": "unpaid"}])
def test_other_payments_reach_us_and_not_the_buyer(pro, kw):
    post(pro, purchase(**kw), stripe=True)
    assert not mail_to(pro, "buyer@example.com") and mail_to(pro, "owner@example.com")


def test_a_company_name_cannot_put_code_in_our_email(pro):
    post(pro, purchase(company="<script>x</script>"), stripe=True)
    assert "<script>" not in mail_to(pro, "owner@example.com")[0][1]


def test_cancelling_tells_us(pro):
    r = post(pro, {"type": "customer.subscription.deleted", "data": {"object": {"customer": "cus_1"}}}, stripe=True)
    assert r[0] == 200 and "cancelled" in mail_to(pro, "owner@example.com")[0][0]


def test_scan_packs_are_still_credited(pro):
    pro.redis.incrby = lambda k, n: pro.redis.d.update({k: n}) or n
    pro.redis.rpush = lambda k, v: None
    event = purchase("scan_credits")
    event["data"]["object"]["metadata"].update(pack_size="500", key_hash="a" * 64)
    assert post(pro, event, stripe=True)[1]["status"] == "credited" and pro.redis.d["credits:" + "a" * 64] == 500
