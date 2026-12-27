"""What the checkout asks Stripe for, and when Pro is on sale."""
import importlib.util
import io
import json
import os
import urllib.parse

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


@pytest.fixture
def get(monkeypatch):
    spec = importlib.util.spec_from_file_location("checkout_api", os.path.join(ROOT, "api", "checkout.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    m.STRIPE_SECRET_KEY = "sk_test_x"
    sent = []

    def urlopen(req, **kw):
        sent.append(dict(urllib.parse.parse_qsl(req.data.decode())))
        return io.BytesIO(json.dumps({"url": "https://checkout.stripe.com/c/1"}).encode())

    monkeypatch.setattr(m.urllib.request, "urlopen", urlopen)

    def call(path):
        h = m.handler.__new__(m.handler)
        h.path, h.wfile, out = path, io.BytesIO(), {}
        h.send_response = lambda c: out.update(code=c)
        h.send_header = lambda k, v: out.update({k: v})
        h.end_headers = lambda: None
        h.do_GET()
        return out, sent
    return call


@pytest.mark.parametrize("env", [{}, {"PRO_CHECKOUT": "on"}, {"PRO_IMAGE_ID": "42"}, {"PRO_CHECKOUT": "off", "PRO_IMAGE_ID": "42"}])
def test_pro_cannot_be_bought_before_a_server_can_be_built(get, monkeypatch, env):
    for k in ("PRO_CHECKOUT", "PRO_IMAGE_ID"):
        monkeypatch.delenv(k, raising=False)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    out, sent = get("/api/checkout?plan=pro")
    assert out["Location"].endswith("/#pricing") and sent == []


def test_pro_is_299_a_month_and_marked_for_the_webhook(get, monkeypatch):
    monkeypatch.setenv("PRO_CHECKOUT", "on")
    monkeypatch.setenv("PRO_IMAGE_ID", "42")
    out, sent = get("/api/checkout?plan=pro")
    assert out["Location"] == "https://checkout.stripe.com/c/1"
    s = sent[0]
    assert s["mode"] == "subscription" and s["line_items[0][price_data][unit_amount]"] == "29900"
    assert s["line_items[0][price_data][recurring][interval]"] == "month"
    assert s["metadata[product]"] == "pro" and s["custom_fields[0][key]"] == "company"


def test_scan_packs_still_sell(get):
    out, sent = get("/api/checkout?pack=500&key=airbb_sk_abc")
    assert out["code"] == 303 and sent[0]["metadata[product]"] == "scan_credits"
    assert sent[0]["line_items[0][price_data][unit_amount]"] == "1500" and len(sent[0]["metadata[key_hash]"]) == 64
