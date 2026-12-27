"""
AIR Blackbox - Stripe Checkout

Sells scan credit packs (one-time): GET /api/checkout?pack=500|2000|10000&key=airbb_sk_...
Sells Pro (monthly):                GET /api/checkout?plan=pro

Pro is on sale only while PRO_CHECKOUT is "on" and PRO_IMAGE_ID names the server
image that api/webhook.py copies for each customer. Otherwise the link goes to
the pricing section, so nobody can pay for a server we cannot build.

Uses stdlib only (no stripe package) for maximum compatibility.
"""

import hashlib
import json
import os
import ssl
import urllib.request
import urllib.parse
import urllib.error
from http.server import BaseHTTPRequestHandler

STRIPE_SECRET_KEY = os.environ.get("STRIPE_SECRET_KEY", "")
BASE_URL = "https://airblackbox.ai"
PRO_PRICE_CENTS = 29900

# API credit packs: pack_size -> (price_cents, display_name, per_call_price)
SCAN_PACKS = {
    "500":   (1500,  "500 API Credits",    "$0.030"),
    "2000":  (5000,  "2,000 API Credits",  "$0.025"),
    "10000": (15000, "10,000 API Credits", "$0.015"),
}


class handler(BaseHTTPRequestHandler):

    def do_GET(self):
        # Parse query string
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)

        pack = qs.get("pack", [None])[0]
        api_key = qs.get("key", [None])[0]

        if qs.get("plan", [None])[0] == "pro" and self._pro_on_sale():
            self._start_checkout({
                "mode": "subscription",
                "line_items[0][price_data][currency]": "usd",
                "line_items[0][price_data][unit_amount]": str(PRO_PRICE_CENTS),
                "line_items[0][price_data][recurring][interval]": "month",
                "line_items[0][price_data][product_data][name]": "AIR Blackbox Pro",
                "line_items[0][price_data][product_data][description]": "A dedicated server for your team, set up and run by us",
                "line_items[0][quantity]": "1",
                "custom_fields[0][key]": "company",
                "custom_fields[0][label][type]": "custom",
                "custom_fields[0][label][custom]": "Company name",
                "custom_fields[0][type]": "text",
                "metadata[product]": "pro",
                "subscription_data[metadata][product]": "pro",
                "success_url": BASE_URL + "/console/success",
                "cancel_url": BASE_URL + "/#pricing",
            })
        elif pack:
            if not STRIPE_SECRET_KEY:
                self._json(500, {"error": "STRIPE_SECRET_KEY not set in environment"})
                return
            self._handle_scan_pack(pack, api_key)
        else:
            # The $49 console subscription is withdrawn: what it listed was never
            # built. Old links and bookmarks go to the current offer.
            self.send_response(303)
            self.send_header("Location", BASE_URL + "/#pricing")
            self.end_headers()

    def _handle_scan_pack(self, pack, api_key):
        """Create Stripe Checkout for a scan credit pack."""
        if pack not in SCAN_PACKS:
            self._json(400, {
                "error": f"Invalid pack size. Choose: {', '.join(SCAN_PACKS.keys())}",
            })
            return

        if not api_key or not api_key.startswith("airbb_sk_"):
            self._json(400, {
                "error": "API key required. Pass ?key=airbb_sk_... to link credits to your account.",
            })
            return

        price_cents, display_name, per_scan = SCAN_PACKS[pack]
        key_hash = hashlib.sha256(api_key.encode("utf-8")).hexdigest()

        self._start_checkout({
            "mode": "payment",
            "line_items[0][price_data][currency]": "usd",
            "line_items[0][price_data][unit_amount]": str(price_cents),
            "line_items[0][price_data][product_data][name]": f"AIR Blackbox - {display_name}",
            "line_items[0][price_data][product_data][description]": f"API credits for Detect, Policy, Scan, and Sign ({per_scan}/call)",
            "line_items[0][quantity]": "1",
            "metadata[product]": "scan_credits",
            "metadata[pack_size]": pack,
            "metadata[key_hash]": key_hash,
            "success_url": BASE_URL + "/shadow-ai?purchased=" + pack,
            "cancel_url": BASE_URL + "/shadow-ai",
        })

    @staticmethod
    def _pro_on_sale():
        return bool(STRIPE_SECRET_KEY and os.environ.get("PRO_IMAGE_ID")
                    and os.environ.get("PRO_CHECKOUT", "").lower() == "on")

    def _start_checkout(self, params):
        try:
            data = urllib.parse.urlencode(params).encode("utf-8")
            ctx = ssl.create_default_context()

            req = urllib.request.Request(
                "https://api.stripe.com/v1/checkout/sessions",
                data=data,
                method="POST",
            )
            req.add_header("Authorization", "Bearer " + STRIPE_SECRET_KEY)
            req.add_header("Content-Type", "application/x-www-form-urlencoded")

            with urllib.request.urlopen(req, timeout=15, context=ctx) as resp:
                session = json.loads(resp.read().decode("utf-8"))

            checkout_url = session.get("url", "")
            if not checkout_url:
                self._json(500, {"error": "Stripe returned no checkout URL"})
                return

            self.send_response(303)
            self.send_header("Location", checkout_url)
            self.end_headers()

        except urllib.error.HTTPError as e:
            error_body = e.read().decode("utf-8", errors="replace")[:500]
            self._json(400, {"error": "Stripe error: " + error_body[:200]})
        except Exception as e:
            self._json(500, {"error": "Checkout failed: " + str(e)[:200]})

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header("Access-Control-Allow-Origin", "https://airblackbox.ai")
        self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
        self.end_headers()

    def _json(self, status, data):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(data).encode("utf-8"))
