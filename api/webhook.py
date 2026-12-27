"""
AIR Blackbox - Stripe webhook.

  checkout.session.completed      credit a scan pack, or welcome a Pro customer
  customer.subscription.deleted   tell the operator

A Pro customer runs the software on their own server. The welcome email has the
install command and what we need from them; the operator is told at the same
time, because the rest of Pro is work a person does.
"""

from http.server import BaseHTTPRequestHandler
import hashlib
import hmac
import html as html_lib
import json
import os
import time
import urllib.request
import urllib.error

import redis as redis_lib

# ── Environment variables (set in Vercel dashboard) ──────────────
STRIPE_WEBHOOK_SECRET = os.environ.get("STRIPE_WEBHOOK_SECRET", "")
STRIPE_SECRET_KEY = os.environ.get("STRIPE_SECRET_KEY", "")
REDIS_URL = os.environ.get("REDIS_URL", "")
RESEND_API_KEY = os.environ.get("RESEND_API_KEY", "")
OPERATOR_EMAIL = os.environ.get("OPERATOR_EMAIL", "jason@airblackbox.ai")

DOMAIN = "airblackbox.ai"


# ── Redis connection (for scan credit fulfillment) ──────────────

_redis_client = None

def _get_redis():
    """Get a Redis client, reusing the connection."""
    global _redis_client
    if _redis_client is None:
        if not REDIS_URL:
            return None
        _redis_client = redis_lib.from_url(
            REDIS_URL,
            decode_responses=True,
            socket_timeout=5,
            socket_connect_timeout=5,
        )
    return _redis_client


def handle_scan_credit_purchase(session):
    """Credit scan credits to a customer's API key in Redis.

    Reads metadata set by checkout.py:
      - product: "scan_credits"
      - pack_size: "500" | "2000" | "10000"
      - key_hash: SHA-256 hash of the customer's API key
    """
    metadata = session.get("metadata", {})
    pack_size = int(metadata.get("pack_size", "0"))
    key_hash = metadata.get("key_hash", "")

    if not pack_size or not key_hash:
        print(f"[WEBHOOK] Missing scan credit metadata: pack={pack_size}, hash={key_hash[:12]}...")
        return {"status": "error", "message": "Missing metadata"}

    r = _get_redis()
    if not r:
        print("[WEBHOOK] REDIS_URL not configured, cannot credit scans")
        return {"status": "error", "message": "Redis not configured"}

    # Credit key: credits:{key_hash} -- running total, no expiry
    credit_key = f"credits:{key_hash}"
    try:
        new_balance = r.incrby(credit_key, pack_size)
        # Log the purchase
        purchase_log = json.dumps({
            "pack_size": pack_size,
            "amount_cents": session.get("amount_total", 0),
            "stripe_session": session.get("id", ""),
            "customer_email": session.get("customer_details", {}).get("email", ""),
            "timestamp": int(time.time()),
        })
        r.rpush(f"purchases:{key_hash}", purchase_log)

        print(f"[WEBHOOK] Credited {pack_size} scans to {key_hash[:12]}... New balance: {new_balance}")
        return {"status": "credited", "scans_added": pack_size, "new_balance": new_balance}

    except Exception as e:
        print(f"[WEBHOOK] Redis error crediting scans: {e}")
        return {"status": "error", "message": str(e)[:200]}


class handler(BaseHTTPRequestHandler):
    """Vercel serverless function entry point."""

    def do_POST(self):
        # Read body
        content_length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(content_length)

        # Verify Stripe signature
        sig_header = self.headers.get("stripe-signature", "")
        if not verify_stripe_signature(body, sig_header, STRIPE_WEBHOOK_SECRET):
            return self._reply(400, {"error": "Invalid signature"})

        # Parse event
        event = json.loads(body)
        event_type = event.get("type", "")

        # Route events
        if event_type == "checkout.session.completed":
            session = event["data"]["object"]
            product = session.get("metadata", {}).get("product", "")
            if product == "scan_credits":
                result = handle_scan_credit_purchase(session)
            elif product == "pro":
                result = handle_pro_purchase(session)
            else:
                # Not something this site sells. Never build a server for it.
                alert_operator("A payment this site does not recognise",
                               f"Stripe session {session.get('id', '')} has no known product. "
                               "Nothing was set up. Check it in Stripe.")
                result = {"status": "ignored", "reason": "unknown product"}
        elif event_type == "customer.subscription.deleted":
            result = handle_cancellation(event)
        else:
            result = {"status": "ignored", "event": event_type}

        self._reply(200, result)

    def _reply(self, code, result):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(result).encode())

    def do_GET(self):
        """Health check endpoint."""
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({"status": "ok", "service": "air-blackbox-webhook"}).encode())


def handle_pro_purchase(session):
    """Someone bought Pro: send the install command, and tell the operator."""
    email = (session.get("customer_details") or {}).get("email") or ""
    company = ""
    for field in session.get("custom_fields") or []:
        if field.get("key") == "company":
            company = (field.get("text") or {}).get("value") or ""
    who = f"{company or 'No company given'}, {email or 'no email'}, Stripe customer {session.get('customer', '')}"
    if session.get("payment_status") not in ("paid", "no_payment_required"):
        alert_operator("A Pro checkout finished without a payment", who)
        return {"status": "ignored", "reason": "not paid"}

    # Stripe delivers an event more than once: welcome each customer once.
    # Without Redis, a second email is better than none.
    r = _get_redis()
    if r and not r.set(f"pro:{session.get('id', '')}", "1", nx=True, ex=90 * 86400):
        return {"status": "duplicate"}

    welcomed = send_welcome_email(email)
    alert_operator("New Pro customer",
                   f"{who}. " + ("They have the install command." if welcomed else
                                 "THE WELCOME EMAIL WAS NOT SENT. Write to them yourself.")
                   + " Your part: book the set-up call, then test that every decision reaches the record.")
    return {"status": "welcomed" if welcomed else "operator told"}


def handle_cancellation(event):
    """Pro ended. Their server is theirs and keeps working."""
    alert_operator("A Pro customer cancelled",
                   f"Stripe customer {event['data']['object'].get('customer', '')}. Their server and records are "
                   "their own and keep working. Stop the monthly checks.")
    return {"status": "operator told"}


# ── Stripe signature ─────────────────────────────────────────────

def verify_stripe_signature(payload, sig_header, secret):
    """Verify Stripe webhook signature (v1 scheme)."""
    if not sig_header or not secret:
        return False

    # Parse signature header
    pairs = {}
    for item in sig_header.split(","):
        if "=" in item:
            k, v = item.split("=", 1)
            pairs[k.strip()] = v.strip()

    timestamp = pairs.get("t", "")
    signature = pairs.get("v1", "")

    if not timestamp or not signature:
        return False

    # Check timestamp isn't too old (5 min tolerance)
    try:
        if abs(time.time() - int(timestamp)) > 300:
            return False
    except ValueError:
        return False

    # Compute expected signature
    signed_payload = f"{timestamp}.".encode() + payload
    expected = hmac.new(
        secret.encode(), signed_payload, hashlib.sha256
    ).hexdigest()

    return hmac.compare_digest(expected, signature)


# ── Email helper ─────────────────────────────────────────────────

def send_email(to, subject, html):
    """Send one email. True when the mail service accepted it."""
    if not RESEND_API_KEY or not to:
        print(f"[EMAIL] not sent, no key or address: {subject}")
        return False
    req = urllib.request.Request(
        "https://api.resend.com/emails", method="POST",
        data=json.dumps({"from": f"AIR Blackbox <noreply@{DOMAIN}>", "to": [to], "reply_to": OPERATOR_EMAIL,
                         "subject": subject, "html": html}).encode(),
        headers={"Authorization": f"Bearer {RESEND_API_KEY}", "Content-Type": "application/json",
                 "User-Agent": "airblackbox-site"})
    try:
        with urllib.request.urlopen(req, timeout=20):
            return True
    except Exception as e:
        print(f"[EMAIL] failed: {type(e).__name__}: {subject}")
        return False


def alert_operator(subject, text):
    print(f"[PRO] {subject}")
    return send_email(OPERATOR_EMAIL, f"[AIR Pro] {subject}", f"<p>{html_lib.escape(text)}</p>")


def send_welcome_email(to):
    return send_email(to, "Welcome to AIR Blackbox Pro: install it now", """
<h2>Welcome to AIR Blackbox Pro</h2>
<p><b>1. Install it now.</b> On a clean Ubuntu server of yours with 2 GB of memory, as root:</p>
<pre>git clone https://github.com/airblackbox/airblackbox.git /opt/air-blackbox
cd /opt/air-blackbox
bash deploy-enterprise.sh</pre>
<p>It takes a few minutes and ends by printing your key and how to use it. For HTTPS, point a name such as
<code>air.yourcompany.com</code> at the server and run
<code>AIR_DOMAIN=air.yourcompany.com bash deploy-enterprise.sh</code> instead.</p>
<p><b>2. Reply to this email with a few times that suit you.</b> We connect your product together, then test that
every place it makes a decision really reaches the record. That is the part people get wrong, us included.</p>
<p>Stuck on step 1? Reply with what the screen says, but leave out your key.</p>
<p>Your server and your records are yours, and keep working if you ever cancel. AIR Blackbox finds gaps. It does
not certify compliance.</p>""")
