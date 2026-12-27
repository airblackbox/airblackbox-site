"""
AIR Blackbox - Stripe webhook, and the set-up of Pro servers.

  Stripe  -> checkout.session.completed      credit a scan pack, or build a Pro server
  Stripe  -> customer.subscription.deleted   switch the server off and tell the operator
  server  -> {"server_ready": ...}           check the server, then email the customer

A customer is told their server is ready only after this function has opened it
over HTTPS and used their key. Anything that goes wrong emails the operator.

A Pro server is a copy of PRO_IMAGE_ID, a private DigitalOcean snapshot that
already holds the software and the model.
"""

from http.server import BaseHTTPRequestHandler
import hashlib
import hmac
import html as html_lib
import json
import os
import re
import secrets
import time
import urllib.parse
import urllib.request
import urllib.error

import redis as redis_lib

# ── Environment variables (set in Vercel dashboard) ──────────────
STRIPE_WEBHOOK_SECRET = os.environ.get("STRIPE_WEBHOOK_SECRET", "")
STRIPE_SECRET_KEY = os.environ.get("STRIPE_SECRET_KEY", "")
REDIS_URL = os.environ.get("REDIS_URL", "")
DO_API_TOKEN = os.environ.get("DO_API_TOKEN", "")
CLOUDFLARE_API_TOKEN = os.environ.get("CLOUDFLARE_API_TOKEN", "")
CLOUDFLARE_ZONE_ID = os.environ.get("CLOUDFLARE_ZONE_ID", "")
RESEND_API_KEY = os.environ.get("RESEND_API_KEY", "")
PRO_IMAGE_ID = os.environ.get("PRO_IMAGE_ID", "")
OPERATOR_EMAIL = os.environ.get("OPERATOR_EMAIL", "jason@airblackbox.ai")

# ── Config ───────────────────────────────────────────────────────
DO_REGION = "nyc1"
DO_SIZE = os.environ.get("PRO_SIZE", "s-4vcpu-8gb")  # the setup script asks for 8 GB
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

        # A Pro server reporting in. It proves itself with the token it was built with.
        if not self.headers.get("stripe-signature"):
            code, result = handle_server_report(body)
            return self._reply(code, result)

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
    """Someone bought Pro: build their server. Its own report finishes the job."""
    customer_id = session.get("customer", "")
    email = (session.get("customer_details") or {}).get("email", "")
    if session.get("payment_status") not in ("paid", "no_payment_required"):
        alert_operator("A Pro checkout finished without a payment", f"Customer {customer_id}, {email}.")
        return {"status": "ignored", "reason": "not paid"}

    # Stripe delivers an event more than once. The first one wins.
    r = _get_redis()
    if not r or not r.set(f"pro:{session.get('id', '')}", "1", nx=True, ex=90 * 86400):
        if not r:
            alert_operator("A Pro purchase could not start", f"Redis is not configured. Customer {customer_id}, {email}.")
        return {"status": "duplicate" if r else "error"}

    company = ""
    for field in session.get("custom_fields") or []:
        if field.get("key") == "company":
            company = (field.get("text") or {}).get("value") or ""
    # The random end keeps a company called "www" or "mcp" off our own names,
    # and two companies with one name apart.
    slug = f"{slugify(company) or 'pro'}-{secrets.token_hex(3)}"
    host = f"{slug}.{DOMAIN}"
    droplet_id = ""
    try:
        droplet_id, ip = create_droplet(slug, host, customer_id)
        create_dns_record(slug, ip)
        update_stripe_customer(customer_id, {
            "company_slug": slug, "subdomain": host, "droplet_id": str(droplet_id),
            "provision_status": "building", "provisioned_at": str(int(time.time()))})
    except Exception as e:
        error = str(e)[:300]
        print(f"[PRO] build failed: {error}")
        if droplet_id:
            try:
                destroy_droplet(droplet_id)
                delete_dns_record(slug)
            except Exception as cleanup:
                error += f" (clean-up also failed: {str(cleanup)[:150]})"
        alert_operator("A paid Pro server failed to build",
                       f"Customer {customer_id}, {email}, {company}. They have paid. Error: {error}")
        send_email(email, "We are setting up your AIR Blackbox server",
                   "<p>Thank you for buying AIR Blackbox Pro. Your server needs a hand from us, "
                   "so we are finishing it ourselves and will email you when it is ready.</p>")
        return {"status": "error"}

    send_email(email, "Your AIR Blackbox server is being built",
               f"<p>Thank you for buying AIR Blackbox Pro. We are building your server at "
               f"<b>{host}</b>. We will email your key as soon as it has passed its checks.</p>")
    alert_operator("New Pro customer", f"{company or 'No company given'}, {email}. Building {host}. "
                   "You will get another email when it is ready. If none comes within 30 minutes, look at it.")
    return {"status": "building", "host": host}


def server_token(customer_id, host):
    """What a server must show to report in. Only we can make it."""
    return hmac.new(STRIPE_WEBHOOK_SECRET.encode(), f"pro-server:{customer_id}:{host}".encode(),
                    hashlib.sha256).hexdigest()


def handle_server_report(body):
    """A server says it is ready, or that its setup failed."""
    try:
        d = json.loads(body)
        customer_id, host, token = str(d["customer"]), str(d["host"]), str(d["token"])
    except (ValueError, KeyError, TypeError):
        return 400, {"error": "Invalid signature"}
    if not STRIPE_WEBHOOK_SECRET or not hmac.compare_digest(token, server_token(customer_id, host)):
        return 400, {"error": "Invalid signature"}

    customer = get_stripe_customer(customer_id)
    meta, email = customer.get("metadata") or {}, customer.get("email") or ""
    if meta.get("subdomain") != host:
        return 409, {"error": "unknown server"}
    if meta.get("provision_status") == "active":
        return 200, {"status": "active"}
    if not d.get("server_ready"):
        update_stripe_customer(customer_id, {"provision_status": "failed"})
        alert_operator("A paid Pro server failed its setup",
                       f"{host}, customer {customer_id}, {email}. Look at /var/log/air-setup.log on the server.")
        return 200, {"status": "failed"}

    key, password = str(d.get("gateway_key", "")), str(d.get("jaeger_password", ""))
    problem = check_server(host, key)
    if problem:
        # 503: the server tries again. A new address and certificate take a while.
        return 503, {"status": "not reachable yet", "problem": problem}
    if not send_ready_email(email, host, key, password):
        return 503, {"status": "email not sent"}
    update_stripe_customer(customer_id, {"provision_status": "active"})
    alert_operator("A Pro server is ready", f"{host} passed its checks and {email} has their key.")
    return 200, {"status": "active"}


def check_server(host, key):
    """Use the server as the customer will. Returns what is wrong, or ""."""
    def status(path, headers):
        try:
            with urllib.request.urlopen(urllib.request.Request(f"https://{host}{path}", headers=headers), timeout=15) as resp:
                return resp.status
        except urllib.error.HTTPError as e:
            return e.code
        except Exception as e:
            return type(e).__name__
    for path, headers, want in (("/health", {}, 200), ("/v1/audit", {}, 401),
                                ("/v1/audit", {"X-Gateway-Key": key}, 200)):
        got = status(path, headers)
        if got != want:
            return f"{path} {'with' if headers else 'without'} the key answered {got}, not {want}"
    return ""


def handle_cancellation(event):
    """Pro ended. The server is switched off, not deleted: it holds the
    customer's records, and deleting those cannot be undone."""
    customer_id = event["data"]["object"].get("customer", "")
    try:
        meta = get_stripe_customer(customer_id).get("metadata") or {}
        droplet_id = meta.get("droplet_id", "")
        if not droplet_id:
            return {"status": "ignored", "reason": "no server"}
        do_request("POST", f"droplets/{droplet_id}/actions", {"type": "power_off"})
        update_stripe_customer(customer_id, {"provision_status": "cancelled",
                                             "cancelled_at": str(int(time.time()))})
        alert_operator("A Pro customer cancelled",
                       f"{meta.get('subdomain', '')} (server {droplet_id}) is switched off, and its records are "
                       "still on it. It still costs money. Offer them a copy of their records, then delete it.")
        return {"status": "switched off", "droplet_id": droplet_id}
    except Exception as e:
        alert_operator("A cancelled Pro server is still running", f"Customer {customer_id}. Error: {str(e)[:300]}")
        return {"status": "error"}


# ── Stripe helpers ───────────────────────────────────────────────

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


def stripe_request(method, path, data=None):
    """Make authenticated request to Stripe API."""
    url = f"https://api.stripe.com/v1/{path}"
    headers = {
        "Authorization": f"Bearer {STRIPE_SECRET_KEY}",
    }

    body = None
    if data:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        body = urlencode_nested(data).encode()

    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    with urllib.request.urlopen(req) as resp:
        return json.loads(resp.read())


def urlencode_nested(data, prefix=""):
    """URL-encode nested dict for Stripe API (metadata[key]=value format)."""
    parts = []
    for key, value in data.items():
        full_key = f"{prefix}[{key}]" if prefix else key
        if isinstance(value, dict):
            parts.append(urlencode_nested(value, full_key))
        else:
            parts.append(f"{urllib.parse.quote(str(full_key), safe='')}={urllib.parse.quote(str(value), safe='')}")
    return "&".join(parts)


def get_stripe_customer(customer_id):
    return stripe_request("GET", f"customers/{customer_id}")


def update_stripe_customer(customer_id, metadata):
    return stripe_request("POST", f"customers/{customer_id}", {"metadata": metadata})


def update_stripe_subscription(subscription_id, metadata):
    return stripe_request("POST", f"subscriptions/{subscription_id}", {"metadata": metadata})


# ── DigitalOcean helpers ─────────────────────────────────────────

def do_request(method, path, data=None):
    """Make authenticated request to DigitalOcean API."""
    url = f"https://api.digitalocean.com/v2/{path}"
    headers = {
        "Authorization": f"Bearer {DO_API_TOKEN}",
        "Content-Type": "application/json",
    }

    body = json.dumps(data).encode() if data else None
    req = urllib.request.Request(url, data=body, headers=headers, method=method)

    try:
        with urllib.request.urlopen(req) as resp:
            if resp.status == 204:
                return {}
            return json.loads(resp.read())
    except urllib.error.HTTPError as e:
        error_body = e.read().decode() if e.fp else ""
        raise Exception(f"DO API {method} {path}: {e.code} {error_body}")


def setup_script(customer_id, host):
    """What a new server runs on its first start. Its keys are made on the
    server and sent back once, over HTTPS. The token is only good for this host."""
    report = json.dumps({"customer": customer_id, "host": host, "token": server_token(customer_id, host)})
    return f"""#!/bin/bash
umask 077
exec > /var/log/air-setup.log 2>&1
cd /opt/air-blackbox
cat > /root/report.json <<'REPORT'
{report}
REPORT
report() {{
    curl -s -o /dev/null -w '%{{http_code}}' -m 90 -H 'Content-Type: application/json' -d @- https://{DOMAIN}/api/webhook
}}
if AIR_DOMAIN={host} bash deploy-enterprise.sh; then
    value() {{ grep "^$1=" .env | tail -1 | cut -d= -f2-; }}
    for try in $(seq 1 40); do
        code=$(jq -c --arg k "$(value GATEWAY_KEY)" --arg p "$(value JAEGER_PASSWORD)" \\
            '. + {{server_ready: true, gateway_key: $k, jaeger_password: $p}}' /root/report.json | report)
        echo "report $try: $code"
        [ "$code" = 200 ] && {{ rm -f /root/report.json; exit 0; }}
        sleep 30
    done
fi
jq -c '. + {{server_ready: false}}' /root/report.json | report
"""


def create_droplet(slug, host, customer_id):
    """Copy the prepared server image."""
    if not PRO_IMAGE_ID:
        raise Exception("PRO_IMAGE_ID is not set")
    result = do_request("POST", "droplets", {
        "name": f"air-pro-{slug}",
        "region": DO_REGION,
        "size": DO_SIZE,
        "image": int(PRO_IMAGE_ID) if PRO_IMAGE_ID.isdigit() else PRO_IMAGE_ID,
        "user_data": setup_script(customer_id, host),
        "tags": ["airblackbox-pro"],
        "monitoring": True,
    })

    droplet = result.get("droplet", {})
    droplet_id = droplet.get("id", "")

    # Wait for IP assignment (poll up to 60s)
    droplet_ip = ""
    for _ in range(12):
        time.sleep(5)
        info = do_request("GET", f"droplets/{droplet_id}")
        networks = info.get("droplet", {}).get("networks", {}).get("v4", [])
        for net in networks:
            if net.get("type") == "public":
                droplet_ip = net.get("ip_address", "")
                break
        if droplet_ip:
            break

    if not droplet_ip:
        destroy_droplet(droplet_id)
        raise Exception(f"Server {droplet_id} got no address within 60 seconds, so it was deleted")

    return droplet_id, droplet_ip


def destroy_droplet(droplet_id):
    """Destroy a DigitalOcean droplet."""
    do_request("DELETE", f"droplets/{droplet_id}")


# ── Cloudflare DNS helpers ───────────────────────────────────────

def cf_request(method, path, data=None):
    """Make authenticated request to Cloudflare API."""
    url = f"https://api.cloudflare.com/client/v4/{path}"
    headers = {
        "Authorization": f"Bearer {CLOUDFLARE_API_TOKEN}",
        "Content-Type": "application/json",
    }

    body = json.dumps(data).encode() if data else None
    req = urllib.request.Request(url, data=body, headers=headers, method=method)

    with urllib.request.urlopen(req) as resp:
        return json.loads(resp.read())


def create_dns_record(slug, ip):
    """Create A record: slug.airblackbox.ai -> IP."""
    cf_request("POST", f"zones/{CLOUDFLARE_ZONE_ID}/dns_records", {
        "type": "A",
        "name": f"{slug}.{DOMAIN}",
        "content": ip,
        "ttl": 300,
        "proxied": False,
    })


def delete_dns_record(slug):
    """Delete DNS record for slug.airblackbox.ai."""
    result = cf_request("GET",
        f"zones/{CLOUDFLARE_ZONE_ID}/dns_records?name={slug}.{DOMAIN}&type=A")
    records = result.get("result", [])
    for record in records:
        cf_request("DELETE",
            f"zones/{CLOUDFLARE_ZONE_ID}/dns_records/{record['id']}")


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


def send_ready_email(to, host, key, jaeger_password):
    k, p = html_lib.escape(key), html_lib.escape(jaeger_password)
    return send_email(to, f"Your AIR Blackbox server is ready: {host}", f"""
<h2>Your AIR Blackbox server is ready</h2>
<p>We opened it and checked your key a moment ago. Each person on your team does this once:</p>
<pre>pip install air-blackbox
export AIR_GATEWAY_URL=https://{host}
export AIR_MODEL_SERVER=https://{host}
export AIR_GATEWAY_KEY={k}
air-blackbox comply --scan .</pre>
<p>To record what your AI does, send its model calls to <code>https://{host}/v1</code> with the header
<code>X-Gateway-Key: {k}</code>.</p>
<p>Traces: <code>https://{host}/jaeger</code>, user <code>air</code>, password <code>{p}</code></p>
<p>Keep this email private: it holds your keys. AIR Blackbox finds gaps. It does not certify compliance.</p>
<p>Questions? Reply to this email.</p>""")


# ── Utilities ────────────────────────────────────────────────────

def slugify(text):
    """Convert company name to URL-safe slug."""
    text = text.lower().strip()
    text = re.sub(r'[^a-z0-9\s_-]', '', text)
    text = re.sub(r'[\s_]+', '-', text)
    text = re.sub(r'-+', '-', text)
    return text[:30].strip('-')
