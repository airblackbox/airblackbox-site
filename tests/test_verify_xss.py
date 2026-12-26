"""Nothing inside an evidence file may run as script on /verify.

The page shows text taken from the file it is checking: key names, member
names, recorded reasons, error messages. An attacker chooses all of that, and
needs no valid signature to reach most of it, because the page keeps checking
after a digest fails. A script that runs there can repaint a failed file as
"Authentic and complete", which defeats the page's whole purpose.

Each case plants an <img onerror> that sets window.__xss, and the page must
show it as text.

    python -m pytest tests/test_verify_xss.py
"""
import functools, glob, http.server, io, json, os, socketserver, threading, zipfile

import pytest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
SAMPLE = os.path.join(ROOT, "demo", "sample.air-evidence")
PORT = 8937
PAYLOAD = "<img src=x onerror=window.__xss=1>"
RECORDS = "records/actions.jsonl"


def rewrite(replace):
    out = io.BytesIO()
    with zipfile.ZipFile(SAMPLE) as zin, zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zout:
        for info in zin.infolist():
            data = zin.read(info.filename)
            zout.writestr(info.filename, replace.get(info.filename, lambda d: d)(data))
    return out.getvalue()


def with_manifest(edit):
    def apply(data):
        manifest = json.loads(data)
        edit(manifest)
        return json.dumps(manifest).encode()
    return apply


def _reason(manifest):
    manifest["anchor"] = {"anchored": False, "reason": PAYLOAD}


CASES = {
    # A record that is a JSON string, not an object. `"screening" in r` throws
    # a TypeError whose message quotes the string.
    "record is a string": {RECORDS: lambda d: d + json.dumps(PAYLOAD).encode() + b"\n"},
    "record is a number": {RECORDS: lambda d: d + b"7\n"},
    "record is null": {RECORDS: lambda d: d + b"null\n"},
    "record is an array": {RECORDS: lambda d: d + json.dumps([PAYLOAD]).encode() + b"\n"},
    # A repeated key is reported by name.
    "repeated key name": {RECORDS: lambda d: d + ('{%s: 1, %s: 2}\n' % ((json.dumps(PAYLOAD),) * 2)).encode()},
    # The recorded reason for a missing anchor is shown verbatim.
    "anchor reason": {"manifest.json": with_manifest(_reason)},
    # A count that does not match is reported with the declared value.
    "declared count": {"manifest.json": with_manifest(
        lambda m: m["counts"].__setitem__("actions", PAYLOAD))},
}


class _Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def _launch(p):
    exe = os.environ.get("CHROMIUM_PATH")
    if not exe:
        base = os.environ.get("PLAYWRIGHT_BROWSERS_PATH")
        if base:
            hits = sorted(glob.glob(os.path.join(base, "chromium-*", "chrome-linux", "chrome")))
            exe = hits[-1] if hits else None
    return p.chromium.launch(executable_path=exe) if exe else p.chromium.launch()


@pytest.fixture(scope="module")
def browser():
    sync_api = pytest.importorskip("playwright.sync_api")
    socketserver.TCPServer.allow_reuse_address = True
    server = socketserver.TCPServer(("127.0.0.1", PORT), functools.partial(_Quiet, directory=ROOT))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    with sync_api.sync_playwright() as p:
        b = _launch(p)
        yield b
        b.close()
    server.shutdown()


def open_on_verify(browser, tmp_path, data):
    path = tmp_path / "case.air-evidence"
    path.write_bytes(data)
    page = browser.new_page()
    page.goto(f"http://127.0.0.1:{PORT}/verify.html")
    page.set_input_files("#file", str(path))
    page.wait_for_selector(".verdict h2", timeout=20000)
    page.wait_for_function(
        "() => !document.querySelector('.verdict h2').innerText.includes('Checking')", timeout=20000)
    page.wait_for_timeout(300)          # let an onerror fire if one was planted
    return page


@pytest.mark.parametrize("name", CASES)
def test_file_contents_never_run_as_script(browser, tmp_path, name):
    page = open_on_verify(browser, tmp_path, rewrite(CASES[name]))
    assert page.evaluate("window.__xss") is None, f"{name}: script from the file ran"
    assert page.locator("#out img").count() == 0, f"{name}: markup from the file became an element"
    # And the file is refused, not passed.
    assert "Authentic" not in page.inner_text(".verdict h2")


def test_non_object_record_is_refused_with_a_fixed_message(browser, tmp_path):
    page = open_on_verify(browser, tmp_path, rewrite(CASES["record is a string"]))
    body = page.inner_text("#out")
    assert "is not a JSON object" in body
    assert "onerror" not in body        # the message does not quote the record


def test_genuine_sample_still_passes(browser, tmp_path):
    page = open_on_verify(browser, tmp_path, open(SAMPLE, "rb").read())
    assert "Authentic" in page.inner_text(".verdict h2")
