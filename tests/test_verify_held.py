"""A rejection held for approval is shown apart from one nobody reviewed.

    python -m pytest tests/test_verify_held.py
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from test_verify_xss import browser, open_on_verify  # noqa: E402,F401

FIXTURE = os.path.join(HERE, "fixtures", "held-rejections.air-evidence")


def test_held_rejection_is_not_reported_as_unreviewed(browser, tmp_path):  # noqa: F811
    with open(FIXTURE, "rb") as f:
        page = open_on_verify(browser, tmp_path, f.read())
    facts = dict(page.eval_on_selector_all(".fact", """e => e.map(x =>
        [x.querySelector('.l').textContent, x.querySelector('.n').textContent])"""))
    if os.environ.get("SHOT"):
        page.set_viewport_size({"width": 390, "height": 1300})
        page.screenshot(path=os.environ["SHOT"])
    assert facts["Rejections"] == "4"
    assert facts["Rejections with no reviewer"] == "1"
    assert facts["Rejections held for approval"] == "1"
    assert facts["Reviewed, no reason given"] == "1"
    verdict = page.inner_text(".verdict")
    assert verdict.startswith("Authentic")
    assert "1 proposed rejection was held" in verdict
