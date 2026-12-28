"""Links between our own pages work, and search results show whole titles.

    python -m pytest tests/test_site_links.py
"""
import glob
import html
import json
import os
import re

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SITE = "https://airblackbox.ai"
CONFIG = json.load(open(os.path.join(ROOT, "vercel.json")))
REWRITES = {r["source"]: r["destination"] for r in CONFIG["rewrites"]}
REDIRECTS = {r["source"]: r["destination"] for r in CONFIG["redirects"]}
NOT_PUBLISHED = ("index_backup", "why.html", "career-ops", "vaultmind", "node_modules")
PAGES = [p for p in (os.path.relpath(f, ROOT) for f in glob.glob(ROOT + "/**/*.html", recursive=True))
         if not p.startswith(NOT_PUBLISHED)]
SITEMAP = re.findall(r"<loc>" + SITE + r"(/[^<]*)</loc>", open(os.path.join(ROOT, "sitemap.xml")).read())


def file_for(path):
    """The file a visitor gets, or None for a 404."""
    path = REWRITES.get(path) or REWRITES.get(path.rstrip("/")) or path
    for name in (path, path.rstrip("/") + "/index.html"):
        if os.path.isfile(ROOT + name):
            return ROOT + name
    return None


def works(path):
    if path in REDIRECTS:
        return REDIRECTS[path].startswith("http") or file_for(REDIRECTS[path]) is not None
    return file_for(path) is not None or any(
        re.fullmatch(re.sub(r":\w+\*?", "[^/]+", s), path) for s in REWRITES if ":" in s)


@pytest.mark.parametrize("page", PAGES)
def test_links_to_our_own_pages_work(page):
    broken = []
    for link in re.findall(r'href="([^"]+)"', open(os.path.join(ROOT, page), errors="ignore").read()):
        if link.startswith(SITE):
            link = link[len(SITE):] or "/"
        if re.match(r"[a-z]+:|//|#|\$|'", link):
            continue
        path = re.split(r"[#?]", link)[0]
        if path and not path.startswith("/"):
            path = "/" + os.path.normpath(os.path.join(os.path.dirname(page), path))
        if path and not works(path):
            broken.append(link)
    assert not broken


@pytest.mark.parametrize("path", SITEMAP)
def test_sitemap_page_is_ready_for_search(path):
    assert path not in REDIRECTS, "list the final address, not one that redirects"
    page = open(file_for(path)).read()
    title = html.unescape(re.search(r"<title>(.*?)</title>", page, re.S).group(1)).strip()
    text = html.unescape(re.search(r'<meta name="description" content="([^"]*)"', page).group(1))
    assert len(title) <= 60 and 50 <= len(text) <= 160, (len(title), len(text))
    assert "noindex" not in page.split("</head>")[0]
    for block in re.findall(r'<script type="application/ld\+json">(.*?)</script>', page, re.S):
        json.loads(block)


def test_redirects_reach_a_page_in_one_step():
    for source, target in REDIRECTS.items():
        assert target.startswith("http") or (target not in REDIRECTS and works(target)), source


def test_every_address_in_the_config_has_a_page():
    for source, target in REWRITES.items():
        assert not target.endswith(".html") or os.path.isfile(ROOT + target), source
