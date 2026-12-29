"""Copy a run onto the website: page, PDF and evidence file.

    python publish.py RUN_FOLDER      (needs playwright and a Chromium browser)
"""

import glob
import os
import shutil
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

DEMO = Path(__file__).resolve().parents[2] / "demo"
NAME = "hiring-evidence-pack"
LINKS = (f'<nav class="strip" aria-label="About this sample"><a href="/demo/{NAME}.pdf">Print version (PDF)</a>'
         f'<a href="/demo/{NAME}.air-evidence" download>Evidence file</a><a href="/verify">Check it</a>'
         f'<a href="https://github.com/airblackbox/airblackbox-site/tree/main/examples/{NAME}">How it was made</a></nav>')
STYLE = (".strip{max-width:816px;margin:20px auto 0;padding:0 20px;display:flex;flex-wrap:wrap;gap:8px 22px;font-size:14px}"
         ".strip a{color:#1d5fae}@media print{.strip{display:none}}")

run = Path(sys.argv[1])
page = (run / "evidence-pack.html").read_text(encoding="utf-8")
page = page.replace("</style>", STYLE + "</style>", 1).replace("<body>", "<body>\n" + LINKS, 1)
(DEMO / f"{NAME}.html").write_text(page, encoding="utf-8")
shutil.copy(glob.glob(str(run / "records" / "*.air-evidence"))[0], DEMO / f"{NAME}.air-evidence")
fonts = (DEMO.parent / "home" / "fonts").as_uri()
with sync_playwright() as p:
    browser = p.chromium.launch(executable_path=os.environ.get("CHROMIUM_PATH"))
    tab = browser.new_page()
    printable = run / "print.html"
    printable.write_text(page.replace("url(/home/fonts", f"url({fonts}"), encoding="utf-8")
    tab.goto(printable.resolve().as_uri())
    tab.evaluate("document.fonts.ready")
    tab.pdf(path=str(DEMO / f"{NAME}.pdf"), prefer_css_page_size=True, print_background=True)
    browser.close()
