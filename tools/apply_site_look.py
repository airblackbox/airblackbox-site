"""Give every inner page the same look as the homepage. Safe to run twice.

    python tools/apply_site_look.py
"""
import re, pathlib
ROOT = pathlib.Path(__file__).resolve().parent.parent
SITEMAP = [u.replace('https://airblackbox.ai', '').strip('/') for u in re.findall(r'<loc>(.*?)</loc>', (ROOT/'sitemap.xml').read_text())]
EXTRA = ['verify', 'attest', 'console/scan', 'demo/ledger', 'blog/agentic-ai-compliance-eu-ai-act']
TOOLS = {'annotator', 'console/scan', 'demo/ledger'}          # apps with their own top bar: colours and type only
KEEP_FOOTER = {'verify', 'attest'}                             # their footers carry disclaimers

HEX = {'#ec3013':'#1d5fae','#ae1800':'#0b1f3a','#f3f2f2':'#f4f6f8','#eae9e9':'#e7eef6','#e2e1e1':'#dce6f1','#dfdddd':'#dce6f1','#e0dfdf':'#dce6f1','#e0dfde':'#dce6f1',
 '#201e1d':'#0b1f3a','#6b6866':'#46566c','#8a8785':'#536278','#d7d3d3':'#cbd6e3','#c9c6c4':'#b9c7d8','#171514':'#07142a','#3a3735':'#1c3457','#3d3a37':'#1c3457','#ff9783':'#8fc0f5','#b8b5b3':'#a9b9cf','#9c9997':'#93a5bd',
 '#ffe0d9':'#d8e7f8','#ffb3a3':'#b4d3f5','#ff7a5c':'#8fc0f5','#f5e3df':'#e4edf7','#1a7f37':'#17692f','#b45309':'#8a5200','#7ee2a8':'#8fe0b5'}
RGB = {(236,48,19):(29,95,174),(32,30,29):(11,31,58),(243,242,242):(244,246,248)}
FAIL = re.compile(r'(?<![\w])(?:[\w-]*[.-])?(?:tamper\w*|fail\w*|broken|bad|danger|error|invalid|missing|deny|denied|critical)\b', re.I)

def recolour(s):
    def rule(m):                                               # failure states keep a warning colour, not the brand blue
        sel, body = m.group(1), m.group(2)
        if FAIL.search(sel) and len(sel) < 300: body = re.sub(r'#ec3013|#ae1800|var\(--(?:accent|red)\)', '#9a4a00', body, flags=re.I); body = re.sub(r'rgba\(\s*236,\s*48,\s*19', 'rgba(255, 194, 74', body)
        return sel + '{' + body + '}'
    s = re.sub(r'(<style[^>]*>)([\s\S]*?)(</style>)', lambda m: m.group(1) + re.sub(r'([^{}]*)\{([^{}]*)\}', rule, m.group(2)) + m.group(3), s)
    s = re.sub(r'(--red:\s*)#ec3013', r'\1#9a4a00', s, flags=re.I)
    s = re.sub(r'#[0-9a-fA-F]{6}\b', lambda m: HEX.get(m.group(0).lower(), m.group(0)), s)
    return re.sub(r'rgba\(\s*(\d+),\s*(\d+),\s*(\d+)', lambda m: 'rgba(%d, %d, %d' % RGB[t] if (t := tuple(map(int, m.groups()))) in RGB else m.group(0), s)

def retype(s):
    s = re.sub(r'\s*<noscript>\s*<link[^>]*fonts\.googleapis[^>]*>\s*</noscript>', '', s)
    s = re.sub(r'\s*<link[^>]*fonts\.(?:googleapis|gstatic)[^>]*>', '', s)
    s = re.sub(r"\s*@import url\([^)]*fonts\.googleapis[^)]*\);?", '', s)
    s = re.sub(r"""(['"]?)Archivo\1""", 'B612', s)
    return re.sub(r"""(['"])(?:JetBrains Mono|IBM Plex Mono|Courier New)\1|\bCourier New\b""", 'B612Mono', s)

LOGO = '<a class="fr-logo" href="/"><svg viewBox="0 0 96 96" aria-hidden="true"><path d="M48 12 79 30v36L48 84 17 66V30Z" fill="none" stroke="currentColor" stroke-width="10"/><circle cx="48" cy="48" r="11" fill="currentColor"/></svg>AIR Blackbox</a>'
NAV = [('How it works','/#how'),('Verify','/verify'),('Pricing','/#pricing'),('Docs','/compliance-mapping'),('Blog','/blog/'),('GitHub','https://github.com/airblackbox/airblackbox')]
DOCS = {'compliance-mapping','spec','quickstart','guides','ci-cd','gate'}
def top(p):
    on = 'Blog' if p.startswith('blog') else 'Docs' if p in DOCS else 'Verify' if p == 'verify' else ''
    a = lambda extra='': ''.join(f'<a href="{h}"{" aria-current=" + chr(34) + "true" + chr(34) if t == on else ""}>{t}</a>' for t, h in NAV) + extra
    more = '<a href="/quickstart">Quickstart</a><a href="/spec">Spec</a><a href="/guides">Guides</a>'
    return f'<!-- site-top --><div class="fr-top" role="banner"><div class="fr-in">{LOGO}<div class="fr-links" role="navigation" aria-label="Main">{a()}</div><details class="fr-menu"><summary>Menu</summary><div>{a(more)}</div></details></div></div><div class="fr-trace" aria-hidden="true"><svg viewBox="0 0 63 15" preserveAspectRatio="none"><path/></svg></div><!-- /site-top -->'
FOOT = '<!-- site-foot --><div class="fr-foot" role="contentinfo"><div class="fr-in"><a href="/verify">Verify a file</a><a href="/compliance-mapping">Compliance mapping</a><a href="/spec">Spec</a><a href="/blog/">Blog</a><a href="https://github.com/airblackbox/airblackbox">GitHub</a><a href="https://pypi.org/project/air-blackbox/">PyPI</a><a href="/terms">Terms</a><a href="/privacy">Privacy</a><a href="mailto:jason@airblackbox.ai">Contact</a><p>AIR Blackbox helps you gather evidence. It does not certify compliance. Apache 2.0. © 2026 AIR Blackbox</p></div></div><!-- /site-foot -->'

def frame(s, p):
    s = re.sub(r'<!-- site-top -->[\s\S]*?<!-- /site-top -->\n?', '', s) if '<!-- site-top -->' in s else re.sub(r'<header class="site">[\s\S]*?</header>|<header>\s*<nav>[\s\S]*?</nav>\s*</header>|<nav[^>]*>[\s\S]*?</nav>', '', s, count=1)
    s = re.sub(r'<!-- site-foot -->[\s\S]*?<!-- /site-foot -->\n?', '', s)
    if p not in KEEP_FOOTER: s = re.sub(r'<footer[^>]*>(?:(?!install-box)[\s\S])*?</footer>', '', s, count=1)
    s = re.sub(r'(<body[^>]*>)\n?', lambda m: m.group(1) + '\n' + top(p) + '\n', s, count=1)
    return s.replace('</body>', FOOT + '\n</body>')

def path(p):
    for c in (ROOT/f'{p}.html', ROOT/p/'index.html'):
        if c.exists(): return c
    raise SystemExit('no file for ' + p)

if __name__ == '__main__':
    for p in dict.fromkeys(SITEMAP + EXTRA):
        if not p: continue
        f = path(p); s = f.read_text()
        s = retype(recolour(s))
        if p == 'demo/ledger': s = s.replace('#536278', '#a3b4ca').replace('#9a4a00', '#ffc24a')   # that demo is one dark panel
        if p not in TOOLS: s = frame(s, p)
        s = re.sub(r'\s*<link rel="stylesheet" href="/assets/site\.css">|\s*<script defer src="/assets/site\.js"></script>', '', s)
        s = s.replace('</head>', '<link rel="stylesheet" href="/assets/site.css">\n' + ('' if p in TOOLS else '<script defer src="/assets/site.js"></script>\n') + '</head>', 1)
        f.write_text(s); print('ok', p)
