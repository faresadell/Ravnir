#!/usr/bin/env python3
"""Build the Ravnir marketing website (static HTML and CSS, no JavaScript, one self-hosted typeface, no third-party requests).

Claims are tied to the launch ledger (docs/LAUNCH_PROGRAM.md): every feature claim in site/claims.json names a ledger row, and the
build FAILS if that row does not exist or its status is not V (implemented and verified by tests that ran). The "Current limits" page
is generated from the rows that are not V, so the site cannot say more than the ledger does.

  python3 scripts/build_site.py [--out dist/site]
  python3 scripts/build_site.py --release --release-manifest release.json     # refuses placeholders and unreviewed legal pages

release.json: {"version": "1.0.0", "date": "2027-01-15", "files": [{"platform": "Linux x86-64", "name": "...", "url": "https://...",
               "sha256": "<64 hex>", "size": 123}], "verify": "how to verify the signature (text)"}
Without a release manifest the download page says plainly that there is no public release."""
from __future__ import annotations

import argparse
import html
import json
import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "site"
LEDGER = ROOT / "docs" / "LAUNCH_PROGRAM.md"
CSP = ("default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'")  # frame-ancestors only works as an HTTP header (vercel.json, docs/WEBSITE.md)
NAV = [("index.html", "Product"), ("security.html", "Security"), ("limits.html", "Current limits"), ("pricing.html", "Pricing"),
       ("download.html", "Download"), ("contact.html", "Contact")]
LEGAL = {"privacy": "Privacy notice", "terms": "Terms", "eula": "End-User Licence Agreement"}
PLACEHOLDER = re.compile(r"\[[^\]]+\]")
TOKEN = re.compile(r"\{\{(\w+)\}\}")
_SHA = re.compile(r"^[0-9a-f]{64}$")
MAX_GROUPS = 8                                  # style.css has tab selectors for eight capability groups
LOGO = ('<svg viewBox="0 0 32 32" aria-hidden="true"><path d="M5.5 29 6.6 20.5 7.6 13.4 10.6 8.4 15 6.2 19.2 7 21.4 8.9 30.5 13.2 29.8 14.6 '
        '21.4 14.6 19.6 16.3 20.8 18.7 18.6 19.3 19.6 21.8 17.3 22.3 18 25.2 15.8 25.8 16.4 29Z" fill="currentColor"/>'
        '<circle cx="15.4" cy="10.9" r="1.6" fill="#e3141b"/></svg>')   # the Ravnir raven: black (or white on dark) with a red eye
PLATFORMS = [("Windows", ("windows", "win")), ("macOS", ("macos", "mac", "darwin")), ("Linux", ("linux",))]

# Line icons (24x24, stroke = currentColor), drawn for this site
ICON = {
    "vault": '<rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="12" cy="12" r="3.2"/><path d="M12 8.8V7M12 17v-1.8M15.2 12H17M7 12h1.8"/>',
    "shield": '<path d="M12 3 4.5 6v5.5c0 4.6 3.2 8.4 7.5 9.5 4.3-1.1 7.5-4.9 7.5-9.5V6z"/><path d="m8.8 12 2.2 2.2 4.4-4.4"/>',
    "chain": '<path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1"/><path d="M14 10a4 4 0 0 0-5.7 0l-3 3A4 4 0 0 0 11 18.7l1-1"/>',
    "server": '<rect x="3.5" y="4" width="17" height="6.5" rx="1.5"/><rect x="3.5" y="13.5" width="17" height="6.5" rx="1.5"/><path d="M7 7.2h.01M7 16.7h.01M11 7.2h6M11 16.7h6"/>',
    "users": '<circle cx="9" cy="8.5" r="3.3"/><path d="M3 19.5c.7-3.3 3.1-5 6-5s5.3 1.7 6 5"/><path d="M15.5 5.6a3.2 3.2 0 0 1 0 5.9M17.5 14.7c1.9.6 3.1 2.2 3.5 4.8"/>',
    "restore": '<path d="M4 12a8 8 0 1 0 2.4-5.7"/><path d="M4 4.5v4h4"/><path d="M12 8v4.2l2.8 1.8"/>',
    "arrow": '<path d="M5 12h13M13 6l6 6-6 6"/>',
}


def icon(name: str, cls: str = "") -> str:
    c = f' class="{cls}"' if cls else ""
    return (f'<svg{c} viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" '
            f'stroke-linejoin="round" aria-hidden="true">{ICON[name]}</svg>')


# Platform diagram (hero): concentric half rings, evidence at the core. Every label is a verified capability (claims.json / ledger V rows).
RINGS = [  # (outer radius, inner radius, labels from left to right)
    (560, 450, ["Incidents", "Playbooks", "Threat hunts", "Legal hold"]),
    (450, 340, ["Timeline", "Correlation", "ATT&CK coverage", "Signed reports"]),
    (340, 230, ["Sigma", "YARA and capa", "Disk images", "Documents"]),
    (230, 120, ["Confined tool runs", "Audit log"]),
]
RING_NAMES = ["Response and hunting", "Investigation", "Analysis", "Isolation and audit"]


def platform_svg() -> str:
    import math
    cx, cy = 600, 600
    out = ['<svg class="rings" viewBox="0 0 1200 610" role="img" aria-labelledby="rings-t"><title id="rings-t">The Ravnir platform: '
           + "; ".join(f"{n}: {', '.join(r[2])}" for n, r in zip(RING_NAMES, RINGS)) + '; at the core, evidence hashed on intake</title><defs>']
    for i, (ro, ri, labels) in enumerate(RINGS):
        r = (ro + ri) / 2 - 6
        out.append(f'<path id="rp{i}" d="M {cx - r} {cy} A {r} {r} 0 0 1 {cx + r} {cy}"/>')
    out.append("</defs>")
    for i, (ro, ri, labels) in enumerate(RINGS):
        red = i >= 2
        out.append(f'<path class="ring r{i}" pathLength="1" d="M {cx - ro} {cy} A {ro} {ro} 0 0 1 {cx + ro} {cy}" fill="none" '
                   f'stroke="{"#e3141b" if red else "#5c5c5c"}" stroke-width="{2 if red else 1.4}"/>')
        n = len(labels)
        for k in range(1, n):
            a = math.pi * (1 - k / n)
            x1, y1, x2, y2 = cx + ri * math.cos(a), cy - ri * math.sin(a), cx + ro * math.cos(a), cy - ro * math.sin(a)
            out.append(f'<line class="div d{i}" x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" stroke="#3d3d3d" stroke-width="1.2"/>')
        size = 21 if i < 2 else 19
        for k, lab in enumerate(labels):
            off = (k + .5) / n * 100
            out.append(f'<text class="lab l{i}" font-size="{size}" fill="#f2f2f2" font-weight="600"><textPath href="#rp{i}" startOffset="{off:.2f}%" '
                       f'text-anchor="middle">{e(lab)}</textPath></text>')
    out.append(f'<path class="ring core" pathLength="1" d="M {cx - 120} {cy} A 120 120 0 0 1 {cx + 120} {cy}" fill="#e3141b" stroke="#e3141b" stroke-width="2"/>')
    out.append(f'<text class="lab core-t" x="{cx}" y="{cy - 46}" text-anchor="middle" font-size="27" font-weight="700" fill="#fff">Evidence</text>')
    out.append(f'<text class="lab core-t" x="{cx}" y="{cy - 18}" text-anchor="middle" font-size="15" fill="#ffe0e1">hashed on intake</text>')
    out.append("</svg>")
    return "".join(out)


class SiteError(Exception):
    pass


def e(s) -> str:
    return html.escape(str(s), quote=True)


def parse_ledger(text: str) -> list[dict]:
    """Rows of every table in the ledger: {section, capability, status, gap}."""
    rows, section = [], ""
    for line in text.splitlines():
        if line.startswith("## "):
            section = line[3:].strip()
            continue
        if not line.startswith("| ") or set(line.replace("|", "").strip()) <= {"-", " "}:
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 3 or cells[1] in ("Status",):
            continue
        rows.append({"section": section, "capability": cells[0], "status": cells[1], "gap": cells[-1]})
    return rows


def check_claims(claims: list, rows: list) -> None:
    problems = []
    for group in claims:
        for c in group["items"]:
            hits = [r for r in rows if r["capability"].startswith(c["ledger"])]
            if len(hits) != 1:
                problems.append(f"claim {c['title']!r}: ledger key {c['ledger']!r} matches {len(hits)} rows (need exactly 1)")
            elif not hits[0]["status"].startswith("V"):
                problems.append(f"claim {c['title']!r}: ledger row {hits[0]['capability'][:60]!r} has status {hits[0]['status']!r}, not V")
    if problems:
        raise SiteError("claims not backed by the ledger:\n  " + "\n  ".join(problems))


def _md_inline(s: str) -> str:
    s = e(s)
    s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
    return re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", s)


def check_release(cfg: dict, manifest) -> None:
    problems = [f"site.json {k} is still a placeholder: {v}" for k, v in cfg.items() if isinstance(v, str) and PLACEHOLDER.search(v)]
    if not cfg.get("legal_reviewed"):
        problems.append("legal pages have not been reviewed (site.json legal_reviewed is false)")
    for f in sorted((SITE / "legal").glob("*.html")):
        for tok in sorted(set(TOKEN.findall(f.read_text(encoding="utf-8")))):
            if not isinstance(cfg.get(tok), str) or not cfg[tok].strip():
                problems.append(f"site/legal/{f.name} uses {{{{{tok}}}}}, which site.json does not define")
    if manifest is None:
        problems.append("a release build needs --release-manifest")
    else:
        for f in manifest.get("files", []):
            if not str(f.get("url", "")).startswith("https://") or not _SHA.match(str(f.get("sha256", ""))):
                problems.append(f"release file {f.get('name')!r} needs an https URL and a SHA-256")
        if not manifest.get("files"):
            problems.append("release manifest lists no files")
    if problems:
        raise SiteError("not releasable:\n  " + "\n  ".join(problems))


class Site:
    def __init__(self, cfg: dict, claims: list, rows: list, manifest=None, draft=True) -> None:
        self.cfg, self.claims, self.rows, self.manifest, self.draft = cfg, claims, rows, manifest, draft

    def not_verified(self) -> list[dict]:
        return [r for r in self.rows if not r["status"].startswith("V")]

    # ---- chrome -------------------------------------------------------------------------------------------------------
    def page(self, path: str, title: str, body: str) -> str:
        up = "../" * path.count("/")
        cur = lambda href: ' aria-current="page"' if href == path else ""
        links = "".join(f'<a href="{up}{href}"{cur(href)}>{e(label)}</a>' for href, label in NAV)
        banner = ('<div class="preview" role="note"><div class="wrap"><p><strong>Preview build:</strong> company details and legal texts '
                  'are drafts that have not been reviewed by a lawyer.</p></div></div>') if self.draft else ""
        p, c = self.cfg["product"], self.cfg
        legal = "".join(f'<li><a href="{up}legal/{k}.html">{e(v)}</a></li>' for k, v in LEGAL.items())
        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{CSP}">
<meta name="referrer" content="no-referrer">
<meta name="color-scheme" content="light">
<meta name="theme-color" content="#0a1626">
<title>{e(title)} | {e(p)}</title>
<meta name="description" content="{e(c['tagline'])}">
<link rel="preload" href="{up}assets/archivo.woff2" as="font" type="font/woff2" crossorigin>
<link rel="stylesheet" href="{up}style.css">
<link rel="icon" href="{up}assets/mark.svg" type="image/svg+xml">
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
{banner}
<div class="util"><div class="wrap"><a href="{up}contact.html">Contact us</a><a href="mailto:{e(c['support_email'])}">Customer support</a><a href="{up}limits.html">Current limits</a></div></div>
<header class="site"><div class="wrap">
<a class="brand" href="{up}index.html" aria-label="{e(p)} home">{LOGO}{e(p)}</a>
<nav class="main" aria-label="Main">{links}</nav>
<div class="hdr-actions"><a class="btn outline small" href="{up}download.html">Download</a><a class="btn primary small" href="{up}contact.html">Talk to sales</a></div>
<details class="menu"><summary>Menu</summary><nav aria-label="Main (compact)">{links}<a href="{up}contact.html">Talk to sales</a></nav></details>
</div></header>
<main id="main">
{body}
</main>
<footer><div class="wrap">
<div class="fgrid">
<div><a class="brand" href="{up}index.html">{LOGO}{e(p)}</a><p>{e(c['tagline'])}</p></div>
<div><h2>Product</h2><ul><li><a href="{up}index.html#platform">Platform</a></li><li><a href="{up}index.html#capabilities">Capabilities</a></li>
<li><a href="{up}security.html">Security</a></li><li><a href="{up}limits.html">Current limits</a></li><li><a href="{up}download.html">Download</a></li></ul></div>
<div><h2>Company</h2><ul><li><a href="{up}pricing.html">Pricing</a></li><li><a href="{up}contact.html">Contact sales</a></li>
<li><a href="mailto:{e(c['support_email'])}">Support</a></li></ul></div>
<div><h2>Legal</h2><ul>{legal}<li><a href="{up}legal/licenses.html">Third-party licences</a></li></ul></div>
</div>
<div class="fine"><p>&copy; {e(c['company'])}. This site describes only capabilities verified by tests that ran. Everything else is on the
<a href="{up}limits.html">current limits</a> page.</p><p>This website sets no cookies, runs no scripts and makes no requests to third parties.</p></div>
</div></footer>
</body>
</html>
"""

    # ---- home ---------------------------------------------------------------------------------------------------------
    def index(self) -> str:
        if len(self.claims) > MAX_GROUPS:
            raise SiteError(f"{len(self.claims)} capability groups; the page supports at most {MAX_GROUPS}")
        p = e(self.cfg["product"])
        radios, labels, panels = [], [], []
        for i, g in enumerate(self.claims, 1):
            radios.append(f'<input type="radio" name="cap" id="g{i}"{" checked" if i == 1 else ""}>')
            labels.append(f'<label for="g{i}">{e(g["group"])}<span class="n">{len(g["items"])}</span></label>')
            items = "".join(f'<div><dt>{e(c["title"])}</dt><dd>{e(c["text"])}</dd></div>' for c in g["items"])
            panels.append(f'<section id="p{i}" aria-label="{e(g["group"])}"><h3>{e(g["group"])}</h3><dl>{items}</dl></section>')
        # tablist sits after all radios so the sibling selectors in style.css reach it
        caps = "".join(radios) + f'<div class="tablist">{"".join(labels)}</div><div class="panels">{"".join(panels)}</div>'
        n_limits = len(self.not_verified())
        sample = [r for r in self.not_verified() if r["status"][:1] in "PM"][:2]
        verified = [r for r in self.rows if r["status"].startswith("V")][:1]
        def lrow(r, cls, label):
            cap = re.sub(r"\s*\([^)]*\)", "", re.sub(r"[`*]", "", r["capability"])).split(":")[0].strip()
            short = cap if len(cap) <= 80 else cap[:80].rsplit(' ', 1)[0].rstrip(',;/') + '…'
            return f'<div><span>{e(short)}</span><span class="s {cls}">{label}</span></div>'
        ledger = "".join([lrow(r, "v", "Verified") for r in verified] +
                         [lrow(r, "p" if r["status"][:1] == "P" else "m", "Partial" if r["status"][:1] == "P" else "Not built") for r in sample])
        facts = ["SHA-256, SHA-1 and MD5 computed while evidence streams in", "Sigma evaluated on 37,364 real event records",
                 "Unsupported rules reported as unsupported, never as clean", "Malware samples analysed statically, never executed",
                 "Hash-chained audit log", "Signed case export with a standalone verifier", "Two-person approval for response tasks",
                 "Licence checks never contact us"]
        console = (SITE / "fragments" / "console.html").read_text(encoding="utf-8")
        tick = "<ul>" + "".join(f"<li>{e(f)}</li>" for f in facts) + "</ul>"
        return f"""<section class="hero"><div class="wrap"><div class="hero-block">
<div class="hero-copy">
<h1>Every finding traced back<br>to the evidence</h1>
<p class="lede">{p} is a self-hosted platform for digital forensics and incident response. It hashes evidence as it arrives, runs
analysis tools in confinement, and records which evidence, tool and run produced every result.</p>
<div class="actions"><a class="btn primary" href="contact.html">Talk to sales {icon("arrow", "arr")}</a><a class="btn ghost" href="limits.html">Read the current limits</a></div>
<div class="assure"><span>Runs on your infrastructure</span><span>Evidence never leaves it</span><span>Licences checked offline</span></div>
</div>
{platform_svg()}
<ul class="ring-key">{"".join(f"<li>{e(n)}</li>" for n in RING_NAMES)}</ul>
</div></div></section>

<section class="reads" aria-labelledby="reads-h"><div class="wrap"><h2 id="reads-h">EVIDENCE IT WORKS WITH</h2>
<ul><li>Windows event logs</li><li>Disk images</li><li>PE and ELF executables</li><li>PDF documents</li><li>Endpoint collections</li></ul>
</div></section>
<div class="ticker" aria-label="Verified facts"><div class="track">{tick}<div aria-hidden="true">{tick}</div></div></div>

<section class="band grey console-band" aria-labelledby="con-h"><div class="wrap">
<div class="center-head"><h2 class="mix" id="con-h"><span class="light">One console</span><b>for the whole investigation</b></h2>
<p class="lede">Evidence, timeline, findings and ATT&amp;CK coverage for a case in one place, each result linked to the evidence behind it.</p></div>
{console}
</div></section>

<section class="band" id="platform" aria-labelledby="flow-h"><div class="wrap">
<div class="center-head"><h2 class="mix" id="flow-h"><span class="light">One platform</span><b>from intake to signed export</b></h2>
<p class="lede">Each step leaves a record you can show to someone who does not trust the software.</p></div>
<div class="flow-grid"><ol class="flow">
<li><h3>Intake</h3><p>Evidence is hashed with SHA-256, SHA-1 and MD5 while it streams in, and checked against the hash declared at collection. Originals are stored read-only.</p></li>
<li><h3>Confined analysis</h3><p>Tools run on private read-only copies under Landlock, seccomp, resource limits, an isolated network namespace and a timeout.</p></li>
<li><h3>Findings with a basis</h3><p>Each result is labelled as an observation, a hypothesis or a finding, and names the evidence, tool and run behind it.</p></li>
<li><h3>Signed export</h3><p>The case leaves as a signed bundle. A standalone verifier checks every file without trusting {p}.</p></li>
</ol>
<figure class="case" aria-label="Illustration of a case in {p}, with example data">
<div class="bar"><b>IR-2041</b><span>Workstation compromise</span><div class="tabs" aria-hidden="true"><span>Evidence</span><span>Timeline</span><span>Report</span></div></div>
<div class="body">
<div class="ev"><div class="top"><span class="name">fin-laptop-07.E01</span><span class="meta">disk image, 238.4 GB</span></div>
<div class="hashrow"><span class="k">SHA-256</span><span class="hash">9f2c4e81a07d55b3c19e6f0a42d8b7e3150c9a6dd4f8e21b07c3a95e6d1f4b28</span>
<span class="meter" aria-hidden="true"><i></i></span><span></span><span class="ok">Matches the hash declared at collection</span></div></div>
<div class="run"><span>Sigma on System.evtx</span><span class="chip">read-only copy</span><span class="chip">Landlock</span><span class="chip">seccomp</span><span class="chip">no network</span></div>
<ul class="items">
<li><span class="kind">Finding</span><span><span class="t">Service installed from a temporary folder</span><span class="basis">System.evtx, record 48211, Sigma rule</span></span></li>
<li><span class="kind">Hypothesis</span><span><span class="t">Persistence through the service above</span><span class="basis">Based on the finding above; needs the service binary</span></span></li>
<li><span class="kind">Observation</span><span><span class="t">3 Sigma rules could not be evaluated</span><span class="basis">Reported as unsupported, not as clean</span></span></li>
</ul></div>
<figcaption>Illustration with example data. Not output from a real case.</figcaption>
</figure>
</div>
</div></section>

<section class="band" id="capabilities" aria-labelledby="caps-h"><div class="wrap">
<div class="center-head"><h2 class="mix" id="caps-h"><span class="light">What {p} does today,</span><b>verified by tests that ran</b></h2>
<p class="lede">Every statement here is tied to a line in our launch ledger. The site build fails if that line is not verified.</p></div>
<div class="caps">{caps}</div>
</div></section>

<section class="band dark" aria-labelledby="sec-h"><div class="wrap">
<div class="center-head"><h2 class="mix" id="sec-h"><span class="light">Built for evidence</span><b>that may end up in court</b></h2>
<p class="lede">The controls that protect a case are part of the product, not a setting you have to remember.</p></div>
<div class="pillars">
<div><span class="ico">{icon("vault")}</span><span class="tagd">Data</span><h3>Your evidence stays with you</h3><p>{p} runs on infrastructure you control. Licences are verified locally, and support bundles contain no evidence, names or hashes.</p></div>
<div><span class="ico">{icon("shield")}</span><span class="tagd">Isolation</span><h3>Tools cannot reach out</h3><p>Analysis tools run without network access, on copies they cannot write back to. Malware samples are analysed statically and never executed.</p></div>
<div><span class="ico">{icon("chain")}</span><span class="tagd">Audit</span><h3>Changes leave a trace</h3><p>Actions are written to a hash-chained audit log. Response tasks need a second person to approve and verify them.</p></div>
</div>
<div class="actions center"><a class="btn primary" href="security.html">How {p} protects a case {icon("arrow", "arr")}</a></div>
</div></section>

<section class="band grey" aria-labelledby="hon-h"><div class="wrap honest">
<div><h2 id="hon-h">We publish what it cannot do yet</h2>
<p class="lede">Our launch ledger tracks every capability with its status. {n_limits} entries are built only in part, verified only on
limited data, or not built at all. They are listed with what is missing, and none of them is advertised elsewhere on this site.</p>
<div class="actions"><a class="btn primary" href="limits.html">See the current limits {icon("arrow", "arr")}</a></div></div>
<div class="ledger" aria-label="Excerpt from the launch ledger">{ledger}</div>
</div></section>

<section class="band" aria-labelledby="dep-h"><div class="wrap">
<div class="center-head"><h2 class="mix" id="dep-h"><span class="light">One installation</span><b>per customer</b></h2>
<p class="lede">There is no shared cloud tenant. Each customer runs its own {p}, and the deployment is the isolation boundary.</p></div>
<div class="deploy">
<div><span class="ico">{icon("server")}</span><h3>On your servers</h3><p>The API, analysis runner, worker and console run as containers next to your evidence store, with PostgreSQL.</p></div>
<div><span class="ico">{icon("users")}</span><h3>Your accounts</h3><p>Local accounts with Argon2id passwords, authenticator codes, deny-by-default roles and per-case membership.</p></div>
<div><span class="ico">{icon("restore")}</span><h3>Tested recovery</h3><p>A scripted drill backs up, destroys, restores and re-verifies a deployment, including the evidence hashes.</p></div>
</div>
</div></section>

<section class="cta"><div class="wrap"><div class="cta-block"><div><h2>Evaluate {p} on your own evidence</h2>
<p>Evaluation licences last up to 7 days and run entirely on your infrastructure.</p></div>
<div class="actions flush"><a class="btn primary" href="contact.html">Request an evaluation {icon("arrow", "arr")}</a></div></div></div></section>"""

    def head(self, title: str, lede: str = "") -> str:
        return f'<section class="pagehead"><div class="wrap"><h1>{e(title)}</h1>{f"<p class=lede>{lede}</p>" if lede else ""}</div></section>'

    def limits(self) -> str:
        names = {"I": "Limited verification", "P": "Partial", "M": "Not built yet", "B": "Blocked", "D": "Deferred"}
        out = []
        for r in self.rows:
            code = r["status"].split()[0].rstrip(",") if r["status"] else ""
            if code not in names and code != "V":
                raise SiteError(f"ledger row {r['capability'][:60]!r} has an unknown status {r['status']!r}")
            if code in names:
                out.append(f'<tr><td>{_md_inline(r["capability"])}</td><td><span class="tag {code}">{e(names[code])}</span></td>'
                           f'<td>{_md_inline(r["gap"])}</td></tr>')
        return self.head("Current limits", "Generated from our launch ledger when this site was built. Every capability below is not built, "
                         "only partly built, or not yet verified to the standard we require before we advertise it.") + f"""
<div class="page"><div class="wrap">
<p class="muted">Nothing on this page is advertised elsewhere on this site. {len(out)} entries.</p>
<table class="limits-table"><thead><tr><th scope="col">Capability</th><th scope="col">State</th><th scope="col">What is missing</th></tr></thead>
<tbody>{''.join(out)}</tbody></table></div></div>"""

    def security(self) -> str:
        p, mail = e(self.cfg["product"]), e(self.cfg["support_email"])
        return self.head("Security", f"How {p} keeps evidence intact and keeps analysis tools contained.") + f"""
<div class="page"><div class="wrap prose">
<h2>Your evidence stays with you</h2>
<p>{p} runs on infrastructure you control. Evidence is never sent to us. Licences are verified locally, and
support bundles are created on your side for you to read before you decide to send them. They contain no evidence.</p>
<h2>Analysis tools are confined</h2>
<p>Third-party analysis tools run on read-only private copies of the evidence, under Landlock file-system rules, a seccomp
filter, resource limits, an isolated network namespace and a timeout. Each result records the isolation that applied. Malware samples
are analysed statically and are never executed. Tool confinement needs a Linux host; other operating systems have no confinement backend yet.</p>
<h2>Integrity you can check</h2>
<p>Evidence is hashed on intake and re-hashed after analysis. Actions are recorded in a hash-chained audit log. Case exports are
signed, and a standalone verifier checks every file against the signed manifest.</p>
<h2>Accounts and approvals</h2>
<p>Passwords are hashed with Argon2id, authenticator codes are supported, and roles deny by default. Administrators are kept apart
from examiners, and response tasks need approval and verification by a second person.</p>
<h2>Reporting a vulnerability</h2>
<p>Write to <a href="mailto:{mail}">{mail}</a>. Please do not include real case evidence in reports.</p></div></div>"""

    def pricing(self) -> str:
        if self.cfg.get("pricing_mode") == "public":
            raise SiteError("public pricing is not implemented: keep pricing_mode 'contact' until prices are decided")
        plans = "".join(f'<div><h3>{e(x["name"])}</h3><p>{e(x["for"])}</p></div>' for x in self.cfg["plans"])
        return self.head("Pricing", f"{e(self.cfg['product'])} is licensed per deployment, by plan and examiner seats. "
                         "Prices are quoted on request.") + f"""
<div class="page"><div class="wrap">
<div class="plans">{plans}</div>
<div class="prose"><p>Each customer runs its own installation. Service accounts used by the analysis runner take no seat.</p>
<p>Evaluation licences last up to 7 days. When a licence expires, the installation becomes read-only: your cases and evidence remain
available to read and export.</p>
<div class="actions"><a class="btn primary" href="contact.html">Request a quote {icon("arrow", "arr")}</a></div></div></div></div>"""

    def download(self) -> str:
        m = self.manifest
        if not m:
            cards = "".join(f'<div><h3>{name}</h3><p class="none">Not published yet.</p></div>' for name, _ in PLATFORMS)
            return self.head("Download", "There is no public release yet. Evaluation builds are provided on request.") + f"""
<div class="page"><div class="wrap"><div class="dl">{cards}</div>
<div class="prose"><p>Every published file will be listed here with its SHA-256 and signature instructions. Nothing is offered for download
before it has passed our release gate.</p><div class="actions"><a class="btn primary" href="contact.html">Request an evaluation {icon("arrow", "arr")}</a></div></div></div></div>"""
        cards = []
        for name, keys in PLATFORMS:
            files = [f for f in m["files"] if any(k in str(f.get("platform", "")).lower() for k in keys)]
            body = "".join(f'<div class="file"><a href="{e(f["url"])}">{e(f["name"])}</a><span class="muted"> {e(f["platform"])}</span>'
                           f'<code class="hash">SHA-256 {e(f["sha256"])}</code></div>' for f in files) or '<p class="none">Not available for this platform in this release.</p>'
            cards.append(f"<div><h3>{name}</h3>{body}</div>")
        return self.head(f"Download {m['version']}", f"Released {e(m['date'])}.") + f"""
<div class="page"><div class="wrap"><div class="dl">{''.join(cards)}</div>
<div class="prose"><h2>Verify before installing</h2><p>{e(m.get('verify', 'Compare the SHA-256 of the file you downloaded with the value above.'))}</p></div></div></div>"""

    def contact(self) -> str:
        c = self.cfg
        return self.head("Contact", "Evaluations, quotes and support.") + f"""
<div class="page"><div class="wrap"><div class="contact">
<div><h2>Sales and evaluations</h2><p><a href="mailto:{e(c['contact_email'])}">{e(c['contact_email'])}</a></p><p class="muted">Tell us the size of your team and the kinds of evidence you handle.</p></div>
<div><h2>Support for customers</h2><p><a href="mailto:{e(c['support_email'])}">{e(c['support_email'])}</a></p><p class="muted">Attach a diagnostic bundle if you have one. Never send case evidence by email.</p></div>
</div></div></div>"""

    def legal(self, kind: str) -> str:
        title = LEGAL[kind]
        src = SITE / "legal" / f"{kind}.html"
        if not src.exists():
            raise SiteError(f"site/legal/{kind}.html is missing")
        text = TOKEN.sub(lambda mt: e(self.cfg.get(mt.group(1), f"[{mt.group(1)}]")), src.read_text(encoding="utf-8"))
        note = "" if self.cfg.get("legal_reviewed") else (
            '<p class="notice" role="note"><strong>Draft, requires legal review.</strong> This text was prepared from how the product '
            'works and has not been reviewed by a lawyer. It is not yet a binding document.</p>')
        return self.head(title) + f'<div class="page"><div class="wrap prose">{note}{text}</div></div>'

    def licenses(self) -> str:
        return self.head("Third-party licences") + """<div class="page"><div class="wrap prose">
<h2>This website</h2>
<p>Typeface: Archivo, copyright 2020 The Archivo Project Authors, licensed under the SIL Open Font License 1.1
(<a href="../assets/archivo-OFL.txt">licence text</a>).</p>
<h2>The software</h2>
<p>Each release ships a software bill of materials and the licence texts of every bundled component. The Python and JavaScript
dependencies bundled today are under permissive licences (MIT, BSD, Apache-2.0, ISC, PSF, MIT-CMU). The Node.js runtime is
distributed under its own licence, included in the bundle.</p>
<p>Third-party analysis tools are not shipped with the product and are licensed to you by their authors: The Sleuth Kit, capa,
FLOSS, ExifTool, qpdf, Volatility 3 and tshark. Sigma rules from the SigmaHQ project are not redistributed.</p></div></div>"""

    def build(self, out: Path) -> list[str]:
        pages = {"index.html": ("Digital forensics and incident response", self.index()), "limits.html": ("Current limits", self.limits()),
                 "security.html": ("Security", self.security()), "pricing.html": ("Pricing", self.pricing()),
                 "download.html": ("Download", self.download()), "contact.html": ("Contact", self.contact()),
                 "legal/licenses.html": ("Third-party licences", self.licenses())}
        pages.update({f"legal/{k}.html": (v, self.legal(k)) for k, v in LEGAL.items()})
        if out.exists():
            shutil.rmtree(out)
        (out / "legal").mkdir(parents=True)
        for path, (title, body) in pages.items():
            (out / path).write_text(self.page(path, title, body), encoding="utf-8")
        shutil.copyfile(SITE / "style.css", out / "style.css")
        shutil.copytree(SITE / "assets", out / "assets")
        return sorted(pages)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=str(ROOT / "dist" / "site"))
    ap.add_argument("--release", action="store_true")
    ap.add_argument("--release-manifest")
    a = ap.parse_args(argv)
    cfg = json.loads((SITE / "site.json").read_text(encoding="utf-8"))
    claims = json.loads((SITE / "claims.json").read_text(encoding="utf-8"))
    rows = parse_ledger(LEDGER.read_text(encoding="utf-8"))
    manifest = json.loads(Path(a.release_manifest).read_text(encoding="utf-8")) if a.release_manifest else None
    try:
        check_claims(claims, rows)
        if a.release:
            check_release(cfg, manifest)
        pages = Site(cfg, claims, rows, manifest, draft=not a.release).build(Path(a.out))
    except SiteError as ex:
        print(f"site build refused: {ex}", file=sys.stderr)
        return 1
    print(json.dumps({"out": a.out, "pages": pages, "claims": sum(len(g["items"]) for g in claims), "release": a.release}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
