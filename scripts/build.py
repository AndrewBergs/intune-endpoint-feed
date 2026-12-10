#!/usr/bin/env python3
"""Build the Intune / Apple / Android Enterprise endpoint feed.

Standard library only. Fetches the vendor pages, parses hosts and IP ranges,
applies a per-source safety guard against the previous run, and writes the
files in output/.

Exit code 0: every source parsed normally.
Exit code 1: at least one source failed, shrank below the guard, or fell back
to a static list. Outputs are still written (with previous data kept for the
failing source) so the workflow can commit them and then fail loudly.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import html
import io
import ipaddress
import json
import re
import sys
import time
import urllib.request
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

URLS = {
    "microsoft": "https://learn.microsoft.com/en-us/intune/fundamentals/endpoints",
    "apple": "https://support.apple.com/en-us/101555",
    "google": "https://support.google.com/work/android/answer/10513641?hl=en",
    "goog_json": "https://www.gstatic.com/ipranges/goog.json",
    "cloud_json": "https://www.gstatic.com/ipranges/cloud.json",
}

# Fixture file names used by --offline (tests and local runs without network).
FIXTURES = {
    "microsoft": "microsoft.html",
    "apple": "apple.html",
    "google": "google.html",
    "goog_json": "goog.json",
    "cloud_json": "cloud.json",
}

# A source must keep at least this share of its previous entry count.
GUARD_RATIO = 0.70
# Absolute minimums, used on the first run and as a floor afterwards.
MINIMUM = {"microsoft": 80, "apple": 80, "google": 25, "google-ip": 20}
# Below this, the Google page parse is treated as broken and the static list
# in sources/google-android.txt is used. Apple has no fallback: a broken Apple
# parse keeps the previous Apple data (no third-party list feeds the allowlist).
GOOGLE_FALLBACK_BELOW = 25

# Allowlist safety: entries broader than this are never published, whatever
# the source says. IPv4 /8 is the widest real entry (Apple 17.0.0.0/8).
MIN_PREFIX = {4: 8, 6: 20}
# Multi-label public suffixes: a wildcard directly under one is too broad.
PUBLIC_SUFFIXES = {
    "co.uk", "org.uk", "com.au", "net.au", "com.cn", "net.cn", "co.jp", "com.br",
    "co.in", "co.nz", "com.mx", "com.tr", "co.za", "com.sg", "com.hk", "com.tw",
}

VENDORS = ("microsoft", "apple", "google")
SOURCE_URLS = {
    "microsoft": "https://learn.microsoft.com/en-us/intune/fundamentals/endpoints",
    "apple": "https://support.apple.com/en-us/101555",
    "google": "https://support.google.com/work/android/answer/10513641",
}

MS_TLDS = {"com", "net", "org", "us", "ms", "microsoft"}
# Apple's own ranges, as published in the "Firewalls" section of the Apple
# page. Parsed from the page; these values are used only if that fails.
APPLE_IPS_DEFAULT = ["17.0.0.0/8", "2403:300::/32", "2620:149::/32", "2a01:b740::/32"]

HOST_RE = re.compile(r"^(\*\.)?([a-z0-9*]([a-z0-9*-]{0,61}[a-z0-9*])?\.)+[a-z]{2,63}$")

USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/130 Safari/537.36 intune-endpoint-feed"
)


# --------------------------------------------------------------------------
# Fetching
# --------------------------------------------------------------------------

def fetch_url(url: str, retries: int = 3) -> str:
    # No Accept-Encoding header: urllib does not decompress gzip.
    req = urllib.request.Request(
        url, headers={"User-Agent": USER_AGENT, "Accept-Language": "en-US,en;q=0.9"}
    )
    last: Exception | None = None
    for attempt in range(retries):
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                charset = resp.headers.get_content_charset() or "utf-8"
                return resp.read().decode(charset, errors="replace")
        except Exception as exc:  # noqa: BLE001 - report any network error
            last = exc
            time.sleep(5 * (attempt + 1))
    raise RuntimeError(f"fetch failed for {url}: {last}")


def make_fetcher(offline_dir: Path | None):
    if offline_dir is None:
        return lambda key: fetch_url(URLS[key])

    def fetch_offline(key: str) -> str:
        name = FIXTURES.get(key)
        if name is None:
            raise RuntimeError(f"no fixture for {key}")
        return (offline_dir / name).read_text(encoding="utf-8")

    return fetch_offline


# --------------------------------------------------------------------------
# Token normalisation
# --------------------------------------------------------------------------

def normalize(token: str, tlds: set[str] | None = None):
    """Return ("ip", network), ("host", name) or None for one raw token.

    Order matters: CIDR check before any "/" handling, scheme and path removed
    before stripping stray characters (else "https://x.com" -> "httpsx.com").
    """
    t = html.unescape(token).strip().lower()
    t = t.strip("()\"'`:;,").rstrip(".")  # "17.0.0.0/8." at a sentence end
    if not t or "[" in t or "]" in t:
        return None
    try:
        return ("ip", ipaddress.ip_network(t, strict=False))
    except ValueError:
        pass
    t = re.sub(r"^[a-z][a-z0-9+.-]*://", "", t)
    t = t.split("/", 1)[0]
    t = re.sub(r"[^a-z0-9.*-]", "", t).strip(".")
    if not HOST_RE.match(t):
        return None
    if tlds is not None and t.rsplit(".", 1)[-1] not in tlds:
        return None
    return ("host", t)


def too_broad(entry: str) -> str | None:
    """Reason an entry must not go into an allowlist, or None if it is fine.

    Blocks catch-all or non-public entries that a changed or tampered source
    page could introduce: 0.0.0.0/0, 10.0.0.0/8, "*.com", "*.co.uk", "x*.com"."""
    try:
        net = ipaddress.ip_network(entry, strict=False)
    except ValueError:
        net = None
    if net is not None:
        if net.prefixlen < MIN_PREFIX[net.version]:
            return f"prefix wider than /{MIN_PREFIX[net.version]}"
        if not net.is_global:
            return "not a public address range"
        return None
    domain = to_domain(entry)
    if domain.count(".") < 1 or domain in PUBLIC_SUFFIXES:
        return "wildcard covers a whole top-level or public suffix"
    return None


def tokens(text: str) -> list[str]:
    return [t for t in re.split(r"[\s,;]+", text) if t]


def to_domain(host: str) -> str:
    """Domain form for consumers that match a domain plus its subdomains.

    "*.a.b.com" -> "a.b.com"; a wildcard inside a label ("x*.a.b.com",
    "p*-q-*.a.b.com") reduces to the parent after the last wildcard label.
    """
    labels = host.split(".")
    last_wild = max((i for i, lab in enumerate(labels) if "*" in lab), default=-1)
    return ".".join(labels[last_wild + 1:])


def parse_ports(text: str) -> tuple[set[str], set[str]]:
    """Pull protocols and ports out of cells like "TCP: 80, 443",
    "TCP, UDP/5228-5230", "TCP/443,5228–5230" or "443, 80"."""
    text = text.replace("–", "-").replace("—", "-")
    protos = {p.upper() for p in re.findall(r"\b(tcp|udp|ssh)\b", text, re.I)}
    ports = set()
    for m in re.finditer(r"\b(\d{1,5})(?:\s*-\s*(\d{1,5}))?\b", text):
        ports.add(m.group(1) if not m.group(2) else f"{m.group(1)}-{m.group(2)}")
    return protos, ports


# --------------------------------------------------------------------------
# HTML table walker
# --------------------------------------------------------------------------

class TableWalker(HTMLParser):
    """Collect every table as {"cls": str, "rows": [[(text, is_header), ...]]}.

    <p>, <br>, <li>, <div> and </code> become newlines so cell entries stay
    separable."""

    BREAKS = {"p", "br", "li", "div", "tr"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tables: list[dict] = []
        self._stack: list[dict] = []
        self._cell: list[str] | None = None
        self._is_th = False

    def handle_starttag(self, tag, attrs):
        if tag == "table":
            t = {"cls": dict(attrs).get("class") or "", "rows": []}
            self._stack.append(t)
            self.tables.append(t)
        elif not self._stack:
            return
        elif tag == "tr":
            self._stack[-1]["rows"].append([])
        elif tag in ("td", "th"):
            self._cell, self._is_th = [], tag == "th"
        elif tag in self.BREAKS and self._cell is not None:
            self._cell.append("\n")

    def handle_endtag(self, tag):
        if not self._stack:
            return
        if tag in ("td", "th") and self._cell is not None:
            rows = self._stack[-1]["rows"]
            if not rows:
                rows.append([])
            rows[-1].append(("".join(self._cell).strip(), self._is_th))
            self._cell = None
        elif tag in ("p", "code", "li") and self._cell is not None:
            self._cell.append("\n")
        elif tag == "table":
            self._stack.pop()

    def handle_data(self, data):
        if self._cell is not None:
            self._cell.append(data)


def tables_of(html_text: str) -> list[dict]:
    w = TableWalker()
    w.feed(html_text)
    return w.tables


def data_rows(table: dict) -> list[list[str]]:
    return [[c for c, _ in r] for r in table["rows"] if r and not all(th for _, th in r)]


# --------------------------------------------------------------------------
# Records: (source, host) -> ports / protocols
# --------------------------------------------------------------------------

class Records:
    def __init__(self, source: str):
        self.source = source
        self.items: dict[str, tuple[set[str], set[str]]] = {}
        # Vendor per entry, for custom entries; default is the source name.
        self.vendor: dict[str, str] = {}

    def add(self, entry: str, ports=(), protos=()):
        p, q = self.items.setdefault(entry, (set(), set()))
        p.update(ports)
        q.update(protos)

    def __len__(self):
        return len(self.items)

    def rows(self) -> list[dict]:
        return [
            {
                "source": self.source,
                "host": e,
                "ports": ";".join(sorted(p, key=_port_key)),
                "protocol": ";".join(sorted(q)),
                "vendor": self.vendor.get(e, self.source),
            }
            for e, (p, q) in self.items.items()
        ]


def _port_key(p: str):
    return int(p.split("-")[0]) if p.split("-")[0].isdigit() else 0


def is_ip(entry: str) -> bool:
    try:
        ipaddress.ip_network(entry, strict=False)
        return True
    except ValueError:
        return False


# --------------------------------------------------------------------------
# Microsoft
# --------------------------------------------------------------------------

MS_START = '<h2 id="access-for-managed-devices"'
MS_END = '<h2 id="related-content"'
MS_CONSOLIDATED = '<h2 id="consolidated-endpoint-list"'
CODE_RE = re.compile(r"<code[^>]*>(.*?)</code>", re.S | re.I)
ATTEST_RE = re.compile(r"\b((?:[a-z0-9-]+\.)+attest\.azure\.net)\b", re.I)


def ms_region(page: str) -> str:
    a, b = page.find(MS_START), page.find(MS_END)
    if a < 0 or b < 0 or b <= a:
        raise ValueError("Microsoft page markers not found (page layout changed?)")
    return page[a:b]


def _code_texts(fragment: str) -> list[str]:
    return [html.unescape(re.sub(r"<[^>]+>", " ", m)) for m in CODE_RE.findall(fragment)]


def ms_consolidated(page: str) -> tuple[set[str], set[str]]:
    """The two <pre><code> blocks under "Consolidated endpoint list":
    (hosts, cidrs). Used by tests as the baseline for the residual check."""
    region = ms_region(page)
    i = region.find(MS_CONSOLIDATED)
    if i < 0:
        raise ValueError("consolidated endpoint list not found")
    blocks = _code_texts(region[i:])
    hosts, ips = set(), set()
    for block in blocks[:2]:
        for tok in tokens(block):
            n = normalize(tok, MS_TLDS)
            if n and n[0] == "host":
                hosts.add(n[1])
            elif n:
                ips.add(str(n[1]))
    return hosts, ips


def parse_microsoft(page: str, log=print) -> Records:
    region = ms_region(page)
    rec = Records("microsoft")
    rejected = set()

    # Every <code> in the region, plus DHA hosts that sit in plain <li> text.
    texts = _code_texts(region)
    for text in texts:
        for tok in tokens(text):
            n = normalize(tok, MS_TLDS)
            if n:
                rec.add(str(n[1]))
            elif re.search(r"[a-z0-9]\.[a-z]", tok, re.I):
                rejected.add(tok)
    plain = html.unescape(re.sub(r"<[^>]+>", " ", region))
    for host in ATTEST_RE.findall(plain):
        rec.add(host.lower())

    # Ports and protocols from the tables' Addresses / Ports columns.
    for table in tables_of(region):
        header = [c.lower() for c, th in (table["rows"][0] if table["rows"] else []) if th]
        if "addresses" not in header or "ports" not in header:
            continue
        ai, pi = header.index("addresses"), header.index("ports")
        for row in data_rows(table):
            if len(row) <= max(ai, pi):
                continue
            protos, ports = parse_ports(row[pi])
            for tok in tokens(row[ai]):
                n = normalize(tok, MS_TLDS)
                if n and str(n[1]) in rec.items:
                    rec.add(str(n[1]), ports, protos)

    if rejected:
        log(f"microsoft: ignored {len(rejected)} non-endpoint tokens: {', '.join(sorted(rejected))}")
    return rec


# --------------------------------------------------------------------------
# Apple
# --------------------------------------------------------------------------

def parse_apple(page: str, log=print) -> Records:
    rec = Records("apple")
    for table in tables_of(page):
        if "gb-table" not in table["cls"]:
            continue
        for row in data_rows(table):
            if len(row) < 3:
                continue
            protos, ports = parse_ports(row[1] + " " + row[2])
            for tok in tokens(row[0]):
                n = normalize(tok)
                if n and n[0] == "host":
                    rec.add(n[1], ports, protos)
    return rec


def parse_apple_ips(page: str) -> list[str]:
    """CIDRs from the Firewalls paragraph ("If your firewall can only be
    configured with IP addresses ... HTTP proxy")."""
    text = html.unescape(re.sub(r"<[^>]+>", " ", page))
    a = text.find("can only be configured with IP addresses")
    b = text.find("HTTP proxy", a)
    if a < 0 or b < 0:
        return []
    found = []
    for tok in tokens(text[a:b]):
        n = normalize(tok)
        if n and n[0] == "ip":
            found.append(str(n[1]))
    return found


# --------------------------------------------------------------------------
# Google / Android Enterprise
# --------------------------------------------------------------------------

def parse_google(page: str, log=print) -> Records:
    """Hosts from the first "nice-table" (the Devices table).

    The second table (Consoles) is for on-premises EMM consoles and is
    skipped; Intune's console is cloud-hosted. Only column 0 is read: the
    Purpose column holds host-like prose ("*gvt1.com", "gstatic.com, ...")."""
    rec = Records("google")
    tables = [t for t in tables_of(page) if "nice-table" in t["cls"]]
    if not tables:
        return rec
    rejected = set()
    for row in data_rows(tables[0]):
        if len(row) < 2:
            continue
        protos, ports = parse_ports(row[1])
        for tok in tokens(row[0]):
            n = normalize(tok)
            if n and n[0] == "host":
                rec.add(n[1], ports, protos)
            else:
                rejected.add(tok)
    if rejected:
        log(f"google: ignored {len(rejected)} tokens: {', '.join(sorted(rejected))}")
    return rec


def parse_static_list(text: str, source: str) -> Records:
    """Lines: host-or-CIDR[,ports[,protocol[,vendor]]]; ports/protocol
    ';'-separated. vendor (microsoft, apple, google) puts the entry in that
    vendor's files as well as the combined ones."""
    rec = Records(source)
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = [p.strip() for p in line.split(",")]
        n = normalize(parts[0])
        if not n:
            raise ValueError(f"{source}: invalid entry {parts[0]!r}")
        reason = too_broad(str(n[1]))
        if reason:
            raise ValueError(f"{source}: refused {parts[0]!r}: {reason}")
        ports = {p for p in parts[1].split(";") if p} if len(parts) > 1 else set()
        protos = {p.upper() for p in parts[2].split(";") if p} if len(parts) > 2 else set()
        rec.add(str(n[1]), ports, protos)
        if len(parts) > 3 and parts[3]:
            if parts[3].lower() not in VENDORS:
                raise ValueError(f"{source}: unknown vendor {parts[3]!r} for {parts[0]!r}")
            rec.vendor[str(n[1])] = parts[3].lower()
    return rec


# --------------------------------------------------------------------------
# Google IP ranges: goog.json minus cloud.json
# --------------------------------------------------------------------------

def _prefixes(doc: dict) -> list:
    out = []
    for p in doc.get("prefixes", []):
        v = p.get("ipv4Prefix") or p.get("ipv6Prefix")
        if v:
            out.append(ipaddress.ip_network(v))
    return out


def google_ip_ranges(goog_text: str, cloud_text: str) -> list:
    goog = _prefixes(json.loads(goog_text))
    cloud = _prefixes(json.loads(cloud_text))
    result = []
    for g in goog:
        pieces = [g]
        for c in cloud:
            if c.version != g.version or not c.overlaps(g):
                continue
            nxt = []
            for p in pieces:
                if p.subnet_of(c):
                    continue
                if c.subnet_of(p):
                    nxt.extend(p.address_exclude(c))
                else:
                    nxt.append(p)
            pieces = nxt
        result.extend(pieces)
    return collapse(result)


def collapse(nets) -> list:
    v4 = [n for n in nets if n.version == 4]
    v6 = [n for n in nets if n.version == 6]
    return list(ipaddress.collapse_addresses(v4)) + list(ipaddress.collapse_addresses(v6))


# --------------------------------------------------------------------------
# Previous state and guard
# --------------------------------------------------------------------------

CSV_FIELDS = ["source", "host", "ports", "protocol"]


def read_previous(out: Path) -> dict[str, list[dict]]:
    prev: dict[str, list[dict]] = {}
    f = out / "endpoints.csv"
    if f.exists():
        for row in csv.DictReader(io.StringIO(f.read_text(encoding="utf-8"))):
            row["vendor"] = row["source"]
            prev.setdefault(row["source"], []).append(row)
    return prev


def read_lines(path: Path) -> list[str]:
    if not path.exists():
        return []
    return [l.strip() for l in path.read_text(encoding="utf-8").splitlines()
            if l.strip() and not l.startswith("#")]


def guard(name: str, new_count: int, prev_count: int) -> str | None:
    """Return a problem description, or None when the new data is acceptable."""
    floor = MINIMUM.get(name, 1)
    if new_count < floor:
        return f"{name}: only {new_count} entries (minimum {floor})"
    if prev_count and new_count < GUARD_RATIO * prev_count:
        return f"{name}: {new_count} entries is below {int(GUARD_RATIO * 100)}% of previous {prev_count}"
    return None


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------

def sort_ips(entries) -> list[str]:
    nets = collapse({ipaddress.ip_network(e, strict=False) for e in entries})
    return [str(n) for n in nets]


def write_if_nonempty(path: Path, lines: list[str], problems: list[str]):
    """Entries only, no header: the file must not change unless entries do
    (the build time lives in last-run.txt)."""
    if not lines:
        problems.append(f"{path.name}: would be empty, previous file kept")
        return
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def diff_lines(old: list[str], new: list[str]) -> tuple[list[str], list[str]]:
    o, n = set(old), set(new)
    return sorted(n - o), sorted(o - n)


def endpoints_json(per_vendor: dict, all_rows: list[dict]) -> str:
    """Everything in one structured file. No timestamp, so the file changes
    only when content does (the run time is in last-run.txt)."""
    def entry(r):
        return {
            "host": r["host"],
            "type": "ip" if is_ip(r["host"]) else "fqdn",
            "ports": [p for p in r["ports"].split(";") if p],
            "protocols": [p for p in r["protocol"].split(";") if p],
            "source": r["source"],
        }

    doc = {"schema_version": 1, "vendors": {}}
    for v, d in per_vendor.items():
        doc["vendors"][v] = {
            "source_url": SOURCE_URLS[v],
            "fqdn": d["fqdn"],
            "domains": d["domains"],
            "ip": d["ip"],
            "endpoints": [entry(r) for r in sorted(d["rows"], key=lambda r: (is_ip(r["host"]), r["host"]))],
        }
    untagged = [r for r in all_rows if r.get("vendor") not in per_vendor]
    if untagged:
        doc["vendors"]["custom"] = {"endpoints": [entry(r) for r in sorted(untagged, key=lambda r: r["host"])]}
    if "google" in doc["vendors"]:
        doc["vendors"]["google"]["ip_note"] = (
            "Google publishes no IP ranges for Android Enterprise or FCM. These are "
            "goog.json minus cloud.json: broad, use only where an IP list is the sole option.")
    return json.dumps(doc, indent=2, sort_keys=False) + "\n"


def build(out: Path, fetch, sources_dir: Path, log=print, now=None) -> tuple[int, str]:
    out.mkdir(parents=True, exist_ok=True)
    now = now or dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    stamp = now.isoformat().replace("+00:00", "Z")
    prev = read_previous(out)
    problems: list[str] = []
    notes: list[str] = []
    status: dict[str, str] = {}
    final: dict[str, list[dict]] = {}

    def run_source(name: str, produce):
        prev_rows = prev.get(name, [])
        try:
            rec = produce()
            for entry in list(rec.items):
                reason = too_broad(entry)
                if reason:
                    del rec.items[entry]
                    notes.append(f"{name}: dropped {entry!r}: {reason}")
            rows = rec.rows()
            issue = guard(name, len(rows), len(prev_rows))
        except Exception as exc:  # noqa: BLE001
            rows, issue = [], f"{name}: {type(exc).__name__}: {exc}"
        if issue:
            problems.append(issue + ("; previous data kept" if prev_rows else "; no previous data"))
            final[name] = prev_rows
            status[name] = f"FAILED, kept previous ({len(prev_rows)})"
        else:
            final[name] = rows
            status.setdefault(name, f"ok ({len(rows)})")

    def microsoft():
        return parse_microsoft(fetch("microsoft"), log)

    def apple():
        page = fetch("apple")
        rec = parse_apple(page, log)
        ips = parse_apple_ips(page)
        if not any(i.startswith("17.") for i in ips):
            notes.append("apple: IP ranges not found on page, used built-in list")
            ips = APPLE_IPS_DEFAULT
        for ip in ips:
            rec.add(ip)
        return rec

    def google():
        try:
            rec = parse_google(fetch("google"), log)
        except Exception as exc:  # noqa: BLE001
            log(f"google: page fetch/parse failed: {exc}")
            rec = Records("google")
        if len(rec) < GOOGLE_FALLBACK_BELOW:
            notes.append(f"google: page parse gave {len(rec)} hosts, used sources/google-android.txt")
            rec = parse_static_list(
                (sources_dir / "google-android.txt").read_text(encoding="utf-8"), "google")
            status["google"] = f"FALLBACK ({len(rec)})"
        return rec

    run_source("microsoft", microsoft)
    run_source("apple", apple)
    run_source("google", google)

    custom_file = sources_dir / "custom-allow.txt"
    try:
        custom = parse_static_list(custom_file.read_text(encoding="utf-8"), "custom") \
            if custom_file.exists() else Records("custom")
        final["custom"] = custom.rows()
        status["custom"] = f"ok ({len(custom)})"
    except ValueError as exc:
        problems.append(f"{exc}; previous custom entries kept")
        final["custom"] = prev.get("custom", [])
        status["custom"] = f"FAILED, kept previous ({len(final['custom'])})"

    # Google IP ranges are kept outside endpoints.csv (separate file).
    old_gip = read_lines(out / "google" / "ip.txt")
    try:
        gip = []
        for n in google_ip_ranges(fetch("goog_json"), fetch("cloud_json")):
            reason = too_broad(str(n))
            if reason:
                notes.append(f"google-ip: dropped {n}: {reason}")
            else:
                gip.append(str(n))
        issue = guard("google-ip", len(gip), len(old_gip))
    except Exception as exc:  # noqa: BLE001
        gip, issue = [], f"google-ip: {type(exc).__name__}: {exc}"
    if issue:
        problems.append(issue + "; previous data kept")
        gip = old_gip
        status["google-ip"] = f"FAILED, kept previous ({len(old_gip)})"
    else:
        status["google-ip"] = f"ok ({len(gip)})"

    all_rows = [r for name in ("microsoft", "apple", "google", "custom") for r in final.get(name, [])]

    def lists(rows):
        hosts = sorted({r["host"] for r in rows if not is_ip(r["host"])})
        return hosts, sorted({to_domain(h) for h in hosts}), sort_ips(r["host"] for r in rows if is_ip(r["host"]))

    hosts, domains, ips = lists(all_rows)
    per_vendor = {}
    for v in VENDORS:
        rows = [r for r in all_rows if r.get("vendor") == v]
        v_hosts, v_domains, v_ips = lists(rows)
        if v == "google":
            v_ips = gip  # Google publishes no ranges for these services; goog.json minus cloud.json
        per_vendor[v] = {"rows": rows, "fqdn": v_hosts, "domains": v_domains, "ip": v_ips}

    tracked = {"fqdn.txt": hosts, "domains.txt": domains, "ip.txt": ips}
    for v, d in per_vendor.items():
        for kind in ("fqdn", "domains", "ip"):
            tracked[f"{v}/{kind}.txt"] = d[kind]
    old = {name: read_lines(out / name) for name in tracked}
    old_csv = [",".join(r[k] for k in CSV_FIELDS) for rows in prev.values() for r in rows]
    new_csv = [",".join(r.get(k, "") for k in CSV_FIELDS) for r in all_rows]

    for name, lines in tracked.items():
        (out / name).parent.mkdir(parents=True, exist_ok=True)
        write_if_nonempty(out / name, lines, problems)

    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=CSV_FIELDS, lineterminator="\n")
    w.writeheader()
    for r in sorted(all_rows, key=lambda r: (r["source"], is_ip(r["host"]), r["host"])):
        w.writerow({k: r.get(k, "") for k in CSV_FIELDS})
    if all_rows:
        (out / "endpoints.csv").write_text(buf.getvalue(), encoding="utf-8")
        (out / "endpoints.json").write_text(endpoints_json(per_vendor, all_rows), encoding="utf-8")

    # Commit message: added / removed entries. Subject counts the combined
    # host and IP lists plus Google IPs; the body also lists CSV row changes.
    body: list[str] = []
    n_add = n_rem = 0
    for name, before, new in (("fqdn.txt", old["fqdn.txt"], hosts), ("ip.txt", old["ip.txt"], ips),
                              ("google/ip.txt", old["google/ip.txt"], gip),
                              ("endpoints.csv", old_csv, new_csv)):
        added, removed = diff_lines(before, new)
        if name != "endpoints.csv":
            n_add += len(added)
            n_rem += len(removed)
        if added or removed:
            body.append(f"{name}:")
            body += [f"  + {x}" for x in added[:150]] + [f"  - {x}" for x in removed[:150]]
            if len(added) > 150 or len(removed) > 150:
                body.append("  (list truncated)")
    if n_add or n_rem:
        subject = f"Update endpoints: +{n_add} -{n_rem}"
    elif body or any(old[n] != l for n, l in tracked.items()):
        subject = "Update endpoints: ports, protocols or vendor lists changed"
    else:
        subject = f"Heartbeat {stamp}: no endpoint changes"
    if problems or notes:
        body += ["", "Problems:"] + [f"  {p}" for p in problems + notes]
    message = subject + ("\n\n" + "\n".join(body) if body else "") + "\n"

    run_lines = [f"last_run: {stamp}"] + [f"{k}: {v}" for k, v in status.items()]
    run_lines += [f"problem: {p}" for p in problems] + [f"note: {n}" for n in notes]
    (out / "last-run.txt").write_text("\n".join(run_lines) + "\n", encoding="utf-8")

    for line in run_lines:
        log(line)
    return (1 if problems or notes else 0), message


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", type=Path, default=ROOT / "output")
    ap.add_argument("--sources", type=Path, default=ROOT / "sources")
    ap.add_argument("--offline", type=Path, metavar="FIXTURE_DIR",
                    help="read pages from saved fixtures instead of the network")
    ap.add_argument("--commit-msg", type=Path, help="write a commit message here")
    args = ap.parse_args(argv)
    rc, message = build(args.out, make_fetcher(args.offline), args.sources)
    if args.commit_msg:
        args.commit_msg.write_text(message, encoding="utf-8")
    return rc


if __name__ == "__main__":
    sys.exit(main())
