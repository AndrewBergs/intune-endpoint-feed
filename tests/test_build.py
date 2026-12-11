"""Parser and safety tests against page snapshots in tests/fixtures/.

Run: python -m unittest discover -s tests -v

When a vendor page changes, refresh the fixture (see README) and update the
expected sets below on purpose, after checking the new entries are real.
"""

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import build  # noqa: E402

FIX = ROOT / "tests" / "fixtures"
QUIET = lambda *_a, **_k: None  # noqa: E731


def read(name):
    return (FIX / name).read_text(encoding="utf-8")


# Microsoft entries found only in the page tables (or DHA prose), not in the
# consolidated list. Snapshot 2026-12-10. Anything else here means junk leaked.
MS_TABLE_ONLY_HOSTS = {
    "*.aria.microsoft.com", "*.officeconfig.msocdn.com", "*.prod.do.dsp.mp.microsoft.com",
    "account.live.com", "alcdn.msauth.net",
    "amsua0101-remoteassistservice-pubsub.webpubsub.azure.com", "c.s-microsoft.com",
    "cdn.storeedgefd.dsx.mp.microsoft.com", "enterpriseenrollment.manage.microsoft.com",
    "gcc.relay.remotehelp.microsoft.com", "gcc.remotehelp.microsoft.com",
    "imeswda-afd-hotfix.manage.microsoft.com", "imeswda-afd-primary.manage.microsoft.com",
    "imeswda-afd-secondary.manage.microsoft.com", "imeswdb-afd-hotfix.manage.microsoft.com",
    "imeswdb-afd-primary.manage.microsoft.com", "imeswdb-afd-secondary.manage.microsoft.com",
    "imeswdc-afd-hotfix.manage.microsoft.com", "imeswdc-afd-primary.manage.microsoft.com",
    "imeswdc-afd-secondary.manage.microsoft.com", "intunecdnpeasd.manage.microsoft.com",
    "intunemaape6.ncus.attest.azure.net", "js.monitor.azure.com",
    "macsidecar.manage.microsoft.com", "macsidecarap.manage.microsoft.com",
    "macsidecareu.manage.microsoft.com", "mmcswdc01.blob.core.windows.net",
    "mmcswdc02.blob.core.windows.net", "remoteassistance.support.services.microsoft.com",
    "remoteassistanceweb-gcc.usgov.communication.azure.us", "sin.notify.windows.com",
    "sinwns1011421.wns.windows.com", "swda01-mscdn.manage.microsoft.com",
    "swda02-mscdn.manage.microsoft.com", "swdb01-mscdn.manage.microsoft.com",
    "swdb02-mscdn.manage.microsoft.com", "swdc01-mscdn.manage.microsoft.com",
    "swdc02-mscdn.manage.microsoft.com", "swdd01-mscdn.manage.microsoft.com",
    "swdd02-mscdn.manage.microsoft.com", "swdin01-mscdn.manage.microsoft.com",
    "swdin02-mscdn.manage.microsoft.com", "v10c.events.data.microsoft.com",
}
MS_TABLE_ONLY_IPS = {"172.208.170.0/25", "74.241.231.0/25", "74.242.184.128/25"}


class TestFixturesClean(unittest.TestCase):
    """Saved vendor pages carry the vendors' own browser API keys in their
    JavaScript. They must be redacted before commit (see README), or GitHub
    secret scanning raises alerts on this public repository."""

    def test_no_api_keys(self):
        import re
        pattern = re.compile(r"AIza[0-9A-Za-z_-]{35}|AKIA[0-9A-Z]{16}|gh[pousr]_[0-9A-Za-z]{36}")
        for f in FIX.iterdir():
            self.assertIsNone(pattern.search(f.read_text(encoding="utf-8")), f.name)


class TestNormalize(unittest.TestCase):
    def n(self, tok, tlds=None):
        r = build.normalize(tok, tlds)
        return r and str(r[1])

    def test_cidr_kept_before_slash_handling(self):
        self.assertEqual(self.n("13.107.219.0/24"), "13.107.219.0/24")
        self.assertEqual(self.n("2620:1ec:4a::/47"), "2620:1ec:4a::/47")

    def test_scheme_and_path(self):
        self.assertEqual(self.n("https://foo.example.com/x"), "foo.example.com")
        self.assertEqual(self.n("enterprise.google.com/android/*"), "enterprise.google.com")

    def test_typo_and_case(self):
        self.assertEqual(self.n("swdc02-mscdn.manage.microsoft&lt;.com"),
                         "swdc02-mscdn.manage.microsoft.com")
        self.assertEqual(self.n("EnterpriseEnrollment.manage.microsoft.com"),
                         "enterpriseenrollment.manage.microsoft.com")

    def test_junk_rejected(self):
        for tok in ("accounts.google.[country]", "accounts.google.com.*", "powershell.exe",
                    "AzureFrontDoor.MicrosoftSecurity", "Endpoints:", "winget", "[PackageId]"):
            self.assertIsNone(build.normalize(tok, build.MS_TLDS if "." in tok else None), tok)
        self.assertIsNone(build.normalize("Test.ps1", build.MS_TLDS))

    def test_to_domain(self):
        self.assertEqual(build.to_domain("*.manage.microsoft.com"), "manage.microsoft.com")
        self.assertEqual(build.to_domain("macsidecar*.manage.microsoft.com"), "manage.microsoft.com")
        self.assertEqual(build.to_domain("imeswd*-afd-*.manage.microsoft.com"), "manage.microsoft.com")
        self.assertEqual(build.to_domain("graph.microsoft.com"), "graph.microsoft.com")

    def test_parse_ports(self):
        self.assertEqual(build.parse_ports("TCP: 80, 443"), ({"TCP"}, {"80", "443"}))
        self.assertEqual(build.parse_ports("TCP/443,5228–5230"), ({"TCP"}, {"443", "5228-5230"}))
        self.assertEqual(build.parse_ports("UDP/123"), ({"UDP"}, {"123"}))


class TestTooBroad(unittest.TestCase):
    def test_refused(self):
        for e in ("0.0.0.0/0", "10.0.0.0/8", "192.168.1.0/24", "16.0.0.0/7", "::/0",
                  "2000::/3", "fd00::/8", "*.com", "*.*.com", "x*.com", "*.co.uk"):
            self.assertIsNotNone(build.too_broad(e), e)

    def test_kept(self):
        for e in ("17.0.0.0/8", "2620:149::/32", "13.107.219.0/24", "*.manage.microsoft.com",
                  "*.icloud.com.cn", "aka.ms", "macsidecar*.manage.microsoft.com"):
            self.assertIsNone(build.too_broad(e), e)

    def test_custom_list_refuses_broad(self):
        with self.assertRaises(ValueError):
            build.parse_static_list("*.com\n", "custom")

    def test_vendor_source_drops_and_reports(self):
        tmp = Path(tempfile.mkdtemp())
        try:
            page = read("microsoft.html").replace(
                "<code>*.manage.microsoft.com</code>", "<code>*.manage.microsoft.com</code><br><code>0.0.0.0/0</code>", 1)
            fetch = build.make_fetcher(FIX)
            rc, msg = build.build(tmp, lambda k: page if k == "microsoft" else fetch(k),
                                  ROOT / "sources", log=QUIET)
            self.assertEqual(rc, 1)
            self.assertNotIn("0.0.0.0/0", build.read_lines(tmp / "ip.txt"))
            self.assertIn("0.0.0.0/0", msg)
        finally:
            shutil.rmtree(tmp)


class TestMicrosoft(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        page = read("microsoft.html")
        cls.rec = build.parse_microsoft(page, QUIET)
        cls.cons_hosts, cls.cons_ips = build.ms_consolidated(page)
        cls.hosts = {e for e in cls.rec.items if not build.is_ip(e)}
        cls.ips = {e for e in cls.rec.items if build.is_ip(e)}

    def test_consolidated_sizes(self):
        self.assertGreater(len(self.cons_hosts), 100)
        self.assertGreater(len(self.cons_ips), 80)

    def test_consolidated_fully_included(self):
        self.assertEqual((self.cons_hosts | self.cons_ips) - set(self.rec.items), set())

    def test_host_residual_is_exactly_table_only(self):
        self.assertEqual(self.hosts - self.cons_hosts, MS_TABLE_ONLY_HOSTS)

    def test_ip_residual_is_exactly_three(self):
        self.assertEqual(self.ips - self.cons_ips, MS_TABLE_ONLY_IPS)

    def test_ipv6_present(self):
        self.assertEqual(len([i for i in self.ips if ":" in i]), 3)

    def test_ports_from_tables(self):
        ports, protos = self.rec.items["*.manage.microsoft.com"]
        self.assertEqual((ports, protos), ({"80", "443"}, {"TCP"}))


class TestApple(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rec = build.parse_apple(read("apple.html"), QUIET)

    def test_count(self):
        self.assertGreaterEqual(len(self.rec), build.MINIMUM["apple"])

    def test_key_hosts(self):
        for h in ("*.push.apple.com", "mdmenrollment.apple.com", "deviceenrollment.apple.com",
                  "iprofiles.apple.com", "gdmf.apple.com", "*.itunes.apple.com",
                  "*.mzstatic.com", "*.cdn-apple.com", "*.icloud.com", "crl3.digicert.com",
                  "ocsp.digicert.com", "apple-relay.cloudflare.com", "*.apple-dns.net",
                  "token.safebrowsing.apple"):
            self.assertIn(h, self.rec.items, h)

    def test_push_ports(self):
        self.assertEqual(self.rec.items["*.push.apple.com"][0], {"443", "80", "5223", "2197"})

    def test_ip_ranges(self):
        self.assertEqual(build.parse_apple_ips(read("apple.html")), build.APPLE_IPS_DEFAULT)

    def test_no_header_rows(self):
        self.assertNotIn("hosts", self.rec.items)


class TestGoogle(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rec = build.parse_google(read("google.html"), QUIET)

    def test_count(self):
        self.assertGreaterEqual(len(self.rec), build.GOOGLE_FALLBACK_BELOW)

    def test_devices_table_hosts(self):
        for h in ("play.google.com", "m.google.com", "*.googleapis.com", "mtalk.google.com",
                  "alt8-mtalk.google.com", "time.google.com", "connectivitycheck.gstatic.com",
                  "ota-cache3.googlezip.net", "device-provisioning.googleapis.com"):
            self.assertIn(h, self.rec.items, h)

    def test_consoles_table_and_purpose_column_skipped(self):
        for h in ("androidmanagement.googleapis.com", "crl.pki.goog", "gstatic.com",
                  "accounts.youtube.com"):
            self.assertNotIn(h, self.rec.items, h)

    def test_ports(self):
        self.assertEqual(self.rec.items["time.google.com"], ({"123"}, {"UDP"}))
        self.assertIn("5235", self.rec.items["fcm-xmpp.googleapis.com"][0])

    def test_static_fallback_matches_snapshot(self):
        static = build.parse_static_list(
            (ROOT / "sources" / "google-android.txt").read_text(encoding="utf-8"), "google")
        self.assertEqual(set(static.items), set(self.rec.items))


class TestGoogleIp(unittest.TestCase):
    def test_subtraction(self):
        goog = '{"prefixes":[{"ipv4Prefix":"10.0.0.0/8"},{"ipv6Prefix":"2001:db8::/32"}]}'
        cloud = '{"prefixes":[{"ipv4Prefix":"10.128.0.0/9"},{"ipv6Prefix":"2001:db8::/32"}]}'
        self.assertEqual([str(n) for n in build.google_ip_ranges(goog, cloud)], ["10.0.0.0/9"])

    def test_fixture_no_overlap_with_cloud(self):
        import ipaddress, json
        result = build.google_ip_ranges(read("goog.json"), read("cloud.json"))
        cloud = build._prefixes(json.loads(read("cloud.json")))
        self.assertGreater(len(result), build.MINIMUM["google-ip"])
        for r in result[:50]:
            self.assertFalse(any(r.version == c.version and r.overlaps(c) for c in cloud), r)


class TestBuild(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.out = self.tmp / "output"
        self.fetch = build.make_fetcher(FIX)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def run_build(self, fetch=None):
        return build.build(self.out, fetch or self.fetch, ROOT / "sources", log=QUIET)

    def test_first_run_ok(self):
        rc, msg = self.run_build()
        self.assertEqual(rc, 0, msg)
        fqdn = build.read_lines(self.out / "fqdn.txt")
        ip = build.read_lines(self.out / "ip.txt")
        self.assertIn("*.manage.microsoft.com", fqdn)
        self.assertIn("graph.microsoft.com", fqdn)
        self.assertIn("17.0.0.0/8", ip)
        self.assertIn("2620:149::/32", ip)
        self.assertNotIn("*.manage.microsoft.com", build.read_lines(self.out / "domains.txt"))
        self.assertFalse((self.out / "ip-google.txt").exists())
        ms = build.read_lines(self.out / "microsoft" / "fqdn.txt")
        self.assertIn("graph.microsoft.com", ms)  # custom entry tagged microsoft
        self.assertNotIn("*.push.apple.com", ms)
        self.assertIn("*.push.apple.com", build.read_lines(self.out / "apple" / "fqdn.txt"))
        self.assertIn("17.0.0.0/8", build.read_lines(self.out / "apple" / "ip.txt"))
        self.assertNotIn("17.0.0.0/8", build.read_lines(self.out / "microsoft" / "ip.txt"))
        self.assertGreater(len(build.read_lines(self.out / "google" / "ip.txt")), 20)
        self.assertIn("manage.microsoft.com", build.read_lines(self.out / "microsoft" / "domains.txt"))
        doc = json.loads((self.out / "endpoints.json").read_text())
        self.assertEqual(set(doc["vendors"]), {"microsoft", "apple", "google"})
        push = next(e for e in doc["vendors"]["apple"]["endpoints"] if e["host"] == "*.push.apple.com")
        self.assertEqual(push["ports"], ["80", "443", "2197", "5223"])
        self.assertEqual(sorted(doc["vendors"]["microsoft"]["fqdn"]), ms)
        self.assertIn("last_run:", (self.out / "last-run.txt").read_text())
        self.assertTrue(msg.startswith("Update endpoints: +"))

    def test_second_run_is_heartbeat(self):
        self.run_build()
        first = {str(f): f.read_bytes() for f in self.out.rglob("*") if f.is_file()}
        rc, msg = self.run_build()
        self.assertEqual(rc, 0)
        self.assertTrue(msg.startswith("Heartbeat"), msg)
        changed = {f.name for f in self.out.rglob("*") if f.is_file() and f.read_bytes() != first.get(str(f))}
        self.assertTrue(changed <= {"last-run.txt"}, changed)

    def test_failed_source_keeps_previous_and_fails(self):
        self.run_build()
        before = (self.out / "fqdn.txt").read_text()

        def broken(key):
            if key == "apple":
                raise RuntimeError("HTTP 503")
            return self.fetch(key)

        rc, msg = self.run_build(broken)
        self.assertEqual(rc, 1)
        self.assertEqual((self.out / "fqdn.txt").read_text(), before)
        self.assertIn("apple", msg)

    def test_shrunk_source_rejected(self):
        self.run_build()
        page = read("microsoft.html")
        # Keep the consolidated list, drop everything before it (all the tables)
        # and the second <pre> block (IPs): the source shrinks below 70%.
        start = page.find('<h3 id="intune-core-service"')
        cons = page.find(build.MS_CONSOLIDATED)
        second_pre = page.find("<pre", page.find("</pre>", cons))
        cut = page[:start] + page[cons:second_pre] + page[page.find(build.MS_END):]

        def shrunk(key):
            return cut if key == "microsoft" else self.fetch(key)

        rc, _ = self.run_build(shrunk)
        self.assertEqual(rc, 1)
        self.assertIn("13.107.219.0/24", build.read_lines(self.out / "ip.txt"))
        self.assertIn("FAILED", (self.out / "last-run.txt").read_text())

    def test_guard(self):
        self.assertIsNone(build.guard("microsoft", 100, 120))
        self.assertIsNotNone(build.guard("microsoft", 83, 120))
        self.assertIsNotNone(build.guard("microsoft", 10, 0))

    def test_google_page_down_uses_static_list(self):
        def no_google(key):
            if key == "google":
                raise RuntimeError("HTTP 500")
            return self.fetch(key)

        rc, msg = self.run_build(no_google)
        self.assertEqual(rc, 1)  # fallback is reported
        self.assertIn("mtalk.google.com", build.read_lines(self.out / "fqdn.txt"))
        self.assertIn("FALLBACK", (self.out / "last-run.txt").read_text())


if __name__ == "__main__":
    unittest.main()
