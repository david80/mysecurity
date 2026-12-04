import unittest

from mysecurity import osv
from mysecurity.checks import homebrew, macos_config, macos_os, packages
from mysecurity.models import Severity
from mysecurity.util import version_key


class VersionKeyTest(unittest.TestCase):
    def test_ordering(self):
        self.assertLess(version_key("14.6.1"), version_key("14.8.9"))
        self.assertLess(version_key("2.10"), version_key("2.10.1"))
        self.assertLess(version_key("1.0.0rc1"), version_key("1.0.0"))
        self.assertLess(version_key("1.2.3-beta.1"), version_key("1.2.3"))
        self.assertEqual(version_key("1.0"), version_key("1.0.0"))
        self.assertLess(version_key("24.2"), version_key("26.2.0"))


class CvssTest(unittest.TestCase):
    def test_known_scores(self):
        self.assertEqual(osv.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(osv.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), 6.1)
        self.assertEqual(osv.cvss3_score("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"), 7.8)
        self.assertIsNone(osv.cvss3_score("garbage"))

    def test_severity_fallbacks(self):
        self.assertEqual(osv.severity_of({"database_specific": {"severity": "MODERATE"}}), Severity.MEDIUM)
        vector = {"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}
        self.assertEqual(osv.severity_of(vector), Severity.CRITICAL)
        self.assertEqual(osv.severity_of({}), Severity.MEDIUM)


def _vuln(vid, fixed, aliases=(), name="Jinja2", severity="HIGH"):
    return {
        "id": vid, "aliases": list(aliases), "summary": vid,
        "database_specific": {"severity": severity},
        "affected": [{"package": {"name": name, "ecosystem": "PyPI"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}] + [{"fixed": f} for f in fixed]}]}],
    }


class PackageSummaryTest(unittest.TestCase):
    def setUp(self):
        self.source = packages.Source("PyPI", "test", [], lambda n, v: ["pip", "install", f"{n}>={v}"])

    def test_alias_dedupe_and_target(self):
        vulns = [
            _vuln("PYSEC-1", ["2.10.1"], aliases=["CVE-2019-1", "GHSA-a"]),
            _vuln("GHSA-a", ["2.10.1"], aliases=["CVE-2019-1"]),
            _vuln("GHSA-b", ["2.11.3", "3.0.1"], aliases=["CVE-2020-2"], name="jinja2"),
        ]
        unique, target, unfixed = packages.summarize(self.source, "jinja2", "2.10", vulns)
        self.assertEqual([v["id"] for v in unique], ["GHSA-a", "GHSA-b"])
        self.assertEqual(target, "2.11.3")
        self.assertEqual(unfixed, [])

    def test_unfixed(self):
        finding = packages.package_finding(self.source, "jinja2", "2.10", [_vuln("GHSA-c", [])])
        self.assertIsNone(finding.fix)
        self.assertIn("수정 버전 없음", finding.title)

    def test_fix_command(self):
        finding = packages.package_finding(self.source, "jinja2", "2.10", [_vuln("GHSA-a", ["2.10.1"])])
        self.assertEqual(finding.fix.commands, [["pip", "install", "jinja2>=2.10.1"]])
        self.assertEqual(finding.severity, Severity.HIGH)
        self.assertEqual(finding.source, "OSV.dev (GitHub Advisory Database)")


APPLE_INDEX = """<table>
<tr><th>Name and information link</th><th>Available for</th><th>Release date</th></tr>
<tr><td><a href="/en-us/300">macOS Tahoe 26.2</a></td><td>macOS Tahoe</td><td>01 Nov 2026</td></tr>
<tr><td>HomeView 27.2 This update has no published CVE entries.</td><td>HomeView</td><td>01 Nov 2026</td></tr>
<tr><td><a href="/en-us/299">macOS Sequoia 15.8</a></td><td>macOS Sequoia</td><td>01 Oct 2026</td></tr>
<tr><td><a href="/en-us/298">macOS Golden Gate 27.0</a></td><td>Mac</td><td>01 Oct 2026</td></tr>
<tr><td><a href="/en-us/200">macOS Sonoma 14.8.9</a></td><td>macOS Sonoma</td><td>01 Aug 2026</td></tr>
<tr><td><a href="/en-us/150">macOS Sonoma 14.7</a></td><td>macOS Sonoma</td><td>01 Sep 2025</td></tr>
<tr><td><a href="/en-us/100">macOS Sonoma 14.6.1</a></td><td>macOS Sonoma</td><td>01 Aug 2024</td></tr>
<tr><td><a href="/en-us/90">iOS 18.1</a></td><td>iPhone</td><td>01 Aug 2024</td></tr>
</table>"""

SECURITY_PAGE = """<h2>macOS Sonoma 14.7</h2>
<h3>Kernel</h3><p>Available for: macOS Sonoma</p>
<p>Impact: An app may be able to execute code. Apple is aware of a report that this issue may have been exploited.</p>
<p>CVE-2026-10003: researcher</p>
<h3>WebKit</h3><p>Available for: macOS Sonoma</p><p>Impact: crash</p><p>CVE-2026-10002: researcher</p>"""

U = "https://support.apple.com/en-us/"
PAGES = {
    U + "300": ({"CVE-9", "CVE-5"}, set()), U + "299": ({"CVE-9"}, set()), U + "298": ({"CVE-8"}, set()),
    U + "200": ({"CVE-5"}, set()), U + "150": ({"CVE-2", "CVE-3"}, {"CVE-3"}), U + "100": ({"CVE-1"}, set()),
}


class MacOSOfficialTest(unittest.TestCase):
    def setUp(self):
        self.releases = macos_os.parse_index(APPLE_INDEX)

    def test_parse_index(self):
        self.assertEqual([r["version"] for r in self.releases], ["26.2", "15.8", "27.0", "14.8.9", "14.7", "14.6.1"])
        self.assertEqual(self.releases[3]["url"], U + "200")
        self.assertEqual(str(self.releases[3]["date"]), "2026-08-01")

    def test_parse_security_page(self):
        cves, exploited = macos_os.parse_security_page(SECURITY_PAGE)
        self.assertEqual(cves, {"CVE-2026-10002", "CVE-2026-10003"})
        self.assertEqual(exploited, {"CVE-2026-10003"})

    def test_missing_patches_with_kev(self):
        found = {f.id: f for f in macos_os.evaluate(self.releases, PAGES, "14.6.1", "27.0", {"CVE-5"})}
        patch = found["macos.os.patch"]
        self.assertEqual(patch.cves, ["CVE-2", "CVE-3", "CVE-5"])
        self.assertEqual(patch.exploited, ["CVE-3", "CVE-5"])  # Apple 공지의 악용 언급 + KEV
        self.assertEqual(patch.severity, Severity.CRITICAL)
        self.assertTrue(patch.fix.manual)
        self.assertIn("Apple 보안 공지", patch.source)

    def test_unsupported_line(self):
        eol = {f.id: f for f in macos_os.evaluate(self.releases, PAGES, "14.8.9", "27.0", {"CVE-9", "CVE-5"})}["macos.os.eol"]
        # CVE-5는 Sonoma 14.8.9에서도 고쳐졌으므로 제외, CVE-9만 남는다
        self.assertEqual(eol.exploited, ["CVE-9"])
        self.assertIn("Golden Gate 27.0까지", eol.detail)
        self.assertIn("Sonoma 14", eol.title)

    def test_supported_line(self):
        self.assertEqual(macos_os.evaluate(self.releases, PAGES, "15.8", None, set()), [])

    def test_max_installable(self):
        gdmf = {"PublicAssetSets": {"macOS": [
            {"ProductVersion": "14.8.9", "SupportedDevices": ["J613AP"]},
            {"ProductVersion": "27.2.1", "SupportedDevices": ["J613AP", "J700AP"]},
            {"ProductVersion": "26.7.3", "SupportedDevices": ["J613AP"]}]}}
        self.assertEqual(macos_os.max_installable(gdmf, "J613AP"), "27.2.1")
        self.assertIsNone(macos_os.max_installable(gdmf, "Mac-UNKNOWN"))


class KevTest(unittest.TestCase):
    def test_annotate_escalates(self):
        from unittest import mock
        from mysecurity import kev
        from mysecurity.models import Finding
        f = Finding(id="pkg.pypi.x", category="package", title="x", severity=Severity.MEDIUM,
                    cves=["CVE-1", "CVE-2"], source="OSV.dev (GitHub Advisory Database)")
        with mock.patch.object(kev, "catalog", return_value=frozenset({"CVE-2"})):
            self.assertIsNone(kev.annotate([f]))
        self.assertEqual(f.exploited, ["CVE-2"])
        self.assertEqual(f.severity, Severity.CRITICAL)
        self.assertIn("CISA KEV", f.source)

    def test_annotate_failure_reports(self):
        from unittest import mock
        from mysecurity import kev
        with mock.patch.object(kev, "catalog", side_effect=OSError("offline")):
            note = kev.annotate([])
        self.assertEqual(note.id, "error.kev")


class ConfigParsingTest(unittest.TestCase):
    def test_parse_listening(self):
        netstat = """Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)
tcp4       0      0  127.0.0.1.27897        *.*                    LISTEN
tcp4       0      0  *.22                   *.*                    LISTEN
tcp46      0      0  *.24809                *.*                    LISTEN
tcp4       0      0  192.168.0.5.50000      17.1.1.1.443           ESTABLISHED
"""
        self.assertEqual(macos_config.parse_listening(netstat), {22, 24809})


class HomebrewTest(unittest.TestCase):
    def test_summarize(self):
        data = {
            "formulae": [
                {"name": "openssl@3", "installed_versions": ["3.0.1"], "current_version": "3.4.0", "pinned": False},
                {"name": "jq", "installed_versions": ["1.6"], "current_version": "1.7", "pinned": False},
                {"name": "node@18", "installed_versions": ["18.0"], "current_version": "18.20", "pinned": True},
            ],
            "casks": [],
        }
        [finding] = homebrew.summarize(data)
        self.assertEqual(finding.severity, Severity.MEDIUM)
        self.assertEqual(finding.fix.commands, [["brew", "upgrade", "--formula", "openssl@3", "jq"]])
        self.assertIn("node@18", finding.detail)


if __name__ == "__main__":
    unittest.main()
