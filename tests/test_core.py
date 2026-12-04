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


def _release(version, date, cves, exploited=()):
    return {"UpdateName": f"macOS {version}", "ProductVersion": version, "ReleaseDate": date,
            "SecurityInfo": f"https://support.apple.com/{version}",
            "CVEs": {c: c in exploited for c in cves}, "ActivelyExploitedCVEs": list(exploited)}


FEED = {
    "OSVersions": [
        {"OSVersion": "Tahoe 26", "Latest": {"ProductVersion": "26.2", "ReleaseDate": "2026-11-01"},
         "SecurityReleases": [_release("26.2", "2026-11-01", ["CVE-9", "CVE-5"], ["CVE-9"]),
                              _release("26.1", "2026-07-01", ["CVE-4"])]},
        {"OSVersion": "Sequoia 15", "Latest": {"ProductVersion": "15.8", "ReleaseDate": "2026-11-01"},
         "SecurityReleases": []},
        {"OSVersion": "Sonoma 14", "Latest": {"ProductVersion": "14.8.9", "ReleaseDate": "2026-08-01"},
         "SecurityReleases": [_release("14.8.9", "2026-08-01", ["CVE-5"]),
                              _release("14.7", "2025-09-01", ["CVE-2", "CVE-3"], ["CVE-3"]),
                              _release("14.6.1", "2024-08-01", ["CVE-1"])]},
        {"OSVersion": "Ventura 13", "Latest": {"ProductVersion": "13.7.8", "ReleaseDate": "2025-08-01"},
         "SecurityReleases": []},
    ],
    "Models": {"Mac15,12": {"MarketingName": "MacBook Air (M3)", "OSVersions": [26, 15, 14]}},
}


class MacOSFeedTest(unittest.TestCase):
    def test_missing_patches(self):
        patch = {f.id: f for f in macos_os.evaluate(FEED, "14.6.1", "Mac15,12")}["macos.os.patch"]
        self.assertEqual(patch.cves, ["CVE-2", "CVE-3", "CVE-5"])
        self.assertEqual(patch.exploited, ["CVE-3"])
        self.assertEqual(patch.severity, Severity.CRITICAL)

    def test_supported_line_is_not_eol(self):
        ids = {f.id for f in macos_os.evaluate(FEED, "14.8.9", "Mac15,12")}
        self.assertEqual(ids, set())

    def test_eol_excludes_cves_patched_in_same_line(self):
        feed = {**FEED, "OSVersions": [{"OSVersion": "Golden Gate 27", "Latest": {"ProductVersion": "27.0",
                                        "ReleaseDate": "2026-10-01"}, "SecurityReleases": []}] + FEED["OSVersions"]}
        eol = {f.id: f for f in macos_os.evaluate(feed, "14.8.9", "Mac15,12")}["macos.os.eol"]
        # CVE-5는 Sonoma 14.8.9에서도 고쳐졌으므로 제외, CVE-9만 남는다
        self.assertEqual(eol.exploited, ["CVE-9"])
        self.assertIn("Tahoe 26까지", eol.detail)

    def test_patch_fix_opens_software_update(self):
        patch = {f.id: f for f in macos_os.evaluate(FEED, "14.6.1", "Mac15,12")}["macos.os.patch"]
        self.assertTrue(patch.fix.manual)
        self.assertIn("Software-Update", patch.fix.commands[0][1])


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
