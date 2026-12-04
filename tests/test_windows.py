"""Windows 점검 로직 테스트. 판단 함수만 쓰므로 macOS에서도 돌아간다."""
import unittest
from datetime import date

from mysecurity import runner
from mysecurity.checks import windows_config, windows_update, winget
from mysecurity.models import Severity
from mysecurity.util import encode_powershell, ps, ps_body

SECURE = {
    "firewall": [{"name": "Domain", "enabled": "True"}, {"name": "Private", "enabled": "True"},
                 {"name": "Public", "enabled": "True"}],
    "defender": {"realtime": True, "antivirus": True, "signature_age": 0},
    "antivirus": [{"name": "Windows Defender", "state": 397568}],
    "uac": 1, "uac_prompt": 5, "smb1_server": False, "smb1_client": False, "rdp_deny": 1, "rdp_nla": 1,
    "guest": {"name": "Guest", "enabled": False, "sid": "S-1-5-21-1-501"},
    "system_drive": "C:", "bitlocker": 1, "wu_service": "Manual", "wu_noauto": None, "smartscreen": None,
    "listening": [{"port": 135, "process": "svchost"}, {"port": 445, "process": "System"}],
}


class WindowsConfigTest(unittest.TestCase):
    def test_secure_pc_has_no_findings(self):
        self.assertEqual(windows_config.evaluate(SECURE), [])

    def test_insecure_pc(self):
        status = {**SECURE,
                  "firewall": [{"name": "Domain", "enabled": "True"}, {"name": "Public", "enabled": "False"}],
                  "defender": {"realtime": False, "antivirus": True, "signature_age": 10},
                  "antivirus": [{"name": "Windows Defender", "state": 393472}],
                  "uac": 0, "smb1_server": True, "rdp_deny": 0, "rdp_nla": 0,
                  "guest": {"name": "Guest", "enabled": True, "sid": "S-1-5-21-1-501"},
                  "bitlocker": 2, "wu_service": "Disabled", "wu_noauto": 1, "smartscreen": "Off",
                  "listening": [{"port": 135, "process": "svchost"}, {"port": 8080, "process": "node"}]}
        found = {f.id: f for f in windows_config.evaluate(status)}
        self.assertEqual(found["windows.config.antivirus"].severity, Severity.CRITICAL)
        self.assertEqual(found["windows.config.firewall"].severity, Severity.HIGH)
        self.assertIn("Public", found["windows.config.firewall"].fix.undo[0][-1])
        self.assertEqual(found["windows.config.bitlocker"].severity, Severity.HIGH)
        self.assertTrue(found["windows.config.uac"].fix.needs_restart)
        self.assertEqual(found["windows.config.smb1"].severity, Severity.HIGH)
        self.assertIn("windows.config.rdp_nla", found)
        self.assertIn("S-1-5-21-1-501", ps_body(found["windows.config.guest"].fix.commands[0]))
        self.assertIn("windows.config.wu_service", found)
        self.assertIn("windows.config.wu_policy", found)
        self.assertIn("windows.config.smartscreen", found)
        self.assertIn("8080", found["windows.config.listening"].detail)
        self.assertNotIn("windows.config.defender_signature", found)  # 실시간 보호가 꺼진 게 먼저
        self.assertTrue(all(f.fix.admin for f in found.values() if f.fix and not f.fix.manual))

    def test_third_party_antivirus_counts(self):
        status = {**SECURE, "defender": {"realtime": False, "antivirus": False, "signature_age": 99},
                  "antivirus": [{"name": "V3 Lite", "state": 266240}]}
        self.assertEqual(windows_config.evaluate(status), [])


def _row(cve, release, fixed, severity="Important", hotpatch=None):
    kbs = [{"articleName": "5000001", "downloadName": "Security Update", "fixedBuildNumber": fixed}]
    if hotpatch:
        kbs.append({"articleName": "5000002", "downloadName": "Security Hotpatch Update", "fixedBuildNumber": hotpatch})
    return {"cveNumber": cve, "releaseNumber": release, "releaseDate": f"{release}-10T07:00:00-07:00",
            "severity": severity, "kbArticles": kbs}


class WindowsUpdateTest(unittest.TestCase):
    ROWS = [
        _row("CVE-3", "2026-11", "10.0.26100.9168", "Critical", hotpatch="10.0.26100.9106"),
        _row("CVE-2", "2026-10", "10.0.26100.8800"),
        _row("CVE-1", "2026-09", "10.0.26100.8500"),
        _row("CVE-X", "2026-11", "10.0.26200.9168"),  # 다른 빌드 계열
    ]

    def test_fixed_ubr_ignores_hotpatch_and_other_builds(self):
        self.assertEqual(windows_update.fixed_ubr(self.ROWS[0], 26100), 9168)
        self.assertIsNone(windows_update.fixed_ubr(self.ROWS[3], 26100))

    def test_missing_cves_by_build(self):
        f = windows_update.evaluate_patches(self.ROWS, 26100, 8600, {"CVE-3"}, [], "Windows 11 Pro 24H2")
        self.assertEqual(f.cves, ["CVE-2", "CVE-3"])
        self.assertEqual(f.exploited, ["CVE-3"])
        self.assertEqual(f.severity, Severity.CRITICAL)
        self.assertTrue(f.fix.admin and f.fix.needs_restart)
        self.assertTrue(f.detail.startswith("2026-11"))

    def test_up_to_date(self):
        self.assertIsNone(windows_update.evaluate_patches(self.ROWS, 26100, 9168, set(), [], "W"))

    def test_pending_only(self):
        f = windows_update.evaluate_patches([], 26100, 9168, set(), [{"title": "Defender", "severity": "Critical"}], "W")
        self.assertEqual(f.severity, Severity.HIGH)



RELEASE_INFO = """
<table><tr><th>Version</th><th>Servicing option</th><th>Availability date</th>
<th>End of updates: Home, Pro, Pro Education, and Pro for Workstations</th>
<th>End of updates: Enterprise, Education, IoT Enterprise, and Enterprise multi-session</th>
<th>Latest update</th><th>Latest revision date</th><th>Latest build</th></tr>
<tr><td>25H2</td><td>General Availability Channel</td><td>2025-09-30</td><td>2027-10-12</td><td>2028-10-10</td><td>2026-11 B</td><td>2026-11-10</td><td>26200.9974</td></tr>
<tr><td>24H2</td><td>General Availability Channel</td><td>2024-10-01</td><td>End of updates</td><td>2027-10-12</td><td>2026-11 B</td><td>2026-11-10</td><td>26100.9974</td></tr>
</table>
<table><tr><th>Version</th><th>Servicing option</th><th>Availability date</th><th>Mainstream support end date</th>
<th>Extended support end date</th><th>Latest update</th><th>Latest revision date</th><th>Latest build</th></tr>
<tr><td>24H2</td><td>Long-Term Servicing Channel (LTSC)</td><td>2024-10-01</td><td>2029-10-09</td><td>2034-10-10</td><td>2026-11 B</td><td>2026-11-10</td><td>26100.9974</td></tr>
<tr><td>2021 (21H2)</td><td>Long-Term Servicing Channel (LTSC)</td><td>2021-11-16</td><td>2027-01-12</td><td>2032-01-13 (IoT Enterprise only)</td><td>x</td><td>x</td><td>19044.7850</td></tr>
<tr><td>2019 (1809)</td><td>Long-Term Servicing Channel (LTSC)</td><td>2018-11-13</td><td>End of updates</td><td>2029-01-09</td><td>x</td><td>x</td><td>17763.9488</td></tr>
</table>
<table><tr><th>Servicing option</th><th>Build</th></tr><tr><td>history</td><td>26100.1</td></tr></table>
"""


class WindowsReleaseInfoTest(unittest.TestCase):
    def setUp(self):
        self.rows = windows_update.parse_release_info(RELEASE_INFO)

    def end(self, build, edition):
        return windows_update.end_of_updates(windows_update.select_release(self.rows, build, edition), edition)

    def test_parse_summary_tables_only(self):
        self.assertEqual(len(self.rows), 5)

    def test_end_of_updates_by_edition(self):
        self.assertEqual(self.end(26100, "Professional"), "End of updates")
        self.assertEqual(self.end(26100, "ProfessionalEducation"), "End of updates")  # Pro Education은 Home·Pro 쪽
        self.assertEqual(self.end(26100, "Enterprise"), "2027-10-12")
        self.assertEqual(self.end(26100, "Education"), "2027-10-12")
        self.assertEqual(self.end(26100, "EnterpriseS"), "2029-10-09")  # LTSC 2024 연장 지원은 IoT 전용
        self.assertEqual(self.end(26100, "IoTEnterpriseS"), "2034-10-10")
        self.assertEqual(self.end(19044, "EnterpriseS"), "2027-01-12")
        self.assertEqual(self.end(17763, "EnterpriseS"), "2029-01-09")  # LTSC 2019는 연장 지원
        self.assertIsNone(windows_update.select_release(self.rows, 12345, "Core"))

    def test_eol_findings(self):
        today = date(2026, 12, 4)
        row = windows_update.select_release(self.rows, 26100, "Professional")
        ended = windows_update.evaluate_eol(row, "Windows 11 Pro 24H2", "Professional", today)
        self.assertEqual(ended.severity, Severity.HIGH)
        self.assertEqual(ended.source, "Microsoft Learn Windows 릴리스 정보")
        self.assertIsNone(windows_update.evaluate_eol(row, "Windows 11 Enterprise 24H2", "Enterprise", today))
        soon = windows_update.evaluate_eol(row, "W", "Enterprise", date(2027, 9, 1))
        self.assertEqual(soon.severity, Severity.LOW)
        self.assertIsNone(windows_update.evaluate_eol(None, "W", "Core", today))

    def test_latest_build_in_patch_detail(self):
        f = windows_update.evaluate_patches(WindowsUpdateTest.ROWS, 26100, 8600, set(), [], "W", "26100.9974")
        self.assertIn("Microsoft 공식 최신 빌드: 26100.9974 (이 PC: 26100.8600)", f.detail)
        self.assertIn("MSRC", f.source)


WINGET_KO = "\r-\r\\\r|\r \r" + """이름                         ID                           버전          사용 가능     원본
----------------------------------------------------------------------------------------------
Google Chrome                Google.Chrome                130.0.6723.70 131.0.6778.86 winget
7-Zip 23.01 (x64)            7zip.7zip                    23.01         24.08         winget
카카오톡                     Kakao.KakaoTalk              4.1.0         4.2.1         winget
2 업그레이드를 사용할 수 있습니다.

다음 패키지는 업그레이드할 수 있지만 명시적 대상 지정이 필요합니다:
이름     ID          버전   사용 가능 원본
---------------------------------------------
Discord  Discord.Discord 1.0 2.0     winget
"""


class WingetTest(unittest.TestCase):
    def test_parse_korean_table(self):
        rows = winget.parse_upgrade_table(WINGET_KO)
        self.assertEqual([r["id"] for r in rows], ["Google.Chrome", "7zip.7zip", "Kakao.KakaoTalk"])
        self.assertEqual(rows[0]["name"], "Google Chrome")
        self.assertEqual(rows[1]["available"], "24.08")

    def test_summarize(self):
        [f] = winget.summarize(winget.parse_upgrade_table(WINGET_KO))
        self.assertEqual(f.severity, Severity.MEDIUM)
        self.assertEqual(len(f.fix.commands), 3)
        self.assertFalse(f.fix.stop_on_error)


class RunnerTest(unittest.TestCase):
    def test_collect_results(self):
        out = []
        codes = runner._collect_results(["hello", "##RESULT 0 0", "", "boom", "##RESULT 2 5"], 3, out.append)
        self.assertEqual(codes, [0, 1, 5])  # 결과가 없는 1번은 실패로 본다
        self.assertEqual(out, ["hello", "boom"])

    def test_windows_script_quotes_and_markers(self):
        script = runner.windows_admin_script([[ps("Get-Date")], [["winget", "upgrade", "--id", "O'Brien.App"]]],
                                             r"C:\Users\홍 길동\fix.log")
        self.assertIn(r"$log = 'C:\Users\홍 길동\fix.log'", script)
        self.assertIn("'O''Brien.App'", script)
        self.assertIn("'##RESULT 1 ' + $code | Log", script)

    def test_encode_powershell_round_trip(self):
        import base64
        cmd = encode_powershell(ps("Write-Output '한글'"))
        decoded = base64.b64decode(cmd[-1]).decode("utf-16-le")
        self.assertEqual(cmd[-2], "-EncodedCommand")
        self.assertTrue(decoded.endswith("Write-Output '한글'"))
        self.assertEqual(encode_powershell(["winget", "upgrade"]), ["winget", "upgrade"])


if __name__ == "__main__":
    unittest.main()
