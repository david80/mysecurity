"""CI 전용: GitHub Windows 러너에서 Windows 점검의 각 단계를 실제로 실행해 본다.

러너는 Windows Server라서 일반 점검(scan)에서는 'Windows 보안 업데이트(CVE)' 항목이 건너뛰어진다.
그래서 같은 계열의 Windows 11(24H2, 빌드 26100)로 간주해 MSRC·Microsoft Learn 조회를 실행하고,
PowerShell 상태 수집, Windows Update 검색, 관리자 권한 실행 경로, 한글 출력 처리를 함께 확인한다.
러너는 이미 관리자 권한이고 UAC 확인 창이 없으므로 RunAs 실행 경로를 그대로 시험할 수 있다.
"""
import subprocess
import sys
import tempfile
import traceback
from pathlib import Path

if sys.platform != "win32":
    # 다른 OS에서 실행하면 관리자 권한 요청 단계가 그 OS의 암호 창을 띄우므로 바로 끝낸다
    sys.exit("Windows 전용 CI 스크립트입니다.")

# 'python scripts/ci/windows_probe.py'로 실행하면 sys.path에 저장소 루트가 없으므로 추가한다
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from mysecurity import runner  # noqa: E402
from mysecurity.checks import windows_config, windows_update, winget  # noqa: E402
from mysecurity.system import is_admin, windows_version  # noqa: E402
from mysecurity.util import http_text, powershell_json, ps, run  # noqa: E402

PROXY_BUILD = 26100  # Windows 11 24H2 (Windows Server 2025와 같은 빌드 계열)
PROXY_UBR = 1742     # 24H2 출시 직후 빌드: 미적용 CVE 계산과 MSRC 페이지 넘김을 실제로 거치게 한다

# (결과: True 성공 / False 실패 / None 경고, 단계 이름, 내용)
results: list[tuple[bool | None, str, str]] = []
ADMIN_JOBS = [
    [ps("Write-Output '첫째 작업'")],
    [["cmd", "/c", "exit 3"]],
    [ps("throw '의도한 오류'")],
    [ps("Write-Output 'a'"), ["cmd", "/c", "echo b"]],
]
ADMIN_EXPECTED = [0, 3, 1, 0]


class Warn(Exception):
    """CI 환경 때문에 확인할 수 없는 경우 (실패로 치지 않음)."""


def step(name):
    def wrap(fn):
        try:
            results.append((True, name, str(fn())))
        except Warn as e:
            results.append((None, name, str(e)))
        except Exception as e:
            results.append((False, name, f"{type(e).__name__}: {e}"))
            traceback.print_exc()
        return fn
    return wrap


@step("러너 정보")
def _():
    v = windows_version()
    return f"{v['product']} {v['display']} 빌드 {v['build']}.{v['ubr']} 에디션 {v['edition']}, 관리자={is_admin()}"


@step("한글 출력(PowerShell → UTF-8)")
def _():
    out = run(ps("Write-Output '한글 테스트 ✔'")).out.strip()
    assert out == "한글 테스트 ✔", repr(out)
    return out


@step("보안 설정 상태 수집")
def _():
    status = powershell_json(windows_config.STATUS_SCRIPT, timeout=180)
    for key in ("firewall", "uac", "wu_service", "system_drive"):
        assert key in status, f"{key} 없음"
    assert status["firewall"], "방화벽 프로필이 비어 있음"
    found = windows_config.evaluate(status)
    keys = [k for k, val in status.items() if val not in (None, [], "")]
    return f"수집 {len(keys)}개({', '.join(keys)}), 결과 {len(found)}건: " + "; ".join(f.title for f in found)


@step("Microsoft Learn 릴리스 정보")
def _():
    rows = windows_update.parse_release_info(http_text(windows_update.RELEASE_INFO[11], timeout=60))
    assert rows, "요약 표를 읽지 못함"
    pro = windows_update.select_release(rows, PROXY_BUILD, "Professional")
    ent = windows_update.select_release(rows, PROXY_BUILD, "Enterprise")
    assert pro and ent, "24H2 행 없음"
    return (f"요약 {len(rows)}행, 24H2 최신 빌드 {pro['Latest build']}, "
            f"Pro 종료='{windows_update.end_of_updates(pro, 'Professional')}', "
            f"Enterprise 종료='{windows_update.end_of_updates(ent, 'Enterprise')}'")


@step("MSRC 미적용 CVE 계산 (24H2 빌드 26100.1742로 간주)")
def _():
    rows = windows_update.fetch_rows(11, "24H2", "x64", PROXY_BUILD, PROXY_UBR)
    assert rows, "MSRC 행 없음"
    dates = [r["releaseDate"] for r in rows if (f := windows_update.fixed_ubr(r, PROXY_BUILD)) and f > PROXY_UBR]
    exploited = windows_update.fetch_exploited(min(dates)[:10] + "T00:00:00Z") if dates else set()
    finding = windows_update.evaluate_patches(rows, PROXY_BUILD, PROXY_UBR, exploited, [], "Windows 11 24H2")
    assert finding and finding.cves, "미적용 CVE가 계산되지 않음"
    return f"MSRC {len(rows)}행 → {finding.title}"


@step("Windows Update 검색 (COM)")
def _():
    pending = powershell_json(windows_update.PENDING_SCRIPT, timeout=900)
    assert isinstance(pending, list), type(pending)
    return f"대기 중 {len(pending)}개" + (": " + "; ".join(p["title"] for p in pending[:5]) if pending else "")


@step("winget")
def _():
    findings = winget.check()
    return "; ".join(f.title for f in findings) or "업데이트할 앱 없음"


@step("관리자 조치 스크립트 (권한 상승 없이 직접 실행해 결과 판별 확인)")
def _():
    with tempfile.TemporaryDirectory() as d:
        script, log = Path(d, "fix.ps1"), Path(d, "fix.log")
        script.write_text(runner.windows_admin_script(ADMIN_JOBS, str(log)), encoding="utf-8-sig")
        subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script)],
                       capture_output=True, timeout=120)
        lines = log.read_text(encoding="utf-8", errors="replace").replace("\ufeff", "").splitlines()
    out: list[str] = []
    codes = runner._collect_results(lines, len(ADMIN_JOBS), out.append)
    assert codes == ADMIN_EXPECTED, f"종료 코드 {codes}, 출력 {out}"
    assert "첫째 작업" in out, out
    return f"코드 {codes}, 출력 {out}"


@step("관리자 권한 요청 경로 (Start-Process -Verb RunAs)")
def _():
    log: list[str] = []
    codes = runner.run_elevated(ADMIN_JOBS, log.append)
    if codes == [runner.ERROR_CANCELLED] * len(ADMIN_JOBS):
        raise Warn("이 CI 환경에서는 RunAs로 새 프로세스를 띄울 수 없습니다. 실제 PC에서 UAC 창으로 확인하세요.")
    assert codes == ADMIN_EXPECTED, f"종료 코드 {codes}, 출력 {log}"
    return f"코드 {codes}"


def _clean(text: str) -> str:
    return text.replace("%", "%25").replace("\r", " ").replace("\n", " ").replace("::", ": :")


def main() -> int:
    for ok, name, text in results:
        mark, level = {True: ("✔", "notice"), False: ("✘", "error"), None: ("△", "warning")}[ok]
        print(f"{mark} {name}: {text}")
        print(f"::{level} title={mark} {_clean(name)}::{_clean(text)[:4000]}")
    return 1 if any(ok is False for ok, _, _ in results) else 0


if __name__ == "__main__":
    sys.exit(main())
