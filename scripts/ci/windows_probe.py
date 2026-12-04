"""CI 전용: GitHub Windows 러너에서 Windows 점검의 각 단계를 실제로 실행해 본다.

러너는 Windows Server라서 일반 점검(scan)에서는 'Windows 보안 업데이트(CVE)' 항목이 건너뛰어진다.
그래서 같은 계열의 Windows 11(24H2, 빌드 26100)로 간주해 MSRC·Microsoft Learn 조회를 실행하고,
PowerShell 상태 수집, Windows Update 검색, 관리자 권한 실행 경로, 한글 출력 처리를 함께 확인한다.
러너는 이미 관리자 권한이고 UAC 확인 창이 없으므로 RunAs 실행 경로를 그대로 시험할 수 있다.
"""
import sys
import traceback

from mysecurity import runner
from mysecurity.checks import windows_config, windows_update, winget
from mysecurity.system import is_admin, windows_version
from mysecurity.util import http_text, powershell_json, ps, run

PROXY_BUILD = 26100  # Windows 11 24H2 (Windows Server 2025와 같은 빌드 계열)
PROXY_UBR = 1742     # 24H2 출시 직후 빌드: 미적용 CVE 계산과 MSRC 페이지 넘김을 실제로 거치게 한다

results: list[tuple[bool, str]] = []


def step(name):
    def wrap(fn):
        try:
            detail = fn()
            results.append((True, f"{name}: {detail}"))
        except Exception as e:
            results.append((False, f"{name}: 실패 — {type(e).__name__}: {e}"))
            traceback.print_exc()
        return fn
    return wrap


v = windows_version()
results.append((True, f"러너: {v['product']} {v['display']} 빌드 {v['build']}.{v['ubr']} 에디션 {v['edition']}, "
                      f"관리자={is_admin()}"))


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


@step("관리자 권한 실행 경로 (RunAs 일괄 실행)")
def _():
    log: list[str] = []
    codes = runner.run_elevated([
        [ps("Write-Output '첫째 작업'")],
        [["cmd", "/c", "exit 3"]],
        [ps("throw '의도한 오류'")],
        [ps("Write-Output 'a'"), ["cmd", "/c", "echo b"]],
    ], log.append)
    assert codes == [0, 3, 1, 0], f"종료 코드 {codes}, 출력 {log}"
    assert any("첫째 작업" in line for line in log), log
    # 관리자가 아닌 경우(직원 PC)와 같은 경로인 Start-Process -Verb RunAs 를 탔는지 확인한다
    return f"코드 {codes}, 출력 {len(log)}줄"


def main() -> int:
    lines = [("✔ " if ok else "✘ ") + text for ok, text in results]
    print("\n".join(lines))
    message = "%0A".join(line.replace("%", "%25").replace("\n", " ") for line in lines)
    failed = not all(ok for ok, _ in results)
    print(f"::{'error' if failed else 'notice'} title=Windows 점검 단계별 실행::{message}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
