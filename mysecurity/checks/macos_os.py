"""macOS 자체의 CVE 점검: 설치된 버전 이후 나온 보안 업데이트와 지원 종료 여부.

데이터: SOFA(https://sofa.macadmins.io) — Apple 보안 공지를 버전별 CVE 목록으로 정리한 공개 피드.
"""
from __future__ import annotations

from ..models import Finding, Fix, Severity
from ..util import http_json, run, version_key
from .macos_config import open_pane

SOFA_URL = "https://sofafeed.macadmins.io/v1/macos_data_feed.json"
UPDATE_PANE = "com.apple.Software-Update-Settings.extension"
XPROTECT_PLIST = "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist"
SUPPORTED_MAJORS = 3  # Apple은 보통 최신 3개 메이저 버전에만 보안 패치를 제공한다

def _cves(releases: list[dict]) -> tuple[list[str], list[str]]:
    cves = sorted({c for r in releases for c in r.get("CVEs", {})})
    exploited = sorted({c for r in releases for c in r.get("ActivelyExploitedCVEs", [])})
    return cves, exploited


def evaluate(feed: dict, version: str, model: str) -> list[Finding]:
    lines = {int(o["OSVersion"].split()[-1]): o for o in feed["OSVersions"]}
    major = int(version.split(".")[0])
    line = lines.get(major)
    name = line["OSVersion"] if line else str(major)
    findings = []

    if line:
        missing = [r for r in line["SecurityReleases"]
                   if version_key(r["ProductVersion"]) > version_key(version)]
        if missing:
            cves, exploited = _cves(missing)
            latest = line["Latest"]["ProductVersion"]
            detail = []
            for r in missing:
                row = f"{r['UpdateName']} ({r['ReleaseDate'][:10]}) — CVE {len(r.get('CVEs', {}))}건"
                if r.get("ActivelyExploitedCVEs"):
                    row += f", 실제 악용: {', '.join(r['ActivelyExploitedCVEs'])}"
                detail.append(row)
            findings.append(Finding(
                id="macos.os.patch", category="os",
                severity=Severity.CRITICAL if exploited else Severity.HIGH,
                title=f"macOS {version} → {latest} 보안 업데이트 미적용 "
                      f"(CVE {len(cves)}건, 실제 악용 {len(exploited)}건)",
                detail="\n".join(detail), cves=cves, exploited=exploited,
                references=[r["SecurityInfo"] for r in missing if r.get("SecurityInfo")],
                fix=Fix(summary=f"소프트웨어 업데이트에서 macOS {latest} 설치", commands=[open_pane(UPDATE_PANE)],
                        manual=True, needs_restart=True,
                        note="Apple Silicon Mac은 보안상 macOS 업데이트를 소프트웨어 업데이트 화면에서만 "
                             "설치할 수 있습니다."),
            ))

    supported = sorted(lines, reverse=True)[:SUPPORTED_MAJORS]
    if major not in supported:
        newest = lines[supported[0]]
        last_date = line["Latest"]["ReleaseDate"] if line else ""
        later = [r for m in supported for r in lines[m]["SecurityReleases"] if r["ReleaseDate"] > last_date]
        # 같은 시기에 이 메이저 라인에도 패치된 CVE는 제외한다
        patched, _ = _cves(line["SecurityReleases"]) if line else ([], [])
        cves, exploited = (sorted(set(c) - set(patched)) for c in _cves(later))
        detail = [f"Apple은 보통 최신 {SUPPORTED_MAJORS}개 메이저 버전"
                  f"({', '.join(lines[m]['OSVersion'] for m in supported)})에만 보안 업데이트를 제공합니다."]
        if line:
            detail.append(f"{name}의 마지막 보안 업데이트: {line['Latest']['ProductVersion']} ({last_date[:10]})")
            detail.append(f"그 이후 최신 macOS에서 수정된 CVE {len(cves)}건 중 상당수는 이 버전에 패치되지 않습니다.")
        if exploited:
            detail.append(f"그중 실제 악용된 CVE: {', '.join(exploited)}")
        info = feed.get("Models", {}).get(model, {})
        target = None
        if info.get("OSVersions"):
            target = lines.get(max(info["OSVersions"]), {}).get("OSVersion")
            detail.append(f"이 Mac({info.get('MarketingName', model)})은 macOS {target}까지 업그레이드할 수 있습니다.")
        findings.append(Finding(
            id="macos.os.eol", category="os",
            severity=Severity.CRITICAL if exploited else Severity.HIGH,
            title=f"macOS {name}은(는) 보안 지원이 종료되었거나 일부만 지원됩니다",
            detail="\n".join(detail), exploited=exploited,
            references=[newest["Latest"].get("SecurityInfo", "")],
            fix=Fix(summary=f"macOS {target or '최신 버전'} 업그레이드 (소프트웨어 업데이트 설정 열기)",
                    commands=[open_pane(UPDATE_PANE)], manual=True,
                    note="메이저 업그레이드 전에 Time Machine 백업과 주요 앱 호환성을 확인하세요."),
        ))
    return findings


def check_xprotect(feed: dict) -> list[Finding]:
    r = run(["defaults", "read", XPROTECT_PLIST, "CFBundleShortVersionString"])
    latest = (feed.get("XProtectPlistConfigData") or {}).get("com.apple.XProtect")
    local = r.out.strip()
    if not (r.ok and local and latest) or version_key(local) >= version_key(str(latest)):
        return []
    return [Finding(
        id="macos.os.xprotect", category="os", severity=Severity.MEDIUM,
        title=f"XProtect(악성코드 차단 데이터)가 최신이 아닙니다 ({local} → {latest})",
        fix=Fix(summary="백그라운드 보안 업데이트 실행",
                commands=[["softwareupdate", "--background", "--force"]], admin=True,
                note="업데이트는 백그라운드에서 진행됩니다. 몇 분 뒤 다시 점검하세요."),
    )]


def check(**_) -> list[Finding]:
    feed = http_json(SOFA_URL, timeout=60)
    version = run(["sw_vers", "-productVersion"]).out.strip()
    model = run(["sysctl", "-n", "hw.model"]).out.strip()
    return evaluate(feed, version, model) + check_xprotect(feed)
