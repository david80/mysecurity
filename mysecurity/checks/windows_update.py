"""Windows 자체의 CVE 점검: 설치된 빌드 이후 나온 보안 업데이트와 버전 지원 종료.

- MSRC Security Update Guide API: 제품별로 CVE가 어느 빌드에서 고쳐졌는지(fixedBuildNumber) 제공.
  누적 업데이트는 그 달의 CVE만 목록에 있으므로 KB가 아니라 빌드 번호로 비교해야 정확하다.
- Microsoft Learn Windows 릴리스 정보: 버전·에디션별 업데이트 종료일, 공식 최신 빌드
- CISA KEV: 실제 악용이 확인된 CVE (MSRC의 악용 표시와 함께 사용)
- Windows Update Agent(COM): 이 PC에 설치 대기 중인 업데이트 목록과 설치
"""
from __future__ import annotations

import platform
import re
import urllib.parse
from collections import defaultdict
from datetime import date

from .. import kev
from ..models import Finding, Fix, Severity
from ..system import windows_version
from ..util import html_tables, http_json, http_text, powershell_json, ps
from .windows_config import open_settings

MSRC = "https://api.msrc.microsoft.com/sug/v2.0/en-US"
RELEASE_INFO = {
    11: "https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information",
    10: "https://learn.microsoft.com/en-us/windows/release-health/release-information",
}
RELEASE_INFO_LINK = "https://learn.microsoft.com/windows/release-health/"
PATCH_SOURCE = "Microsoft MSRC 보안 업데이트 가이드, CISA KEV"
EOL_SOURCE = "Microsoft Learn Windows 릴리스 정보"
MAX_PAGES = 60
ARCH = {"AMD64": "x64", "ARM64": "ARM"}

PENDING_SCRIPT = r"""
$session = New-Object -ComObject Microsoft.Update.Session
$result = $session.CreateUpdateSearcher().Search('IsInstalled=0 and IsHidden=0 and Type=''Software''')
$out = @(foreach ($u in $result.Updates) { [ordered]@{ title = [string]$u.Title; severity = [string]$u.MsrcSeverity } })
ConvertTo-Json -InputObject $out -Depth 3 -Compress
"""

INSTALL_SCRIPT = r"""
$session = New-Object -ComObject Microsoft.Update.Session
$result = $session.CreateUpdateSearcher().Search('IsInstalled=0 and IsHidden=0 and Type=''Software''')
$updates = New-Object -ComObject Microsoft.Update.UpdateColl
foreach ($u in $result.Updates) { if (-not $u.EulaAccepted) { $u.AcceptEula() }; [void]$updates.Add($u); Write-Output ('대상: ' + $u.Title) }
if ($updates.Count -eq 0) { Write-Output '설치할 업데이트가 없습니다.' } else {
  Write-Output '다운로드 중...'
  $downloader = $session.CreateUpdateDownloader(); $downloader.Updates = $updates; [void]$downloader.Download()
  Write-Output '설치 중...'
  $installer = $session.CreateUpdateInstaller(); $installer.Updates = $updates; $r = $installer.Install()
  Write-Output ('결과 코드: ' + $r.ResultCode + ', 재시동 필요: ' + $r.RebootRequired)
  if ($r.ResultCode -ne 2 -and $r.ResultCode -ne 3) { throw 'Windows Update 설치에 실패했습니다.' }
}
"""

UPDATE_FIX = Fix(summary="Windows Update로 대기 중인 업데이트 설치", commands=[ps(INSTALL_SCRIPT)], admin=True,
                 needs_restart=True, note="다운로드·설치에 수십 분이 걸릴 수 있습니다. 설치 후 재시동해야 적용됩니다.")
_MSRC_SEVERITY = {"critical": Severity.HIGH, "important": Severity.MEDIUM}


def fixed_ubr(row: dict, build: int) -> int | None:
    """MSRC 행에서 이 빌드 계열의 수정 UBR(빌드 뒷자리)을 찾는다. 핫패치 빌드는 번호 체계가 달라 제외한다."""
    fixes = []
    for kb in row.get("kbArticles", []):
        m = re.fullmatch(r"10\.0\.(\d+)\.(\d+)", kb.get("fixedBuildNumber") or "")
        if m and int(m.group(1)) == build and "Hotpatch" not in (kb.get("downloadName") or ""):
            fixes.append(int(m.group(2)))
    return min(fixes) if fixes else None


def _msrc_url(path: str, flt: str, orderby: str = "") -> str:
    query = (f"$orderby={urllib.parse.quote(orderby)}&" if orderby else "") + "$filter=" + urllib.parse.quote(flt, safe="'()")
    return f"{MSRC}/{path}?{query}"


def fetch_rows(major: int, display: str, arch: str | None, build: int, ubr: int) -> list[dict]:
    """이 제품의 MSRC 행을 최신순으로 받다가, 한 페이지 전체가 이미 패치된 것이면 멈춘다."""
    names = [f"Windows {major} Version {display}", f"Windows {major} version {display}"]
    flt = "(" + " or ".join(f"baseProductName eq '{n}'" for n in names) + ")"
    if arch:
        flt += f" and architecture eq '{arch}'"
    url, rows = _msrc_url("affectedProduct", flt, "releaseDate desc"), []
    for _ in range(MAX_PAGES):
        data = http_json(url, timeout=60)
        page = data.get("value", [])
        rows += page
        if page and all((f := fixed_ubr(r, build)) is None or f <= ubr for r in page):
            break
        url = data.get("@odata.nextLink")
        if not url:
            break
    return rows


def fetch_exploited(since: str) -> set[str]:
    data = http_json(_msrc_url("vulnerability", f"exploited eq 'Yes' and releaseDate gt {since}"), timeout=60)
    return {v["cveNumber"] for v in data.get("value", [])}


def evaluate_patches(rows: list[dict], build: int, ubr: int, exploited_all: set[str],
                     pending: list[dict] | None, label: str, latest_build: str = "") -> Finding | None:
    missing: dict[str, dict] = {}
    for row in rows:
        fixed = fixed_ubr(row, build)
        if fixed is not None and fixed > ubr:
            missing.setdefault(row["cveNumber"], row)
    pending = pending or []
    if not missing and not pending:
        return None

    cves = sorted(missing)
    exploited = sorted(set(cves) & exploited_all)
    by_month: dict[str, list[dict]] = defaultdict(list)
    for row in missing.values():
        by_month[row.get("releaseNumber", "?")].append(row)
    detail = []
    for month, month_rows in sorted(by_month.items(), key=lambda kv: kv[1][0].get("releaseDate", ""), reverse=True):
        critical = sum(1 for r in month_rows if r.get("severity") == "Critical")
        kbs = sorted({kb["articleName"] for r in month_rows for kb in r.get("kbArticles", [])
                      if kb.get("downloadName") == "Security Update"})
        detail.append(f"{month} 보안 업데이트 — CVE {len(month_rows)}건 (긴급 {critical}건)"
                      + (f", KB{', KB'.join(kbs)}" if kbs else ""))
    if latest_build:
        detail.append(f"Microsoft 공식 최신 빌드: {latest_build} (이 PC: {build}.{ubr})")
    if pending:
        detail.append(f"설치 대기 중인 업데이트 {len(pending)}개:")
        detail += [f"  - {p.get('title', '')}" + (f" [{p['severity']}]" if p.get("severity") else "") for p in pending]

    if exploited:
        severity = Severity.CRITICAL
    elif cves:
        severity = Severity.HIGH
    else:
        severity = max((_MSRC_SEVERITY.get((p.get("severity") or "").lower(), Severity.LOW) for p in pending),
                       default=Severity.LOW)
    title = (f"{label} 보안 업데이트 미적용 (CVE {len(cves)}건, 실제 악용 {len(exploited)}건)" if cves
             else f"설치 대기 중인 Windows 업데이트 {len(pending)}개")
    return Finding(id="windows.os.patch", category="os", severity=severity, title=title, detail="\n".join(detail),
                   cves=cves, exploited=exploited,
                   references=[f"https://msrc.microsoft.com/update-guide/vulnerability/{c}" for c in exploited],
                   fix=UPDATE_FIX, source=PATCH_SOURCE)


def parse_release_info(raw: str) -> list[dict]:
    """Microsoft Learn 'Windows 릴리스 정보' 페이지의 요약 표(버전별 지원 종료일·최신 빌드)를 읽는다."""
    rows = []
    for table in html_tables(raw):
        if not table or "Latest build" not in table[0][0]:
            continue  # 버전별 업데이트 기록 표는 건너뛴다
        header = table[0][0]
        rows += [dict(zip(header, cells)) for cells, _ in table[1:] if len(cells) == len(header)]
    return rows


def is_ltsc(edition: str) -> bool:
    return re.search(r"enterprisesn?$", (edition or "").lower()) is not None


def select_release(rows: list[dict], build: int, edition: str) -> dict | None:
    matches = [r for r in rows if r.get("Latest build", "").split(".")[0] == str(build)]
    preferred = [r for r in matches if ("LTSC" in r.get("Servicing option", "")) == is_ltsc(edition)]
    return (preferred or matches or [None])[0]


def end_of_updates(row: dict, edition: str) -> str:
    """에디션에 맞는 '업데이트 종료' 칸. Pro Education은 Home·Pro 쪽, Education·Enterprise·IoT는 Enterprise 쪽이다."""
    ed = (edition or "").lower()
    if "LTSC" in row.get("Servicing option", ""):
        # LTSC 2021·2024의 연장 지원은 IoT 에디션 전용, LTSC 2019 이전은 모든 LTSC에 연장 지원이 있다
        main, ext = row.get("Mainstream support end date", ""), row.get("Extended support end date", "")
        if "iot" in ed or ("End of updates" in main and "IoT" not in ext):
            return ext
        return main
    enterprise = ed.startswith(("enterprise", "education", "iotenterprise"))
    prefix = "End of updates: Enterprise" if enterprise else "End of updates: Home"
    return next((v for k, v in row.items() if k.startswith(prefix)), "")


def evaluate_eol(row: dict | None, label: str, edition: str, today: date | None = None) -> Finding | None:
    if not row:
        return None
    today = today or date.today()
    value = end_of_updates(row, edition)
    m = re.search(r"\d{4}-\d{2}-\d{2}", value)
    end = date.fromisoformat(m.group()) if m else None
    fix = Fix(summary="Windows Update에서 최신 버전(기능 업데이트)으로 업그레이드",
              commands=[open_settings("ms-settings:windowsupdate")], manual=True,
              note="Windows 10에서 11로 올리려면 PC가 Windows 11 하드웨어 요구 사항을 충족해야 합니다.")
    common = dict(category="os", id="windows.os.eol", references=[RELEASE_INFO_LINK], fix=fix, source=EOL_SOURCE)
    if "End of updates" in value or (end and end < today):
        detail = [f"이 버전은 {end}에 보안 업데이트가 종료되었습니다." if end else "이 버전은 보안 업데이트가 종료되었습니다.",
                  "새로 발견되는 취약점이 패치되지 않으므로 최신 버전으로 업그레이드해야 합니다."]
        if any("ESU" in key for key in row):
            detail.append("확장 보안 업데이트(ESU)에 등록한 PC는 계속 보안 업데이트를 받습니다.")
        return Finding(severity=Severity.HIGH, title=f"{label}은(는) 지원이 종료되었습니다"
                       + (f" ({end})" if end else ""), detail="\n".join(detail), **common)
    if end and (end - today).days <= 90:
        return Finding(severity=Severity.LOW, title=f"{label} 지원 종료가 {(end - today).days}일 남았습니다 ({end})",
                       detail="종료 전에 최신 버전으로 업그레이드하세요.", **common)
    return None


def check(**_) -> list[Finding]:
    v = windows_version()
    if "server" in (v["edition"] or "").lower():
        return []  # 서버 에디션은 제품 체계가 달라 지원하지 않는다
    major = 11 if v["build"] >= 22000 else 10
    label = f"{v['product']} {v['display']}"
    findings: list[Finding] = []

    release = select_release(parse_release_info(http_text(RELEASE_INFO[major], timeout=60)), v["build"], v["edition"])
    eol = evaluate_eol(release, label, v["edition"])
    if eol:
        findings.append(eol)

    rows = fetch_rows(major, v["display"], ARCH.get(platform.machine().upper()), v["build"], v["ubr"])
    missing_dates = [r["releaseDate"] for r in rows if (f := fixed_ubr(r, v["build"])) is not None and f > v["ubr"]]
    exploited = fetch_exploited(min(missing_dates)[:10] + "T00:00:00Z") if missing_dates else set()
    try:
        pending = powershell_json(PENDING_SCRIPT, timeout=600)
    except Exception:
        pending = None  # Windows Update 서비스가 꺼져 있으면 실패한다 (설정 점검에서 따로 보고)
    patch = evaluate_patches(rows, v["build"], v["ubr"], exploited | kev.known(), pending,
                             f"{label} (빌드 {v['build']}.{v['ubr']})", (release or {}).get("Latest build", ""))
    if patch:
        findings.append(patch)
    return findings
