"""macOS 자체의 CVE 점검: 설치된 버전 이후 나온 보안 업데이트와 지원 여부. 공식 자료만 사용한다.

- Apple 보안 릴리스 목록(support.apple.com/100100)과 릴리스별 보안 공지: 어떤 업데이트가 어떤 CVE를 고쳤는지
- Apple 소프트웨어 업데이트 서버(gdmf.apple.com): 이 Mac 기종에 설치할 수 있는 최신 버전
- CISA KEV: 실제 악용이 확인된 CVE
"""
from __future__ import annotations

import re
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta

from .. import kev
from ..models import Finding, Fix, Severity
from ..util import html_tables, html_text, http_json, http_text, run, version_key
from .macos_config import open_pane

APPLE_INDEX = "https://support.apple.com/en-us/100100"
GDMF = "https://gdmf.apple.com/v2/pmv"
UPDATE_PANE = "com.apple.Software-Update-Settings.extension"
SUPPORTED_MAJORS = 3  # Apple은 관례적으로 최신 3개 메이저 버전에만 보안 업데이트를 낸다
SOURCE = "Apple 보안 공지(support.apple.com), CISA KEV"

_RELEASE = re.compile(r"^macOS (?P<name>[A-Za-z][A-Za-z ]*?) (?P<version>\d+(?:\.\d+)*)")
_CVE = re.compile(r"CVE-\d{4}-\d{4,}")


def parse_index(raw: str) -> list[dict]:
    """Apple 보안 릴리스 목록에서 macOS 업데이트(이름, 버전, 날짜, 보안 공지 URL)를 뽑는다."""
    releases = []
    for table in html_tables(raw):
        for cells, links in table:
            m = _RELEASE.match(cells[0])
            if not m or not links or len(cells) < 3:
                continue  # 링크가 없는 행은 '공개된 CVE 없음' 업데이트
            try:
                released = datetime.strptime(cells[-1], "%d %b %Y").date()
            except ValueError:
                continue
            releases.append({"title": cells[0], "name": m["name"], "version": m["version"],
                             "major": int(m["version"].split(".")[0]), "date": released,
                             "url": urllib.parse.urljoin(APPLE_INDEX, links[0])})
    return releases


def parse_security_page(raw: str) -> tuple[set[str], set[str]]:
    """보안 공지에서 (수정된 CVE, Apple이 '악용되었을 수 있다'고 밝힌 CVE)를 뽑는다."""
    text = html_text(raw)
    exploited: set[str] = set()
    # 항목마다 'Available for:'로 시작하므로 그 단위로 잘라, 악용 언급이 있는 항목의 CVE를 모은다
    for entry in text.split("Available for:")[1:]:
        if re.search(r"exploited", entry, re.I):
            exploited |= set(_CVE.findall(entry))
    return set(_CVE.findall(text)), exploited


def plan(releases: list[dict], version: str) -> dict:
    """어떤 보안 공지가 필요한지 정한다: 미적용 업데이트, (지원 범위 밖이면) 최신 메이저의 이후 업데이트."""
    major = int(version.split(".")[0])
    line = sorted((r for r in releases if r["major"] == major), key=lambda r: version_key(r["version"]))
    supported = sorted({r["major"] for r in releases}, reverse=True)[:SUPPORTED_MAJORS]
    result = {"major": major, "line": line, "supported": supported, "later": [], "recent": [],
              "missing": [r for r in line if version_key(r["version"]) > version_key(version)]}
    if major not in supported and line:
        last = max(r["date"] for r in line)
        result["later"] = [r for r in releases if r["major"] in supported and r["date"] > last]
        # 같은 CVE가 이 버전에도 최근에 패치됐는지 확인하기 위한 공지
        result["recent"] = [r for r in line if r["date"] >= last - timedelta(days=120)]
    return result


def fetch_pages(releases: list[dict]) -> dict[str, tuple[set[str], set[str]] | None]:
    def get(url: str):
        try:
            return url, parse_security_page(http_text(url, timeout=60))
        except Exception:
            return url, None

    with ThreadPoolExecutor(8) as pool:
        return dict(pool.map(get, sorted({r["url"] for r in releases})))


def _collect(releases: list[dict], pages: dict) -> tuple[set[str], set[str], list[str]]:
    fixed, exploited, failed = set(), set(), []
    for r in releases:
        page = pages.get(r["url"])
        if page is None:
            failed.append(r["title"])
            continue
        fixed |= page[0]
        exploited |= page[1]
    return fixed, exploited, failed


def evaluate(releases: list[dict], pages: dict, version: str, upgrade_to: str | None,
             known_exploited: frozenset[str] | set[str]) -> list[Finding]:
    p = plan(releases, version)
    line, major = p["line"], p["major"]
    name = line[-1]["name"] if line else ""
    names = {r["major"]: r["name"] for r in releases}
    update_fix = Fix(summary="소프트웨어 업데이트 설정 열기", commands=[open_pane(UPDATE_PANE)], manual=True,
                     needs_restart=True,
                     note="Apple Silicon Mac은 보안상 macOS 업데이트를 소프트웨어 업데이트 화면에서만 설치할 수 있습니다.")
    findings = []

    if p["missing"]:
        fixed, apple_exploited, failed = _collect(p["missing"], pages)
        exploited = sorted((fixed & known_exploited) | apple_exploited)
        latest = line[-1]["version"]
        detail = []
        for r in sorted(p["missing"], key=lambda r: r["date"], reverse=True):
            page = pages.get(r["url"])
            row = f"{r['title']} ({r['date']}) — " + (f"CVE {len(page[0])}건" if page else "보안 공지를 받지 못함")
            hit = sorted(page[0] & set(exploited)) if page else []
            detail.append(row + (f", 실제 악용: {', '.join(hit)}" if hit else ""))
        if failed:
            detail.append(f"보안 공지 {len(failed)}개를 받지 못해 CVE 수가 실제보다 적을 수 있습니다.")
        if len(p["missing"]) == len(line):
            first = min(r["date"] for r in releases)
            detail.append(f"Apple 보안 릴리스 목록이 {first}부터 제공되어, 그 이전 업데이트의 CVE는 포함되지 않았습니다.")
        findings.append(Finding(
            id="macos.os.patch", category="os", severity=Severity.CRITICAL if exploited else Severity.HIGH,
            title=f"macOS {version} → {latest} 보안 업데이트 미적용 (CVE {len(fixed)}건, 실제 악용 {len(exploited)}건)",
            detail="\n".join(detail), cves=sorted(fixed), exploited=exploited,
            references=[r["url"] for r in p["missing"]], source=SOURCE,
            fix=replace(update_fix, summary=f"소프트웨어 업데이트에서 macOS {latest} 설치"),
        ))

    if major not in p["supported"]:
        target = f"{names.get(int(upgrade_to.split('.')[0]), '')} {upgrade_to}".strip() if upgrade_to else ""
        detail = [f"Apple은 관례적으로 최신 {SUPPORTED_MAJORS}개 메이저 버전"
                  f"({', '.join(f'{names[m]} {m}' for m in p['supported'])})에만 보안 업데이트를 제공합니다."]
        exploited: list[str] = []
        if line:
            later_fixed, later_exploited, _ = _collect(p["later"], pages)
            line_fixed, _, _ = _collect(p["recent"], pages)
            unpatched = later_fixed - line_fixed
            exploited = sorted(unpatched & (set(known_exploited) | later_exploited))
            last = line[-1]
            detail.append(f"{name} {major}의 마지막 보안 업데이트: {last['version']} ({last['date']})")
            if p["later"]:
                detail.append(f"그 이후 최신 macOS에만 수정된 CVE {len(unpatched)}건은 이 버전에서 패치되지 않습니다.")
            if exploited:
                detail.append(f"그중 실제 악용된 CVE: {', '.join(exploited)}")
        else:
            detail.append(f"macOS {version}은(는) Apple 보안 릴리스 목록에 없는 오래된 버전입니다.")
        if target:
            detail.append(f"이 Mac은 macOS {target}까지 설치할 수 있습니다 (Apple 소프트웨어 업데이트 서버 기준).")
        findings.append(Finding(
            id="macos.os.eol", category="os", severity=Severity.CRITICAL if exploited else Severity.HIGH,
            title=f"macOS {f'{name} {major}' if name else version}은(는) 보안 업데이트가 더 이상 제공되지 않거나 일부만 제공됩니다",
            detail="\n".join(detail), exploited=exploited, references=[r["url"] for r in p["later"][:5]],
            source=SOURCE + ", Apple 소프트웨어 업데이트 서버(gdmf.apple.com)",
            fix=replace(update_fix, summary=f"macOS {target or '최신 버전'}(으)로 업그레이드",
                        note="메이저 업그레이드 전에 Time Machine 백업과 주요 앱 호환성을 확인하세요."),
        ))
    return findings


def board_id() -> str:
    """gdmf의 SupportedDevices와 같은 형식의 기종 ID (Apple Silicon: J613AP, Intel: Mac-…)."""
    target = run(["sysctl", "-n", "hw.target"]).out.strip()
    if target:
        return target
    m = re.search(r'"board-id" = <"([^"]+)">', run(["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"]).out)
    return m.group(1) if m else ""


def max_installable(gdmf: dict, board: str) -> str | None:
    versions = [a["ProductVersion"] for a in gdmf.get("PublicAssetSets", {}).get("macOS", [])
                if board and board in a.get("SupportedDevices", [])]
    return max(versions, key=version_key) if versions else None


def check(**_) -> list[Finding]:
    version = run(["sw_vers", "-productVersion"]).out.strip()
    releases = parse_index(http_text(APPLE_INDEX, timeout=60))
    if not releases:
        raise RuntimeError("Apple 보안 릴리스 목록을 해석하지 못했습니다 (페이지 형식이 바뀌었을 수 있습니다).")
    p = plan(releases, version)
    pages = fetch_pages(p["missing"] + p["later"] + p["recent"])
    try:
        upgrade_to = max_installable(http_json(GDMF, timeout=30), board_id())
    except Exception:
        upgrade_to = None
    return evaluate(releases, pages, version, upgrade_to, kev.known())
