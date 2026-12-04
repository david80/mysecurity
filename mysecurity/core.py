"""CLI와 GUI가 함께 쓰는 진단 실행 로직."""
from __future__ import annotations

import os
import time
from collections import Counter
from pathlib import Path
from typing import Callable

from . import kev
from .models import Finding, Severity
from .util import IS_MAC, IS_WINDOWS

HOME = Path(os.environ.get("MYSECURITY_HOME", Path.home() / ".mysecurity"))
REPORT_DIR = HOME / "reports"
HISTORY = HOME / "history.jsonl"

Progress = Callable[[str], None]


def scanners() -> dict[str, tuple[str, Callable[..., list[Finding]]]]:
    """이 OS에서 쓸 수 있는 점검 항목: 키 → (표시 이름, 점검 함수)."""
    from .checks import packages
    if IS_MAC:
        from .checks import homebrew, macos_config, macos_os
        return {
            "config": ("macOS 보안 설정", macos_config.check),
            "os": ("macOS 보안 업데이트(CVE)", macos_os.check),
            "apps": ("Homebrew 패키지·앱", homebrew.check),
            "packages": ("Python·npm 패키지 CVE", packages.check),
        }
    if IS_WINDOWS:
        from .checks import windows_config, windows_update, winget
        return {
            "config": ("Windows 보안 설정", windows_config.check),
            "os": ("Windows 보안 업데이트(CVE)", windows_update.check),
            "apps": ("설치된 앱 업데이트(winget)", winget.check),
            "packages": ("Python·npm 패키지 CVE", packages.check),
        }
    return {}


def collect(selected: list[str] | None = None, pythons: list[str] | None = None,
            progress: Progress = lambda message: None) -> list[Finding]:
    available = scanners()
    findings: list[Finding] = []
    for key in selected or list(available):
        label, check = available[key]
        progress(f"{label} 점검 중…")
        started = time.monotonic()
        try:
            found = check(pythons=pythons)
        except Exception as e:
            found = [Finding(id=f"error.{key}", category="error", severity=Severity.INFO,
                             title=f"{label} 점검 실패", detail=f"{type(e).__name__}: {e}")]
        progress(f"{label}: {len(found)}건 ({time.monotonic() - started:.1f}초)")
        findings += found

    # 모든 결과의 CVE를 CISA KEV(공식 실제 악용 목록)와 대조한다
    progress("CISA KEV(실제 악용 취약점 목록)와 대조 중…")
    note = kev.annotate(findings)
    if note:
        findings.append(note)

    # 여러 파이썬에 같은 패키지가 있을 때처럼 id가 겹치면 번호를 붙인다
    seen: Counter = Counter()
    for f in findings:
        seen[f.id] += 1
        if seen[f.id] > 1:
            f.id = f"{f.id}#{seen[f.id]}"
    findings.sort(key=lambda f: (-f.severity, f.category, f.id))
    return findings
