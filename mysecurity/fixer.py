"""패치 적용: 명령을 보여 주고, 사용자 승인 후 실행하며, 실행 기록과 되돌리기 명령을 남긴다."""
from __future__ import annotations

import json
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

from . import runner
from .models import Finding
from .util import format_command


def _ask(prompt: str) -> str:
    try:
        return input(prompt).strip().lower()[:1]
    except EOFError:
        return "n"


def log_entry(path: Path, finding: Finding, commands: list[list[str]], codes: list[int]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    entry = {
        "time": datetime.now().isoformat(timespec="seconds"),
        "id": finding.id,
        "title": finding.title,
        "commands": [format_command(c) for c in commands],
        "returncodes": codes,
        "ok": bool(codes) and all(rc == 0 for rc in codes),
        "undo": [format_command(c) for c in finding.fix.undo],
    }
    with path.open("a", encoding="utf-8") as fp:
        fp.write(json.dumps(entry, ensure_ascii=False) + "\n")


def apply(findings: list[Finding], *, log_path: Path, assume_yes: bool = False, dry_run: bool = False) -> bool:
    targets = sorted((f for f in findings if f.fix), key=lambda f: -f.severity)
    if not targets:
        print("\n적용할 수 있는 패치가 없습니다.")
        return True
    if not (assume_yes or dry_run or sys.stdin.isatty()):
        print("입력을 받을 수 없는 환경입니다. --yes 또는 --dry-run 옵션을 사용하세요.", file=sys.stderr)
        return False

    print(f"\n패치 대상 {len(targets)}건" + (" — dry-run: 명령만 보여 주고 실행하지 않습니다" if dry_run else ""))
    if not dry_run:
        print("각 항목마다 y(적용) / n(건너뛰기) / q(중단)를 선택하세요. 관리자 권한이 필요한 항목은 암호(또는 UAC 확인)를 묻습니다.")
    stats: Counter = Counter()

    for n, f in enumerate(targets, 1):
        fix = f.fix
        print(f"\n[{n}/{len(targets)}] [{f.severity.label}] {f.title}")
        print(f"  조치: {fix.summary}" + (" (수동 조치)" if fix.manual else ""))
        commands = fix.commands
        for c in commands:
            print(f"    $ {format_command(c)}" + ("   (관리자 권한)" if fix.admin else ""))
        if fix.note:
            print(f"  ※ {fix.note}")
        if fix.needs_restart:
            print("  ※ 적용하려면 재시동이 필요합니다.")

        if dry_run:
            stats["manual" if fix.manual else "skipped"] += 1
            continue
        if fix.manual:
            stats["manual"] += 1
            if not commands or assume_yes:
                continue
            answer = _ask("  설정 화면을 열까요? [y/N/q] ")
        else:
            answer = "y" if assume_yes else _ask("  적용할까요? [y/N/q] ")
        if answer == "q":
            print("중단했습니다.")
            break
        if answer != "y":
            if not fix.manual:
                stats["skipped"] += 1
            continue

        codes = runner.execute(commands, admin=fix.admin, capture=False, stop_on_error=fix.stop_on_error)
        if fix.manual:
            continue
        ok = bool(codes) and all(rc == 0 for rc in codes)
        stats["applied" if ok else "failed"] += 1
        print("  ✔ 적용했습니다" if ok else f"  ✘ 실패했습니다 (종료 코드 {[c for c in codes if c][:1] or codes})")
        log_entry(log_path, f, commands, codes)

    print(f"\n결과: 적용 {stats['applied']} · 실패 {stats['failed']} · 건너뜀 {stats['skipped']} · "
          f"수동 조치 필요 {stats['manual']}")
    if stats["applied"]:
        print(f"실행 기록과 되돌리기 명령: {log_path}  (python -m mysecurity history)")
        print("적용 결과를 확인하려면 다시 점검하세요: python -m mysecurity scan")
    return stats["failed"] == 0
