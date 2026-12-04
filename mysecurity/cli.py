"""명령행 진입점: scan(진단) / fix(패치) / history(패치 기록) / gui(앱 화면)."""
from __future__ import annotations

import argparse
import json
import sys

from . import __version__, fixer, report
from .core import HISTORY, REPORT_DIR, collect, scanners
from .models import Severity
from .system import is_admin, prepare_environment, system_info
from .util import IS_MAC, IS_WINDOWS

SCAN_KEYS = ("config", "os", "apps", "packages")


def _progress(message: str) -> None:
    print(f"[*] {message}", file=sys.stderr, flush=True)


def _collect(args):
    selected = args.only.split(",") if args.only else None
    return collect(selected, args.python, _progress), system_info()


def cmd_scan(args) -> int:
    findings, info = _collect(args)
    report.print_findings(findings, info, verbose=args.verbose)
    if not args.no_report:
        json_path, html_path = report.save(findings, info, REPORT_DIR)
        print(f"\n리포트: {html_path}\n        {json_path}")
        if args.open:
            report.open_file(html_path)
    if any(f.fix for f in findings):
        print("\n패치하려면: python -m mysecurity fix   (먼저 명령만 보려면 --dry-run)")
    return 1 if any(f.severity >= Severity.HIGH for f in findings) else 0


def cmd_fix(args) -> int:
    if is_admin() and not IS_WINDOWS:
        print("root(sudo)로 실행하지 마세요. 필요한 명령에만 관리자 권한을 요청합니다.", file=sys.stderr)
        return 2
    findings, info = _collect(args)
    min_severity = Severity[args.min_severity]
    selected = [f for f in findings
                if f.fix and f.severity >= min_severity
                and (not args.id or any(f.id.startswith(prefix) for prefix in args.id))]
    print(f"\n{info['os']} · {report.counts_line(findings)}")
    return 0 if fixer.apply(selected, log_path=HISTORY, assume_yes=args.yes, dry_run=args.dry_run) else 1


def cmd_history(args) -> int:
    if not HISTORY.exists():
        print("패치 기록이 없습니다.")
        return 0
    for line in HISTORY.read_text(encoding="utf-8").splitlines()[-args.limit:]:
        entry = json.loads(line)
        print(f"{entry['time']} {'✔' if entry['ok'] else '✘'} [{entry['id']}] {entry['title']}")
        for c in entry["commands"]:
            print(f"    $ {c}")
        if entry.get("undo"):
            print("    되돌리기:")
            for c in entry["undo"]:
                print(f"    $ {c}")
    return 0


def cmd_gui(args) -> int:
    from .gui import main as gui_main
    gui_main()
    return 0


def _only(value: str) -> str:
    unknown = set(value.split(",")) - set(SCAN_KEYS)
    if unknown:
        raise argparse.ArgumentTypeError(f"알 수 없는 항목: {', '.join(sorted(unknown))} (가능: {', '.join(SCAN_KEYS)})")
    return value


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")  # Windows 콘솔(cp949)에서 ✔ 같은 문자 때문에 죽지 않게
    parser = argparse.ArgumentParser(prog="mysecurity", description="PC 취약점(CVE)·보안 설정 진단 및 패치 도구")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--only", type=_only, help=f"점검할 항목만 지정 (쉼표로 구분: {','.join(SCAN_KEYS)})")
    common.add_argument("--python", action="append", metavar="PATH",
                        help="패키지를 점검할 파이썬 실행 파일 (여러 번 지정 가능, 기본: 현재 파이썬)")
    common.add_argument("-v", "--verbose", action="store_true", help="상세 내용을 모두 출력")

    scan = sub.add_parser("scan", parents=[common], help="진단만 수행하고 리포트 저장")
    scan.add_argument("--no-report", action="store_true", help="리포트 파일을 저장하지 않음")
    scan.add_argument("--open", action="store_true", help="HTML 리포트를 브라우저로 열기")
    scan.set_defaults(func=cmd_scan)

    fix = sub.add_parser("fix", parents=[common], help="진단 후 패치 적용 (항목마다 확인)")
    fix.add_argument("--dry-run", action="store_true", help="실행할 명령만 보여 주기")
    fix.add_argument("-y", "--yes", action="store_true", help="묻지 않고 자동 패치를 모두 적용 (수동 조치 항목은 제외)")
    fix.add_argument("--id", action="append", metavar="PREFIX",
                     help="이 접두어로 시작하는 id만 패치 (예: macos.config, windows.config, pkg.pypi)")
    fix.add_argument("--min-severity", default="LOW", choices=[s.name for s in Severity],
                     help="이 심각도 이상만 패치 (기본: LOW)")
    fix.set_defaults(func=cmd_fix)

    history = sub.add_parser("history", help="패치 실행 기록과 되돌리기 명령 보기")
    history.add_argument("-n", "--limit", type=int, default=20)
    history.set_defaults(func=cmd_history)

    gui = sub.add_parser("gui", help="앱 화면으로 실행")
    gui.set_defaults(func=cmd_gui)

    args = parser.parse_args(argv)
    if not (IS_MAC or IS_WINDOWS) or not scanners():
        print("macOS와 Windows만 지원합니다.", file=sys.stderr)
        return 2
    prepare_environment()
    return args.func(args)
