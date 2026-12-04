"""패치 명령 실행. 관리자 권한이 필요하면 OS별 방식으로 권한을 요청한다.

- macOS 터미널: sudo (터미널에서 암호 입력)
- macOS 앱:     osascript 'with administrator privileges' (시스템 암호 창)
- Windows:      Start-Process -Verb RunAs (UAC 창). 출력은 임시 로그 파일로 받아 온다.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Callable

from .system import is_admin
from .util import IS_MAC, IS_WINDOWS, NO_WINDOW, encode_powershell, format_command, ps_body

ERROR_CANCELLED = 1223  # Windows: 사용자가 UAC 창에서 '아니요'를 누름
Output = Callable[[str], None]


def execute(commands: list[list[str]], *, admin: bool, capture: bool, output: Output = print,
            stop_on_error: bool = True) -> list[int]:
    """명령을 차례로 실행하고 종료 코드 목록을 돌려준다. stop_on_error면 실패한 자리에서 멈춘다.

    capture=False면 터미널 입출력을 그대로 넘기고(sudo 암호 입력 등),
    capture=True면 출력을 output 콜백으로 보낸다(GUI).
    """
    if not commands:
        return []
    if admin and not is_admin():
        if IS_WINDOWS or capture:
            return run_elevated([commands], output)
        commands = [["sudo", *c] for c in commands]

    codes = []
    for cmd in commands:
        codes.append(_run(cmd, capture, output))
        if codes[-1] != 0 and stop_on_error:
            break
    return codes


def run_elevated(jobs: list[list[list[str]]], output: Output = print) -> list[int]:
    """여러 패치(각각 명령 목록)를 관리자 권한으로 한 번에 실행한다.

    암호 입력·UAC 확인은 한 번만 뜬다. 패치별 종료 코드(0이면 성공)를 돌려준다.
    """
    if IS_WINDOWS:
        return _windows_elevated(jobs, output)
    if IS_MAC:
        return _macos_elevated(jobs, output)
    raise RuntimeError("지원하지 않는 OS입니다.")


def _run(cmd: list[str], capture: bool, output: Output) -> int:
    cmd = encode_powershell(cmd)
    # Windows에서 npm.cmd 같은 배치 파일은 전체 경로로 실행해야 한다
    if IS_WINDOWS:
        cmd = [shutil.which(cmd[0]) or cmd[0], *cmd[1:]]
    try:
        if not capture:
            return subprocess.call(cmd)
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                text=True, encoding="utf-8", errors="replace", creationflags=NO_WINDOW)
    except FileNotFoundError:
        output(f"명령을 찾을 수 없습니다: {cmd[0]}")
        return 127
    assert proc.stdout is not None
    for line in proc.stdout:
        output(line.rstrip())
    return proc.wait()


_RESULT = re.compile(r"##RESULT (\d+) (-?\d+)")


def _collect_results(lines: list[str], count: int, output: Output, failed: int = 1) -> list[int]:
    """실행 출력에서 '##RESULT 번호 코드' 표시를 뽑고, 나머지 줄은 output으로 보낸다."""
    codes: list[int | None] = [None] * count
    for line in lines:
        m = _RESULT.search(line)
        if m and int(m.group(1)) < count:
            codes[int(m.group(1))] = int(m.group(2))
        elif line.strip():
            output(line.rstrip())
    return [failed if c is None else c for c in codes]


def _applescript_string(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def macos_admin_script(jobs: list[list[list[str]]]) -> str:
    parts = []
    for i, commands in enumerate(jobs):
        chain = " && ".join(format_command(c) for c in commands)
        parts.append(f"( {chain} ) 2>&1; echo \"##RESULT {i} $?\"")
    prompt = "mysecurity가 보안 설정을 변경하려고 합니다."
    return (f"do shell script {_applescript_string('; '.join(parts))} with administrator privileges "
            f"with prompt {_applescript_string(prompt)} without altering line endings")


def _macos_elevated(jobs: list[list[list[str]]], output: Output) -> list[int]:
    r = subprocess.run(["osascript", "-e", macos_admin_script(jobs)], capture_output=True, text=True)
    if r.returncode != 0:
        output("관리자 권한 요청이 취소되었습니다." if "-128" in r.stderr else r.stderr.strip())
        return [r.returncode or 1] * len(jobs)
    return _collect_results(r.stdout.splitlines(), len(jobs), output)


def _ps_quote(text: str) -> str:
    return "'" + text.replace("'", "''") + "'"


def windows_admin_script(jobs: list[list[list[str]]], log: str) -> str:
    """관리자 권한 PowerShell에서 실행할 스크립트. 모든 출력과 패치별 결과를 log 파일에 남긴다."""
    lines = ["$ProgressPreference = 'SilentlyContinue'", f"$log = {_ps_quote(log)}",
             "function Log { process { $_ | Out-File -FilePath $log -Append -Encoding utf8 } }"]
    for i, commands in enumerate(jobs):
        lines.append("$code = 0")
        for cmd in commands:
            body = ps_body(cmd)
            if body is not None:
                lines.append("if ($code -eq 0) { try { & { $ErrorActionPreference = 'Stop'\n" + body +
                             "\n} *>&1 | Log } catch { $_.Exception.Message | Log; $code = 1 } }")
            else:
                lines.append("if ($code -eq 0) { & " + " ".join(_ps_quote(a) for a in cmd) +
                             " *>&1 | Log; if ($LASTEXITCODE) { $code = $LASTEXITCODE } }")
        lines.append(f"'##RESULT {i} ' + $code | Log")
    return "\n".join(lines)


def _windows_elevated(jobs: list[list[list[str]]], output: Output) -> list[int]:
    workdir = Path(tempfile.mkdtemp(prefix="mysecurity-"))
    script, log = workdir / "fix.ps1", workdir / "fix.log"
    script.write_text(windows_admin_script(jobs, str(log)), encoding="utf-8-sig")
    # 경로에 공백이 있어도 되도록 큰따옴표로 감싸서 넘긴다
    launcher = ("try { $p = Start-Process -FilePath powershell -Verb RunAs -Wait -PassThru -WindowStyle Hidden "
                "-ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File'," + _ps_quote(f'"{script}"') +
                "; exit $p.ExitCode } catch { exit " + str(ERROR_CANCELLED) + " }")
    code = _run(["powershell", "-NoProfile", "-NonInteractive", "-Command", launcher], True, output)
    lines = log.read_text(encoding="utf-8", errors="replace").replace("\ufeff", "").splitlines() if log.exists() else []
    shutil.rmtree(workdir, ignore_errors=True)
    if code == ERROR_CANCELLED:
        output("관리자 권한 요청(UAC)이 취소되었습니다.")
        return [ERROR_CANCELLED] * len(jobs)
    return _collect_results(lines, len(jobs), output)
