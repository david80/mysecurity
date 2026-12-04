"""실행 환경: OS 정보, 관리자 여부, 설치형 앱으로 실행할 때의 PATH 보정, 점검할 파이썬 찾기."""
from __future__ import annotations

import os
import platform
import re
import shutil
import sys
from datetime import datetime

from . import __version__
from .util import IS_MAC, IS_WINDOWS, run


def is_frozen() -> bool:
    """PyInstaller로 만든 설치형 앱으로 실행 중인지."""
    return bool(getattr(sys, "frozen", False))


def is_admin() -> bool:
    if IS_WINDOWS:
        import ctypes
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return os.geteuid() == 0


def prepare_environment() -> None:
    """Finder·시작 메뉴에서 실행한 앱은 PATH가 짧아 brew, npm, winget을 못 찾으므로 보강한다."""
    if IS_MAC:
        extra = ["/opt/homebrew/bin", "/usr/local/bin", "/opt/homebrew/sbin", "/usr/local/sbin"]
    elif IS_WINDOWS:
        extra = [os.path.join(os.environ.get("LOCALAPPDATA", ""), "Microsoft", "WindowsApps")]
    else:
        extra = []
    paths = os.environ.get("PATH", "").split(os.pathsep)
    os.environ["PATH"] = os.pathsep.join(paths + [p for p in extra if p and p not in paths])


def windows_version() -> dict:
    import winreg

    def read(path: str, name: str, default=""):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
                return winreg.QueryValueEx(key, name)[0]
        except OSError:
            return default

    cv = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
    build = int(read(cv, "CurrentBuild", "0") or 0)
    product = read(cv, "ProductName", "Windows")
    if build >= 22000:  # Windows 11도 레지스트리에는 'Windows 10'으로 적혀 있다
        product = product.replace("Windows 10", "Windows 11")
    bios = r"HARDWARE\DESCRIPTION\System\BIOS"
    return {
        "product": product,
        "display": read(cv, "DisplayVersion") or read(cv, "ReleaseId"),
        "build": build,
        "ubr": int(read(cv, "UBR", 0) or 0),
        "edition": read(cv, "EditionID"),
        "model": f"{read(bios, 'SystemManufacturer')} {read(bios, 'SystemProductName')}".strip(),
    }


def system_info() -> dict:
    info = {
        "time": datetime.now().isoformat(timespec="seconds"),
        "host": platform.node(),
        "arch": platform.machine(),
        "tool": __version__,
    }
    if IS_MAC:
        info["os"] = f"macOS {run(['sw_vers', '-productVersion']).out.strip()}"
        info["build"] = run(["sw_vers", "-buildVersion"]).out.strip()
        info["model"] = run(["sysctl", "-n", "hw.model"]).out.strip()
    elif IS_WINDOWS:
        v = windows_version()
        info["os"] = f"{v['product']} {v['display']}".strip()
        info["build"] = f"{v['build']}.{v['ubr']}"
        info["model"] = v["model"]
    else:
        info.update(os=platform.platform(), build="", model="")
    return info


_PY_LAUNCHER_LINE = re.compile(r"([A-Za-z]:\\.*python\.exe)\s*$", re.I)
# Apple이 관리하는 파이썬(Xcode·명령행 도구 포함). 직원이 직접 관리하지 않으므로 점검하지 않는다
_APPLE_PYTHONS = ("/usr/bin/", "/System/", "/Library/Developer/CommandLineTools/", "/Applications/Xcode")


def default_pythons() -> list[str]:
    """패키지를 점검할 파이썬 목록.

    소스로 실행하면 현재 파이썬을 쓰고, 설치형 앱이면 sys.executable이 앱 자신이므로
    시스템에 설치된 파이썬을 찾는다. macOS의 /usr/bin/python3 등 Apple이 관리하는 파이썬은
    제외한다(Xcode 도구 설치 창을 띄울 수도 있다).
    """
    if not is_frozen():
        return [sys.executable]
    candidates: list[str] = []
    if IS_WINDOWS:
        if shutil.which("py"):
            for line in run(["py", "-0p"]).out.splitlines():
                m = _PY_LAUNCHER_LINE.search(line)
                if m:
                    candidates.append(m.group(1))
        python = shutil.which("python")
        if python and "WindowsApps" not in python:  # Microsoft Store 바로가기(설치 안 된 상태) 제외
            candidates.append(python)
    else:
        candidates = [os.path.expanduser("~/.pyenv/shims/python3"),
                      "/Library/Frameworks/Python.framework/Versions/Current/bin/python3",
                      "/opt/homebrew/bin/python3", "/usr/local/bin/python3"]

    result, seen = [], set()
    for candidate in candidates:
        if not os.path.exists(candidate):
            continue
        real = run([candidate, "-c", "import os,sys;print(os.path.realpath(sys.executable))"], timeout=20).out.strip()
        if real and not real.startswith(_APPLE_PYTHONS) and os.path.normcase(real) not in seen:
            seen.add(os.path.normcase(real))
            result.append(real)
    return result
