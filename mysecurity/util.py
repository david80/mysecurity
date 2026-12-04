"""명령 실행, HTTP, 버전 비교 등 공용 함수."""
from __future__ import annotations

import base64
import functools
import html
import json
import re
import shlex
import ssl
import subprocess
import sys
import urllib.request
from dataclasses import dataclass

from . import __version__

IS_WINDOWS = sys.platform == "win32"
IS_MAC = sys.platform == "darwin"
# Windows GUI 앱에서 하위 프로세스를 띄울 때 콘솔 창이 깜박이지 않게 한다
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


@dataclass
class Result:
    code: int
    out: str
    err: str

    @property
    def ok(self) -> bool:
        return self.code == 0

    @property
    def text(self) -> str:
        return self.out + self.err


def ps(script: str) -> list[str]:
    """PowerShell 명령. 화면에 보여 줄 때 읽기 쉽도록 -Command 형태로 만든다."""
    return ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script]


def ps_body(cmd: list[str]) -> str | None:
    """ps()로 만든 명령이면 스크립트 본문을, 아니면 None을 돌려준다."""
    if cmd and cmd[0].lower() == "powershell" and "-Command" in cmd:
        return cmd[cmd.index("-Command") + 1]
    return None


def encode_powershell(cmd: list[str]) -> list[str]:
    """-Command 스크립트를 -EncodedCommand로 바꿔 따옴표·줄바꿈 문제 없이 실행한다."""
    body = ps_body(cmd)
    if body is None:
        return cmd
    script = ("$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'\n"
              "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n" + body)
    encoded = base64.b64encode(script.encode("utf-16-le")).decode()
    return cmd[:cmd.index("-Command")] + ["-EncodedCommand", encoded]


def format_command(cmd: list[str]) -> str:
    """사용자에게 보여 줄 명령 문자열."""
    body = ps_body(cmd)
    if body is not None:
        return f"PowerShell> {body.strip()}"
    return subprocess.list2cmdline(cmd) if IS_WINDOWS else shlex.join(cmd)


def run(cmd: list[str], timeout: int = 120) -> Result:
    """명령을 실행해 결과를 돌려준다. 명령이 없으면 127, 시간 초과면 124."""
    try:
        p = subprocess.run(encode_powershell(cmd), capture_output=True, text=True, encoding="utf-8",
                           errors="replace", stdin=subprocess.DEVNULL, timeout=timeout, creationflags=NO_WINDOW)
    except FileNotFoundError:
        return Result(127, "", f"{cmd[0]}: command not found")
    except subprocess.TimeoutExpired:
        return Result(124, "", f"{cmd[0]}: timed out after {timeout}s")
    return Result(p.returncode, p.stdout or "", p.stderr or "")


def powershell_json(script: str, timeout: int = 120):
    """PowerShell 스크립트를 실행하고 표준 출력의 JSON을 파싱한다."""
    r = run(ps(script), timeout=timeout)
    if not r.ok or not r.out.strip():
        raise RuntimeError(f"PowerShell 실행 실패 (코드 {r.code}): {r.err.strip()[:300]}")
    return json.loads(r.out)


@functools.lru_cache(maxsize=1)
def ssl_context() -> ssl.SSLContext:
    """HTTPS 인증서 검증용 컨텍스트.

    macOS의 python.org 파이썬과 설치형 앱에 묶인 OpenSSL은 키체인을 보지 않고, 설치형 앱은 빌드한
    Mac의 인증서 파일 경로를 찾으므로 다른 Mac에서 검증에 실패한다. 그래서 macOS 키체인의 루트
    인증서(회사 SSL 검사용 사내 인증서 포함)를 직접 읽어 온다. Windows는 시스템 인증서 저장소를 그대로 쓴다.
    """
    ctx = ssl.create_default_context()
    if IS_MAC:
        keychains = ["/System/Library/Keychains/SystemRootCertificates.keychain", "/Library/Keychains/System.keychain"]
        pem = run(["security", "find-certificate", "-a", "-p", *keychains]).out
        if "BEGIN CERTIFICATE" in pem:
            ctx.load_verify_locations(cadata=pem)
    return ctx


def http_json(url: str, payload: dict | None = None, timeout: int = 30):
    headers = {"User-Agent": f"mysecurity/{__version__}"}
    data = None
    if payload is not None:
        data = json.dumps(payload).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout, context=ssl_context()) as resp:
        return json.load(resp)


def http_text(url: str, timeout: int = 30) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": f"Mozilla/5.0 (compatible; mysecurity/{__version__})"})
    with urllib.request.urlopen(req, timeout=timeout, context=ssl_context()) as resp:
        return resp.read().decode("utf-8", errors="replace")


def _clean(fragment: str) -> str:
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", fragment))).strip()


def html_text(raw: str) -> str:
    """HTML을 줄 단위 텍스트로 바꾼다 (문단·제목마다 줄바꿈)."""
    raw = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", raw, flags=re.S | re.I)
    raw = re.sub(r"<(h[1-6]|p|li|div|br|tr)\b[^>]*>", "\n", raw, flags=re.I)
    return "\n".join(_clean(line) for line in raw.split("\n") if _clean(line))


def html_tables(raw: str) -> list[list[tuple[list[str], list[str]]]]:
    """HTML 표 목록. 표 = 행 목록, 행 = (칸 텍스트 목록, 링크 목록)."""
    tables = []
    for table in re.findall(r"<table\b.*?</table>", raw, flags=re.S | re.I):
        rows = []
        for row in re.findall(r"<tr\b.*?</tr>", table, flags=re.S | re.I):
            cells = [_clean(c) for c in re.findall(r"<t[hd]\b[^>]*>(.*?)</t[hd]>", row, flags=re.S | re.I)]
            links = [html.unescape(h) for h in re.findall(r'href="([^"]+)"', row)]
            if cells:
                rows.append((cells, links))
        tables.append(rows)
    return tables


_VERSION = re.compile(r"v?(\d+(?:\.\d+)*)(.*)")
_PRERELEASE = re.compile(r"[-_.]?(a|b|c|rc|alpha|beta|pre|preview|dev)\d*", re.I)


def version_key(version: str) -> tuple:
    """'14.6.1', '2.10.1', '1.0.0rc1' 같은 버전을 비교 가능한 튜플로 바꾼다.

    완전한 PEP 440/semver 구현이 아니라 '패치 버전보다 낮은가'를 판단하는 데
    필요한 수준의 근사치다. 1.0 == 1.0.0, 1.0.0rc1 < 1.0.0 으로 취급한다.
    """
    m = _VERSION.match(version.strip())
    if not m:
        return ((), 0)
    release = [int(x) for x in m.group(1).split(".")]
    while len(release) > 1 and release[-1] == 0:
        release.pop()
    final = 0 if _PRERELEASE.match(m.group(2)) else 1
    return (tuple(release), final)
