"""Windows 앱 중 업데이트가 있는 항목 점검 (winget).

winget은 JSON 출력을 지원하지 않고 머리글이 한국어 등으로 바뀌므로, 각 행을 오른쪽부터
'원본, 사용 가능 버전, 현재 버전, ID' 순으로 잘라 내고 나머지를 이름으로 본다.
"""
from __future__ import annotations

import re
import shutil

from ..models import Finding, Fix, Severity
from ..util import run

# 취약점이 자주 나오고 실제로 악용되는 앱 (ID 일부로 비교)
SENSITIVE = (
    "chrome", "firefox", "edge", "brave", "opera", "whale", "zoom", "teams", "slack", "discord", "kakaotalk",
    "7zip", "winrar", "bandizip", "acrobat", "adobe", "foxit", "java", "jdk", "jre", "temurin", "openjdk",
    "vlc", "notepad++", "putty", "winscp", "filezilla", "teamviewer", "anydesk", "python", "nodejs", "git",
    "vscode", "docker", "openssl", "hancom", "hwp", "office", "outlook", "thunderbird",
)
_VERSION = re.compile(r"^[<>]?\s*v?\d[\w.\-+]*$")


def parse_upgrade_table(text: str) -> list[dict]:
    rows, in_table = [], False
    for raw in text.splitlines():
        line = raw.split("\r")[-1].rstrip()  # 진행 표시(스피너) 제거
        if re.fullmatch(r"-{10,}", line.strip()):
            in_table = True
            continue
        if not in_table:
            continue
        if not line.strip():
            break  # 표가 끝나면 '명시적 대상 지정이 필요한 패키지' 같은 다른 목록이 이어진다
        parts = line.split()
        if len(parts) < 5 or not (_VERSION.match(parts[-3]) and _VERSION.match(parts[-2])):
            continue
        rows.append({"name": " ".join(parts[:-4]), "id": parts[-4], "version": parts[-3],
                     "available": parts[-2], "source": parts[-1]})
    return rows


def summarize(apps: list[dict]) -> list[Finding]:
    if not apps:
        return []
    sensitive = [a for a in apps if any(s in a["id"].lower() for s in SENSITIVE)]
    others = [a for a in apps if a not in sensitive]
    lines = [f"★ {a['name']} ({a['id']}) {a['version']} → {a['available']}" for a in sensitive]
    lines += [f"  {a['name']} ({a['id']}) {a['version']} → {a['available']}" for a in others]
    title = f"업데이트가 있는 앱 {len(apps)}개" + (f" (보안 민감 ★ {len(sensitive)}개)" if sensitive else "")
    commands = [["winget", "upgrade", "--id", a["id"], "--exact", "--silent",
                 "--accept-package-agreements", "--accept-source-agreements"] for a in sensitive + others]
    return [Finding(
        id="apps.winget", category="apps", severity=Severity.MEDIUM if sensitive else Severity.LOW,
        title=title, detail="\n".join(lines), source="winget 저장소의 최신 버전 정보",
        fix=Fix(summary=f"winget으로 앱 {len(apps)}개 업데이트", commands=commands, stop_on_error=False,
                note="실행 중인 앱은 업데이트 전에 종료하세요. 일부 앱은 설치 중 권한 확인 창이 뜰 수 있습니다."),
    )]


def check(**_) -> list[Finding]:
    if not shutil.which("winget"):
        return [Finding(id="apps.winget_missing", category="apps", severity=Severity.INFO,
                        title="winget(앱 설치 관리자)이 없어 앱 업데이트를 점검하지 못했습니다",
                        detail="Microsoft Store에서 '앱 설치 관리자'를 설치하면 점검할 수 있습니다.")]
    r = run(["winget", "upgrade", "--accept-source-agreements"], timeout=300)
    return summarize(parse_upgrade_table(r.out))
