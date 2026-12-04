"""Homebrew 패키지·앱 중 구버전 점검.

Homebrew는 CVE 정보를 제공하지 않으므로 '최신 버전이 아님'을 기준으로 판단하고,
네트워크·암호화·인터프리터처럼 보안에 민감한 패키지는 ★로 따로 표시한다.
"""
from __future__ import annotations

import json
import shutil

from ..models import Finding, Fix, Severity
from ..util import run

SENSITIVE_FORMULAE = {
    "openssl", "libressl", "gnutls", "libssh", "libssh2", "openssh", "curl", "wget", "git", "libgit2",
    "gnupg", "gpgme", "krb5", "ca-certificates", "nghttp2", "c-ares", "sqlite", "libxml2", "expat",
    "zlib", "xz", "libarchive", "libpng", "libtiff", "jpeg-turbo", "webp", "ffmpeg", "imagemagick",
    "python", "node", "ruby", "php", "perl", "go", "openjdk", "postgresql", "mysql", "mariadb",
    "redis", "nginx", "httpd", "sudo", "bash", "vim", "tmux", "unbound", "dnsmasq",
}
SENSITIVE_CASKS = {
    "google-chrome", "firefox", "brave-browser", "microsoft-edge", "arc", "opera", "vivaldi",
    "zoom", "docker", "slack", "discord", "telegram", "whatsapp", "visual-studio-code",
    "temurin", "1password", "vlc", "teamviewer", "anydesk",
}


def _line(item: dict) -> str:
    return f"{item['name']} {', '.join(item.get('installed_versions', []))} → {item.get('current_version', '?')}"


def _finding(key: str, kind: str, items: list[dict], sensitive_names: set[str], command: list[str],
             pinned: list[str]) -> Finding:
    sensitive = [i for i in items if i["name"].split("@")[0] in sensitive_names]
    others = [i for i in items if i not in sensitive]
    lines = [f"★ {_line(i)}" for i in sensitive] + [f"  {_line(i)}" for i in others]
    if pinned:
        lines.append(f"(고정(pin)되어 제외: {', '.join(pinned)})")
    title = f"Homebrew {kind} {len(items)}개가 최신 버전이 아닙니다"
    if sensitive:
        title += f" (보안 민감 ★ {len(sensitive)}개)"
    return Finding(
        id=f"brew.{key}", category="brew",
        severity=Severity.MEDIUM if sensitive else Severity.LOW,
        title=title, detail="\n".join(lines), source="Homebrew 저장소의 최신 버전 정보",
        fix=Fix(summary=f"brew upgrade ({len(items)}개)", commands=[command + [i["name"] for i in items]],
                note="업그레이드 후 해당 패키지를 쓰는 프로젝트가 정상 동작하는지 확인하세요."),
    )


def summarize(data: dict) -> list[Finding]:
    findings = []
    formulae = [f for f in data.get("formulae", []) if not f.get("pinned")]
    pinned = [f["name"] for f in data.get("formulae", []) if f.get("pinned")]
    if formulae:
        findings.append(_finding("formulae", "패키지", formulae, SENSITIVE_FORMULAE,
                                 ["brew", "upgrade", "--formula"], pinned))
    casks = data.get("casks", [])
    if casks:
        findings.append(_finding("casks", "앱(cask)", casks, SENSITIVE_CASKS,
                                 ["brew", "upgrade", "--cask"], []))
    return findings


def check(**_) -> list[Finding]:
    if not shutil.which("brew"):
        return []
    r = run(["brew", "outdated", "--json=v2"], timeout=300)
    if not r.ok:
        raise RuntimeError(r.err.strip() or "brew outdated 실패")
    return summarize(json.loads(r.out))
