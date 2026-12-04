"""macOS 보안 설정 점검: SIP, FileVault, Gatekeeper, 방화벽, 자동 업데이트, 계정, 화면 잠금, 공유 서비스."""
from __future__ import annotations

import re

from ..models import Finding, Fix, Severity
from ..util import run

FIREWALL = "/usr/libexec/ApplicationFirewall/socketfilterfw"
SOFTWARE_UPDATE = "/Library/Preferences/com.apple.SoftwareUpdate"
LOGIN_WINDOW = "/Library/Preferences/com.apple.loginwindow"

PRIVACY_PANE = "com.apple.settings.PrivacySecurity.extension"
SHARING_PANE = "com.apple.Sharing-Settings.extension"
LOCK_SCREEN_PANE = "com.apple.Lock-Screen-Settings.extension"

SHARING_PORTS = {
    22: "원격 로그인(SSH)",
    445: "파일 공유(SMB)",
    548: "파일 공유(AFP)",
    631: "프린터 공유",
    3283: "원격 관리(ARD)",
    3689: "미디어 공유",
    5900: "화면 공유(VNC)",
}
KNOWN_PROCESSES = {
    "ControlCenter": "AirPlay 수신 모드 (일반 > AirDrop 및 Handoff에서 끌 수 있음)",
    "rapportd": "Apple 기기 간 연속성(Handoff·유니버설 클립보드) 기능",
    "sharingd": "AirDrop·공유 기능",
}


def open_pane(pane: str) -> list[str]:
    return ["open", f"x-apple.systempreferences:{pane}"]


def _finding(key: str, severity: Severity, title: str, detail: str = "", fix: Fix | None = None) -> Finding:
    return Finding(id=f"macos.config.{key}", category="config", severity=severity,
                   title=title, detail=detail, fix=fix)


def _read_default(domain: str, key: str) -> str | None:
    r = run(["defaults", "read", domain, key])
    return r.out.strip() if r.ok else None


def check_sip() -> list[Finding]:
    out = run(["csrutil", "status"]).out
    if not out or ("status: enabled" in out and "Custom Configuration" not in out):
        return []
    return [_finding(
        "sip", Severity.CRITICAL, "시스템 무결성 보호(SIP)가 꺼져 있거나 일부 해제되어 있습니다",
        out.strip(),
        Fix(summary="복구 모드에서 SIP 다시 켜기", manual=True,
            note="SIP는 실행 중인 시스템에서 켤 수 없습니다. 전원 버튼을 길게 눌러 복구 모드로 부팅한 뒤 "
                 "터미널에서 'csrutil enable'을 실행하고 재시동하세요."),
    )]


def check_filevault() -> list[Finding]:
    if "FileVault is Off" not in run(["fdesetup", "status"]).out:
        return []
    return [_finding(
        "filevault", Severity.HIGH, "FileVault 디스크 암호화가 꺼져 있습니다",
        "Mac을 분실하거나 도난당하면 디스크의 모든 데이터를 읽을 수 있습니다.",
        Fix(summary="개인정보 보호 및 보안 설정에서 FileVault 켜기", commands=[open_pane(PRIVACY_PANE)],
            manual=True, note="켤 때 표시되는 복구 키는 반드시 안전한 곳에 보관하세요."),
    )]


def check_gatekeeper() -> list[Finding]:
    if "assessments disabled" not in run(["spctl", "--status"]).text:
        return []
    return [_finding(
        "gatekeeper", Severity.HIGH, "Gatekeeper(앱 서명·공증 검증)가 꺼져 있습니다",
        "출처를 확인할 수 없는 앱이 경고 없이 실행됩니다.",
        Fix(summary="Gatekeeper 켜기", commands=[["spctl", "--master-enable"]],
            undo=[["spctl", "--master-disable"]], admin=True),
    )]


def check_firewall() -> list[Finding]:
    findings = []
    if "State = 0" in run([FIREWALL, "--getglobalstate"]).text:
        findings.append(_finding(
            "firewall", Severity.MEDIUM, "애플리케이션 방화벽이 꺼져 있습니다",
            "같은 네트워크(카페·회사 Wi-Fi 등)에서 이 Mac의 수신 대기 서비스에 직접 접속할 수 있습니다.",
            Fix(summary="방화벽 켜기", commands=[[FIREWALL, "--setglobalstate", "on"]],
                undo=[[FIREWALL, "--setglobalstate", "off"]], admin=True),
        ))
    if re.search(r"disabled|off", run([FIREWALL, "--getstealthmode"]).text):
        findings.append(_finding(
            "stealth", Severity.LOW, "방화벽 스텔스 모드가 꺼져 있습니다",
            "ping 등 탐색 요청에 응답하므로 네트워크에서 이 Mac이 쉽게 발견됩니다.",
            Fix(summary="스텔스 모드 켜기", commands=[[FIREWALL, "--setstealthmode", "on"]],
                undo=[[FIREWALL, "--setstealthmode", "off"]], admin=True),
        ))
    return findings


# (키, 심각도, 제목, 값이 명시적으로 꺼져 있을 때만 경고할지)
# 키가 없으면 macOS 기본값이 적용되며, 앞의 네 항목은 기본값이 '켜짐'이다.
_UPDATE_KEYS = [
    ("CriticalUpdateInstall", Severity.HIGH, "보안 응답 및 시스템 파일 자동 설치가 꺼져 있습니다", True),
    ("ConfigDataInstall", Severity.HIGH, "XProtect 등 보안 데이터 자동 설치가 꺼져 있습니다", True),
    ("AutomaticCheckEnabled", Severity.MEDIUM, "업데이트 자동 확인이 꺼져 있습니다", True),
    ("AutomaticDownload", Severity.LOW, "업데이트 자동 다운로드가 꺼져 있습니다", True),
    ("AutomaticallyInstallMacOSUpdates", Severity.LOW, "macOS 업데이트 자동 설치가 꺼져 있습니다", False),
]


def check_auto_update() -> list[Finding]:
    findings = []
    for key, severity, title, explicit_only in _UPDATE_KEYS:
        value = _read_default(SOFTWARE_UPDATE, key)
        if value == "1" or (value is None and explicit_only):
            continue
        if value is None:
            undo = [["defaults", "delete", SOFTWARE_UPDATE, key]]
        else:
            undo = [["defaults", "write", SOFTWARE_UPDATE, key, "-bool", "false"]]
        findings.append(_finding(
            f"update.{key}", severity, title,
            f"{SOFTWARE_UPDATE} {key} = {value if value is not None else '(설정 안 됨, 기본값 꺼짐)'}",
            Fix(summary=f"{key} 켜기",
                commands=[["defaults", "write", SOFTWARE_UPDATE, key, "-bool", "true"]],
                undo=undo, admin=True),
        ))
    return findings


def check_accounts() -> list[Finding]:
    findings = []
    for flag, key, severity, title, summary in [
        ("-guestAccount", "guest", Severity.MEDIUM, "게스트 계정이 켜져 있습니다", "게스트 계정 끄기"),
        ("-smbGuestAccess", "smb_guest", Severity.MEDIUM,
         "파일 공유(SMB)에 게스트 접근이 허용되어 있습니다", "SMB 게스트 접근 끄기"),
        ("-afpGuestAccess", "afp_guest", Severity.LOW,
         "파일 공유(AFP)에 게스트 접근이 허용되어 있습니다", "AFP 게스트 접근 끄기"),
    ]:
        text = run(["sysadminctl", flag, "status"]).text
        if re.search(r"\benabled\b", text) and "disabled" not in text:
            findings.append(_finding(
                key, severity, title, "",
                Fix(summary=summary, commands=[["sysadminctl", flag, "off"]],
                    undo=[["sysadminctl", flag, "on"]], admin=True),
            ))

    user = _read_default(LOGIN_WINDOW, "autoLoginUser")
    if user:
        findings.append(_finding(
            "autologin", Severity.HIGH, f"자동 로그인이 켜져 있습니다 (사용자: {user})",
            "Mac을 켜기만 하면 암호 없이 로그인됩니다.",
            Fix(summary="자동 로그인 끄기", commands=[["sysadminctl", "-autologin", "off"]], admin=True),
        ))
    return findings


def check_screen_lock() -> list[Finding]:
    text = run(["sysadminctl", "-screenLock", "status"]).text
    m = re.search(r"delay is (\d+) seconds", text)
    if m and int(m.group(1)) > 5:
        severity, previous = Severity.LOW, m.group(1)
        title = f"화면보호기·잠자기 후 {previous}초가 지나야 암호를 요구합니다"
    elif not m and re.search(r"screenLock (is )?off", text):
        severity, previous = Severity.MEDIUM, "off"
        title = "화면 잠금(잠자기·화면보호기 후 암호 요구)이 꺼져 있습니다"
    else:
        return []
    return [_finding(
        "screenlock", severity, title, "CIS 벤치마크 권장값은 '즉시' 또는 5초 이내입니다.",
        Fix(summary="잠금 화면 설정에서 '암호 요구'를 '즉시'로 변경", commands=[open_pane(LOCK_SCREEN_PANE)],
            manual=True),
    )]


def parse_listening(netstat_output: str) -> set[int]:
    """`netstat -anp tcp` 출력에서 모든 인터페이스(*, 0.0.0.0, ::)에 열린 TCP 포트를 뽑는다."""
    ports = set()
    for line in netstat_output.splitlines():
        parts = line.split()
        if len(parts) < 6 or parts[-1] != "LISTEN":
            continue
        host, _, port = parts[3].rpartition(".")
        if host in ("*", "0.0.0.0", "::", "::0") and port.isdigit():
            ports.add(int(port))
    return ports


def _listening_processes() -> dict[int, str]:
    """현재 사용자 프로세스의 수신 포트 → 프로세스 이름 (root 프로세스는 sudo 없이 보이지 않음)."""
    procs: dict[int, str] = {}
    for line in run(["lsof", "+c", "0", "-nP", "-iTCP", "-sTCP:LISTEN"]).out.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 9 and parts[-1] == "(LISTEN)":
            port = parts[-2].rpartition(":")[2]
            if port.isdigit():
                procs.setdefault(int(port), parts[0])
    return procs


def check_network_services() -> list[Finding]:
    ports = parse_listening(run(["netstat", "-anp", "tcp"]).out)
    findings = []
    for port in sorted(ports & SHARING_PORTS.keys()):
        findings.append(_finding(
            f"sharing.{port}", Severity.MEDIUM,
            f"{SHARING_PORTS[port]} 서비스가 네트워크에 열려 있습니다 (TCP {port})",
            "사용하지 않는다면 끄는 것이 좋습니다.",
            Fix(summary="일반 > 공유 설정에서 해당 서비스 끄기", commands=[open_pane(SHARING_PANE)], manual=True),
        ))
    others = sorted(ports - SHARING_PORTS.keys())
    if others:
        procs = _listening_processes()
        lines = []
        for p in others:
            proc = procs.get(p, "(다른 사용자 또는 시스템 프로세스)")
            lines.append(f"TCP {p}: {proc}" + (f" — {KNOWN_PROCESSES[proc]}" if proc in KNOWN_PROCESSES else ""))
        lines.append("모르는 프로그램이 있다면 확인하세요. 방화벽을 켜면 외부 접속을 차단할 수 있습니다.")
        findings.append(_finding(
            "listening", Severity.INFO,
            f"모든 네트워크 인터페이스에서 접속을 기다리는 포트 {len(others)}개", "\n".join(lines),
        ))
    return findings


CHECKS = [
    check_sip, check_filevault, check_gatekeeper, check_firewall, check_auto_update,
    check_accounts, check_screen_lock, check_network_services,
]


def check(**_) -> list[Finding]:
    findings = []
    for fn in CHECKS:
        findings += fn()
    return findings
