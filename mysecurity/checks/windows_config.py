"""Windows 보안 설정 점검: 백신, 방화벽, BitLocker, UAC, SMBv1, 원격 데스크톱, 게스트 계정, Windows Update 차단 등.

상태 수집은 PowerShell 한 번으로 하고(collect), 판단은 순수 함수(evaluate)로 분리해 테스트할 수 있게 했다.
"""
from __future__ import annotations

from ..models import Finding, Fix, Severity
from ..util import powershell_json, ps

STATUS_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
function Reg($path, $name) { try { (Get-ItemProperty -Path $path -Name $name -ErrorAction Stop).$name } catch { $null } }
$s = [ordered]@{}
$s.firewall = @(Get-NetFirewallProfile | ForEach-Object { [ordered]@{ name = [string]$_.Name; enabled = [string]$_.Enabled } })
$mp = Get-MpComputerStatus
if ($mp) { $s.defender = [ordered]@{ realtime = [bool]$mp.RealTimeProtectionEnabled; antivirus = [bool]$mp.AntivirusEnabled; signature_age = [int]$mp.AntivirusSignatureAge } }
$s.antivirus = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntivirusProduct | ForEach-Object { [ordered]@{ name = [string]$_.displayName; state = [int]$_.productState } })
$pol = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$s.uac = Reg $pol 'EnableLUA'
$s.uac_prompt = Reg $pol 'ConsentPromptBehaviorAdmin'
$smb = Get-SmbServerConfiguration
if ($smb) { $s.smb1_server = [bool]$smb.EnableSMB1Protocol }
$smb1 = Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10' 'Start'
$s.smb1_client = ($null -ne $smb1 -and $smb1 -ne 4)
$ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
$s.rdp_deny = Reg $ts 'fDenyTSConnections'
$s.rdp_nla = Reg "$ts\WinStations\RDP-Tcp" 'UserAuthentication'
$guest = Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' }
if ($guest) { $s.guest = [ordered]@{ name = [string]$guest.Name; enabled = [bool]$guest.Enabled; sid = [string]$guest.SID.Value } }
$s.system_drive = $env:SystemDrive
try { $s.bitlocker = (New-Object -ComObject Shell.Application).NameSpace($env:SystemDrive + '\').Self.ExtendedProperty('System.Volume.BitLockerProtection') } catch {}
$s.wu_service = [string](Get-Service -Name wuauserv).StartType
$s.wu_noauto = Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'NoAutoUpdate'
$s.smartscreen = Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' 'SmartScreenEnabled'
$s.listening = @(Get-NetTCPConnection -State Listen | Where-Object { $_.LocalAddress -in @('0.0.0.0', '::') } | ForEach-Object { [ordered]@{ port = [int]$_.LocalPort; process = [string](Get-Process -Id $_.OwningProcess).ProcessName } })
ConvertTo-Json -InputObject $s -Depth 4 -Compress
"""

# Windows가 기본으로 여는 포트·프로세스 (목록에서 제외)
SYSTEM_PORTS = {135, 139, 445, 5040, 5357, 7680}
SYSTEM_PROCESSES = {"system", "svchost", "lsass", "wininit", "services", "spoolsv", "idle"}

UAC_KEY = r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
RDP_KEY = r"HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"
WU_POLICY_KEY = r"HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU"


def open_settings(uri: str) -> list[str]:
    return ["explorer.exe", uri]


def _finding(key: str, severity: Severity, title: str, detail: str = "", fix: Fix | None = None) -> Finding:
    return Finding(id=f"windows.config.{key}", category="config", severity=severity,
                   title=title, detail=detail, fix=fix)


def _av_enabled(state: int) -> bool:
    # SecurityCenter2 productState의 두 번째 바이트 상위 4비트가 1이면 실시간 보호 켜짐
    return (state >> 12) & 0xF == 1


def check_antivirus(s: dict) -> list[Finding]:
    products = s.get("antivirus") or []
    active = [p["name"] for p in products if _av_enabled(p.get("state", 0))]
    defender = s.get("defender")
    defender_on = bool(defender and defender.get("realtime"))
    findings = []
    if not active and not defender_on:
        fix = (Fix(summary="Microsoft Defender 실시간 보호 켜기",
                   commands=[ps("Set-MpPreference -DisableRealtimeMonitoring $false")], admin=True,
                   note="거부되면 Windows 보안 > 바이러스 및 위협 방지에서 직접 켜세요.")
               if defender else
               Fix(summary="Windows 보안에서 백신 상태 확인", commands=[open_settings("windowsdefender:")], manual=True))
        findings.append(_finding("antivirus", Severity.CRITICAL, "실시간 보호 중인 백신이 없습니다",
                                 "악성코드가 실행되어도 차단되지 않습니다.", fix))
    third_party = [n for n in active if "defender" not in n.lower()]
    if defender_on and not third_party and defender.get("signature_age", 0) > 3:
        findings.append(_finding(
            "defender_signature", Severity.MEDIUM,
            f"Microsoft Defender 악성코드 정의가 {defender['signature_age']}일 동안 업데이트되지 않았습니다",
            fix=Fix(summary="악성코드 정의 업데이트", commands=[ps("Update-MpSignature")], admin=True),
        ))
    return findings


def check_firewall(s: dict) -> list[Finding]:
    off = [p["name"] for p in s.get("firewall") or [] if p.get("enabled") == "False"]
    if not off:
        return []
    names = ",".join(off)
    return [_finding(
        "firewall", Severity.HIGH if "Public" in off else Severity.MEDIUM,
        f"Windows 방화벽이 꺼져 있습니다 ({', '.join(off)} 프로필)",
        "공용 네트워크(카페·공항 Wi-Fi 등)에서 이 PC의 서비스에 외부가 직접 접속할 수 있습니다.",
        Fix(summary="모든 프로필에서 방화벽 켜기",
            commands=[ps("Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True")],
            undo=[ps(f"Set-NetFirewallProfile -Profile {names} -Enabled False")], admin=True),
    )]


def check_bitlocker(s: dict) -> list[Finding]:
    # System.Volume.BitLockerProtection: 1 켜짐, 2 꺼짐, 3 암호화 중, 4 해독 중, 5 일시 중단, 6 켜짐(잠김)
    state = s.get("bitlocker")
    drive = s.get("system_drive", "C:")
    fix = Fix(summary="장치 암호화(BitLocker) 설정 열기", commands=[open_settings("ms-settings:deviceencryption")],
              manual=True,
              note="Pro 이상은 제어판 > BitLocker 드라이브 암호화에서 켤 수 있습니다. 복구 키는 반드시 안전한 곳에 보관하세요.")
    if state == 2:
        return [_finding("bitlocker", Severity.HIGH, f"시스템 드라이브({drive})가 암호화되어 있지 않습니다",
                         "노트북을 분실하거나 도난당하면 디스크의 모든 데이터를 읽을 수 있습니다.", fix)]
    if state in (4, 5):
        return [_finding("bitlocker", Severity.MEDIUM,
                         f"시스템 드라이브({drive})의 BitLocker가 {'일시 중단' if state == 5 else '해독 중'} 상태입니다",
                         fix=fix)]
    return []


def check_uac(s: dict) -> list[Finding]:
    findings = []
    if s.get("uac") == 0:
        findings.append(_finding(
            "uac", Severity.HIGH, "사용자 계정 컨트롤(UAC)이 꺼져 있습니다",
            "모든 프로그램이 확인 없이 관리자 권한으로 실행됩니다.",
            Fix(summary="UAC 켜기", commands=[ps(f"Set-ItemProperty -Path '{UAC_KEY}' -Name EnableLUA -Value 1")],
                undo=[ps(f"Set-ItemProperty -Path '{UAC_KEY}' -Name EnableLUA -Value 0")],
                admin=True, needs_restart=True),
        ))
    elif s.get("uac_prompt") == 0:
        findings.append(_finding(
            "uac_prompt", Severity.MEDIUM, "UAC가 관리자 권한 상승을 묻지 않고 허용합니다",
            "프로그램이 사용자 모르게 관리자 권한을 얻을 수 있습니다.",
            Fix(summary="UAC 알림 수준을 기본값으로",
                commands=[ps(f"Set-ItemProperty -Path '{UAC_KEY}' -Name ConsentPromptBehaviorAdmin -Value 5")],
                undo=[ps(f"Set-ItemProperty -Path '{UAC_KEY}' -Name ConsentPromptBehaviorAdmin -Value 0")],
                admin=True),
        ))
    return findings


def check_smb1(s: dict) -> list[Finding]:
    if not (s.get("smb1_server") or s.get("smb1_client")):
        return []
    server = bool(s.get("smb1_server"))
    return [_finding(
        "smb1", Severity.HIGH if server else Severity.MEDIUM,
        "구형 파일 공유 프로토콜 SMBv1이 " + ("켜져 있습니다" if server else "설치되어 있습니다"),
        "SMBv1은 워너크라이 랜섬웨어(EternalBlue, CVE-2017-0144) 등에 악용된 프로토콜로 Microsoft도 제거를 권장합니다.",
        Fix(summary="SMBv1 제거",
            commands=[ps("Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart")],
            admin=True, needs_restart=True,
            note="아주 오래된 NAS·복합기가 SMBv1만 지원하면 연결이 끊길 수 있습니다."),
    )]


def check_rdp(s: dict) -> list[Finding]:
    if s.get("rdp_deny") != 0:
        return []
    if s.get("rdp_nla") == 0:
        return [_finding(
            "rdp_nla", Severity.HIGH, "원격 데스크톱이 네트워크 수준 인증(NLA) 없이 열려 있습니다",
            "로그인 전 단계에서 공격받을 수 있습니다(BlueKeep 등).",
            Fix(summary="원격 데스크톱 NLA 요구",
                commands=[ps(f"Set-ItemProperty -Path '{RDP_KEY}' -Name UserAuthentication -Value 1")],
                undo=[ps(f"Set-ItemProperty -Path '{RDP_KEY}' -Name UserAuthentication -Value 0")], admin=True),
        )]
    return [_finding(
        "rdp", Severity.MEDIUM, "원격 데스크톱이 켜져 있습니다",
        "사용하지 않는다면 끄는 것이 좋습니다.",
        Fix(summary="원격 데스크톱 설정 열기", commands=[open_settings("ms-settings:remotedesktop")], manual=True),
    )]


def check_guest(s: dict) -> list[Finding]:
    guest = s.get("guest")
    if not (guest and guest.get("enabled")):
        return []
    sid = guest["sid"]
    return [_finding(
        "guest", Severity.MEDIUM, f"게스트 계정({guest.get('name')})이 켜져 있습니다",
        fix=Fix(summary="게스트 계정 끄기", commands=[ps(f"Disable-LocalUser -SID '{sid}'")],
                undo=[ps(f"Enable-LocalUser -SID '{sid}'")], admin=True),
    )]


def check_windows_update_blocked(s: dict) -> list[Finding]:
    findings = []
    if s.get("wu_service") == "Disabled":
        findings.append(_finding(
            "wu_service", Severity.HIGH, "Windows Update 서비스가 사용 안 함으로 설정되어 있습니다",
            "보안 업데이트를 받을 수 없습니다.",
            Fix(summary="Windows Update 서비스 복구", commands=[ps("Set-Service -Name wuauserv -StartupType Manual")],
                undo=[ps("Set-Service -Name wuauserv -StartupType Disabled")], admin=True),
        ))
    if s.get("wu_noauto") == 1:
        findings.append(_finding(
            "wu_policy", Severity.HIGH, "그룹 정책으로 자동 업데이트가 꺼져 있습니다",
            f"{WU_POLICY_KEY} NoAutoUpdate = 1",
            Fix(summary="자동 업데이트 차단 정책 제거",
                commands=[ps(f"Remove-ItemProperty -Path '{WU_POLICY_KEY}' -Name NoAutoUpdate")],
                undo=[ps(f"Set-ItemProperty -Path '{WU_POLICY_KEY}' -Name NoAutoUpdate -Value 1")], admin=True),
        ))
    return findings


def check_smartscreen(s: dict) -> list[Finding]:
    if str(s.get("smartscreen", "")).lower() != "off":
        return []
    return [_finding(
        "smartscreen", Severity.MEDIUM, "SmartScreen(위험한 앱·파일 경고)이 꺼져 있습니다",
        fix=Fix(summary="Windows 보안 > 앱 및 브라우저 컨트롤 열기",
                commands=[open_settings("windowsdefender://appbrowser/")], manual=True),
    )]


def check_listening(s: dict) -> list[Finding]:
    rows = {}
    for item in s.get("listening") or []:
        port, proc = item.get("port"), (item.get("process") or "")
        if port in SYSTEM_PORTS or proc.lower() in SYSTEM_PROCESSES or port == 3389:
            continue
        rows.setdefault(port, proc or "(알 수 없음)")
    if not rows:
        return []
    lines = [f"TCP {port}: {proc}" for port, proc in sorted(rows.items())]
    lines.append("모르는 프로그램이 있다면 확인하세요. 방화벽이 켜져 있으면 허용하지 않은 외부 접속은 차단됩니다.")
    return [_finding("listening", Severity.INFO,
                     f"모든 네트워크 인터페이스에서 접속을 기다리는 프로그램 포트 {len(rows)}개", "\n".join(lines))]


CHECKS = [check_antivirus, check_firewall, check_bitlocker, check_uac, check_smb1, check_rdp, check_guest,
          check_windows_update_blocked, check_smartscreen, check_listening]


def evaluate(status: dict) -> list[Finding]:
    findings = []
    for fn in CHECKS:
        findings += fn(status)
    return findings


def check(**_) -> list[Finding]:
    return evaluate(powershell_json(STATUS_SCRIPT, timeout=180))
