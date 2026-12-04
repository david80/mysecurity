# mysecurity — PC 보안 점검

직원 PC(**Windows·macOS**)의 취약점(CVE)과 보안 설정을 점검하고, **직원이 승인한 항목만** 조치하는 데스크톱 앱입니다.
직원은 설치 파일로 앱을 설치해 버튼으로 점검·조치하고, IT 담당자는 이 저장소에서 설치 파일을 만들어 배포합니다.

**Windows·macOS 통합 버전**입니다. 하나의 소스 코드로 두 OS에서 같은 화면·같은 기능·같은 버전 번호로 동작하며,
실행된 OS에 맞는 점검 항목이 자동으로 선택됩니다. 실행 파일 형식은 OS마다 달라 설치 파일만
`setup.exe`(Windows)와 `.dmg`(macOS) 두 가지로 나오고, 배포할 때는 두 파일과 사용 안내를 한 묶음으로 제공합니다.

- 직원용 사용 안내: [docs/user-guide.md](docs/user-guide.md)
- 이 문서: 점검 항목, 사내 배포 방법(IT 담당자), 개발 방법

## 지원 환경

| OS | 버전 | 비고 |
|---|---|---|
| Windows | Windows 10 22H2, Windows 11 (x64) — Home·Pro·Enterprise·Education | Windows Server는 지원하지 않음 |
| macOS | macOS 11 이상, Intel·Apple Silicon 공용(universal2) | |

외부 라이브러리 없이 Python 표준 라이브러리만 사용하며, 설치 파일에는 파이썬이 함께 들어 있어 직원 PC에 파이썬이 없어도 됩니다.

## 점검 항목

| 구분 | Windows | macOS |
|---|---|---|
| **운영체제 보안 업데이트(CVE)** | 설치된 빌드와 각 CVE가 수정된 빌드를 비교해 미적용 CVE·실제 악용 CVE 계산, 설치 대기 중인 Windows Update 목록 | 설치된 버전 이후 보안 업데이트에 포함된 CVE·실제 악용 CVE, XProtect 최신 여부 |
| **버전 지원 종료** | 버전·에디션별 지원 종료일(종료·90일 이내 임박), ESU 안내 | Apple 지원 범위(최신 3개 메이저)를 벗어났는지, 기종별로 업그레이드 가능한 최신 버전 |
| **보안 설정** | 백신 실시간 보호, Defender 정의 업데이트, 방화벽, BitLocker, UAC, SMBv1, 원격 데스크톱(NLA), 게스트 계정, Windows Update 차단, SmartScreen | SIP, FileVault, Gatekeeper, 방화벽·스텔스 모드, 자동 업데이트, 게스트·자동 로그인, 화면 잠금 |
| **네트워크 노출** | 모든 인터페이스에서 대기 중인 프로그램 포트 | 공유 서비스(SSH·SMB·화면 공유 등), 대기 중인 포트 |
| **앱 업데이트** | winget으로 업데이트 가능한 앱 (브라우저·압축·오피스 등 보안 민감 앱 ★) | Homebrew 구버전 패키지·앱 |
| **개발 패키지** | Python(pip)·npm 전역 패키지의 알려진 CVE | 동일 |

### 데이터 출처

| 용도 | 출처 |
|---|---|
| Windows CVE·수정 빌드·실제 악용 여부 | [Microsoft MSRC Security Update Guide API](https://api.msrc.microsoft.com) |
| Windows 지원 종료일 | [endoflife.date](https://endoflife.date/windows) |
| macOS 버전별 CVE·실제 악용 여부 | [SOFA](https://sofa.macadmins.io) (Apple 보안 공지 정리 피드) |
| Python·npm 패키지 CVE | [OSV.dev](https://osv.dev) |

## 조치 방식

점검 결과마다 조치 방식이 정해져 있고, 직원이 체크한 항목만 실행합니다.

| 방식 | 설명 | 예 |
|---|---|---|
| 자동 조치 | 확인 후 명령을 실행해 바로 고침 | 방화벽 켜기, SMBv1 제거, 앱 업데이트, Windows Update 설치 |
| 설정 열기 | 자동으로 바꾸면 위험하거나 OS가 허용하지 않아, 해당 설정 화면만 열어 줌 | BitLocker·FileVault 켜기, macOS 업데이트, 메이저 업그레이드 |
| 안내 | 앱에서 할 수 없는 조치를 설명만 함 | macOS SIP (복구 모드 필요) |

- 관리자 권한이 필요한 자동 조치는 **한꺼번에 묶어 암호 입력(macOS) 또는 UAC 확인(Windows)을 한 번만** 요청합니다.
- 실행된 조치는 `~/.mysecurity/history.jsonl`(Windows: `%USERPROFILE%\.mysecurity`)에 기록되고, 설정 변경은 되돌리기 명령도 함께 남습니다.
- 앱 화면의 '상세 내용'에서 실행될 명령을 미리 볼 수 있습니다.

## 사내 배포 (IT 담당자)

### 1. 설치 파일 만들기

**GitHub Actions (권장)** — 이 저장소에 push하면 Windows·macOS 설치 파일이 자동으로 만들어집니다 ([.github/workflows/build.yml](.github/workflows/build.yml)).

| 동작 | 결과 |
|---|---|
| `main`에 push, PR, 수동 실행 | 단위 테스트 → OS별 설치 파일 생성 → 실제 OS에서 점검 실행(스모크 테스트) → 통합 배포 묶음 `mysecurity-windows-macos`를 Actions 실행 화면의 Artifacts에 업로드 |
| `v*` 태그 push (예: `git tag v0.2.0 && git push --tags`) | 위 과정 + 통합 배포 묶음을 GitHub Releases에 첨부 |

통합 배포 묶음 내용: `mysecurity-<버전>-setup.exe` (Windows), `mysecurity-<버전>-macos.dmg` (macOS), `사용안내.md`

**직접 빌드**

```bash
# macOS (python.org의 universal2 파이썬으로 빌드해야 Intel·Apple Silicon 공용이 됨)
./scripts/build_macos.sh
```

```powershell
# Windows (Inno Setup 6이 없으면 Chocolatey로 자동 설치)
.\scripts\build_windows.ps1
```

### 2. 코드 서명 (배포 전 필수 권장)

서명하지 않은 설치 파일은 Windows SmartScreen("Windows의 PC 보호")과 macOS Gatekeeper("확인되지 않은 개발자") 경고가 뜹니다.
직원에게 경고를 무시하고 실행하도록 안내하면 피싱 파일도 같은 방식으로 실행하는 습관이 생기므로, 보안 도구일수록 서명해서 배포해야 합니다.

| OS | 필요한 것 | 빌드 스크립트 설정 |
|---|---|---|
| macOS | Apple Developer Program(연 99달러)의 Developer ID Application 인증서, 공증(notarization) | `MACOS_SIGN_IDENTITY="Developer ID Application: 회사명 (TEAMID)"`, `NOTARY_PROFILE=<notarytool 프로필>` |
| Windows | 코드 서명 인증서(OV 또는 EV) | `WINDOWS_SIGN_PFX`, `WINDOWS_SIGN_PASSWORD` |

> 서명 단계는 스크립트에 들어 있지만 인증서가 없어 아직 실제로 검증하지 못했습니다. 인증서를 받으면 한 번 시험 빌드해 확인하세요.

### 3. 배포

1. 설치 파일을 사내 파일 서버·인트라넷 등 직원이 접근할 수 있는 곳에 올립니다.
2. [docs/user-guide.md](docs/user-guide.md)를 함께 공유합니다.
3. Windows 설치 파일은 기본적으로 관리자 권한 없이 사용자 폴더에 설치되며, 설치 화면에서 '모든 사용자'를 고를 수도 있습니다. 무인 설치: `setup.exe /VERYSILENT`

### 4. 보안 검토용 정보

- **점검 결과는 각 PC에만 저장**되며(`~/.mysecurity/reports`) 어떤 서버로도 전송하지 않습니다.
- 점검 중 외부로 나가는 요청은 아래뿐입니다. PC 이름·사용자 이름·IP 같은 식별 정보는 보내지 않습니다.

  | 도메인 | 보내는 정보 |
  |---|---|
  | `api.msrc.microsoft.com` | Windows 제품명(예: Windows 11 Version 24H2), 아키텍처 |
  | `endoflife.date` | 없음 (전체 목록 다운로드) |
  | `sofafeed.macadmins.io` | 없음 (전체 목록 다운로드) |
  | `api.osv.dev` | 설치된 Python·npm 패키지 이름과 버전 |

- 회사 방화벽·프록시를 쓴다면 위 도메인과 Windows Update, winget(`cdn.winget.microsoft.com`), Homebrew 저장소를 허용해야 합니다.
- 회사가 SSL 검사용 사내 루트 인증서를 쓰는 경우, macOS는 시스템 키체인에 설치된 인증서를 자동으로 사용합니다.

## 개발

```bash
# 소스에서 실행
python3 -m mysecurity gui            # 앱 화면
python3 -m mysecurity scan           # 진단만 (터미널 출력 + HTML·JSON 리포트)
python3 -m mysecurity scan --only os,config
python3 -m mysecurity fix --dry-run  # 실행될 조치 명령만 보기
python3 -m mysecurity fix            # 항목마다 y/n 확인 후 조치
python3 -m mysecurity history        # 조치 기록과 되돌리기 명령

# 테스트 (Windows 판단 로직도 macOS에서 함께 테스트됨)
python3 -m unittest discover -s tests
```

`--only`에 쓸 수 있는 항목: `config`(보안 설정), `os`(OS 보안 업데이트), `apps`(앱 업데이트), `packages`(Python·npm).
`scan`은 높음 이상 문제가 있으면 종료 코드 1을 돌려줍니다.

### 구조

```
mysecurity/
  gui.py                 앱 화면 (tkinter)
  cli.py                 명령행 (scan / fix / history / gui)
  core.py                OS별 점검 목록과 실행 — GUI·CLI 공용
  runner.py              조치 명령 실행, 관리자 권한 요청 (sudo / macOS 암호 창 / Windows UAC)
  system.py              OS 정보, 설치형 앱 실행 환경 보정, 점검할 파이썬 찾기
  checks/
    windows_update.py    Windows CVE(MSRC)·지원 종료·Windows Update
    windows_config.py    Windows 보안 설정
    winget.py            Windows 앱 업데이트
    macos_os.py          macOS CVE(SOFA)·지원 종료·XProtect
    macos_config.py      macOS 보안 설정
    homebrew.py          macOS Homebrew
    packages.py          Python·npm 패키지 CVE (OSV) — 공용
  osv.py                 OSV API, CVSS v3 점수 계산
  report.py              터미널 출력, HTML·JSON 리포트
  fixer.py               명령행 조치 흐름
  models.py              Finding / Fix / Severity
launcher.py              설치형 앱 진입점
scripts/                 설치 파일 빌드 스크립트
packaging/               Windows 설치 프로그램(Inno Setup), macOS 서명 설정
tests/                   단위 테스트
```

새 점검을 추가하려면 `checks/`에 `check(**_) -> list[Finding]` 함수를 만들고 [core.py](mysecurity/core.py)의 `scanners()`에 등록하세요.
Windows 점검은 PowerShell로 상태를 한 번에 모으고 판단은 순수 함수로 분리해 두면 macOS에서도 테스트할 수 있습니다.

## 한계와 검증 상태

- **Windows 실제 실행은 GitHub Actions에서 처음 확인됩니다.** 판단 로직은 단위 테스트로 검증했지만, 개발 PC가 Mac이라 PowerShell 상태 수집·UAC 조치·설치 파일은 Windows에서 실행해 보지 않았습니다. 첫 빌드 결과와 Windows PC에서의 시험 설치를 꼭 확인하세요.
- Homebrew·winget 앱은 CVE 데이터가 없어 "최신 버전이 아님"을 기준으로 판단합니다.
- Windows Update CVE는 OS 자체만 계산합니다. Office·.NET 등은 'Windows Update 대기 목록'으로만 표시됩니다.
- Apple Silicon Mac의 macOS 업데이트는 OS 정책상 앱에서 설치할 수 없어 소프트웨어 업데이트 화면을 엽니다.
- 앱 자동 업데이트 기능이 없습니다. 새 버전은 설치 파일을 다시 배포해야 합니다.
- 앱 아이콘은 기본 아이콘입니다.
