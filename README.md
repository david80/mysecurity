# mysecurity — PC 보안 점검

직원 PC(**Windows·macOS**)의 취약점(CVE)과 보안 설정을 점검하고, **직원이 승인한 항목만** 조치하는 데스크톱 앱입니다.
직원은 설치 파일로 앱을 설치해 버튼으로 점검·조치하고, IT 담당자는 이 저장소에서 설치 파일을 만들어 배포합니다.

**Windows·macOS 통합 버전**입니다. 하나의 소스 코드로 두 OS에서 같은 화면·같은 기능·같은 버전 번호로 동작하며,
실행된 OS에 맞는 점검 항목이 자동으로 선택됩니다. 실행 파일 형식은 OS마다 달라 설치 파일만
`setup.exe`(Windows)와 `.dmg`(macOS) 두 가지로 나오고, 두 파일을 한 GitHub 릴리스에 함께 게시합니다.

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
| **운영체제 보안 업데이트(CVE)** | 설치된 빌드와 각 CVE가 수정된 빌드를 비교해 미적용 CVE·실제 악용 CVE 계산, Microsoft 공식 최신 빌드, 설치 대기 중인 Windows Update 목록 | 설치된 버전 이후 나온 보안 업데이트별 공지에서 미적용 CVE·실제 악용 CVE 계산 |
| **버전 지원 종료** | 버전·에디션별 지원 종료일(종료·90일 이내 임박), ESU 안내 | Apple 지원 범위(최신 3개 메이저)를 벗어났는지, 기종별로 업그레이드 가능한 최신 버전 |
| **보안 설정** | 백신 실시간 보호, Defender 정의 업데이트, 방화벽, BitLocker, UAC, SMBv1, 원격 데스크톱(NLA), 게스트 계정, Windows Update 차단, SmartScreen | SIP, FileVault, Gatekeeper, 방화벽·스텔스 모드, 자동 업데이트, 게스트·자동 로그인, 화면 잠금 |
| **네트워크 노출** | 모든 인터페이스에서 대기 중인 프로그램 포트 | 공유 서비스(SSH·SMB·화면 공유 등), 대기 중인 포트 |
| **앱 업데이트** | winget으로 업데이트 가능한 앱 (브라우저·압축·오피스 등 보안 민감 앱 ★) | Homebrew 구버전 패키지·앱 |
| **개발 패키지** | Python(pip)·npm 전역 패키지의 알려진 CVE | 동일 |

### 데이터 출처

CVE와 지원 종료 판단은 **제조사·정부 기관의 공식 자료만** 사용합니다. 모든 점검 결과에 판단 근거가 된 출처가 함께 표시됩니다.

| 용도 | 공식 출처 |
|---|---|
| Windows CVE·수정 빌드·악용 여부 | [Microsoft MSRC 보안 업데이트 가이드 API](https://msrc.microsoft.com/update-guide) |
| Windows 지원 종료일·최신 빌드 | [Microsoft Learn Windows 릴리스 정보](https://learn.microsoft.com/windows/release-health/) |
| macOS 업데이트별 CVE·악용 여부 | [Apple 보안 릴리스](https://support.apple.com/en-us/100100)와 릴리스별 보안 공지 |
| macOS 기종별 설치 가능한 최신 버전 | Apple 소프트웨어 업데이트 서버(gdmf.apple.com) |
| **실제 악용 여부 교차 확인 (모든 항목)** | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) — 미국 CISA가 공식 확인한 실제 악용 취약점 목록 |
| Python·npm 패키지 CVE | [OSV.dev](https://osv.dev) — GitHub Advisory Database·PyPA Advisory Database 등 공식 권고를 모아 제공. 결과에 원래 권고 출처를 표시 |
| Homebrew·winget 앱 | 각 저장소의 최신 버전 정보 (CVE 데이터 없음, 버전 비교만) |

CVE가 CISA KEV에 있으면 출처와 관계없이 '실제 악용'으로 표시하고 심각도를 '긴급'으로 올립니다.
예를 들어 Apple 보안 공지에는 악용 언급이 없어도 나중에 KEV에 등재된 CVE를 놓치지 않습니다.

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
| `main`에 push, PR, 수동 실행 | 단위 테스트 → OS별 설치 파일 생성 → 실제 OS에서 점검 실행(스모크 테스트) → Windows 점검 단계별 실행. **배포하지 않음** |
| `v*` 태그 push | 위 과정 + **GitHub Releases에 게시**: `mysecurity-<버전>-setup.exe`, `mysecurity-<버전>-macos.dmg`, 직원용 안내문 |

새 버전 배포 순서:

```bash
# 1. mysecurity/__init__.py 와 pyproject.toml 의 버전을 올리고 커밋 (예: 0.2.1)
# 2. 같은 버전으로 태그를 올리면 릴리스가 자동 게시됨 (태그와 앱 버전이 다르면 게시하지 않고 실패)
git tag v0.2.1
git push origin main v0.2.1
```

Actions의 Artifacts는 작업 사이에 파일을 넘기는 용도로 3일만 보관하며, 배포에는 쓰지 않습니다(로그인한 사람만 받을 수 있음).

각 실행의 점검 결과와 Windows 단계별 실행 결과는 Actions 실행 화면의 요약(Summary)과 주석(Annotations)에서 볼 수 있습니다.
GitHub의 Windows 실행 환경은 Windows Server라 일반 점검에서는 'Windows 보안 업데이트(CVE)'가 빠지므로,
[scripts/ci/windows_probe.py](scripts/ci/windows_probe.py)가 같은 빌드 계열의 Windows 11 24H2로 간주해 각 단계를 따로 실행합니다.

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

1. 직원에게 최신 릴리스 링크 **https://github.com/david80/mysecurity/releases/latest** 를 공유합니다. 로그인 없이 받을 수 있고, 새 버전을 게시하면 같은 링크가 자동으로 최신 버전을 가리킵니다.
   (사내망에서 GitHub 접속이 막혀 있다면 릴리스의 설치 파일을 사내 파일 서버에 올려 공유하세요.)
2. [docs/user-guide.md](docs/user-guide.md)를 함께 공유합니다. 릴리스 페이지에도 링크가 있습니다.
3. Windows 설치 파일은 기본적으로 관리자 권한 없이 사용자 폴더에 설치되며, 설치 화면에서 '모든 사용자'를 고를 수도 있습니다. 무인 설치: `setup.exe /VERYSILENT`

### 4. 보안 검토용 정보

- **점검 결과는 각 PC에만 저장**되며(`~/.mysecurity/reports`) 어떤 서버로도 전송하지 않습니다.
- 점검 중 외부로 나가는 요청은 아래뿐입니다. PC 이름·사용자 이름·IP 같은 식별 정보는 보내지 않습니다.

  | 도메인 | OS | 보내는 정보 |
  |---|---|---|
  | `www.cisa.gov` | 공통 | 없음 (KEV 목록 다운로드) |
  | `api.osv.dev` | 공통 | 설치된 Python·npm 패키지 이름과 버전 |
  | `api.msrc.microsoft.com` | Windows | Windows 제품명(예: Windows 11 Version 24H2), 아키텍처 |
  | `learn.microsoft.com` | Windows | 없음 (공개 페이지 조회) |
  | `support.apple.com` | macOS | 없음 (공개 보안 공지 조회) |
  | `gdmf.apple.com` | macOS | 없음 (공개 목록 다운로드) |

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
    windows_update.py    Windows CVE(MSRC)·지원 종료(Microsoft Learn)·Windows Update
    windows_config.py    Windows 보안 설정
    winget.py            Windows 앱 업데이트
    macos_os.py          macOS CVE(Apple 보안 공지)·지원 종료
    macos_config.py      macOS 보안 설정
    homebrew.py          macOS Homebrew
    packages.py          Python·npm 패키지 CVE (OSV) — 공용
  osv.py                 OSV API, CVSS v3 점수 계산
  kev.py                 CISA KEV 실제 악용 목록 대조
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

- **Windows 검증 범위:** GitHub Actions의 Windows Server 2025(Windows 11 24H2와 같은 빌드 계열)에서 보안 설정 수집, Microsoft 공식 릴리스 정보, MSRC 미적용 CVE 계산, Windows Update 검색, winget, 관리자 권한 실행(RunAs), 한글 출력까지 매 빌드마다 실제로 실행해 확인합니다. 아직 확인하지 못한 것은 **Windows 10·11 PC에서의 설치 파일 설치, 앱 화면, 일반 사용자 PC의 UAC 확인 창 흐름**이므로 배포 전에 실제 PC에서 한 번 시험하세요.
- Homebrew·winget 앱은 CVE 데이터가 없어 "최신 버전이 아님"을 기준으로 판단합니다.
- Apple 보안 공지와 Microsoft 릴리스 정보는 웹페이지를 읽어 해석합니다. 페이지 형식이 바뀌면 조용히 틀린 결과를 내지 않고 '점검 실패'로 표시되므로, 그때는 [macos_os.py](mysecurity/checks/macos_os.py)·[windows_update.py](mysecurity/checks/windows_update.py)의 해석 부분을 고쳐야 합니다.
- Apple 보안 릴리스 목록은 2024년 1월부터 제공되어, 그보다 오래 업데이트하지 않은 Mac은 미적용 CVE 수가 실제보다 적게 나옵니다(결과에 안내 표시).
- Windows Update CVE는 OS 자체만 계산합니다. Office·.NET 등은 'Windows Update 대기 목록'으로만 표시됩니다.
- Apple Silicon Mac의 macOS 업데이트는 OS 정책상 앱에서 설치할 수 없어 소프트웨어 업데이트 화면을 엽니다.
- 앱 자동 업데이트 기능이 없습니다. 새 버전은 설치 파일을 다시 배포해야 합니다.
- 앱 아이콘은 기본 아이콘입니다.
