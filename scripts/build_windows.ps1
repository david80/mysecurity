# Windows 설치 파일(setup.exe)을 만든다. Windows PC 또는 GitHub Actions에서 실행한다.
# 결과: dist\installer\mysecurity-<버전>-setup.exe
#
# 코드 서명(사내 배포 시 권장, 코드 서명 인증서 필요):
#   $env:WINDOWS_SIGN_PFX = 'C:\path\cert.pfx'; $env:WINDOWS_SIGN_PASSWORD = '...'
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')

function Invoke-Checked {
    & $args[0] $args[1..($args.Count - 1)]
    if ($LASTEXITCODE) { throw "실패 (코드 $LASTEXITCODE): $($args -join ' ')" }
}

function Sign-File($path) {
    if (-not $env:WINDOWS_SIGN_PFX) { return }
    Invoke-Checked signtool sign /f $env:WINDOWS_SIGN_PFX /p $env:WINDOWS_SIGN_PASSWORD /fd sha256 `
        /tr http://timestamp.digicert.com /td sha256 $path
}

$python = if ($env:PYTHON) { $env:PYTHON } else { 'python' }
$version = (& $python -c "import mysecurity; print(mysecurity.__version__)").Trim()

Invoke-Checked $python -m venv .venv-build
Invoke-Checked .\.venv-build\Scripts\python.exe -m pip install --quiet --upgrade pip pyinstaller
Invoke-Checked .\.venv-build\Scripts\pyinstaller.exe --noconfirm --clean --windowed --name mysecurity launcher.py
Sign-File dist\mysecurity\mysecurity.exe

# Inno Setup 컴파일러 찾기 (없으면 Chocolatey로 설치)
$iscc = (Get-Command iscc -ErrorAction SilentlyContinue).Source
if (-not $iscc) { $iscc = "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe" }
if (-not (Test-Path $iscc)) {
    Invoke-Checked choco install innosetup --no-progress -y
}
Invoke-Checked $iscc "/DAppVersion=$version" packaging\windows\mysecurity.iss

$setup = "dist\installer\mysecurity-$version-setup.exe"
Sign-File $setup
Write-Output "완료: $setup"
