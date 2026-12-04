; Windows 설치 파일 정의 (Inno Setup 6). scripts\build_windows.ps1 이 버전을 넘겨 컴파일한다.
#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif

[Setup]
AppId={{7C3E2A1B-5D4F-4E8A-9B6C-1F2E3D4C5B6A}
AppName=mysecurity PC 보안 점검
AppVersion={#AppVersion}
AppPublisher=mysecurity
DefaultDirName={autopf}\mysecurity
DefaultGroupName=mysecurity
DisableProgramGroupPage=yes
; 기본은 관리자 권한 없이 사용자 폴더에 설치, 원하면 모든 사용자용으로 설치 가능
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
OutputDir=..\..\dist\installer
OutputBaseFilename=mysecurity-{#AppVersion}-setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
UninstallDisplayIcon={app}\mysecurity.exe
UninstallDisplayName=mysecurity PC 보안 점검

[Languages]
#if FileExists(AddBackslash(CompilerPath) + "Languages\Korean.isl")
Name: "korean"; MessagesFile: "compiler:Languages\Korean.isl"
#endif
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "..\..\dist\mysecurity\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\PC 보안 점검 (mysecurity)"; Filename: "{app}\mysecurity.exe"
Name: "{autodesktop}\PC 보안 점검 (mysecurity)"; Filename: "{app}\mysecurity.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\mysecurity.exe"; Description: "{cm:LaunchProgram,mysecurity}"; Flags: nowait postinstall skipifsilent
