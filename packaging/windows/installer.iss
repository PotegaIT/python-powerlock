; Inno Setup script. Build with:  iscc /DAppVersion=3.0.0 packaging\windows\installer.iss
; Run it after PyInstaller (dist\Powerlock must exist).
#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif

[Setup]
AppId={{B7C8E8A4-5E1B-4B6B-9B0C-7E3A6A2D6F10}
AppName=Powerlock
AppVersion={#AppVersion}
AppPublisher=Potega IT
AppPublisherURL=https://powerlock.potegait.com/
DefaultDirName={autopf}\Powerlock
DefaultGroupName=Powerlock
DisableProgramGroupPage=yes
OutputDir=..\..\dist
OutputBaseFilename=Powerlock-{#AppVersion}-setup
Compression=lzma2
SolidCompression=yes
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
UninstallDisplayIcon={app}\Powerlock.exe
#ifdef SignTool
SignTool=signtool
SignedUninstaller=yes
#endif

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "polish"; MessagesFile: "compiler:Languages\Polish.isl"

[Files]
Source: "..\..\dist\Powerlock\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\Powerlock"; Filename: "{app}\Powerlock.exe"
Name: "{autodesktop}\Powerlock"; Filename: "{app}\Powerlock.exe"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; Flags: unchecked

[Run]
Filename: "{app}\Powerlock.exe"; Description: "{cm:LaunchProgram,Powerlock}"; Flags: nowait postinstall skipifsilent
