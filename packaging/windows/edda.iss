; Windows installer for Edda, compiled by Inno Setup in CI:
;   iscc /DAppVersion=0.1.0 /DBinPath=target\x86_64-pc-windows-msvc\release\edda.exe packaging\windows\edda.iss
;
; Installs per-user in %LOCALAPPDATA%\Programs\Edda without requiring Administrator privileges,
; creates Start Menu (and optional Desktop) shortcuts, and optionally adds Edda to the user PATH
; so `edda`, `edda ssh`, `edda ctl`, and `edda mcp` work from PowerShell / cmd / WSL.

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif

#ifndef BinPath
  #define BinPath "..\..\target\release\edda.exe"
#endif

[Setup]
AppId={{6D4F8E21-9A3B-4C7E-B152-7F3E2D8C4A19}
AppName=Edda
AppVersion={#AppVersion}
AppVerName=Edda {#AppVersion}
AppPublisher=midnattsol
AppPublisherURL=https://github.com/midnattsol/edda
DefaultDirName={autopf}\Edda
DefaultGroupName=Edda
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
ChangesEnvironment=yes
OutputDir=..\..\dist
OutputBaseFilename=edda-windows-x86_64-setup
SetupIconFile=..\..\assets\edda.ico
UninstallDisplayIcon={app}\edda.exe
Compression=lzma2
SolidCompression=yes
WizardStyle=modern

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "spanish"; MessagesFile: "compiler:Languages\Spanish.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "addtopath"; Description: "Add Edda to PATH (enables 'edda' from PowerShell / terminal)"; GroupDescription: "System integration"
Name: "contextmenu"; Description: "Add 'Open in Edda here' to Windows Explorer context menu"; GroupDescription: "System integration"

[Files]
Source: "{#BinPath}"; DestDir: "{app}"; DestName: "edda.exe"; Flags: ignoreversion
Source: "..\..\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\Edda"; Filename: "{app}\edda.exe"
Name: "{autodesktop}\Edda"; Filename: "{app}\edda.exe"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Environment"; ValueType: expandsz; ValueName: "Path"; ValueData: "{olddata};{app}"; Tasks: addtopath; Check: NeedsAddPath(ExpandConstant('{app}'))
Root: HKCU; Subkey: "Software\Classes\Directory\Background\shell\Edda"; ValueType: string; ValueData: "Open in Edda here"; Tasks: contextmenu; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\Directory\Background\shell\Edda"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\edda.exe"; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\Directory\Background\shell\Edda\command"; ValueType: string; ValueData: """{app}\edda.exe"" -w ""%V"""; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\Directory\shell\Edda"; ValueType: string; ValueData: "Open in Edda here"; Tasks: contextmenu; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\Directory\shell\Edda"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\edda.exe"; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\Directory\shell\Edda\command"; ValueType: string; ValueData: """{app}\edda.exe"" -w ""%1"""; Tasks: contextmenu

[Run]
Filename: "{app}\edda.exe"; Description: "{cm:LaunchProgram,Edda}"; Flags: nowait postinstall skipifsilent

[Code]
function NeedsAddPath(Param: string): boolean;
var
  OrigPath: string;
begin
  if not RegQueryStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', OrigPath) then
  begin
    Result := True;
    exit;
  end;
  Result := Pos(';' + Uppercase(Param) + ';', ';' + Uppercase(OrigPath) + ';') = 0;
end;
