#define AppExe "LockoutSentinel.exe"
#define AppFile "dist\" + AppExe
#define AppVersion GetVersionNumbersString(AppFile)

[Setup]
AppId=LockoutSentinel
AppName=Lockout Sentinel
AppVersion={#AppVersion}
VersionInfoVersion={#AppVersion}
DefaultDirName={localappdata}\Programs\Lockout Sentinel
PrivilegesRequired=lowest
DisableProgramGroupPage=yes
OutputDir=dist
OutputBaseFilename=LockoutSentinelSetup
SetupIconFile=LockoutSentinel.ico
UninstallDisplayIcon={app}\{#AppExe}
WizardStyle=modern

[Files]
Source: "{#AppFile}"; DestDir: "{app}"

[Icons]
Name: "{userprograms}\Lockout Sentinel"; Filename: "{app}\{#AppExe}"

[Run]
Filename: "{app}\{#AppExe}"; Description: "Open Lockout Sentinel"; Flags: postinstall nowait skipifsilent

[Code]
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  LinkPath: String;
  Shell, Link: Variant;
begin
  if CurUninstallStep <> usUninstall then Exit;
  LinkPath := ExpandConstant('{userstartup}\Lockout Sentinel.lnk');
  if not FileExists(LinkPath) then Exit;
  try
    Shell := CreateOleObject('WScript.Shell');
    Link := Shell.CreateShortcut(LinkPath);
    if CompareText(Link.TargetPath, ExpandConstant('{app}\{#AppExe}')) = 0 then
      DeleteFile(LinkPath);
  except
    Log('Could not inspect the Windows Startup shortcut.');
  end;
end;
