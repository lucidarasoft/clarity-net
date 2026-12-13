; ClarityNet by LucidaraSoft (https://lucidarasoft.com)
; Author: Oshan Pitigala
; SPDX-License-Identifier: Apache-2.0
;
; The Windows installer (Inno Setup 6), made by make_installer.py from PyInstaller's dist\ClarityNet folder.
; It asks whether to install for this user only (no administrator needed) or for everyone. Either way it offers
; to let ClarityNet through Windows Firewall, so it hears the names devices give when they join: an install for
; everyone does it directly; an install for one user asks Windows for administrator approval just for that
; step, and if it is refused, the install still finishes and the last page says the firewall was not set up.
; It also offers server mode, to run ClarityNet 24/7 (ClarityNet.exe --service on: a scheduled task at boot,
; as this user, before anyone signs in); that needs administrator approval too, and the last page says how it went.
; It puts {app}\bin on the PATH (of this user, or of everyone), so `claritynet` works in a terminal: bin\claritynet.cmd
; waits for ClarityNet.exe, which then writes to that terminal (launch.py).
; Uninstalling stops ClarityNet and removes its shortcuts, PATH entry, firewall rule, server task and sign-in start;
; the user's devices.json is kept. ClarityNet updates itself by running this installer silently (/VERYSILENT /CURRENTUSER or
; /ALLUSERS, src/claritynet/update.py); a small helper starts ClarityNet again afterwards, so "Open ClarityNet"
; stays skipped when silent.

#ifndef AppVersion
  #define AppVersion "1.0.dev0"
#endif
#ifndef AppNumbers
  #define AppNumbers "1.0.0.0"
#endif
#ifndef DistDir
  #define DistDir "..\..\dist"
#endif

[Setup]
AppId={{7C5B2A3E-1D4F-4B8A-9E61-3F2C8D0A5B17}
AppName=ClarityNet
AppVersion={#AppVersion}
AppVerName=ClarityNet {#AppVersion}
AppPublisher=LucidaraSoft
AppPublisherURL=https://lucidarasoft.com
AppSupportURL=https://lucidarasoft.com
AppCopyright=Copyright 2026 LucidaraSoft
VersionInfoVersion={#AppNumbers}
VersionInfoProductName=ClarityNet
VersionInfoDescription=ClarityNet setup
DefaultDirName={autopf}\ClarityNet
DisableProgramGroupPage=yes
DisableWelcomePage=no
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir={#DistDir}
OutputBaseFilename=ClarityNet-Setup-{#AppVersion}
SetupIconFile=..\..\src\claritynet\web\claritynet.ico
UninstallDisplayIcon={app}\ClarityNet.exe
UninstallDisplayName=ClarityNet
WizardStyle=modern
; the lucidarasoft.com share picture, set upright (wizard.svg), and the app icon, each for 100, 150 and 200 % screens
WizardImageFile=wizard-side-164.png,wizard-side-246.png,wizard-side-328.png
WizardSmallImageFile=wizard-icon-55.png,wizard-icon-83.png,wizard-icon-110.png
Compression=lzma2
SolidCompression=yes
CloseApplications=no
; {app}\bin is added to the PATH: open terminals hear about it
ChangesEnvironment=yes

[Messages]
WelcomeLabel2=This installs ClarityNet {#AppVersion}.%n%nYou can see every device on your network, and know which one is which.%n%nIt is private: it needs no account and no cloud, and your device list is stored only on this computer.

[Tasks]
; One line each at the default wizard width (about 70 characters fit; these are at most 62). The "ask" variants
; (an install for one user) have the same text: the note under the list says Windows may ask for approval.
Name: "desktopicon"; Description: "Add a desktop shortcut"; Flags: unchecked
Name: "firewall"; Description: "Allow ClarityNet through Windows Firewall to show device names"; Check: IsAdminInstallMode
Name: "firewallask"; Description: "Allow ClarityNet through Windows Firewall to show device names"; Check: not IsAdminInstallMode
Name: "server"; Description: "Server mode: start with Windows, open it from other devices"; Flags: unchecked; Check: IsAdminInstallMode
Name: "serverask"; Description: "Server mode: start with Windows, open it from other devices"; Flags: unchecked; Check: not IsAdminInstallMode

[Files]
Source: "{#DistDir}\ClarityNet\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion
Source: "..\..\NOTICE"; DestDir: "{app}"; DestName: "NOTICE.txt"; Flags: ignoreversion
Source: "claritynet.cmd"; DestDir: "{app}\bin"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\ClarityNet"; Filename: "{app}\ClarityNet.exe"; Comment: "See every device on your network"
Name: "{autodesktop}\ClarityNet"; Filename: "{app}\ClarityNet.exe"; Tasks: desktopicon

[Run]
; Delete first, so a reinstall never leaves two rules.
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""ClarityNet"""; Flags: runhidden; Tasks: firewall
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall add rule name=""ClarityNet"" dir=in action=allow program=""{app}\ClarityNet.exe"" enable=yes profile=private"; Flags: runhidden; Tasks: firewall; StatusMsg: "Allowing ClarityNet through Windows Firewall..."
Filename: "{app}\ClarityNet.exe"; Description: "Open ClarityNet"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""ClarityNet"""; Flags: runhidden; RunOnceId: "ClarityNetFirewall"; Check: IsAdminInstallMode

[UninstallDelete]
Type: files; Name: "{userstartup}\ClarityNet.cmd"

[Code]
var
  FirewallLine: String;   { what the last page says about the firewall }
  ServerLine: String;     { and about the server at boot ('' when not chosen) }

{ True while a copy of ClarityNet runs. }
function ClarityNetRuns(): Boolean;
var
  Code: Integer;
begin
  Result := Exec(ExpandConstant('{cmd}'), '/C tasklist /FI "IMAGENAME eq ClarityNet.exe" | find /I "ClarityNet.exe"', '', SW_HIDE,
                 ewWaitUntilTerminated, Code) and (Code = 0);
end;

{ ClarityNet has no window that Windows can ask to close, so stop it before its files are replaced or
  removed. First ask it to save and stop (ClarityNet.exe --quit, as the person who runs it; an older ClarityNet
  without --quit just ends with an error), so no unsaved scan results are lost. Then taskkill whatever still runs;
  taskkill returns before Windows lets go of the files: wait until no copy runs (at most 5 s). }
procedure StopClarityNet(Uninstalling: Boolean);
var
  Code, Tries: Integer;
begin
  if FileExists(ExpandConstant('{app}\ClarityNet.exe')) and ClarityNetRuns() then
  begin
    if Uninstalling then
      Exec(ExpandConstant('{app}\ClarityNet.exe'), '--quit', '', SW_HIDE, ewWaitUntilTerminated, Code)
    else
      ExecAsOriginalUser(ExpandConstant('{app}\ClarityNet.exe'), '--quit', '', SW_HIDE, ewWaitUntilTerminated, Code);
  end;
  if not ClarityNetRuns() then
    exit;
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM ClarityNet.exe /F', '', SW_HIDE, ewWaitUntilTerminated, Code);
  Tries := 0;
  while (Tries < 25) and ClarityNetRuns() do
  begin
    Sleep(200);
    Tries := Tries + 1;
  end;
end;

{ Reading the firewall rules needs no administrator. }
function FirewallRuleExists(): Boolean;
var
  Code: Integer;
begin
  Result := Exec(ExpandConstant('{sys}\netsh.exe'), 'advfirewall firewall show rule name=ClarityNet', '', SW_HIDE,
                 ewWaitUntilTerminated, Code) and (Code = 0);
end;

{ An install for one user: ask Windows for administrator approval for the firewall step only. If it is refused
  (or the password is wrong), nothing else changes: the rule just isn't there, and the last page says so. }
procedure AllowThroughFirewall();
var
  Code: Integer;
begin
  ShellExec('runas', ExpandConstant('{cmd}'),
            '/C netsh advfirewall firewall delete rule name=ClarityNet & netsh advfirewall firewall add rule name=ClarityNet' +
            ' dir=in action=allow program="' + ExpandConstant('{app}\ClarityNet.exe') + '" enable=yes profile=private',
            '', SW_HIDE, ewWaitUntilTerminated, Code);
end;

{ The server at boot (ClarityNet.exe --service on) is set up: its scheduled task is there. }
function ServerTaskExists(): Boolean;
var
  Code: Integer;
begin
  Result := Exec(ExpandConstant('{sys}\schtasks.exe'), '/query /tn ClarityNet', '', SW_HIDE, ewWaitUntilTerminated, Code) and (Code = 0);
end;

{ Run ClarityNet as a server from every boot: ClarityNet.exe --service on, as the person who started this installer
  (not as an administrator who approved it), so the server runs as them, with their data. It asks Windows for
  approval itself, and waits until the server answers, so the "Open ClarityNet" choice that follows opens that
  server's page. }
procedure RunAsServer();
var
  Code: Integer;
begin
  ExecAsOriginalUser(ExpandConstant('{app}\ClarityNet.exe'), '--service on', '', SW_HIDE, ewWaitUntilTerminated, Code);
end;

{ Where the PATH is kept: this user's (an install for one user) or everyone's. }
function PathKey(): String;
begin
  if IsAdminInstallMode() then
    Result := 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
  else
    Result := 'Environment';
end;

{ The place of ;Dir; in ;Paths; (any case), or 0. }
function PathAt(Paths, Dir: String): Integer;
begin
  Result := Pos(';' + Uppercase(Dir) + ';', ';' + Uppercase(Paths) + ';');
end;

{ The claritynet command: the bin folder on the PATH, once (an update finds it there already). }
procedure AddToPath();
var
  Paths, Dir: String;
begin
  Dir := ExpandConstant('{app}\bin');
  if not RegQueryStringValue(HKA, PathKey(), 'Path', Paths) then
    Paths := '';
  if PathAt(Paths, Dir) > 0 then
    exit;
  if (Paths <> '') and (Copy(Paths, Length(Paths), 1) <> ';') then
    Paths := Paths + ';';
  RegWriteExpandStringValue(HKA, PathKey(), 'Path', Paths + Dir);
end;

{ Uninstall: take the bin folder off the PATH again; the rest of it stays as it is. }
procedure RemoveFromPath();
var
  Paths, Dir: String;
  At: Integer;
begin
  Dir := ExpandConstant('{app}\bin');
  if not RegQueryStringValue(HKA, PathKey(), 'Path', Paths) then
    exit;
  At := PathAt(Paths, Dir);
  if At = 0 then
    exit;
  Paths := ';' + Paths + ';';
  Delete(Paths, At, Length(Dir) + 1);
  RegWriteExpandStringValue(HKA, PathKey(), 'Path', Copy(Paths, 2, Length(Paths) - 2));
end;

{ Uninstall: remove the server task first, so nothing starts ClarityNet again while its files go. }
procedure RemoveServerTask();
var
  Code: Integer;
begin
  if not ServerTaskExists() then
    exit;
  if IsAdminInstallMode() then
    Exec(ExpandConstant('{sys}\schtasks.exe'), '/delete /tn ClarityNet /f', '', SW_HIDE, ewWaitUntilTerminated, Code)
  else
    ShellExec('runas', ExpandConstant('{sys}\schtasks.exe'), '/delete /tn ClarityNet /f', '', SW_HIDE, ewWaitUntilTerminated, Code);
end;

{ An install for one user: a note right under the firewall choice, so nobody is surprised by Windows asking. }
procedure InitializeWizard();
var
  Note: TNewStaticText;
begin
  if IsAdminInstallMode() then
    exit;
  WizardForm.TasksList.Height := WizardForm.TasksList.Height - ScaleY(60);
  Note := TNewStaticText.Create(WizardForm);
  Note.Parent := WizardForm.SelectTasksPage;
  Note.Left := WizardForm.TasksList.Left;
  Note.Top := WizardForm.TasksList.Top + WizardForm.TasksList.Height + ScaleY(10);
  Note.Width := WizardForm.TasksList.Width;
  Note.WordWrap := True;
  Note.Caption := 'Server mode runs ClarityNet 24/7, even when no one is signed in. Open it from any device at home, or through a VPN, with a password. For server mode and the firewall, Windows may ask for administrator approval after the files are copied. If you say no, it still installs and works.';
end;

{ After the person chose to install (an update of a running copy, too). }
function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  StopClarityNet(False);
  Result := '';
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep <> ssPostInstall then
    exit;
  AddToPath();
  { A silent update (ClarityNet updating itself) never asks for approval again when the rule is already there. }
  if WizardIsTaskSelected('firewallask') and not (WizardSilent() and FirewallRuleExists()) then
    AllowThroughFirewall();
  if (WizardIsTaskSelected('firewall') or WizardIsTaskSelected('firewallask')) and FirewallRuleExists() then
    FirewallLine := 'Windows Firewall: ClarityNet is allowed, so it can see device names.'
  else if WizardIsTaskSelected('firewall') or WizardIsTaskSelected('firewallask') then
    FirewallLine := 'Windows Firewall: not set up, because administrator approval was not given. ClarityNet works, but it may see fewer device names.'
  else
    FirewallLine := 'Windows Firewall: not set up, because it was not chosen. ClarityNet works, but it may see fewer device names.';
  Log(FirewallLine);
  { A silent update never sets it up again: the task already starts this same ClarityNet.exe. }
  if (WizardIsTaskSelected('server') or WizardIsTaskSelected('serverask')) and not WizardSilent() then
    RunAsServer();
  if not (WizardIsTaskSelected('server') or WizardIsTaskSelected('serverask')) then
    ServerLine := ''
  else if ServerTaskExists() then
    ServerLine := 'Server mode: ClarityNet now starts with Windows, even before anyone signs in. ' +
                  'Open it on this PC first to set a password. Settings > General shows the address for other devices.'
  else
    ServerLine := 'Server mode: not set up, because administrator approval was not given. ClarityNet works while you are signed in.';
  Log(ServerLine);
end;

{ The last page: where ClarityNet went, and what happened with the firewall. }
procedure CurPageChanged(CurPageID: Integer);
begin
  if CurPageID <> wpFinished then
    exit;
  if ServerLine = '' then
    ServerLine := 'ClarityNet also has an icon in the notification area, next to the clock. Click it to open the dashboard.';
  WizardForm.FinishedLabel.Caption := TrimRight(WizardForm.FinishedLabel.Caption) + #13#10#13#10 +
    'Installed in: ' + ExpandConstant('{app}') + #13#10#13#10 + FirewallLine + #13#10#13#10 + ServerLine;
  WizardForm.FinishedLabel.AdjustHeight();
  WizardForm.RunList.Top := WizardForm.FinishedLabel.Top + WizardForm.FinishedLabel.Height + ScaleY(12);
end;

{ After the person confirmed the uninstall: remove the server task and stop ClarityNet before its files go. A firewall
  rule or server task made by a one-user install needs administrator approval to remove; if that is refused, the rule
  stays but does nothing, and the task fails at the next start (its program is gone). }
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Code: Integer;
begin
  if CurUninstallStep = usUninstall then
  begin
    RemoveServerTask();
    StopClarityNet(True);
    RemoveFromPath();
  end;
  if (CurUninstallStep = usPostUninstall) and not IsAdminInstallMode() and FirewallRuleExists() then
    ShellExec('runas', ExpandConstant('{sys}\netsh.exe'), 'advfirewall firewall delete rule name=ClarityNet', '', SW_HIDE,
              ewWaitUntilTerminated, Code);
end;
