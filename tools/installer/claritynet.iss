; ClarityNet by LucidaraSoft (https://lucidarasoft.com)
; Author: Oshan Pitigala
; SPDX-License-Identifier: Apache-2.0
;
; The Windows installer (Inno Setup 6), made by make_installer.py from PyInstaller's dist\ClarityNet folder.
; It asks whether to install for this user only (no administrator needed) or for everyone. Either way it offers
; to let ClarityNet through Windows Firewall, so it hears the names devices give when they join: an install for
; everyone does it directly; an install for one user asks Windows for administrator approval just for that
; step, and if it is refused, the install still finishes and the last page says the firewall was not set up.
; Uninstalling stops ClarityNet and removes its shortcuts, firewall rule and sign-in start; the user's
; devices.json stays. ClarityNet updates itself by running this installer silently (/VERYSILENT /CURRENTUSER or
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

[Messages]
WelcomeLabel2=This installs ClarityNet {#AppVersion}.%n%nYou can see every device on your network, and know which one is which.%n%nPrivate by design: no account, no cloud, nothing leaves your computer.

[Tasks]
Name: "desktopicon"; Description: "Add a desktop shortcut"; Flags: unchecked
Name: "firewall"; Description: "Let ClarityNet through Windows Firewall, so it hears device names"; Check: IsAdminInstallMode
Name: "firewallask"; Description: "Let ClarityNet through Windows Firewall, so it hears device names (needs administrator approval)"; Check: not IsAdminInstallMode

[Files]
Source: "{#DistDir}\ClarityNet\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion
Source: "..\..\NOTICE"; DestDir: "{app}"; DestName: "NOTICE.txt"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\ClarityNet"; Filename: "{app}\ClarityNet.exe"; Comment: "See every device on your network"
Name: "{autodesktop}\ClarityNet"; Filename: "{app}\ClarityNet.exe"; Tasks: desktopicon

[Run]
; Delete first, so a reinstall never leaves two rules.
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""ClarityNet"""; Flags: runhidden; Tasks: firewall
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall add rule name=""ClarityNet"" dir=in action=allow program=""{app}\ClarityNet.exe"" enable=yes profile=private"; Flags: runhidden; Tasks: firewall; StatusMsg: "Letting ClarityNet through Windows Firewall..."
Filename: "{app}\ClarityNet.exe"; Description: "Open ClarityNet"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""ClarityNet"""; Flags: runhidden; RunOnceId: "ClarityNetFirewall"; Check: IsAdminInstallMode

[UninstallDelete]
Type: files; Name: "{userstartup}\ClarityNet.cmd"

[Code]
var
  FirewallLine: String;   { what the last page says about the firewall }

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

{ An install for one user: a note right under the firewall choice, so nobody is surprised by Windows asking. }
procedure InitializeWizard();
var
  Note: TNewStaticText;
begin
  if IsAdminInstallMode() then
    exit;
  WizardForm.TasksList.Height := WizardForm.TasksList.Height - ScaleY(48);
  Note := TNewStaticText.Create(WizardForm);
  Note.Parent := WizardForm.SelectTasksPage;
  Note.Left := WizardForm.TasksList.Left;
  Note.Top := WizardForm.TasksList.Top + WizardForm.TasksList.Height + ScaleY(10);
  Note.Width := WizardForm.TasksList.Width;
  Note.WordWrap := True;
  Note.Caption := 'For the firewall, Windows asks for administrator approval after the files are copied. If it is not given, ClarityNet still installs and works; it may hear fewer device names.';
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
  { A silent update (ClarityNet updating itself) never asks for approval again when the rule is already there. }
  if WizardIsTaskSelected('firewallask') and not (WizardSilent() and FirewallRuleExists()) then
    AllowThroughFirewall();
  if (WizardIsTaskSelected('firewall') or WizardIsTaskSelected('firewallask')) and FirewallRuleExists() then
    FirewallLine := 'Windows Firewall: ClarityNet is allowed, so it hears device names.'
  else if WizardIsTaskSelected('firewall') or WizardIsTaskSelected('firewallask') then
    FirewallLine := 'Windows Firewall: not set up, because administrator approval was not given. ClarityNet works; it may hear fewer device names.'
  else
    FirewallLine := 'Windows Firewall: not set up (not chosen). ClarityNet works; it may hear fewer device names.';
  Log(FirewallLine);
end;

{ The last page: where ClarityNet went, and what happened with the firewall. }
procedure CurPageChanged(CurPageID: Integer);
begin
  if CurPageID <> wpFinished then
    exit;
  WizardForm.FinishedLabel.Caption := TrimRight(WizardForm.FinishedLabel.Caption) + #13#10#13#10 +
    'Installed in: ' + ExpandConstant('{app}') + #13#10#13#10 + FirewallLine + #13#10#13#10 +
    'ClarityNet also has an icon in the taskbar: click it to open the dashboard.';
  WizardForm.FinishedLabel.AdjustHeight();
  WizardForm.RunList.Top := WizardForm.FinishedLabel.Top + WizardForm.FinishedLabel.Height + ScaleY(12);
end;

{ After the person confirmed the uninstall: stop ClarityNet before its files go. A firewall rule made by a
  one-user install needs administrator approval to remove; if that is refused, the rule stays but does nothing. }
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Code: Integer;
begin
  if CurUninstallStep = usUninstall then
    StopClarityNet(True);
  if (CurUninstallStep = usPostUninstall) and not IsAdminInstallMode() and FirewallRuleExists() then
    ShellExec('runas', ExpandConstant('{sys}\netsh.exe'), 'advfirewall firewall delete rule name=ClarityNet', '', SW_HIDE,
              ewWaitUntilTerminated, Code);
end;
