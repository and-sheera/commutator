[Setup]
#ifdef WizardTest
AppName={#WizardTest}
#else
AppName=Коммутатор
#endif
AppVersion={#PackageVersion}
VersionInfoVersion={#PackageVersion}
VersionInfoOriginalFileName=Commutator-Setup-x64.exe
OutputBaseFilename=Commutator-Setup-x64
DefaultDirName={autopf}\Commutator
CreateAppDir=no
Uninstallable=no
DisableWelcomePage=no
DisableDirPage=yes
DisableProgramGroupPage=yes
CloseApplications=no
RestartApplications=no
WizardStyle=modern windows11 dynamic
SetupArchitecture=x64
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
MinVersion=10.0.19044
Compression=lzma2/fast
#ifdef WizardTest
PrivilegesRequired=lowest
#else
PrivilegesRequired=admin
#endif

[Languages]
Name: "ru"; MessagesFile: "compiler:Languages\Russian.isl"

[Files]
Source: "{#PayloadDir}\*"; DestDir: "{tmp}"; Flags: dontcopy

[Code]
const
  RestartRequired = 3010;

var
  Applying: Boolean;
  RestartAfterSetup: Boolean;
  InstallOutput: String;

procedure FailInstallation(const Message: String);
begin
  SuppressibleMsgBox(Message, mbError, MB_OK, IDOK);
  Abort;
end;

procedure ReportInstallOutput(const Line: String; Error, FirstLine: Boolean);
begin
  if Line = '' then
    Exit;
  // Inno delivers standard output and standard error together.
  if InstallOutput <> '' then
    InstallOutput := InstallOutput + #13#10;
  InstallOutput := InstallOutput + Line;
  if not Error then
    WizardForm.StatusLabel.Caption := Line;
  Log(Line);
end;

procedure ApplyPackage;
var
  PowerShell, Arguments, UpdateVersion: String;
  ExitCode: Integer;
begin
  // Inno owns the pages and embedded files. The PowerShell transaction owns all installed state.
  UpdateVersion := ExpandConstant('{param:UPDATEVERSION|}');
  Arguments := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' +
    ExpandConstant('{tmp}\windows-package.ps1') + '" -Install -PublisherSource "' +
    ExpandConstant('{srcexe}') + '"';
  if UpdateVersion <> '' then
  begin
    if UpdateVersion <> '{#PackageVersion}' then
      FailInstallation('Версия пакета не совпадает с версией выпуска.');
    Arguments := Arguments + ' -UpdateVersion ' + UpdateVersion;
  end;
  PowerShell := ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe');
  WizardForm.StatusLabel.Caption := 'Подготовка автономного пакета…';
  WizardForm.ProgressGauge.Style := npbstMarquee;
  WizardForm.CancelButton.Enabled := False;
  Applying := True;
  try
    ExtractTemporaryFiles('{tmp}\*');
    if not ExecAndLogOutput(PowerShell, Arguments, ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated,
      ExitCode, @ReportInstallOutput) then
      FailInstallation('Не удалось запустить сценарий установки. ' + SysErrorMessage(ExitCode));
  finally
    Applying := False;
    WizardForm.ProgressGauge.Style := npbstNormal;
  end;
  RestartAfterSetup := ExitCode = RestartRequired;
  if (ExitCode <> 0) and not RestartAfterSetup then
  begin
    if InstallOutput = '' then
      InstallOutput := 'Установка завершилась ошибкой (код ' + IntToStr(ExitCode) + ').';
    if UpdateVersion <> '' then
      InstallOutput := InstallOutput + #13#10 + 'Откройте «Коммутатор» из меню «Пуск».';
    FailInstallation(InstallOutput);
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssInstall then
    ApplyPackage;
end;

procedure CancelButtonClick(CurPageID: Integer; var Cancel, Confirm: Boolean);
begin
  Confirm := False;
  if Applying then
    Cancel := False;
end;

function NeedRestart: Boolean;
begin
  Result := RestartAfterSetup;
end;
