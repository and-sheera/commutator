[Setup]
#ifdef WizardTest
AppName={#WizardTest}
#else
AppName=Коммутатор
#endif
AppId=Commutator
AppVersion={#PackageVersion}
VersionInfoVersion={#PackageVersion}
VersionInfoOriginalFileName=Commutator-Setup-x64.exe
OutputBaseFilename=Commutator-Setup-x64
DefaultDirName={autopf}\Commutator
Uninstallable=NeedsUninstaller
UninstallDisplayName=Коммутатор
UninstallDisplayIcon={commonpf64}\Commutator\CommutatorDesktop.exe
#ifdef WizardTest
CreateAppDir=no
CreateUninstallRegKey=no
UninstallFilesDir={#WizardTestDirectory}\Uninstall
#else
UninstallFilesDir={commonpf64}\Commutator Uninstall
#endif
DisableStartupPrompt=yes
DisableWelcomePage=no
DisableReadyPage=no
DisableDirPage=yes
UsePreviousAppDir=no
DirExistsWarning=no
DisableProgramGroupPage=yes
CloseApplications=no
RestartApplications=no
WizardStyle=modern windows11 dynamic
WizardSmallImageFile=..\..\Config\AppIcon.png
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

[Messages]
ru.WelcomeLabel1=Установка Коммутатора
ru.WelcomeLabel2=Мастер установит приложение, системную службу и VPN-компоненты.%n%nЕсли Коммутатор уже открыт, выйдите из него через значок в трее.
ru.ReadyLabel1=Мастер готов установить Коммутатор.
ru.ReadyLabel2a=Проверьте папку установки и нажмите «Установить».
ru.FinishedHeadingLabel=Установка завершена
ru.FinishedLabel=Откройте «Коммутатор» из меню «Пуск».
ru.FinishedLabelNoIcons=Откройте «Коммутатор» из меню «Пуск».
ru.FinishedRestartLabel=Чтобы завершить установку Коммутатора, перезагрузите компьютер. Перезагрузить сейчас?
ru.ConfirmUninstall=Удалить «%1», профили VPN и правила маршрутизации?

[Files]
Source: "{#PayloadDir}\*"; DestDir: "{tmp}"; Flags: dontcopy

[Code]
const
  RestartRequired = 3010;
  PackageKey = 'SOFTWARE\Commutator';
  UninstallKey = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Commutator_is1';

var
  Applying: Boolean;
  Applied: Boolean;
  FinishedNativeInstall: Boolean;
  NewInstallation: Boolean;
  RestartAfterSetup: Boolean;
  RestartAfterUninstall: Boolean;
  InstallOutput: String;

function NeedsUninstaller: Boolean;
#ifndef WizardTest
var
  Command: String;
#endif
begin
#ifdef WizardTest
  Result := not FileExists('{#WizardTestDirectory}\Uninstall\unins000.exe');
#else
  Result := not RegQueryStringValue(HKLM64, UninstallKey, 'UninstallString', Command) or
    not FileExists(RemoveQuotes(Command));
#endif
end;

function PowerShellPath: String;
begin
  Result := ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe');
end;

function PackageCommand(const Script: String): String;
begin
  Result := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + Script + '"';
end;

function MaintenanceScript: String;
begin
#ifdef WizardTest
  Result := '{#WizardTestDirectory}\windows-package.ps1';
#else
  Result := ExpandConstant('{commonpf64}\Commutator Maintenance\windows-package.ps1');
#endif
end;

function UpdateReadyMemo(Space, NewLine, MemoUserInfoInfo, MemoDirInfo, MemoTypeInfo,
  MemoComponentsInfo, MemoGroupInfo, MemoTasksInfo: String): String;
begin
  Result := 'Каталог установки' + NewLine + Space + ExpandConstant('{commonpf64}\Commutator');
end;

procedure InitializeWizard;
begin
#ifndef WizardTest
  WizardForm.DirEdit.Text := ExpandConstant('{commonpf64}\Commutator');
#endif
end;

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
  begin
    if IsUninstaller then
      UninstallProgressForm.StatusLabel.Caption := Line
    else
      WizardForm.StatusLabel.Caption := Line;
  end;
  Log(Line);
end;

procedure ApplyPackage;
var
  Arguments, UpdateVersion: String;
  ExitCode: Integer;
begin
  // Inno owns the pages and embedded files. The PowerShell transaction owns all installed state.
  UpdateVersion := ExpandConstant('{param:UPDATEVERSION|}');
  Arguments := PackageCommand(ExpandConstant('{tmp}\windows-package.ps1')) + ' -Install -PublisherSource "' +
    ExpandConstant('{srcexe}') + '"';
  if UpdateVersion <> '' then
  begin
    if UpdateVersion <> '{#PackageVersion}' then
      FailInstallation('Версия пакета не совпадает с версией выпуска.');
    Arguments := Arguments + ' -UpdateVersion ' + UpdateVersion;
  end;
  WizardForm.StatusLabel.Caption := 'Подготовка автономного пакета…';
  WizardForm.ProgressGauge.Style := npbstMarquee;
  WizardForm.CancelButton.Enabled := False;
  Applying := True;
  try
    ExtractTemporaryFiles('{tmp}\*');
    if not ExecAndLogOutput(PowerShellPath, Arguments, ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated,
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
  Applied := True;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssInstall then
  begin
    NewInstallation := not RegKeyExists(HKLM64, PackageKey);
    ApplyPackage;
  end
  else if CurStep = ssPostInstall then
    FinishedNativeInstall := True;
end;

procedure DeinitializeSetup;
var
  ExitCode: Integer;
begin
  // An error saving Inno's first uninstall log must not strand the installed service.
  if Applied and NewInstallation and not FinishedNativeInstall then
    if not Exec(PowerShellPath, PackageCommand(MaintenanceScript) + ' -Uninstall -Quiet',
      '', SW_HIDE, ewWaitUntilTerminated, ExitCode) or ((ExitCode <> 0) and (ExitCode <> RestartRequired)) then
      SuppressibleMsgBox('Не удалось отменить установку. Повторно запустите установщик.', mbError, MB_OK, IDOK);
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

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  ExitCode: Integer;
begin
  if CurUninstallStep <> usUninstall then
    Exit;
  InstallOutput := '';
  UninstallProgressForm.StatusLabel.Caption := 'Остановка службы и удаление компонентов…';
  if not ExecAndLogOutput(PowerShellPath, PackageCommand(MaintenanceScript) + ' -Uninstall -Quiet',
    '', SW_HIDE, ewWaitUntilTerminated, ExitCode, @ReportInstallOutput) then
    FailInstallation('Не удалось запустить сценарий удаления. ' + SysErrorMessage(ExitCode));
  RestartAfterUninstall := ExitCode = RestartRequired;
  if (ExitCode <> 0) and not RestartAfterUninstall then
  begin
    if InstallOutput = '' then
      InstallOutput := 'Не удалось удалить Коммутатор (код ' + IntToStr(ExitCode) + ').';
    FailInstallation(InstallOutput);
  end;
end;

function UninstallNeedRestart: Boolean;
begin
  Result := RestartAfterUninstall;
end;
