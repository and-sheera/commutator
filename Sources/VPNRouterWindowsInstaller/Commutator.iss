#ifndef BrandingDir
  #error Передайте /DBrandingDir с результатом scripts\windows-branding.ps1.
#endif

[Setup]
#ifdef WizardTest
AppName={#WizardTest}
#else
AppName=Коммутатор
#endif
AppId=Commutator
AppVersion={#PackageVersion}
AppPublisher={#AppPublisher}
AppPublisherURL={#AppUrl}
AppSupportURL={#AppUrl}/issues
AppUpdatesURL={#AppUrl}/releases
AppCopyright={#AppCopyright}
VersionInfoVersion={#PackageVersion}
VersionInfoDescription=Установка Коммутатора
VersionInfoProductName=Коммутатор
VersionInfoOriginalFileName=Commutator-Setup-x64.exe
SetupIconFile={#BrandingDir}\AppIcon.ico
#ifdef InstalledSize
; The maintenance script installs the files, so Inno cannot measure them for the list of apps.
UninstallDisplaySize={#InstalledSize}
#endif
OutputBaseFilename=Commutator-Setup-x64
#ifdef WizardTest
DefaultDirName={#WizardTestDirectory}\App
#else
DefaultDirName={autopf}\Commutator
#endif
Uninstallable=NeedsUninstaller
UninstallDisplayName=Коммутатор
UninstallDisplayIcon={commonpf64}\Commutator\CommutatorDesktop.exe
#ifdef WizardTest
CreateUninstallRegKey=no
  #define RemovalDir WizardTestDirectory + "\Uninstall"
#else
  #define RemovalDir "{commonpf64}\Commutator Uninstall"
#endif
UninstallFilesDir={#RemovalDir}
DisableStartupPrompt=yes
DisableWelcomePage=no
DisableReadyPage=yes
DisableDirPage=yes
UsePreviousAppDir=no
DirExistsWarning=no
DisableProgramGroupPage=yes
CloseApplications=no
RestartApplications=no
#ifdef WizardTestDark
WizardStyle=modern windows11 dark
WizardImageFile={#BrandingDir}\WizardDark-*.png
#else
WizardStyle=modern windows11 dynamic
WizardImageFile={#BrandingDir}\WizardLight-*.png
WizardImageFileDynamicDark={#BrandingDir}\WizardDark-*.png
#endif
WizardSizePercent=100
WizardSmallImageFile={#BrandingDir}\WizardSmall-*.png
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
ru.WelcomeLabel1=Коммутатор {#PackageVersion}
ru.WelcomeLabel2=Мастер установит приложение, системную службу, драйвер и компоненты VPN.
ru.ClickNext=
ru.ClickFinish=
ru.FinishedHeadingLabel=Установка завершена
ru.FinishedLabel=Откройте «Коммутатор» из меню «Пуск».
ru.FinishedLabelNoIcons=Откройте «Коммутатор» из меню «Пуск».
ru.FinishedRestartLabel=Чтобы завершить установку Коммутатора, перезагрузите компьютер. Перезагрузить сейчас?
ru.ConfirmUninstall=Удалить %1?%n%nVPN отключится. Приложение, системная служба, профили VPN, сохранённые пароли, настройки и правила маршрутизации будут удалены с этого компьютера.
ru.UninstallAppTitle=Удаление
ru.UninstallAppFullTitle=Удаление — %1
ru.WizardUninstalling=Удаление
ru.StatusUninstalling=Удаление Коммутатора…
ru.UninstalledAndNeedsRestart=Чтобы завершить удаление Коммутатора, перезагрузите компьютер. Перезагрузить сейчас?
ru.UninstallStatusLabel=Подождите, пока Коммутатор будет удалён с компьютера.
ru.UninstalledAll=Коммутатор удалён с компьютера.
ru.UninstalledMost=Не все файлы Коммутатора удалось удалить.%n%nПерезагрузите компьютер. Если Коммутатор остался в списке приложений Windows, повторите удаление.

#ifndef WizardTest
[UninstallDelete]
Type: files; Name: "{commonpf64}\Commutator Maintenance\windows-package.ps1"
Type: dirifempty; Name: "{commonpf64}\Commutator Maintenance"
#endif

[Files]
Source: "{#PayloadDir}\*"; DestDir: "{tmp}"; Flags: dontcopy
Source: "{#BrandingDir}\WizardLight-430.png"; DestDir: "{#RemovalDir}"; Check: NeedsUninstaller; Flags: ignoreversion
Source: "{#BrandingDir}\WizardDark-430.png"; DestDir: "{#RemovalDir}"; Check: NeedsUninstaller; Flags: ignoreversion

[Code]
const
  RestartRequired = 3010;
  ServiceDoesNotExist = 1060;
  PackageKey = 'SOFTWARE\Commutator';
  UninstallKey = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Commutator_is1';
  SettingsArgs = ' /SILENT /NORESTART /CONFIRM=1';

var
  Applying: Boolean;
  Applied: Boolean;
  FinishedNativeInstall: Boolean;
  NewInstallation: Boolean;
  RestartAfterSetup: Boolean;
  RestartAfterUninstall: Boolean;
  InstallOutput: String;
  CreateUninstaller: Boolean;

function CreateWindowsMutex(Attributes: NativeUInt; InitialOwner: LongBool; const Name: String): NativeUInt;
  external 'CreateMutexW@kernel32.dll stdcall';

function AcquireOperationLock: Boolean;
var
  Handle: NativeUInt;
begin
#ifdef WizardTest
  Handle := CreateWindowsMutex(0, False, '{#WizardTest}');
#else
  Handle := CreateWindowsMutex(0, False, 'Global\Commutator.Inno');
#endif
  // Keep the handle open until the native process has finished writing or removing its uninstall log.
  Result := (Handle <> 0) and (DLLGetLastError <> 183);
  if not Result then
    SuppressibleMsgBox('Дождитесь завершения другой установки или удаления Коммутатора.', mbError, MB_OK, IDOK);
end;

function InitializeSetup: Boolean;
var
  Command: String;
#ifdef WizardTest
  SavedArgs: AnsiString;
#endif
begin
  Result := AcquireOperationLock;
  if not Result then Exit;
#ifdef WizardTest
  LoadStringFromFile('{#WizardTestDirectory}\settings.txt', SavedArgs);
  Command := '"{#RemovalDir}\unins000.exe"' + String(SavedArgs);
#else
  RegQueryStringValue(HKLM64, UninstallKey, 'UninstallString', Command);
#endif
  if Copy(Command, Length(Command) - Length(SettingsArgs) + 1, Length(SettingsArgs)) = SettingsArgs then
    Delete(Command, Length(Command) - Length(SettingsArgs) + 1, Length(SettingsArgs));
  Command := RemoveQuotes(Command);
  CreateUninstaller := not FileExists(Command) or not FileExists(ChangeFileExt(Command, '.dat'));
end;

function InitializeUninstall: Boolean;
begin
  Result := AcquireOperationLock;
end;

function NeedsUninstaller: Boolean;
begin
  Result := CreateUninstaller;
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

procedure InitializeWizard;
var
  Version, Description, Hint: String;
begin
#ifdef WizardTest
  WizardForm.DirEdit.Text := '{#WizardTestDirectory}\App';
#else
  WizardForm.DirEdit.Text := ExpandConstant('{commonpf64}\Commutator');
#endif
  WizardForm.DirEdit.ReadOnly := True;
  Version := '{#PackageVersion}';
  if Copy(Version, Length(Version) - 1, 2) = '.0' then
    Delete(Version, Length(Version) - 1, 2);
  WizardForm.WelcomeLabel1.Caption := 'Коммутатор ' + Version;
  if ExpandConstant('{param:UPDATEVERSION|}') <> '' then
  begin
    Description := 'Мастер обновит приложение и системную службу.';
    Hint := 'Профили VPN, правила маршрутизации и настройки сохранятся.';
  end
  else
  begin
    Description := SetupMessage(msgWelcomeLabel2);
    Hint := 'Если Коммутатор открыт, выберите «Выйти» в меню значка рядом с часами.';
  end;
  WizardForm.WelcomeLabel2.Caption := Description + #13#10#13#10 +
    'Папка установки' + #13#10 + WizardForm.DirEdit.Text + #13#10#13#10 + Hint;
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  // With the ready page skipped, Inno still labels the last action as Next.
  if CurPageID = wpWelcome then
    WizardForm.NextButton.Caption := SetupMessage(msgButtonInstall)
  else if CurPageID = wpFinished then
  begin
    WizardForm.NextButton.Left := WizardForm.CancelButton.Left + WizardForm.CancelButton.Width - WizardForm.NextButton.Width;
#ifdef WizardTest
    // Inno exposes the Finish caption before this callback positions the button.
    SaveStringToFile('{#WizardTestDirectory}\finish.ready', '1', False);
#endif
  end;
end;

procedure FailInstallation(const Message: String);
begin
  SuppressibleMsgBox(Message, mbError, MB_OK, IDOK);
  Abort;
end;

function FirstInstallError(const Message: String): String;
begin
  Result := Message;
  // Inno may not have saved its uninstall log or registered the application yet.
  if not NewInstallation or not FileExists(MaintenanceScript) then
    Exit;
#ifndef WizardTest
  if not RegKeyExists(HKLM64, PackageKey) then
    Exit;
#endif
  Result := Message + #13#10#13#10 +
    'Устраните причину ошибки. Чтобы завершить удаление, откройте Windows PowerShell от имени администратора и выполните команду.' + #13#10 +
    'powershell.exe ' + PackageCommand(MaintenanceScript) + ' -Uninstall';
  Log(Result);
end;

procedure ReportInstallOutput(const Line: String; Error, FirstLine: Boolean);
begin
  if Line = '' then
    Exit;
  // The removal script writes its failure last. Do not repeat progress in the error dialog.
  if IsUninstaller then
    InstallOutput := ''
  else if InstallOutput <> '' then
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
    FailInstallation(FirstInstallError(InstallOutput));
  end;
  Applied := True;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssInstall then
  begin
#ifdef WizardTest
    NewInstallation := ExpandConstant('{param:UPDATEVERSION|}') = '';
#else
    NewInstallation := not RegKeyExists(HKLM64, PackageKey);
#endif
    ApplyPackage;
  end
  else if CurStep = ssPostInstall then
  begin
    FinishedNativeInstall := True;
    // Only the matching new uninstaller understands our confirmation switch.
    // A previous uninstall log must keep its original, interactive command.
    if CreateUninstaller then
    begin
#ifdef WizardTest
      SaveStringToFile('{#WizardTestDirectory}\settings.txt', SettingsArgs, False);
#else
      if not RegWriteStringValue(HKLM64, UninstallKey, 'UninstallString',
        '"' + ExpandConstant('{uninstallexe}') + '"' + SettingsArgs) then
        Log('Keeping the default interactive Inno uninstall command.');
#endif
    end;
  end;
end;

procedure DeinitializeSetup;
var
  ExitCode: Integer;
begin
  // An error saving Inno's first uninstall log must not strand the installed service.
  if Applied and NewInstallation and not FinishedNativeInstall then
    if not Exec(PowerShellPath, PackageCommand(MaintenanceScript) + ' -Uninstall -Quiet',
      '', SW_HIDE, ewWaitUntilTerminated, ExitCode) or ((ExitCode <> 0) and (ExitCode <> RestartRequired)) then
      SuppressibleMsgBox(FirstInstallError('Не удалось отменить установку.'), mbError, MB_OK, IDOK);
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

#include "Removal.iss"

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  ExitCode: Integer;
begin
  if CurUninstallStep = usPostUninstall then
  begin
    ShowRemovalResult;
    Exit;
  end;
  if CurUninstallStep <> usUninstall then
    Exit;
#ifndef WizardTest
  // A retry can reach this point after PowerShell has already removed all installed application state.
  if not RegKeyExists(HKLM64, PackageKey) then
  begin
    if DirExists(ExpandConstant('{commonpf64}\Commutator')) or FileExists(ExpandConstant('{commonpf64}\Commutator')) or
      not Exec(ExpandConstant('{sys}\sc.exe'), 'query CommutatorRouting', '', SW_HIDE, ewWaitUntilTerminated, ExitCode) or
      (ExitCode <> ServiceDoesNotExist) then
      RemovalError(1, 'Не удалось подтвердить удаление файлов и службы Коммутатора. Восстановите регистрацию пакета и повторите удаление.');
    Exit;
  end;
#endif
  InstallOutput := '';
  UninstallProgressForm.StatusLabel.Caption := 'Остановка службы и удаление компонентов…';
  if not ExecAndLogOutput(PowerShellPath, PackageCommand(MaintenanceScript) + ' -Uninstall -Quiet -KeepMaintenance',
    '', SW_HIDE, ewWaitUntilTerminated, ExitCode, @ReportInstallOutput) then
    RemovalError(1, 'Не удалось запустить сценарий удаления. ' + SysErrorMessage(ExitCode));
  RestartAfterUninstall := ExitCode = RestartRequired;
  if (ExitCode <> 0) and not RestartAfterUninstall then
  begin
    if InstallOutput = '' then
      InstallOutput := 'Не удалось удалить Коммутатор (код ' + IntToStr(ExitCode) + ').';
    RemovalError(ExitCode, InstallOutput);
  end;
  UninstallProgressForm.StatusLabel.Caption := 'Удаление файлов мастера…';
end;

function UninstallNeedRestart: Boolean;
begin
  Result := RestartAfterUninstall and not RemovalInteractive;
end;
