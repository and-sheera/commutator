const
  Paragraph = #13#10#13#10;
  RetryHint = 'Повторите удаление через «Параметры» → «Приложения». Не удаляйте файлы Коммутатора вручную.';

var
  RemovalInteractive, FromSettings: Boolean;
  RemovalForm: TSetupForm;
  Heading, Details: TNewStaticText;
  ActionButton, DismissButton: TNewButton;

function RemovalDialog(const Title, Description, Action, Dismiss: String): Boolean;
begin
  Heading.Caption := Title;
  Details.Caption := Description;
  ActionButton.Visible := Action <> '';
  ActionButton.Caption := Action;
  DismissButton.Caption := Dismiss;
  RemovalForm.ActiveControl := DismissButton;
  Result := RemovalForm.ShowModal = mrOk;
end;

function RemovalText(Form: TSetupForm; X, Y, W, H: Integer): TNewStaticText;
begin
  Result := TNewStaticText.Create(Form);
  Result.Parent := Form;
  Result.AutoSize := False;
  Result.WordWrap := True;
  Result.ShowAccelChar := False;
  Result.SetBounds(X, Y, W, H);
end;

procedure InitializeUninstallProgressForm;
var
  Progress: TUninstallProgressForm;
  Art, ProgressArt: TBitmapImage;
  ImagePath: String;
  X, W, H, Gap, I: Integer;
begin
  Progress := UninstallProgressForm;
  Progress.ProgressBar.Style := npbstMarquee;
  InitializeAppearance;
  StyleWizardText(Progress.PageNameLabel, True);
  StyleWizardText(Progress.PageDescriptionLabel, False);
  StyleWizardText(Progress.StatusLabel, False);
  RemovalInteractive := UninstallSilent;
  for I := 1 to ParamCount do
    if CompareText(ParamStr(I), '/VERYSILENT') = 0 then RemovalInteractive := False;
  if not RemovalInteractive then Exit;
  FromSettings := ExpandConstant('{param:CONFIRM|0}') = '1';

  // Keep the native wizard's scaled client area, footer and button margins.
  RemovalForm := CreateCustomForm(497, 360, True, True);
  RemovalForm.ClientWidth := Progress.ClientWidth;
  RemovalForm.ClientHeight := Progress.ClientHeight;
  RemovalForm.Caption := Progress.Caption;
  H := Progress.Bevel.Top;
  Gap := Progress.ClientWidth - Progress.CancelButton.Left - Progress.CancelButton.Width;
  X := H * 164 div 314 + Gap;
  W := Progress.ClientWidth - X - Gap;
  Art := TBitmapImage.Create(RemovalForm);
  Art.Parent := RemovalForm;
  Art.Stretch := True;
  Art.SetBounds(0, 0, X - Gap, H);
  if IsDarkInstallMode then ImagePath := 'WizardDark-430.png'
  else ImagePath := 'WizardLight-430.png';
  ImagePath := ExpandConstant('{#RemovalDir}\') + ImagePath;
  if FileExists(ImagePath) then
    try
      Art.PngImage.LoadFromFile(ImagePath);
    except
      Log(GetExceptionMessage);
    end;
  Heading := RemovalText(RemovalForm, X, ScaleY(16), W, ScaleY(42));
  Heading.Font.Style := [fsBold];
  Heading.Font.Size := RemovalForm.Font.Size * 14 div 9;
  Details := RemovalText(RemovalForm, X, ScaleY(64), W, H - ScaleY(64) - Gap);
  StyleWizardText(Heading, True);
  StyleWizardText(Details, False);
  DismissButton := TNewButton.Create(RemovalForm);
  DismissButton.Parent := RemovalForm;
  DismissButton.SetBounds(Progress.CancelButton.Left, Progress.CancelButton.Top,
    Progress.CancelButton.Width, Progress.CancelButton.Height);
  DismissButton.Default := True;
  DismissButton.Cancel := True;
  DismissButton.ModalResult := mrCancel;
  ActionButton := TNewButton.Create(RemovalForm);
  ActionButton.Parent := RemovalForm;
  ActionButton.Width := RemovalForm.CalculateButtonWidth(['Перезагрузить', 'Удалить']);
  ActionButton.Left := DismissButton.Left - Gap - ActionButton.Width;
  ActionButton.Top := DismissButton.Top;
  ActionButton.Height := DismissButton.Height;
  ActionButton.ModalResult := mrOk;
  if FromSettings and not RemovalDialog('Удалить Коммутатор?',
    'VPN отключится. Мастер удалит приложение и системную службу.' + Paragraph +
    'Вы потеряете профили VPN, сохранённые пароли, настройки и правила маршрутизации на этом компьютере.' +
    Paragraph + 'Отменить удаление после запуска нельзя.', '&Удалить', 'Отмена') then Abort;

  Progress.OuterNotebook.Visible := False;
  Progress.CancelButton.Visible := False;
  ProgressArt := TBitmapImage.Create(Progress);
  ProgressArt.Parent := Progress;
  ProgressArt.Stretch := True;
  ProgressArt.SetBounds(0, 0, Art.Width, H);
  ProgressArt.PngImage.Assign(Art.PngImage);
  Progress.PageNameLabel.Parent := Progress;
  Progress.PageNameLabel.Font.Assign(Heading.Font);
  Progress.PageNameLabel.SetBounds(X, Heading.Top, W, Heading.Height);
  Progress.PageNameLabel.Caption := 'Удаление Коммутатора';
  Progress.StatusLabel.Parent := Progress;
  Progress.StatusLabel.WordWrap := True;
  Progress.StatusLabel.SetBounds(X, Details.Top, W, ScaleY(52));
  Progress.ProgressBar.Parent := Progress;
  Progress.ProgressBar.SetBounds(X, Details.Top + ScaleY(60), W, Progress.ProgressBar.Height);
end;

procedure RemovalError(Code: Integer; const Message: String);
begin
  if not RemovalInteractive then FailInstallation(Message);
  UninstallProgressForm.Hide;
  if Code = 32 then
    RemovalDialog('Коммутатор ещё открыт', 'Удаление не началось.' + Paragraph +
      'В меню значка Коммутатора рядом с часами выберите «Выйти». Повторите удаление через «Параметры» → «Приложения».', '', 'Закрыть')
  else if Code = 145 then
    RemovalDialog('Остались файлы', Message + Paragraph + RetryHint, '', 'Закрыть')
  else
    RemovalDialog('Удаление прервано', Message + Paragraph + RetryHint, '', 'Закрыть');
  Abort;
end;

procedure ShowRemovalResult;
var
  ExitCode: Integer;
begin
  if not RemovalInteractive then Exit;
  // Inno removes its own artwork after the maintenance script has reported success.
  if FileExists(ExpandConstant('{#RemovalDir}\WizardLight-430.png')) or
     FileExists(ExpandConstant('{#RemovalDir}\WizardDark-430.png'))
#ifndef WizardTest
     or FileExists(MaintenanceScript) or DirExists(ExpandConstant('{commonpf64}\Commutator Maintenance'))
#endif
  then
  begin
    RemovalDialog('Остались файлы', 'Не удалось удалить все файлы мастера.' + Paragraph +
      'Перезагрузите компьютер. Если Коммутатор остался в списке приложений Windows, повторите удаление.', '', 'Закрыть');
    Exit;
  end;
  if RestartAfterUninstall then
  begin
    if RemovalDialog('Нужна перезагрузка', 'Чтобы завершить удаление Коммутатора, перезагрузите компьютер.' + Paragraph +
      'Сохраните открытые документы. Если выберете «Позже», перезагрузите компьютер самостоятельно.',
      'Перезагрузить', 'Позже') then
    begin
#ifdef WizardTest
      RaiseException('Unexpected restart request');
#else
      if not Exec(ExpandConstant('{sys}\shutdown.exe'), '/r /t 0', '', SW_HIDE, ewWaitUntilTerminated, ExitCode) or
        (ExitCode <> 0) then
        MsgBox('Не удалось перезагрузить компьютер. Перезагрузите его самостоятельно.', mbError, MB_OK);
#endif
    end;
  end
  else if FromSettings then
    RemovalDialog('Коммутатор удалён', 'Приложение, системная служба, профили VPN и настройки удалены с этого компьютера.', '', 'Закрыть');
end;

procedure DeinitializeUninstall;
begin
  if RemovalForm <> nil then RemovalForm.Free;
end;
