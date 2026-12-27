// UISettings.GetColorValue, the same WinRT palette used by the desktop client.
const
  UISettingsClass = 'Windows.UI.ViewManagement.UISettings';
  AccentDark3 = 2;
  AccentBase = 5;
  AccentLight3 = 8;

type
  IUISettings3 = interface(IUnknown)
    '{03021BE4-5254-4781-8194-5168F7D06D7B}'
    // IInspectable's three slots precede GetColorValue.
    procedure GetIids;
    procedure GetRuntimeClassName;
    procedure GetTrustLevel;
    function GetColorValue(ColorType: Integer): Cardinal; safecall;
  end;

var
  StyleEnabled: Boolean;
  WizardAccent: TColor;

function RoInitialize(Kind: Integer): Integer;
  external 'RoInitialize@combase.dll stdcall';
procedure RoUninitialize;
  external 'RoUninitialize@combase.dll stdcall';
function WindowsCreateString(Source: String; Count: Cardinal; out Handle: NativeUInt): Integer;
  external 'WindowsCreateString@combase.dll stdcall';
function WindowsDeleteString(Handle: NativeUInt): Integer;
  external 'WindowsDeleteString@combase.dll stdcall';
function RoActivateInstance(Name: NativeUInt; out Obj: IUnknown): Integer;
  external 'RoActivateInstance@combase.dll stdcall';

function ReadableAccent(Color: TColor): Boolean;
var
  R, G, B, Brightness: Integer;
begin
  R := Color and 255;
  G := (Color shr 8) and 255;
  B := (Color shr 16) and 255;
  // Squared sRGB differs from linear light by -0.0015 to +0.043.
  // Keep at least 4.5:1 on #f8f9fb and match the brighter dark theme links.
  Brightness := (2126 * R * R + 7152 * G * G + 722 * B * B) div 10000;
  if IsDarkInstallMode then Result := Brightness >= 27000
  else Result := Brightness <= 10800;
end;

procedure ReadSystemAccent;
var
  Name: NativeUInt;
  Obj: IUnknown;
  Settings: IUISettings3;
  Shade: Integer;
  Color: TColor;
begin
  if RoInitialize(0) < 0 then Exit;
  try
    if WindowsCreateString(UISettingsClass, Length(UISettingsClass), Name) < 0 then Exit;
    try
      if RoActivateInstance(Name, Obj) < 0 then Exit;
      Settings := IUISettings3(Obj);
      Shade := AccentBase;
      while (Shade >= AccentDark3) and (Shade <= AccentLight3) do
      begin
        // Windows.UI.Color stores A,R,G,B bytes. TColor uses R,G,B.
        Color := Settings.GetColorValue(Shade) shr 8;
        if ReadableAccent(Color) then
        begin
          WizardAccent := Color;
          Exit;
        end;
        if IsDarkInstallMode then Shade := Shade + 1
        else Shade := Shade - 1;
      end;
    finally
      Settings := nil;
      Obj := nil;
      WindowsDeleteString(Name);
    end;
  finally
    RoUninitialize;
  end;
end;

function GdiAlphaBlend(Dest: HDC; X, Y, W, H: Integer; Source: HDC;
  SourceX, SourceY, SourceW, SourceH: Integer; Blend: Cardinal): LongBool;
  external 'GdiAlphaBlend@gdi32.dll stdcall';

procedure SetOrbitBackground;
var
  Name: String;
  Overlay: TPngImage;
  Picture, Mask: TBitmap;
begin
  if IsDarkInstallMode then Name := 'Orbit-dark.png'
  else Name := 'Orbit-light.png';
  ExtractTemporaryFile(Name);
  Overlay := TPngImage.Create;
  try
    Overlay.LoadFromFile(ExpandConstant('{tmp}\') + Name);
    Picture := TBitmap.Create;
    try
      Picture.Width := Overlay.Width;
      Picture.Height := Overlay.Height;
      Picture.Canvas.Brush.Color := WizardAccent;
      Picture.Canvas.Pen.Style := psClear;
      Picture.Canvas.Rectangle(0, 0, Picture.Width + 1, Picture.Height + 1);
      Mask := TBitmap.Create;
      try
        Mask.Assign(Overlay);
        Mask.AlphaFormat := afPremultiplied;
        // Inno 7.1.1 does not expose Canvas.Draw. Blend at full opacity
        // with AC_SRC_ALPHA so the overlay controls the tint pixel by pixel.
        if not GdiAlphaBlend(Picture.Canvas.Handle, 0, 0, Picture.Width, Picture.Height,
          Mask.Canvas.Handle, 0, 0, Mask.Width, Mask.Height, $01FF0000) then RaiseLastException;
      finally
        Mask.Free;
      end;
      WizardSetBackImage([Picture], True, True, 255);
      WizardForm.Bevel.Visible := False;
    finally
      Picture.Free;
    end;
  finally
    Overlay.Free;
  end;
end;

procedure InitializeAppearance;
var
  I: Integer;
begin
  if HighContrastActive then Exit;
  for I := 1 to ParamCount do
    if CompareText(ParamStr(I), '/NOSTYLE') = 0 then Exit;
  StyleEnabled := True;
  if IsDarkInstallMode then WizardAccent := StrToColor('#86c6ff')
  else WizardAccent := StrToColor('#005fba');
  try
    ReadSystemAccent;
  except
    Log('Wizard accent unavailable: ' + GetExceptionMessage);
  end;
  if IsUninstaller then Exit;
  if WizardSilent then Exit;
  try
    SetOrbitBackground;
  except
    Log('Wizard illustration unavailable: ' + GetExceptionMessage);
  end;
end;

// Leave native control states, keyboard focus and high-contrast colours to Inno.
procedure StyleWizardText(Text: TNewStaticText; Accent: Boolean);
begin
  if not StyleEnabled then Exit;
  Text.StyleElements := Text.StyleElements - [seFont];
  if Accent then Text.Font.Color := WizardAccent
  else if IsDarkInstallMode then Text.Font.Color := StrToColor('#f2f4f6')
  else Text.Font.Color := StrToColor('#1d2126');
end;
