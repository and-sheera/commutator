param(
    [Parameter(Mandatory)][string]$Baseline,
    [Parameter(Mandatory)][string]$Update,
    [Parameter(Mandatory)][string]$BrokenUpdate,
    [Parameter(Mandatory)][Security.Principal.SecurityIdentifier]$OperatorSid
)

# Run this on a disposable offline guest, elevated from the operator's interactive session.
$ErrorActionPreference = 'Stop'
$packageName = 'Commutator-Setup-x64.exe'
$app = Join-Path $env:ProgramFiles 'Commutator'
$profiles = Join-Path $app 'Profiles'
$maintenance = Join-Path $env:ProgramFiles 'Commutator Maintenance\windows-package.ps1'
$shortcut = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'Коммутатор.lnk'
$uninstall = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
$key = Join-Path $uninstall 'Commutator_is1'
$packageKey = 'HKLM:\SOFTWARE\Commutator'
$uninstallDirectory = Join-Path $env:ProgramFiles 'Commutator Uninstall'
$group = 'Commutator Operators'
$powershell = Join-Path $PSHOME 'powershell.exe'
$baselinePath, $updatePath, $brokenPath = @(@($Baseline, $Update, $BrokenUpdate) | ForEach-Object {
    (Resolve-Path -LiteralPath $_).ProviderPath
})
$baselineSignature = Get-AuthenticodeSignature -LiteralPath $baselinePath
foreach ($path in $baselinePath, $updatePath, $brokenPath) {
    $signature = Get-AuthenticodeSignature -LiteralPath $path
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne $baselineSignature.SignerCertificate.Thumbprint) {
        throw 'Use packages signed by the same trusted test publisher.'
    }
}

function Get-Version([string]$Path) {
    $info = [Diagnostics.FileVersionInfo]::GetVersionInfo($Path)
    [version]::new($info.FileMajorPart, $info.FileMinorPart, $info.FileBuildPart, $info.FilePrivatePart)
}

function Get-VendorProducts {
    @(Get-ChildItem -LiteralPath $uninstall | ForEach-Object { Get-ItemProperty -LiteralPath $_.PSPath } |
        Where-Object DisplayName -Match '^(OpenVPN|AmneziaWG)' | Sort-Object PSChildName |
        ForEach-Object { "$($_.PSChildName):$($_.DisplayVersion)" }) -join ','
}

function Assert-Removed {
    if ((Test-Path -LiteralPath $key) -or (Test-Path -LiteralPath $packageKey) -or (Test-Path -LiteralPath $app) -or
        (Test-Path -LiteralPath $shortcut) -or
        (Test-Path -LiteralPath $uninstallDirectory) -or
        (Test-Path -LiteralPath (Split-Path -Parent $maintenance)) -or (Get-Service CommutatorRouting -ErrorAction SilentlyContinue) -or
        (Get-LocalGroup $group -ErrorAction SilentlyContinue) -or (Get-NetAdapter -Name 'Commutator TAP*' -ErrorAction SilentlyContinue) -or
        (Get-VendorProducts) -ne $vendor) {
        throw 'Expected no Commutator components and no changes to third-party products.'
    }
}

function Assert-Installed([version]$Version) {
    $record = Get-ItemProperty -LiteralPath $key
    $display = [version]$record.DisplayVersion
    $actual = [version]::new($display.Major, $display.Minor, [Math]::Max(0, $display.Build), [Math]::Max(0, $display.Revision))
    $entries = @(Get-ChildItem -LiteralPath $uninstall | Where-Object {
        ([string](Get-ItemProperty -LiteralPath $_.PSPath).InstallLocation).TrimEnd('\') -eq $app
    })
    if ($actual -ne $Version -or (Get-Service CommutatorRouting).Status -ne 'Running' -or $entries.Count -ne 1 -or
        -not (Test-Path -LiteralPath (Get-Uninstaller $record) -PathType Leaf) -or -not (Test-Path -LiteralPath $shortcut -PathType Leaf) -or
        $OperatorSid -notin (Get-LocalGroupMember -Group $group).SID) {
        throw 'Unexpected installation, service, supported operator, shortcut or uninstall registration.'
    }
    $folder = (New-Object -ComObject Shell.Application).NameSpace((Split-Path -Parent $shortcut))
    $item = $folder.ParseName((Split-Path -Leaf $shortcut))
    if ($item.ExtendedProperty('System.AppUserModel.ID') -cne 'Commutator.Desktop' -or
        [guid]$item.ExtendedProperty('System.AppUserModel.ToastActivatorCLSID') -ne [guid]'C78A7618-90A6-4DC6-BAC0-50582BDBB57A') {
        throw "Unexpected Start menu notification identity for $Version."
    }
}

function Get-Uninstaller($Record) {
    $expected = '^"(' + [regex]::Escape($uninstallDirectory) + '\\unins[0-9]{3}\.exe)"(?: /SILENT /NORESTART /CONFIRM=1)?$'
    if ($Record.UninstallString -notmatch $expected) { throw 'Installed Apps does not point to the native uninstaller.' }
    $Matches[1]
}

function Start-Setup([string]$Path, [string[]]$Arguments) {
    $process = Start-Process -FilePath $Path -ArgumentList $Arguments -Wait -PassThru
    try { $process.ExitCode }
    finally { $process.Dispose() }
}

function Assert-OriginalUninstaller {
    if ((Get-ItemProperty -LiteralPath $key).UninstallString -cne $originalRecord.UninstallString -or
        (Compare-Object $originalHashes (Get-FileHash -LiteralPath $pair).Hash)) {
        throw 'The original uninstall command, executable or data changed.'
    }
}

function Assert-RemovalRejectedWithoutMarker {
    # Hide only the ownership marker so the real uninstaller has to reject removal.
    $packageId = [guid](Get-ItemProperty -LiteralPath $packageKey).PackageId
    $marker = Join-Path $app "package-$packageId"
    $held = Join-Path $app ('held-' + [guid]::NewGuid().ToString('N'))
    [IO.File]::Move($marker, $held)
    try {
        $exitCode = Start-Setup $originalExe ($silent + ('/LOG="{0}"' -f $removalLog))
        if ($exitCode -in 0, 3010) { throw 'Removal reported success without the package marker.' }
        if (![IO.File]::ReadAllText($removalLog).Contains('Не удалось подтвердить принадлежность папки Коммутатору.')) {
            throw "Unexpected removal failure without the package marker (exit $exitCode)."
        }
        Assert-Installed $updateVersion
        Assert-OriginalUninstaller
        if ((Get-ProfileHashes) -ne $catalog -or (Send @('directions.desktop-status'))[2] -ne 'Connected') {
            throw 'Rejected removal did not preserve the profiles and routing.'
        }
    }
    finally { [IO.File]::Move($held, $marker) }
    'PASS missing marker blocks removal and preserves routing and the original uninstaller.'
}

function Stop-Tree([int]$Id) {
    foreach ($child in Get-CimInstance Win32_Process -Filter "ParentProcessId = $Id") { Stop-Tree $child.ProcessId }
    Stop-Process -Id $Id -Force -ErrorAction SilentlyContinue
}

# Inno Setup 7 draws its Windows 11 buttons itself: UI Automation reports them as panes without Invoke.
function Press-WizardButton($Element) {
    $pattern = $null
    if ($Element.TryGetCurrentPattern([Windows.Automation.InvokePattern]::Pattern, [ref]$pattern)) { $pattern.Invoke() }
    else { $null = [CommutatorTests.Wizard]::PostMessage([IntPtr]$Element.Current.NativeWindowHandle, 0x00F5, [IntPtr]::Zero, [IntPtr]::Zero) }
}

function Update-FromApplication([string]$Path, [version]$Version) {
    Copy-Item -LiteralPath $Path -Destination $download -Force
    $args = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -ApplyUpdate -UpdatePath "{1}" -UpdateVersion {2} -DesktopProcess {3} -ClientProcess {3}' -f
        $maintenance, $download, $Version, $PID
    # An older baseline still invokes the maintenance script without a digest.
    if ((Get-Command -Name $maintenance).Parameters.ContainsKey('UpdateSha256')) {
        $args += ' -UpdateSha256 ' + (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
    }
    $process = Start-Process -FilePath $powershell -ArgumentList $args -PassThru -WindowStyle Hidden
    try {
        $deadline = [Diagnostics.Stopwatch]::StartNew()
        while (-not $process.WaitForExit(250)) {
            if ($deadline.Elapsed.TotalMinutes -gt 6) {
                # A wizard left open would hold the setup mutex and fail the cleanup uninstall too.
                Stop-Tree $process.Id
                throw 'The verified update did not finish.'
            }
            $loader = Get-CimInstance Win32_Process -Filter "ParentProcessId = $($process.Id) AND Name = '$packageName'" |
                Where-Object ExecutablePath -Like "$env:ProgramFiles\Commutator-Update-*\$packageName"
            if (-not $loader) { continue }
            $wizard = Get-CimInstance Win32_Process -Filter "ParentProcessId = $($loader.ProcessId)"
            if (-not $wizard) { continue }
            $processId = [Windows.Automation.PropertyCondition]::new(
                [Windows.Automation.AutomationElement]::ProcessIdProperty, [int]$wizard.ProcessId)
            $buttonType = [Windows.Automation.OrCondition]::new(
                [Windows.Automation.PropertyCondition]::new(
                    [Windows.Automation.AutomationElement]::ControlTypeProperty, [Windows.Automation.ControlType]::Button),
                [Windows.Automation.PropertyCondition]::new(
                    [Windows.Automation.AutomationElement]::ControlTypeProperty, [Windows.Automation.ControlType]::Pane))
            foreach ($window in [Windows.Automation.AutomationElement]::RootElement.FindAll('Children', $processId)) {
                foreach ($button in $window.FindAll('Descendants', $buttonType)) {
                    if ($button.Current.IsEnabled -and -not $button.Current.IsOffscreen -and
                        $button.Current.Name -match '^(Далее\s*>?|Установить|Обновить|Завершить|OK|ОК)$') {
                        Press-WizardButton $button
                        # One press per page: the next poll sees the page it led to.
                        Start-Sleep -Milliseconds 750
                        break
                    }
                }
            }
        }
        $process.ExitCode
    }
    finally { $process.Dispose() }
}

function Send([string[]]$Request) {
    $serviceCommand.Invoke($null, @(,$Request)).GetAwaiter().GetResult()
}

function Get-ProfileHashes {
    @(Get-ChildItem -LiteralPath $profiles -File | Where-Object { $_.Extension -in '.profile', '.xsubprofile' -or $_.Name -eq 'directions.v1' } |
        Sort-Object Name | ForEach-Object { (Get-FileHash -LiteralPath $_.FullName).Hash }) -join ','
}

$vendor = Get-VendorProducts
Assert-Removed
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
Add-Type -Namespace CommutatorTests -Name Wizard -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("user32.dll")]
public static extern bool PostMessage(System.IntPtr window, int message, System.IntPtr wParam, System.IntPtr lParam);
'@
$signedVersion = Get-Version $baselinePath
$updateVersion = Get-Version $updatePath
$brokenVersion = Get-Version $brokenPath
if ($updateVersion -le $signedVersion -or $brokenVersion -le $updateVersion) { throw 'Fixture versions must increase.' }

$scratch = Join-Path ([IO.Path]::GetTempPath()) ('Commutator-InstallerTest-' + [guid]::NewGuid().ToString('N'))
$null = [IO.Directory]::CreateDirectory($scratch)
$download = Join-Path $scratch $packageName
$removalLog = Join-Path $scratch 'rejected-removal.log'
$silent = @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/RESTARTEXITCODE=3010')
try {
    if ((Start-Setup $brokenPath $silent) -ne 3) { throw 'Expected the broken package to fail during clean installation.' }
    Assert-Removed
    if ((Start-Setup $baselinePath $silent) -notin 0, 3010) { throw 'Clean installation failed.' }
    Assert-Installed $signedVersion
    foreach ($component in 'Commutator.exe', 'commutator_routing.dll', 'CommutatorDesktop.exe') {
        "Installed $component SHA-256 $((Get-FileHash -LiteralPath (Join-Path $app $component)).Hash)"
    }
    $originalRecord = Get-ItemProperty -LiteralPath $key
    $originalExe = Get-Uninstaller $originalRecord
    $pair = @($originalExe, [IO.Path]::ChangeExtension($originalExe, '.dat'))
    $originalHashes = (Get-FileHash -LiteralPath $pair).Hash
    $originalGroup = (Get-LocalGroup $group).SID
    $assembly = [Reflection.Assembly]::Load([IO.File]::ReadAllBytes((Join-Path $app 'Commutator.exe')))
    $serviceCommand = $assembly.GetType('Commutator.RoutingService').GetMethod('SendAsync')
    $profile = (Send @('profile.import', 'QA profile',
        "client`ndev tun`nremote qa-vpn.invalid 1194`nauth-user-pass`n", '0', 'qa-user', 'qa-secret', ''))[1]
    $subscription = (Send @('subscription.import', 'QA subscription', 'https://qa-provider.invalid/fixture', 'QA'))[1]
    $null = Send @('directions.apply.v2', 'rest', 'saved', 'Saved VPN', '0', $profile, '1',
        'example.test', 'rest', 'Direct', '1', 'direct', '1', '')
    $deadline = [Diagnostics.Stopwatch]::StartNew()
    while ((Send @('subscription.details', $subscription))[2] -eq '1') {
        if ($deadline.Elapsed.TotalSeconds -gt 40) { throw 'The initial subscription refresh did not settle.' }
        Start-Sleep -Milliseconds 250
    }
    $catalog = Get-ProfileHashes
    if ($catalog.Split(',').Count -ne 3) { throw 'The test catalog was not created.' }

    $null = Send @('directions.start')
    $deadline = [Diagnostics.Stopwatch]::StartNew()
    while ((Send @('directions.desktop-status'))[2] -ne 'Connected') {
        if ($deadline.Elapsed.TotalSeconds -gt 40) { throw 'The routing fixture did not connect.' }
        Start-Sleep -Milliseconds 250
    }
    if ((Update-FromApplication $updatePath $updateVersion) -notin 0, 3010) { throw 'The verified update failed.' }
    Assert-Installed $updateVersion
    Assert-OriginalUninstaller
    if ((Send @('directions.desktop-status'))[2] -ne 'Connected') { throw 'The update did not restore routing.' }
    $binary = (Get-FileHash -LiteralPath (Join-Path $app 'Commutator.exe')).Hash
    if ((Update-FromApplication $brokenPath $brokenVersion) -ne 3) { throw 'The broken update should fail.' }
    Assert-Installed $updateVersion
    if ((Send @('directions.desktop-status'))[2] -ne 'Connected' -or
        (Get-FileHash -LiteralPath (Join-Path $app 'Commutator.exe')).Hash -ne $binary -or
        (Get-ProfileHashes) -ne $catalog -or (Get-LocalGroup $group).SID -ne $originalGroup -or
        (Send @('profile.details', $profile))[3] -ne 'QA profile' -or
        'QA subscription' -notin (Send @('subscription.details', $subscription))) {
        throw 'The update or rollback did not preserve the executable, routing, profiles or operator group.'
    }
    Assert-OriginalUninstaller
    Assert-RemovalRejectedWithoutMarker
    'PASS clean install, failed install rollback, protected update, and failed update rollback.'
}
finally {
    try {
        if (Test-Path -LiteralPath $maintenance) {
            $uninstaller = Get-Uninstaller (Get-ItemProperty -LiteralPath $key)
            if ((Start-Setup $uninstaller $silent) -ne 0) { throw 'Uninstall failed.' }
        }
    }
    finally {
        [IO.File]::Delete($download)
        [IO.File]::Delete($removalLog)
        [IO.Directory]::Delete($scratch)
    }
}
Assert-Removed
'PASS uninstall and preservation of preinstalled third-party products.'
