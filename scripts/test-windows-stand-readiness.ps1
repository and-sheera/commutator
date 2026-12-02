param(
    [string]$StandRoot = (Join-Path $PSScriptRoot '..\local\windows-stand'),
    [ValidateSet('Windows', 'Windows-retry', 'Windows-directions-11')][string]$WindowsGuestFolder = 'Windows-retry',
    [string]$Vmrun = 'C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe',
    [switch]$CheckWindow
)

$ErrorActionPreference = 'Stop'
if (-not (Test-Path -LiteralPath $Vmrun -PathType Leaf)) {
    throw "VMware Workstation was not found at $Vmrun."
}

$linux = (Resolve-Path -LiteralPath (Join-Path $StandRoot 'Linux\Commutator.vmx')).Path
$windowsFolder = Join-Path $StandRoot $WindowsGuestFolder
$windows = (Resolve-Path -LiteralPath (Join-Path $windowsFolder 'Commutator.vmx')).Path

$password = (Get-Content -Raw -LiteralPath (Join-Path $windowsFolder 'stand-password.txt')).TrimEnd("`r", "`n")
$powershell = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'

foreach ($machine in @($linux, $windows)) {
    $state = & $Vmrun -T ws checkToolsState $machine
    if ($LASTEXITCODE -eq 0 -and $state -contains 'running') { continue }

    # Workstation can report "installed" while authenticated guest operations already work.
    if ($machine -eq $windows) {
        & $Vmrun -T ws -gu stand -gp $password fileExistsInGuest $windows $powershell *> $null
    } else {
        $linuxPasswordFile = Join-Path (Split-Path -Parent $linux) 'stand-password.txt'
        if (!(Test-Path -LiteralPath $linuxPasswordFile)) {
            throw 'Cannot confirm VMware Tools in the Linux guest without its stand credentials.'
        }
        $linuxPassword = (Get-Content -Raw -LiteralPath $linuxPasswordFile).TrimEnd([char]13, [char]10)
        & $Vmrun -T ws -gu root -gp $linuxPassword fileExistsInGuest $linux /bin/true *> $null
    }
    if ($LASTEXITCODE -ne 0) {
        throw "VMware Tools are not ready in $machine. Check power and VMware Tools from the host session running the stand."
    }
}
Write-Output 'OK: VMware Tools are running on both guests.'

$licenseProbe = @'
$ErrorActionPreference = 'Stop'
try {
    $products = Get-CimInstance -ClassName SoftwareLicensingProduct -Filter "
        ApplicationID = '55c92734-d682-4d71-983e-d6ec3f16059f' AND LicenseIsAddon = FALSE AND PartialProductKey IS NOT NULL"
    $now = Get-Date
    foreach ($product in $products) {
        $end = $product.EvaluationEndDate
        if ($product.LicenseStatus -eq 1 -and (!$end -or $end.Year -le 1601 -or $end -gt $now)) {
            exit 0
        }
    }
    exit 2
} catch {
    exit 3
}
'@
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($licenseProbe))
& $Vmrun -T ws -gu stand -gp $password runProgramInGuest $windows $powershell -NoProfile -EncodedCommand $encoded
if ($LASTEXITCODE -ne 0) {
    throw 'Windows license check failed. Verify the guest activation and evaluation expiry before running the stand.'
}
Write-Output 'OK: guest Windows has an active license.'

if ($CheckWindow) {
    $operatorPasswordFile = Join-Path $windowsFolder 'operator-password.txt'
    $operatorPassword = if (Test-Path -LiteralPath $operatorPasswordFile) {
        (Get-Content -Raw -LiteralPath $operatorPasswordFile).TrimEnd([char]13, [char]10)
    } else { $password }
    # VMware rejects -interactive unless this operator has an interactive logon.
    $windowProbe = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('exit 0'))
    & $Vmrun -T ws -gu commutatorqa -gp $operatorPassword runProgramInGuest $windows -interactive $powershell -NoProfile -EncodedCommand $windowProbe
    if ($LASTEXITCODE -ne 0) {
        throw 'Interactive session check failed. Sign in to the guest desktop as commutatorqa and retry.'
    }
    Write-Output 'OK: the test operator has an interactive Windows session.'
}
