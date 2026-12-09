param(
    [Parameter(Mandatory)][string]$InnoCompiler,
    [Parameter(Mandatory)][string]$Installer,
    [Parameter(Mandatory)][string]$Baseline,
    [Parameter(Mandatory)][string]$PayloadDirectory,
    [Parameter(Mandatory)][version]$Version,
    [Parameter(Mandatory)][string]$Target,
    [Parameter(Mandatory)][string[]]$InnoDefines
)

$ErrorActionPreference = 'Stop'
if ($Version.Revision -gt 65532) { throw 'Fixture versions need two available revisions.' }
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$output = Join-Path $root ('local\windows-parity\installer-25\fixtures-' + [guid]::NewGuid().ToString('N'))
$null = [IO.Directory]::CreateDirectory($output)
Copy-Item -LiteralPath $Baseline -Destination (Join-Path $output 'baseline.exe')
$plist = Join-Path $PayloadDirectory 'AppInfo.plist'
foreach ($number in 1, 2) {
    $fixtureVersion = [version]::new($Version.Major, $Version.Minor, $Version.Build, $Version.Revision + $number)
    $info = [xml][IO.File]::ReadAllText($plist)
    $info.SelectSingleNode("/plist/dict/key[.='CFBundleShortVersionString']/following-sibling::string[1]").InnerText = $fixtureVersion.ToString(4)
    $info.Save($plist)
    $name = 'update'
    if ($number -eq 2) {
        $name = 'broken'
        # Windows refuses to start this image after setup has registered the service.
        [IO.File]::WriteAllText((Join-Path $PayloadDirectory 'Commutator.exe'), 'Deliberately invalid service image')
    }
    else {
        $fixtureService = Join-Path (Split-Path -Parent $PayloadDirectory) 'fixture-service'
        $binary = & (Join-Path $root 'scripts\build-windows.ps1') -OutputDirectory $fixtureService `
            -Target $Target -ApplicationVersion $fixtureVersion
        Copy-Item -LiteralPath $binary -Destination (Join-Path $PayloadDirectory 'Commutator.exe') -Force
    }
    & $InnoCompiler /Q "/O$output" "/F$name" "/DPackageVersion=$fixtureVersion" "/DPayloadDir=$PayloadDirectory" @InnoDefines $Installer | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "Failed to build $name installer fixture." }
}
$output
