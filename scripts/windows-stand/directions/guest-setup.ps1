param(
    [ValidateSet('Setup', 'Restart', 'Restore')][string]$Mode = 'Setup',
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{10}$')][string]$RunId
)

$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ne 'COMMUTATOR-QA') { throw 'Expected isolated Windows VM.' }
$install = 'C:\Program Files\Commutator'
$catalog = Join-Path $install 'Profiles'
$checks = Join-Path $install 'Checks'
$settings = Join-Path $catalog 'directions.v1'
$backup = Join-Path $catalog 'directions.v1.qa-backup'
$marker = Join-Path $catalog 'directions.v1.qa-active'
if ($Mode -eq 'Restart') {
    Restart-Service CommutatorRouting
    return
}
if ($Mode -eq 'Restore') {
    if ((Test-Path -LiteralPath $marker) -and [IO.File]::ReadAllText($marker) -eq $RunId) {
        Stop-Service CommutatorRouting
        try {
            if (Test-Path -LiteralPath $backup) {
                Move-Item -LiteralPath $backup -Destination $settings -Force
            } else {
                [IO.File]::Delete($settings)
            }
            foreach ($i in 0..2) { [IO.File]::Delete((Join-Path $catalog "directions-$i.ovpn")) }
            [IO.File]::Delete($marker)
        } finally { Start-Service CommutatorRouting }
    }
    return
}
if (Get-Process -Name openvpn -ErrorAction SilentlyContinue) { throw 'Another OpenVPN session is running.' }
if ((Test-Path -LiteralPath $backup) -or (Test-Path -LiteralPath $marker)) { throw 'Restore previous directions QA first.' }
foreach ($i in 0..2) {
    if (Test-Path -LiteralPath (Join-Path $catalog "directions-$i.ovpn")) { throw 'Fixture profile names are in use.' }
}
if (Test-Path -LiteralPath $settings) { Copy-Item -LiteralPath $settings -Destination $backup }
[IO.File]::WriteAllText($marker, $RunId)
if (-not (Get-NetAdapter -Name 'Commutator 3' -ErrorAction SilentlyContinue)) {
    & 'C:\Program Files\OpenVPN\bin\tapctl.exe' create --hwid wintun --name 'Commutator 3'
    if ($LASTEXITCODE) { throw 'Failed to create third adapter.' }
}
$fixture = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'directions-fixture.ovpn')
foreach ($i in 0..2) {
    $source = [regex]::Replace($fixture, '(?m)^remote +[^ ]+ +1194(?=\s|$)', ('remote 172.23.88.1 ' + (1194 + $i)))
    if ($source -ceq $fixture) { throw 'Expected synthetic stand endpoint.' }
    [IO.File]::WriteAllText((Join-Path $catalog "directions-$i.ovpn"), $source)
}
Stop-Service CommutatorRouting
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'directions-build.exe') -Destination (Join-Path $install 'Commutator.exe') -Force
Start-Service CommutatorRouting
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'DirectionsButtons.exe') -Destination $checks -Force
