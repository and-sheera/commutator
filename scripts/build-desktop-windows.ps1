param(
    [ValidateSet('x86_64-pc-windows-msvc', 'x86_64-pc-windows-gnu')]
    [string]$Target = 'x86_64-pc-windows-msvc'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$manifest = Join-Path $root 'Sources\CommutatorDesktop\Cargo.toml'
$targetDir = Join-Path $root 'Build\Slint'
$output = Join-Path $root 'Build\Windows\CommutatorDesktop.exe'
$cargo = Get-Command cargo -CommandType Application
$targetFlags = 'CARGO_TARGET_' + $Target.ToUpperInvariant().Replace('-', '_') + '_RUSTFLAGS'
$previous = [Environment]::GetEnvironmentVariable($targetFlags, 'Process')
try {
    # Keep the redistributable self-contained on an offline operator machine.
    [Environment]::SetEnvironmentVariable($targetFlags, "$previous -C target-feature=+crt-static", 'Process')
    & $cargo.Source build --locked --release --target $Target --target-dir $targetDir --manifest-path $manifest --bin commutator-desktop |
        Out-Host
    if ($LASTEXITCODE -ne 0) { throw 'Не удалось собрать оболочку Slint.' }
}
finally {
    [Environment]::SetEnvironmentVariable($targetFlags, $previous, 'Process')
}
$null = [IO.Directory]::CreateDirectory((Split-Path -Parent $output))
Copy-Item -LiteralPath (Join-Path $targetDir "$Target\release\commutator-desktop.exe") -Destination $output
Write-Output $output
