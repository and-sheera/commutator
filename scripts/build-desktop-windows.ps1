param(
    [ValidateSet('x86_64-pc-windows-msvc', 'x86_64-pc-windows-gnu')]
    [string]$Target = 'x86_64-pc-windows-msvc'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$manifest = Join-Path $root 'Sources\CommutatorDesktop\Cargo.toml'
$targetDir = Join-Path $root 'Build\Slint'
if ($env:CARGO_TARGET_DIR) {
    $targetDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($env:CARGO_TARGET_DIR)
}
$output = Join-Path $root 'Build\WindowsMihomoIndependent\CommutatorDesktop.exe'
$cargo = Get-Command cargo -CommandType Application
$branding = & (Join-Path $PSScriptRoot 'windows-branding.ps1') -OutputDirectory (Join-Path $root 'Build\WindowsMihomoIndependent\Branding')

# The icon and version details come from a resource compiled by the toolchain's own compiler.
$resources = Join-Path $branding.Directory 'CommutatorDesktop'
$null = [IO.Directory]::CreateDirectory($resources)
$version = $branding.Version
$numbers = '{0},{1},{2},{3}' -f $version.Major, $version.Minor, [Math]::Max(0, $version.Build), [Math]::Max(0, $version.Revision)
$definition = Join-Path $resources 'CommutatorDesktop.rc'
[IO.File]::WriteAllText($definition, (@(
    '#pragma code_page(65001)'
    ('1 ICON "{0}"' -f $branding.Icon.Replace('\', '/'))
    '1 VERSIONINFO'
    "FILEVERSION $numbers"
    "PRODUCTVERSION $numbers"
    'FILEOS 0x40004'
    'FILETYPE 0x1'
    'BEGIN'
    '  BLOCK "StringFileInfo"'
    '  BEGIN'
    '    BLOCK "041904B0"'
    '    BEGIN'
    ('      VALUE "CompanyName", "{0}"' -f $branding.Publisher)
    ('      VALUE "FileDescription", "{0}"' -f $branding.Product)
    ('      VALUE "FileVersion", "{0}"' -f $version)
    '      VALUE "InternalName", "CommutatorDesktop"'
    ('      VALUE "LegalCopyright", "{0}"' -f $branding.Copyright)
    '      VALUE "OriginalFilename", "CommutatorDesktop.exe"'
    ('      VALUE "ProductName", "{0}"' -f $branding.Product)
    ('      VALUE "ProductVersion", "{0}"' -f $version)
    '    END'
    '  END'
    '  BLOCK "VarFileInfo"'
    '  BEGIN'
    '    VALUE "Translation", 0x419, 1200'
    '  END'
    'END'
) -join "`r`n") + "`r`n", [Text.UTF8Encoding]::new($false))
$compiled = Join-Path $resources ('compiled-' + [guid]::NewGuid().ToString('N'))
try {
    if ($Target -eq 'x86_64-pc-windows-msvc') {
        $resource = Join-Path $resources 'CommutatorDesktop.res'
        $compiler = Get-Command rc.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($compiler) { $compiler = $compiler.Source }
        else {
            $kits = foreach ($view in 'SOFTWARE\WOW6432Node', 'SOFTWARE') {
                (Get-ItemProperty -LiteralPath "HKLM:\$view\Microsoft\Windows Kits\Installed Roots" -ErrorAction SilentlyContinue).KitsRoot10
            }
            $compiler = @($kits | Where-Object { $_ } | ForEach-Object {
                Get-ChildItem -LiteralPath (Join-Path $_ 'bin') -Directory -Filter '10.*' -ErrorAction SilentlyContinue
            } | Sort-Object { [version]$_.Name } -Descending | ForEach-Object { Join-Path $_.FullName 'x64\rc.exe' } |
                Where-Object { Test-Path -LiteralPath $_ -PathType Leaf }) | Select-Object -First 1
        }
        if (-not $compiler) { throw 'Не найден компилятор ресурсов rc.exe из Windows SDK.' }
        & $compiler /nologo "/fo$compiled" $definition | Out-Host
    }
    else {
        $resource = Join-Path $resources 'CommutatorDesktop.o'
        $compiler = Get-Command x86_64-w64-mingw32-windres.exe, windres.exe -CommandType Application -ErrorAction SilentlyContinue |
            Select-Object -First 1
        if (-not $compiler) { throw 'Не найден компилятор ресурсов windres из набора MinGW.' }
        & $compiler.Source --input-format=rc --output-format=coff -i $definition -o $compiled | Out-Host
    }
    if ($LASTEXITCODE -ne 0) { throw 'Не удалось собрать значок и сведения о версии окна Коммутатора.' }
    # An unchanged resource keeps its timestamp, so Cargo does not relink the window.
    if (-not (Test-Path -LiteralPath $resource -PathType Leaf) -or
        (Get-FileHash -LiteralPath $resource).Hash -ne (Get-FileHash -LiteralPath $compiled).Hash) {
        Copy-Item -LiteralPath $compiled -Destination $resource -Force
    }
}
finally { Remove-Item -LiteralPath $compiled -Force -ErrorAction SilentlyContinue }

$targetFlags = 'CARGO_TARGET_' + $Target.ToUpperInvariant().Replace('-', '_') + '_RUSTFLAGS'
$previous = [Environment]::GetEnvironmentVariable($targetFlags, 'Process')
$previousResource = [Environment]::GetEnvironmentVariable('COMMUTATOR_DESKTOP_RESOURCE', 'Process')
try {
    # Keep the redistributable self-contained on an offline operator machine.
    [Environment]::SetEnvironmentVariable($targetFlags, "$previous -C target-feature=+crt-static", 'Process')
    [Environment]::SetEnvironmentVariable('COMMUTATOR_DESKTOP_RESOURCE', $resource, 'Process')
    & $cargo.Source build --locked --release --target $Target --target-dir $targetDir --manifest-path $manifest --bin commutator-desktop |
        Out-Host
    if ($LASTEXITCODE -ne 0) { throw 'Не удалось собрать оболочку Slint.' }
}
finally {
    [Environment]::SetEnvironmentVariable($targetFlags, $previous, 'Process')
    [Environment]::SetEnvironmentVariable('COMMUTATOR_DESKTOP_RESOURCE', $previousResource, 'Process')
}
$null = [IO.Directory]::CreateDirectory((Split-Path -Parent $output))
Copy-Item -LiteralPath (Join-Path $targetDir "$Target\release\commutator-desktop.exe") -Destination $output
Write-Output $output
