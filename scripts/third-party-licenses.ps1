<#
Collects the license texts of the Rust crates linked into the routing core and the desktop shell
into THIRD_PARTY_LICENSES.txt, which both packages ship. Run it with PowerShell 7 after a Cargo.lock
changes and commit the result. With -Check it only confirms that the committed file covers every
crate a build target links, so a build fails rather than ship a crate without its license.
#>
param(
    [switch]$Check,
    [switch]$FakeIpPreview,
    [switch]$SingBoxPreview,
    [string]$Target = 'x86_64-pc-windows-msvc'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$output = Join-Path $root 'THIRD_PARTY_LICENSES.txt'
if ($FakeIpPreview) {
    $output = Join-Path $root 'Build/WindowsFakeIpPreview/THIRD_PARTY_LICENSES.txt'
    if ($SingBoxPreview) { $output = Join-Path $root 'Build/WindowsSingBoxNative/THIRD_PARTY_LICENSES.txt' }
    if (-not $Check) { $null = [IO.Directory]::CreateDirectory((Split-Path -Parent $output)) }
}
$extraTexts = Join-Path $root 'Config/ThirdPartyLicenses'
$manifests = @('Sources/CommutatorRouting/Cargo.toml', 'Sources/CommutatorDesktop/Cargo.toml') |
    ForEach-Object { Join-Path $root $_ }
$targets = [ordered]@{
    'x86_64-pc-windows-msvc' = 'Windows'
    'x86_64-pc-windows-gnu' = 'Windows'
    'aarch64-apple-darwin' = 'macOS'
}
$cargo = (Get-Command cargo -CommandType Application | Select-Object -First 1).Source

# What a target links: its normal dependencies. Proc macros and build dependencies run only while
# building, and path crates are Commutator's own. scripts/build-app.sh reads the tree the same way.
function Get-LinkedCrates([string]$Manifest, [string]$Triple) {
    $features = @()
    if ($FakeIpPreview -and $Manifest -eq $manifests[0] -and $Triple -like '*-windows-*') {
        $features = @('--features', 'fakeip')
        if ($SingBoxPreview) { $features = @('--features', 'alias-pool') }
    }
    $lines = & $cargo tree @features --locked --manifest-path $Manifest --target $Triple -e normal --prefix none --format '{p}'
    if ($LASTEXITCODE -ne 0) { throw "cargo tree не смог прочитать $Manifest." }
    foreach ($line in $lines) {
        $parts = -split $line
        if ($parts.Count -eq 2 -or ($parts.Count -eq 3 -and $parts[2] -eq '(*)')) {
            '{0} {1}' -f $parts[0], $parts[1].TrimStart('v')
        }
    }
}

if ($Check) {
    $listed = @{}
    foreach ($line in [IO.File]::ReadAllLines($output)) {
        if ($line.StartsWith('crate ')) {
            $parts = -split $line
            $listed["$($parts[1]) $($parts[2])"] = $true
        }
    }
    $missing = @($manifests | ForEach-Object { Get-LinkedCrates $_ $Target } |
        Where-Object { -not $listed.ContainsKey($_) } | Sort-Object -Unique)
    if ($missing.Count) {
        throw ("В THIRD_PARTY_LICENSES.txt нет лицензий крейтов: {0}. Выполните pwsh -File scripts/third-party-licenses.ps1 " +
            "и закоммитьте результат.") -f ($missing -join ', ')
    }
    return
}

# Windows PowerShell reads no JSON this large.
if ($PSVersionTable.PSVersion.Major -lt 7) { throw 'Запустите сбор текстов в PowerShell 7: pwsh -File scripts/third-party-licenses.ps1' }

$packages = @{}
foreach ($manifest in $manifests) {
    $features = @()
    if ($FakeIpPreview -and $manifest -eq $manifests[0]) {
        $features = @('--features', 'fakeip')
        if ($SingBoxPreview) { $features = @('--features', 'alias-pool') }
    }
    $metadata = (& $cargo metadata @features --locked --format-version 1 --manifest-path $manifest) -join "`n" | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0) { throw "cargo metadata не смог прочитать $manifest." }
    foreach ($package in $metadata.packages) { $packages["$($package.name) $($package.version)"] = $package }
}

$platforms = @{}
foreach ($manifest in $manifests) {
    foreach ($triple in $targets.Keys) {
        foreach ($crate in Get-LinkedCrates $manifest $triple) {
            if (-not $platforms.ContainsKey($crate)) { $platforms[$crate] = [Collections.Generic.SortedSet[string]]::new() }
            $null = $platforms[$crate].Add($targets[$triple])
        }
    }
}

$prefixes = 'LICENSE', 'LICENCE', 'COPYING', 'NOTICE', 'COPYRIGHT', 'UNLICENSE'
function Get-LicenseFiles($Package) {
    $folder = Split-Path -Parent $Package.manifest_path
    # A file such as LICENSE-MIT, or a folder of them such as Slint's LICENSES.
    $files = @(Get-ChildItem -LiteralPath $folder | Where-Object {
        $name = $_.Name.ToUpperInvariant()
        @($prefixes | Where-Object { $name.StartsWith($_) }).Count -gt 0
    } | ForEach-Object { if ($_.PSIsContainer) { Get-ChildItem -LiteralPath $_.FullName -File -Recurse } else { $_ } })
    if ($Package.license_file) { $files += Get-Item -LiteralPath (Join-Path $folder $Package.license_file) }
    if ($files.Count) { return $files | Sort-Object FullName -Unique }
    # A crate published without its license: the text from its repository, kept in Config.
    $repository = ([string]$Package.repository).TrimEnd('/') -replace '\.git$', ''
    $kept = Join-Path $extraTexts ($repository -split '/')[-1]
    if ($repository -and (Test-Path -LiteralPath $kept)) { return @(Get-ChildItem -LiteralPath $kept -File | Sort-Object Name) }
    throw "У крейта $($Package.name) $($Package.version) нет текста лицензии. Положите его в Config/ThirdPartyLicenses/<репозиторий>."
}

# Identical texts are kept once: most crates share the Apache and MIT texts word for word, laid out
# with different spaces and line breaks.
$texts = [Collections.Generic.List[string]]::new()
$words = [Collections.Generic.List[string]]::new()
$users = [Collections.Generic.List[object]]::new()
$entries = [Collections.Generic.List[string]]::new()
foreach ($crate in @($platforms.Keys | Sort-Object { $_ } -CaseSensitive)) {
    $package = $packages[$crate]
    $numbers = [Collections.Generic.SortedSet[int]]::new()
    foreach ($file in Get-LicenseFiles $package) {
        $lines = [IO.File]::ReadAllText($file.FullName, [Text.Encoding]::UTF8) -split "\r\n|\r|\n" | ForEach-Object { $_.TrimEnd() }
        $text = ($lines -join "`n").Trim()
        $key = ($text -replace '\s+', ' ')
        $index = $words.IndexOf($key)
        if ($index -lt 0) {
            $texts.Add($text)
            $words.Add($key)
            $users.Add([Collections.Generic.List[string]]::new())
            $index = $texts.Count - 1
        }
        if (-not $users[$index].Contains($crate)) { $users[$index].Add($crate) }
        $null = $numbers.Add($index + 1)
    }
    $license = if ($package.license) { $package.license } else { 'see the text' }
    $entries.Add(('crate {0}  {1}; {2}; texts {3}' -f $crate, $license, ($platforms[$crate] -join ', '), ($numbers -join ', ')))
}

$rule = '=' * 78
$document = [Collections.Generic.List[string]]::new()
$document.Add('Commutator: license texts of the Rust crates linked into its routing core and desktop shell.')
$document.Add('Generated by scripts/third-party-licenses.ps1 from the Cargo.lock files in Sources/CommutatorRouting')
$document.Add('and Sources/CommutatorDesktop. Do not edit by hand. Slint itself is covered by LICENSE-Slint.md.')
$document.Add('')
$document.Add('Each line: crate, version, declared license, platforms, and the numbers of its texts below.')
$document.Add('')
$document.AddRange($entries)
for ($index = 0; $index -lt $texts.Count; $index++) {
    $document.Add('')
    $document.Add($rule)
    $document.Add(('Text {0}. Used by: {1}' -f ($index + 1), ($users[$index] -join ', ')))
    $document.Add($rule)
    $document.Add('')
    $document.Add($texts[$index])
}
[IO.File]::WriteAllText($output, ($document -join "`n") + "`n", [Text.UTF8Encoding]::new($false))
Write-Output ('{0}: {1} crates, {2} texts' -f $output, $entries.Count, $texts.Count)
