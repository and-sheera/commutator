param([switch]$DarwinOnly)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
if ($IsMacOS) {
    # make test-mihomo prepares and verifies this engine before CI runs the loopback tests.
    $engine = Join-Path $root 'Build/MihomoUnified/engine/mihomo'
    if (!(Test-Path -LiteralPath $engine -PathType Leaf)) { throw 'Run make test-mihomo first' }
    $DarwinOnly = $true
} else {
    $engine = Join-Path $root 'local/build-tools/mihomo-1.19.35/mihomo.exe'
    if ((Get-FileHash $engine).Hash -ne 'C9FD94DDD922BBF0151D046F3B3DB4F4BE02DA9F8BFC32CF288ACDE0CD507F27') { throw 'Unexpected Mihomo binary' }
}
if (Get-ChildItem Env: | Where-Object Name -Match '^(CLASH_|MIHOMO_)') { throw 'Engine overrides are not allowed' }
& cargo build --locked --offline --manifest-path (Join-Path $root 'Sources/CommutatorRouting/Cargo.toml') `
    --target-dir (Join-Path $root 'Build/RoutingCore') --features mihomo-openvpn --example mihomo_check
if ($LASTEXITCODE) {throw 'Failed to build the fixture generator'}
$dir = Join-Path $root ('local/mihomo-native/check-' + [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($dir)
$rsa = [Security.Cryptography.RSA]::Create(2048)
try {
    # Ephemeral test identity. Never open a profile or install a certificate.
    $req = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=fixture.test', $rsa, 'SHA256', [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $req.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true,$false,0,$true))
    $cert = $req.CreateSelfSigned([DateTimeOffset]::UtcNow.AddMinutes(-1), [DateTimeOffset]::UtcNow.AddHours(1))
    $pem = $cert.ExportCertificatePem()
    $fixture = "<ca>`n$pem`n</ca>`n<cert>`n$pem`n</cert>`n<key>`n$($rsa.ExportPkcs8PrivateKeyPem())`n</key>"
    $generator = Join-Path $root 'Build/RoutingCore/debug/examples/mihomo_check'
    if ($IsWindows) { $generator += '.exe' }
    $path = Join-Path $dir 'check.json'
    if (!$DarwinOnly) {
        $config = $fixture | & $generator 0
        if ($LASTEXITCODE) {throw 'Native plan failed'}
        [IO.File]::WriteAllText($path,$config,[Text.UTF8Encoding]::new($false))
        & $engine -t -d $dir -f $path
        if ($LASTEXITCODE) {throw 'Native validation failed'}
        Write-Output 'OK: native DNS, OpenVPN, WireGuard, AmneziaWG, VLESS, Trojan, direct.'
        $next = $fixture | & $generator 1
        if ($LASTEXITCODE) {throw 'Second generation failed'}
        $pool = ($next | ConvertFrom-Json).dns.'fake-ip-range'
    }
    $next = $fixture | & $generator 2
    if ($LASTEXITCODE) {throw 'Darwin persistent plan failed'}
    $darwin = Join-Path $dir 'darwin.json'
    [IO.File]::WriteAllText($darwin,$next,[Text.UTF8Encoding]::new($false))
    & $engine -t -d $dir -f $darwin
    if ($LASTEXITCODE) {throw 'Darwin plan validation failed'}
    $options = if ($DarwinOnly) { '--darwin-only' } else { $pool }
    & node (Join-Path $root 'Tests/VPNRouterWindowsTests/MihomoNativeDns.mjs') $engine $dir $path $options $darwin
    if ($LASTEXITCODE) {throw 'Loopback check failed'}
} finally {
    $rsa.Dispose()
    if ($cert) {$cert.Dispose()}
    Remove-Item -LiteralPath $dir -Recurse -Force
}
