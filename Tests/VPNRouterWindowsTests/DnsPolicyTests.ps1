param([Parameter(Mandatory)][string]$AssemblyPath)

$ErrorActionPreference = 'Stop'
$policyType = [Reflection.Assembly]::LoadFile($AssemblyPath).GetType('Commutator.WindowsDnsPolicy', $true)
$flags = [Reflection.BindingFlags]'Instance,NonPublic'
$sessionCommand = $policyType.GetMethod('SessionCommand', $flags)
$mocks = @'
$ErrorActionPreference = 'Stop'
Import-Module Microsoft.PowerShell.Management, Microsoft.PowerShell.Utility
$PSModuleAutoLoadingPreference = 'None'
$fixtureRule = [pscustomobject]@{
    Name = '{'+[guid]::NewGuid().ToString()+'}'
    DisplayName = 'Proton Pass DNS via Cloudflare'
    Namespace = 'one.example.test', 'two.example.test'
    NameServers = @([ipaddress]'1.1.1.1')
    CimInstanceProperties = @()
}
$own = $null
$failAdd = $false
function Get-DnsClientNrptRule { $fixtureRule; if ($own) { $own } }
function Get-DnsClientNrptPolicy([switch]$Effective) {
    foreach ($entry in Get-DnsClientNrptRule) {
        foreach ($ns in $entry.Namespace) {
            [pscustomobject]@{ Namespace = $ns; NameServers = $entry.NameServers }
        }
    }
}
function Set-DnsClientNrptRule($Name, $NameServers) {
    if ($Name -ne $fixtureRule.Name) { throw 'Unexpected rule update' }
    $fixtureRule.NameServers = @([ipaddress]$NameServers)
}
function Add-DnsClientNrptRule($Namespace, $NameServers, $DisplayName) {
    if ($failAdd) { throw 'Synthetic add failure' }
    $script:own = [pscustomobject]@{
        Name = '{'+[guid]::NewGuid().ToString()+'}'
        Namespace = $Namespace
        NameServers = @([ipaddress]$NameServers)
        DisplayName = $DisplayName
    }
}
function Remove-DnsClientNrptRule($Name, [switch]$Force) {
    if ($Name -ne $own.Name) { throw 'Unexpected rule deletion' }
    $script:own = $null
}
function Clear-DnsClientCache { }
'@

function Invoke-PolicyTest($Name, $Setup, $Check, [int]$ExitCode = 0) {
    $catalog = Join-Path ([IO.Path]::GetTempPath()) ("Commutator-DNS-'" + [guid]::NewGuid().ToString('N'))
    [void][IO.Directory]::CreateDirectory($catalog)
    try {
        $policy = $policyType.GetConstructor([type[]]@([string])).Invoke([object[]]@($catalog.PSObject.BaseObject))
        $start = $sessionCommand.Invoke($policy, @($policyType.GetField('StartScript', 'Static,NonPublic').GetRawConstantValue()))
        $verify = $sessionCommand.Invoke($policy, @($policyType.GetField('VerifyScript', 'Static,NonPublic').GetRawConstantValue()))
        $restore = $sessionCommand.Invoke($policy, @($policyType.GetField('RestoreScript', 'Static,NonPublic').GetRawConstantValue()))
        $script = $mocks + "`n" + $Setup + "`n" + $Check.Replace('<start>', $start).Replace('<restore>', $restore).Replace('<verify>', $verify)
        $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($script))
        & (Join-Path $PSHOME 'powershell.exe') -NoProfile -NonInteractive -EncodedCommand $encoded
        if ($LASTEXITCODE -ne $ExitCode) { throw "$Name failed with exit code $LASTEXITCODE (expected $ExitCode)." }
        if ([IO.File]::Exists((Join-Path $catalog 'dns-policy.v1'))) { throw "$Name left a pending recovery record." }
        Write-Output "OK: $Name"
    }
    finally {
        [IO.File]::Delete((Join-Path $catalog 'dns-policy.v1'))
        [IO.File]::Delete((Join-Path $catalog 'dns-policy.v1.tmp'))
        [IO.File]::Delete((Join-Path $catalog 'dns-policy.v1.lock'))
        [IO.Directory]::Delete($catalog)
    }
}

Invoke-PolicyTest 'Resume verifies existing NRPT without replacing the catch-all or losing the original resolver' '' @'
<start>
$initial = $own.Name
$failAdd = $true
<verify>
<verify>
if ($initial -ne $own.Name -or [string]$fixtureRule.NameServers[0] -ne '127.0.0.1') { throw 'NRPT changed on resume' }
<restore>
if ($own -or [string]$fixtureRule.NameServers[0] -ne '1.1.1.1') { throw 'Rule was not restored' }
'@

Invoke-PolicyTest 'Resume rejects a missing catch-all without recreating it' '$fixtureRule = $null' @'
<start>
$own = $null
$failAdd = $true
<verify>
'@ 3

Invoke-PolicyTest 'Proton rule goes through the proxy and is restored' '' @'
<start>
if (-not $own -or [string]$fixtureRule.NameServers[0] -ne '127.0.0.1') { throw 'Rule was not redirected' }
<restore>
<restore>
if ($own -or [string]$fixtureRule.NameServers[0] -ne '1.1.1.1') { throw 'Rule was not restored' }
'@

Invoke-PolicyTest 'A failed catch-all installation still restores the original DNS' '$failAdd = $true' @'
try { <start> }
catch { if ($_.Exception.Message -ne 'Synthetic add failure') { throw } }
if ([string]$fixtureRule.NameServers[0] -ne '127.0.0.1') { throw 'Test did not reach the interruption' }
<restore>
if ([string]$fixtureRule.NameServers[0] -ne '1.1.1.1') { throw 'Recovery did not restore the rule' }
'@

Invoke-PolicyTest 'Recovery preserves a server changed by the administrator' '' @'
<start>
$fixtureRule.NameServers = @([ipaddress]'9.9.9.9')
<restore>
if ($own -or [string]$fixtureRule.NameServers[0] -ne '9.9.9.9') { throw 'Recovery overwrote a newer setting' }
'@

Invoke-PolicyTest 'Recovery preserves edits to other fields' '' @'
<start>
$fixtureRule.DisplayName = 'Updated rule name'
<restore>
if ([string]$fixtureRule.NameServers[0] -ne '1.1.1.1' -or $fixtureRule.DisplayName -ne 'Updated rule name') {
    throw 'Recovery failed to preserve the renamed rule'
}
'@

Invoke-PolicyTest 'Unrelated DNS rules still block startup' '$fixtureRule.DisplayName = "Corporate rule"' '<start>' 2
Invoke-PolicyTest 'Additional effective rules still block startup' @'
function Get-DnsClientNrptPolicy([switch]$Effective) {
    foreach ($ns in @($fixtureRule.Namespace) + 'managed.example.test') {
        [pscustomobject]@{ Namespace = $ns; NameServers = $fixtureRule.NameServers }
    }
}
'@ '<start>' 2

Invoke-PolicyTest 'An empty NRPT table receives only the Commutator rule' '$fixtureRule = $null' @'
<start>
if (-not $own -or @((Get-DnsClientNrptPolicy -Effective)).Count -ne 1) { throw 'Missing catch-all' }
<restore>
if ($own) { throw 'Catch-all was not removed' }
'@

Invoke-PolicyTest 'The catch-all may take a moment to become effective' @'
$fixtureRule = $null
$script:missingCatchAll = $true
function Get-DnsClientNrptPolicy([switch]$Effective) {
    if (-not $own) { return }
    if ($script:missingCatchAll) {
        $script:missingCatchAll = $false
        return
    }
    $own
}
'@ @'
<start>
if (-not $own -or $script:missingCatchAll) { throw 'The rule was not verified' }
<restore>
'@

Invoke-PolicyTest 'An effective rule that bypasses the DNS proxy still blocks startup' @'
$fixtureRule = $null
function Get-DnsClientNrptPolicy([switch]$Effective) {
    if ($own) {
        $own
        [pscustomobject]@{ Namespace = 'managed.example.test'; NameServers = @([ipaddress]'1.1.1.1') }
    }
}
'@ '<start>' 3

# The final negative case leaves its expected failure in LASTEXITCODE, which CI propagates.
exit 0
