using System;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Threading.Tasks;

namespace Commutator
{
    internal sealed class WindowsDnsPolicy : IDnsPolicy
    {
        private readonly string catalog;

        public WindowsDnsPolicy(string catalog)
        {
            this.catalog = catalog;
        }

        private const string PolicyScript = @"
$ownRule = 'Commutator-Windows-DirectDomain-68df57e8'
$protonRule = 'Proton Pass DNS via Cloudflare'
$cloudflare = '1.1.1.1'
$loopback = '127.0.0.1'

function Uses-DnsServer($rule, $server) {
    $servers = @($rule.NameServers)
    return ($servers.Count -eq 1 -and [string]$servers[0] -eq $server)
}

function Test-ProtonRule($rule) {
    if ($rule.DisplayName -cne $protonRule -or -not ($rule.Name -as [guid])) { return $false }
    # Only a plain local rule may be redirected. Leave DNSSEC and other configured options alone.
    $plain = 'Name', 'DisplayName', 'Namespace', 'NameServers', 'NameEncoding', 'Version'
    return -not ($rule.CimInstanceProperties | Where-Object { $_.Value -and $_.Name -notin $plain })
}
";

        private const string StartScript = @"
if ([IO.File]::Exists($journal)) { exit 3 }
$effective = @(Get-DnsClientNrptPolicy -Effective)
if ($effective.Count) {
    $proton = @(Get-DnsClientNrptRule | Where-Object { Test-ProtonRule $_ })
    if ($proton.Count -ne 1 -or -not (Uses-DnsServer $proton[0] $cloudflare)) { exit 2 }
    $rule = $proton[0]
    $names = @($rule.Namespace)
    if ($names -contains '.' -or $names.Count -ne $effective.Count -or
        (Compare-Object $names @($effective | ForEach-Object Namespace)) -or
        ($effective | Where-Object { -not (Uses-DnsServer $_ $cloudflare) })) { exit 2 }

    # Publish the recovery record before touching NRPT. It contains only the local rule ID.
    $temp = $journal + '.tmp'
    $record = [Text.Encoding]::ASCII.GetBytes(([guid]$rule.Name).ToString('D'))
    $file = [IO.File]::Open($temp, 'Create', 'Write', 'None')
    try { $file.Write($record, 0, $record.Length); $file.Flush($true) }
    finally { $file.Dispose() }
    [IO.File]::Move($temp, $journal)
    Set-DnsClientNrptRule -Name $rule.Name -NameServers $loopback
}

Add-DnsClientNrptRule -Namespace '.' -NameServers $loopback -DisplayName $ownRule
" + VerifyScript;

        private const string VerifyScript = @"
# Windows can publish the effective policy after the local rule has been written.
$applyTime = [Diagnostics.Stopwatch]::StartNew()
while ($true) {
    $effective = @(Get-DnsClientNrptPolicy -Effective)
    if (($effective | Where-Object { $_.Namespace -eq '.' }) -and
        -not ($effective | Where-Object { -not (Uses-DnsServer $_ $loopback) })) { break }
    if ($applyTime.ElapsedMilliseconds -ge 2000) { exit 3 }
    Start-Sleep -Milliseconds 100
}
Clear-DnsClientCache
";

        private const string RestoreScript = @"
$own = @(Get-DnsClientNrptRule | Where-Object {
    $_.DisplayName -eq $ownRule -and $_.Namespace -contains '.' -and (Uses-DnsServer $_ $loopback)
})
foreach ($rule in $own) { Remove-DnsClientNrptRule -Name $rule.Name -Force }
if ([IO.File]::Exists($journal)) {
    $id = [guid]::ParseExact([IO.File]::ReadAllText($journal), 'D')
    $rule = Get-DnsClientNrptRule | Where-Object { ($_.Name -as [guid]) -eq $id }
    # Keep any edits to the rule made during routing. Restore only the value we wrote.
    if ($rule -and (Uses-DnsServer $rule $loopback)) {
        Set-DnsClientNrptRule -Name $rule.Name -NameServers $cloudflare
        $restored = Get-DnsClientNrptRule | Where-Object { ($_.Name -as [guid]) -eq $id }
        if ($restored -and -not (Uses-DnsServer $restored $cloudflare)) { exit 3 }
    }
    Clear-DnsClientCache
    [IO.File]::Delete($journal)
} elseif ($own.Count) {
    Clear-DnsClientCache
}
";

        public async Task StartAsync()
        {
            int result = await RunAsync(SessionCommand(StartScript));
            if (result == 2)
                throw new OpenVpnSessionException("Сторонние правила DNS (NRPT) в Windows мешают включить маршрутизацию.");
            if (result == 3)
                throw new OpenVpnSessionException("Windows не применила правило системного DNS Коммутатора.");
            if (result != 0)
                throw new OpenVpnSessionException("Не удалось настроить системный DNS Коммутатора.");
        }

        public async Task VerifyAsync()
        {
            if (await RunAsync(SessionCommand(VerifyScript)) != 0)
                throw new OpenVpnSessionException("Windows не подтвердила действующее правило DNS Коммутатора.");
        }

        public async Task RestoreAsync()
        {
            if (await RunAsync(SessionCommand(RestoreScript)) != 0)
                throw new OpenVpnSessionException("Не удалось восстановить системные правила DNS Windows.");
        }

        public static async Task FlushAsync()
        {
            if (await RunAsync("Clear-DnsClientCache") != 0)
                throw new OpenVpnSessionException("Не удалось очистить кэш DNS Windows.");
        }

        private string SessionCommand(string script)
        {
            string directory = "'" + catalog.Replace("'", "''") + "'";
            // PowerShell can outlive a crashed service. Do not recover while its previous child is writing.
            return "$journal = Join-Path " + directory + " 'dns-policy.v1'; " +
                "$lock = [IO.File]::Open($journal + '.lock', 'OpenOrCreate', 'ReadWrite', 'None'); " +
                "try {" + PolicyScript + script + "} finally { $lock.Dispose() }";
        }

        private static async Task<int> RunAsync(string command)
        {
            string encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes("$ErrorActionPreference = 'Stop'; " + command));
            var options = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"),
                "-NoProfile -NonInteractive -EncodedCommand " + encoded)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using (var process = Process.Start(options))
            {
                await Task.WhenAll(process.StandardOutput.ReadToEndAsync(), process.StandardError.ReadToEndAsync());
                await Task.Run(() => process.WaitForExit());
                return process.ExitCode;
            }
        }
    }
}
