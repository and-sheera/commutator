# Windows PowerShell 5.1. Use the installed operator client's verified service pipe.
$ErrorActionPreference='Stop'
[Console]::InputEncoding=[Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$asm=[Reflection.Assembly]::LoadFrom((Join-Path $env:ProgramFiles 'Commutator\Commutator.exe'))
$send=$asm.GetType('Commutator.RoutingService').GetMethod('SendAsync')
function Read-Routing([string[]]$Fields) {
    $send.Invoke($null,(,[string[]]$Fields)).GetAwaiter().GetResult()
}
function Get-Role([string]$Id) {
    switch ($Id) {
        'c0de0000-0000-4000-8000-000000000011' {'work'}
        'c0de0000-0000-4000-8000-000000000012' {'direct'}
        'c0de0000-0000-4000-8000-000000000013' {'personal'}
        default {''}
    }
}
function Get-ProbeStatus {
    $s=Read-Routing 'directions.desktop-status'
    $d=@{health=$s[2];protection='';work='';direct='';personal=''}
    for($i=4;$i+2 -lt $s.Length;$i+=3){
        $role=Get-Role $s[$i]
        if($role){$d[$role]=$s[$i+2]}
        if($s[$i] -eq '@protection'){$d.protection=$s[$i+2]}
    }
    return $d
}
function Get-ProcessData {
    $service=(Get-CimInstance Win32_Service -Filter "Name='CommutatorRouting'").ProcessId
    $procs=Get-CimInstance Win32_PerfRawData_PerfProc_Process -Filter "Name like 'Commutator%' or Name like 'mihomo%' or Name like 'openvpn%'"
    foreach($p in $procs){
        $name=$p.Name -replace '#\d+$',''
        if($name -notin @('Commutator','CommutatorDesktop','mihomo','openvpn')){continue}
        if($p.IDProcess -eq $service){$name='service'}
        [pscustomobject]@{name=$name;pid=$p.IDProcess;cpu=[double]$p.PercentProcessorTime;clock=[double]$p.Timestamp_Sys100NS
            memory=$p.PrivateBytes;rss=$p.WorkingSet;threads=$p.ThreadCount;handles=$p.HandleCount}
    }
}
function Get-Summary {
    $rows=Read-Routing 'directions.diagnostic-report'
    $stats=@{version=$rows[1];dial=@()}
    foreach($row in $rows) {
        # The diagnostic report uses cumulative counters for each engine lane and fixed reason.
        # Optional domain counters are cumulative too. Keep them out of the first timestamp (the delta key).
        if($row -match '^([0-9 :.\-]+ UTC) [^0-9]+(\d+) .+?Mihomo . (lane-\d+) . (.+?) . [^ ]+ TCP=(\d+) UDP=(\d+) . [^=]+=([0-9 :.\-]+ UTC)(?: . [^ =]+=(\d+) . [^ =]+=(\d+) . [^ =]+=(\d+)(?: . [^ =]+=(\d+:\d+(?:,\d+:\d+){0,7}))?)?$'){
            $stats.dial+=@{session=$Matches[2];key=$Matches[3];reason=$Matches[4];tcp=[long]$Matches[5];udp=[long]$Matches[6];first=$Matches[7];last=$Matches[1];domains=$Matches[8];repeats=$Matches[9];unattributed=$Matches[10];by_domain=$Matches[11]}
            continue
        }
        if($row -notmatch 'FakeIP .*?=(\d+)/(\d+) . [^=]+=(\d+) . [^=]+=(\d+) . DNS . [^=]+=(\d+) [^=]+=(\d+) [^=]+=(\d+) [^=]+=(\d+) [^=]+=(\d+)$'){continue}
        $stats.fake=[long]$Matches[1];$stats.capacity=[long]$Matches[2];$stats.a=[long]$Matches[3];$stats.pending=[long]$Matches[4]
        $stats.dns=[long]$Matches[5];$stats.denied=[long]$Matches[6];$stats.failed=[long]$Matches[7];$stats.timeouts=[long]$Matches[8];$stats.stale=[long]$Matches[9]
    }
    return $stats
}
$changed=$false
$awake=$false
$mutex=$null
$labels=@{}
$hosts=@{}
function Restore-Watch {
    if($script:changed){
        for($n=0;$n -lt 3;$n++){
            try {
                $reply=Read-Routing @('traffic.watch','0')
                if($reply[1] -eq '0'){$script:changed=$false;return}
            } catch {}
            Start-Sleep -Milliseconds 500
        }
        throw 'restore'
    }
}
function Invoke-Probe($req) {
    switch ($req.cmd) {
        'init' {
            # Only one reader may temporarily own the recording switch.
            $created=$false
            $script:mutex=[Threading.Mutex]::new($true,'Local\CommutatorOvernightMonitor',[ref]$created)
            if(!$created){throw 'already active'}
            # Request wakefulness on this thread only. No changes to the power plan or display.
            if($req.night){
                Add-Type -Namespace Overnight -Name Power -MemberDefinition '
                    [System.Runtime.InteropServices.DllImport("kernel32.dll")]
                    public static extern uint SetThreadExecutionState(uint flags);'
                $script:awake=[Overnight.Power]::SetThreadExecutionState(2147483649) -ne 0
                if(!$script:awake){throw 'power'}
            }
            $b=Read-Routing 'directions.get.v2'
            for($i=2;$i -lt $b.Length;$i+=6){
                $role=Get-Role $b[$i]
                if($role){$labels[$b[$i+1]]=$role}
            }
            $plans=@{}
            foreach($item in $req.sites) {
                $hosts[$item.host]=$item.id
                $route=Read-Routing @('directions.site-route',$item.host,'')
                $plans[$item.id]=if($route[2] -eq 'blocked'){'blocked'}elseif($route[3]){$labels[$route[3]]}else{''}
            }
            $watch=Read-Routing 'traffic.status'
            return @{state=Get-ProbeStatus;plans=$plans;watch=$watch[1];cores=[Environment]::ProcessorCount;summary=Get-Summary}
        }
        'state' {return Get-ProbeStatus}
        'watch' {
            $status=Read-Routing 'traffic.status'
            if($status[1] -eq '0'){
                $script:changed=$true
                $status=Read-Routing @('traffic.watch','1')
            }
            return @{watch=$status[1];changed=$script:changed}
        }
        'restore' {Restore-Watch;return @{watch=(Read-Routing 'traffic.status')[1]}}
        'sample' {
            foreach($item in $req.more){$hosts[$item.host]=$item.id}
            $o=@{flows=@();processes=@()}
            try {$o.processes=@(Get-ProcessData)}catch{$o.procError=$true}
            try {
                $o.state=Get-ProbeStatus
                $m=Read-Routing 'monitor.status'
                $o.watch=$m[1]
                $v=($m[2] | ConvertFrom-Json).sample
                if($v){
                    $o.active=$v.active
                    if($v.valid){$o.down=[long]$v.down;$o.up=[long]$v.up}
                    $o.lanes=@{}
                    foreach($lane in $v.lanes){
                        $key=$labels[$lane.name]
                        if($key){$o.lanes[$key]=@{active=$lane.active;fail=$lane.failed;seen=$lane.seen}}
                    }
                }
                if($m[1] -eq '1'){
                    $t=Read-Routing 'monitor.traffic'
                    # Restrict host-level evidence to test domains, never export the full traffic history.
                    $o.problems=@(foreach($p in ($t[2] | ConvertFrom-Json).problems){
                        if($p.host -and $hosts.ContainsKey($p.host)){
                            [pscustomobject]@{id=$hosts[$p.host];via=$labels[$p.lane];reason=$p.reason;count=$p.count;time=$p.time}
                        }
                    })
                    $o.flows=@(foreach($row in ($t[3] | ConvertFrom-Json)){
                        if($row.name -and $hosts.ContainsKey($row.name) -and $row.port -in @('80','443') -and $row.app -match 'Chrome|msedge|Microsoft Edge'){
                            [pscustomobject]@{id=$hosts[$row.name];stamp=[long]($row.stamp*1000);via=$labels[$row.via];mismatch=$row.mismatch;fake=$row.fake;proto=$row.proto;target=$row.address;port=$row.port}
                        }
                    })
                }
                $o.summary=Get-Summary
            } catch {$o.serviceError=$true}
            return $o
        }
        default {throw 'bad request'}
    }
}
try {
    while($null -ne ($line=[Console]::ReadLine())){
        try {$result=Invoke-Probe ($line | ConvertFrom-Json)}
        catch {$result=@{error=$true;line=$_.InvocationInfo.ScriptLineNumber}}
        [Console]::WriteLine(($result | ConvertTo-Json -Compress -Depth 7))
    }
} finally {
    try {Restore-Watch}
    finally {
        if($awake){[void][Overnight.Power]::SetThreadExecutionState(2147483648)}
        if($mutex){$mutex.Dispose()}
    }
}
