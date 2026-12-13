$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $root 'scripts\windows-package.ps1'), [ref]$null, [ref]$errors)
if ($errors) { throw $errors[0] }
foreach ($statement in $ast.EndBlock.Statements) {
    if ($statement -is [Management.Automation.Language.FunctionDefinitionAst]) {
        . ([scriptblock]::Create($statement.Extent.Text))
    }
}

# Use a real shortcut outside the Start menu and an in-memory registry.
$directory = Join-Path $root ('local\windows-parity\notice-' + [guid]::NewGuid().ToString('N'))
$desktopExe = Join-Path $directory 'CommutatorDesktop.exe'
$shortcut = Join-Path $directory 'Commutator.lnk'
$protocolKey = 'test-protocol'
$values = @{}
function Test-Path($LiteralPath) { $values.ContainsKey($LiteralPath) }
function New-Item($Path, [switch]$Force) { $values[$Path] = @{} }
function Set-Item($LiteralPath, $Value) { $values[$LiteralPath][''] = $Value }
function New-ItemProperty($LiteralPath, $Name, $Value, $PropertyType) { $values[$LiteralPath][$Name] = $Value }
function Get-Item($LiteralPath) {
    $item = [pscustomobject]@{ Entries = $values[$LiteralPath] }
    $item | Add-Member ScriptMethod GetValue { $this.Entries[$args[0]] }
    $item
}
function Remove-Item($LiteralPath, [switch]$Recurse) {
    if ($LiteralPath -ne $protocolKey -or !$Recurse) { throw 'Unexpected registry deletion.' }
    $values.Clear()
}

function Test-ShortcutReplacement([string]$Path) {
    # A reader opened before the property store would fail earlier with a sharing violation.
    # Reproduce the HRESULT observed at Commit, then let Windows write the real shortcut.
    $write = ${function:Write-NotificationShortcutProperties}
    $failures = [Collections.Queue]::new()
    function Write-NotificationShortcutProperties($Path) {
        if ($failures.Count) { [Runtime.InteropServices.Marshal]::ThrowExceptionForHR($failures.Dequeue()) }
        & $write $Path
    }

    # An unrelated error must escape immediately. A lasting replacement error must reach rollback.
    foreach ($code in 0x80004005, 0x80070497) {
        $failures.Clear()
        $count = if ($code -eq 0x80070497) { 8 } else { 1 }
        for ($i = 0; $i -lt $count; $i++) { $failures.Enqueue($code) }
        try {
            Set-NotificationShortcut $Path
            throw 'Unexpected success after shortcut failure.'
        }
        catch [Runtime.InteropServices.COMException] {
            if ($_.Exception.HResult -ne $code) { throw }
        }
    }

    $failures.Clear()
    $failures.Enqueue(0x80070497)
    Set-NotificationShortcut $Path
}

$null = [IO.Directory]::CreateDirectory($directory)
try {
    $link = (New-Object -ComObject WScript.Shell).CreateShortcut($shortcut)
    $link.TargetPath = $desktopExe
    $link.Save()
    $original = [IO.File]::ReadAllBytes($shortcut)
    foreach ($step in 'Install', 'Update') {
        if ($step -eq 'Install') { Test-ShortcutReplacement $shortcut }
        else {
            # Saving an existing link with WScript preserves its identity and would mask a skipped update.
            [IO.File]::WriteAllBytes($shortcut, $original)
            Set-NotificationShortcut $shortcut
        }
        $item = (New-Object -ComObject Shell.Application).NameSpace($directory).ParseName('Commutator.lnk')
        if ($item.ExtendedProperty('System.AppUserModel.ID') -cne 'Commutator.Desktop' -or
            [guid]$item.ExtendedProperty('System.AppUserModel.ToastActivatorCLSID') -ne [guid]'C78A7618-90A6-4DC6-BAC0-50582BDBB57A') {
            throw "$step failed to set notification identity."
        }
        $created = Register-OverviewProtocol
        if ($created -ne ($step -eq 'Install') -or !$values[$protocolKey].ContainsKey('URL Protocol') -or
            $values["$protocolKey\shell\open\command"][''] -cne ('"{0}" --overview' -f $desktopExe)) {
            throw "$step failed to register fixed overview activation."
        }
    }
    $desktopExe = 'foreign.exe'
    Unregister-OverviewProtocol
    if (!$values.Count) { throw 'A foreign handler was removed.' }
    $desktopExe = Join-Path $directory 'CommutatorDesktop.exe'
    Unregister-OverviewProtocol
    if ($values.Count) { throw 'Protocol survived removal.' }
    'OK: shortcut replacement, AppUserModelID, activator, overview protocol, update and removal.'
}
finally {
    [IO.File]::Delete($shortcut)
    [IO.Directory]::Delete($directory)
}
