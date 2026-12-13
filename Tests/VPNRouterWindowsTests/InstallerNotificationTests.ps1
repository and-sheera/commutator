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

$null = [IO.Directory]::CreateDirectory($directory)
try {
    foreach ($step in 'Install', 'Update') {
        $link = (New-Object -ComObject WScript.Shell).CreateShortcut($shortcut)
        $link.TargetPath = $desktopExe
        $link.Save()
        Set-NotificationShortcut $shortcut
        $item = (New-Object -ComObject Shell.Application).NameSpace($directory).ParseName('Commutator.lnk')
        if ($item.ExtendedProperty('System.AppUserModel.ID') -cne 'Commutator.Desktop' -or
            !$item.ExtendedProperty('System.AppUserModel.ToastActivatorCLSID')) {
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
    'OK: AppUserModelID, activator, overview protocol, update and removal.'
}
finally {
    [IO.File]::Delete($shortcut)
    [IO.Directory]::Delete($directory)
}
