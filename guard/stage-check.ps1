# Run elevated after build.ps1 -Tests. The startup task loads only files in
# its private, administrator-owned installation directory.
param([string]$Build = (Join-Path $PSScriptRoot '..\.build\guard-bin'))
$ErrorActionPreference = 'Stop'
$who = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (!$who.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Administrator required.' }
$id = [guid]::NewGuid().ToString('D')
$base = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'ProxyRey Guard QA'
foreach ($dir in @($base, (Join-Path $base $id))) {
    $item = [IO.Directory]::CreateDirectory($dir)
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unsafe QA directory.' }
    $acl = Get-Acl -LiteralPath $dir
    $acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;GRGX;;;BU)')
    Set-Acl -LiteralPath $dir -AclObject $acl
}
$homeQA = Join-Path $base $id
$runner = Join-Path $homeQA 'GuardQA.exe'
foreach ($file in @('GuardQA.exe','Protected.exe','Control.exe','TreeRoot.exe','TreeLeaf.exe','GuardQA.dll')) {
    $src = if ($file -like '*.exe') { 'GuardQA.exe' } else { $file }
    [IO.File]::Copy((Join-Path $Build $src), (Join-Path $homeQA $file), $false)
}
$name = 'ProxyRey-GuardQA-' + $id
$action = New-ScheduledTaskAction -Execute $runner -Argument 'boot' -WorkingDirectory $homeQA
$trigger = New-ScheduledTaskTrigger -AtStartup
$options = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::FromMinutes(3))
Register-ScheduledTask -TaskName $name -Action $action -Trigger $trigger -Settings $options -User 'SYSTEM' -RunLevel Highest -ErrorAction Stop | Out-Null
try {
    $process = Start-Process -FilePath $runner -ArgumentList 'stage' -WorkingDirectory $homeQA -WindowStyle Hidden -PassThru -Wait
    if ($process.ExitCode) { throw "Crash fixture failed. See $homeQA\crash.log" }
    Write-Output $homeQA
} catch {
    Unregister-ScheduledTask -TaskName $name -Confirm:$false
    throw
}
