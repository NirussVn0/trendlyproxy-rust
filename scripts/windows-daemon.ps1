# Explicit per-user Windows lifecycle helper. Installer never schedules/starts
# anything automatically. Startup runs only after that user's interactive logon.
[CmdletBinding()]
param([ValidateSet('Start','Stop','Status','EnableStartup','DisableStartup','Uninstall')][string]$Mode='Status')
$ErrorActionPreference='Stop'
if($env:OS -ne 'Windows_NT' -or -not [Environment]::Is64BitProcess){throw 'Native Windows x64 PowerShell required.'}
$root=Join-Path $env:LOCALAPPDATA 'Programs\TrendProxy'
$launcher=Join-Path $root 'trendproxy.ps1'
$installer=Join-Path (Split-Path -Parent $PSScriptRoot) 'install.ps1'
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$sid=$identity.User.Value
$name='TrendProxy-'+$sid
$marker='TrendProxy managed per-user interactive startup v1'
$powerShell=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$argsText='-NoProfile -File "'+$launcher+'" daemon --detach'
function Assert-Launcher {
    if(-not (Test-Path -LiteralPath $launcher -PathType Leaf)){throw 'Install TrendProxy first.'}
    if([IO.File]::GetAttributes($launcher) -band [IO.FileAttributes]::ReparsePoint){throw 'Unsafe launcher.'}
}
function OwnedTask {
    $task=Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
    if($null -eq $task){return $null}
    if($task.Description -ne $marker -or $task.Actions.Count -ne 1 -or
       $task.Actions[0].Execute -ine $powerShell -or $task.Actions[0].Arguments -cne $argsText){
        throw 'Startup task exists but differs from managed configuration; inspect manually.'
    }
    $principal=$task.Principal.UserId
    if($principal -ne $sid -and $principal -ine $identity.Name){throw 'Startup task belongs to another account.'}
    return $task
}
function Disable-Startup {
    $task=OwnedTask
    if($null -ne $task){Unregister-ScheduledTask -TaskName $name -TaskPath $task.TaskPath -Confirm:$false}
}
function Stop-Daemon {
    Assert-Launcher
    # Distinguish stopped daemon from a failed command as much as possible.
    # If list succeeds, require shutdown success. If list fails, report refusal
    # rather than blindly killing a PID or assuming a broken IPC is stopped.
    & $launcher shutdown
    if($LASTEXITCODE -ne 0){throw 'Daemon shutdown not confirmed. It may already be stopped; inspect status before uninstall.'}
}
switch($Mode){
    'Start' {Assert-Launcher; & $launcher daemon --detach; if($LASTEXITCODE -ne 0){throw 'Daemon start failed.'}}
    'Stop' {Stop-Daemon}
    'Status' {Assert-Launcher; & $launcher list; $task=OwnedTask; Write-Output ('Logon startup configured: '+($null -ne $task))}
    'EnableStartup' {
        Assert-Launcher
        if($null -ne (OwnedTask)){Write-Output 'Startup already configured.';break}
        $action=New-ScheduledTaskAction -Execute $powerShell -Argument $argsText
        $trigger=New-ScheduledTaskTrigger -AtLogOn -User $identity.Name
        $principal=New-ScheduledTaskPrincipal -UserId $sid -LogonType Interactive -RunLevel Limited
        $settings=New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
        Register-ScheduledTask -TaskName $name -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description $marker | Out-Null
        Write-Output 'Configured startup after interactive logon only. No service/admin/policy change.'
    }
    'DisableStartup' {Disable-Startup;Write-Output 'Managed startup disabled.'}
    'Uninstall' {
        # Explicit user mode; refuse uncertain daemon shutdown. The ordinary
        # installer can deactivate a known-stopped install separately.
        Disable-Startup
        Assert-Launcher
        & $launcher status
        if($LASTEXITCODE -eq 0){Stop-Daemon}
        # If IPC was unavailable, the installer independently refuses any
        # remaining managed processes or logon task instead of guessing.
        & $installer -Mode Uninstall
    }
}
