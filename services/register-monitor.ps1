# Регистрация задания текущего пользователя. Запуск после входа, без прав администратора.
[CmdletBinding()]
param([switch]$Remove)
$ErrorActionPreference = 'Stop'
$name = 'DNS Checker Monitor'
if ($Remove) {
    if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $name -Confirm:$false
    }
    return
}
$root = Split-Path -Parent $PSScriptRoot
$python = Join-Path $root '.venv\Scripts\python.exe'
$engine = Join-Path $root 'check_dns.py'
$tasks = Join-Path $root 'data\schedule.json'
foreach ($path in @($python,$engine,$tasks)) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Нет файла: $path. Выполните uv sync и подготовьте расписание." }
}
if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) { throw 'Задание существует. Удалите его явно через -Remove перед регистрацией.' }
$user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$action = New-ScheduledTaskAction -Execute $python -Argument "`"$engine`" tools schedule `"$tasks`" --cycles 0" -WorkingDirectory $root
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName $name -Action $action -Trigger $trigger -Principal $principal -Settings $settings
Write-Host 'Задание зарегистрировано. Для немедленного запуска: Start-ScheduledTask -TaskName "DNS Checker Monitor"'
