<#
.SYNOPSIS
  DNS Checker 5.0. Общий движок для Windows и Linux.
.DESCRIPTION
  Параметры: -Help. Автоматически подготавливает uv и окружение.
  Автономная версия Windows: check-dns-native.ps1.
#>
[CmdletBinding()]
param(
    [Parameter(Position=0)][string]$Domain,
    [string]$Config, [string]$Group, [string]$Type, [string]$Transport,
    [string[]]$Server, [int]$Count, [int]$TimeoutMs, [int]$DnsTimeout,
    [int]$DnsTries, [int]$Workers, [string[]]$Ports, [int]$ConnectTimeoutMs,
    [string[]]$ExpectedIP, [string]$OutputDir,
    [switch]$TcpOnly, [switch]$NoPing, [switch]$NoSave, [switch]$NoHistory,
    [switch]$NoHtml, [switch]$NoColor, [switch]$Dnssec, [switch]$ExitOnMismatch,
    [switch]$Authoritative, [switch]$Interception, [string]$AuthorityResolver, [string]$AuthorityTransport, [int]$AuthorityBudget,
    [switch]$Watch, [int]$WatchInterval, [int]$WatchRounds, [switch]$ExitOnChange, [switch]$Tui, [switch]$Run, [switch]$Full, [string]$TlsCaFile,
    [switch]$List, [Alias('h')][switch]$Help, [switch]$Version
)
$ErrorActionPreference = 'Stop'
$engine = Join-Path $PSScriptRoot 'check_dns.py'
# Подготовка uv в каталоге проекта без изменения системного PATH.
$prefix = @()
if ($env:DNS_CHECKER_PYTHON) { $python = $env:DNS_CHECKER_PYTHON }
else {
    $localUv = Join-Path $PSScriptRoot '.tools\uv\uv.exe'
    $uvCommand = Get-Command uv -ErrorAction SilentlyContinue
    if ($uvCommand) { $python = $uvCommand.Source }
    elseif (Test-Path -LiteralPath $localUv) { $python = $localUv }
    else {
        if ($env:DNS_CHECKER_OFFLINE -eq '1') { throw 'uv не найден; автономный режим.' }
        $dir = Split-Path -Parent $localUv
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $installer = Join-Path ([IO.Path]::GetTempPath()) ('uv-' + [guid]::NewGuid() + '.ps1')
        $oldInstall = $env:UV_UNMANAGED_INSTALL
        try {
            Write-Host 'Подготовка: установка uv с официального сайта Astral...' -ForegroundColor Cyan
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            Invoke-WebRequest -UseBasicParsing -Uri 'https://astral.sh/uv/install.ps1' -OutFile $installer
            $env:UV_UNMANAGED_INSTALL = $dir
            & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $installer
            if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $localUv)) { throw 'Не удалось установить uv.' }
        } finally { $env:UV_UNMANAGED_INSTALL = $oldInstall; Remove-Item -LiteralPath $installer -Force -ErrorAction SilentlyContinue }
        $python = $localUv
    }
    $prefix = @('run','--project',$PSScriptRoot,'--no-dev')
    if ($env:DNS_CHECKER_OFFLINE -eq '1') { $prefix += '--offline' }
    elseif (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'uv.lock')) { $prefix += '--locked' }
    $prefix += 'python'
}
$map = @{Domain='domain';Config='config';Group='group';Type='type';Transport='transport';Server='server';Count='count';TimeoutMs='timeout-ms';DnsTimeout='dns-timeout';DnsTries='dns-tries';Workers='workers';Ports='ports';ConnectTimeoutMs='connect-timeout-ms';ExpectedIP='expected-ip';OutputDir='output-dir';TcpOnly='tcp-only';NoPing='no-ping';NoSave='no-save';NoHistory='no-history';NoHtml='no-html';NoColor='no-color';Dnssec='dnssec';ExitOnMismatch='exit-on-mismatch';Authoritative='authoritative';Interception='interception';AuthorityResolver='authority-resolver';AuthorityTransport='authority-transport';AuthorityBudget='authority-budget';Watch='watch';WatchInterval='watch-interval';WatchRounds='watch-rounds';ExitOnChange='exit-on-change';Tui='tui';Run='run';Full='full';TlsCaFile='tls-ca-file';List='list';Help='help';Version='version'}
$cli = @()
foreach ($k in $PSBoundParameters.Keys) {
    if (-not $map.ContainsKey($k)) { continue }
    $v = $PSBoundParameters[$k]
    if ($v -is [System.Management.Automation.SwitchParameter]) {
        if ($v.IsPresent) { $cli += "--$($map[$k])" }
    } elseif ($v -is [array]) {
        foreach ($entry in $v) { $cli += @("--$($map[$k])", [string]$entry) }
    } else { $cli += @("--$($map[$k])", [string]$v) }
}
& $python @prefix $engine @cli
exit $LASTEXITCODE
