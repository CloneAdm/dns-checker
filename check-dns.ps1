<#
.SYNOPSIS
  DNS Checker. Общий движок для Windows и Linux.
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
    [switch]$PublicIP, [switch]$Trace, [switch]$Route, [switch]$Http, [switch]$Asn, [switch]$SQLite, [switch]$Telegram, [switch]$Webhook, [switch]$LegacyTui, [switch]$Textual, [switch]$PlainTui, [switch]$PinnedHttps,
    [string]$WanIP, [string]$Interface, [int]$InterfaceFamily, [int]$NetworkTimeout, [string]$NetworkProfile, [string]$AgentName, [string]$Collector, [string]$Database, [string]$RouteMode, [string[]]$HttpUrl, [switch]$NetworkFull, [switch]$Interfaces,
    [ValidateSet('web','history','compare','metrics','import-report','tools')][string]$Action,
    [string[]]$ToolArgs, [string]$Left, [string]$Right, [string]$ReportPath, [string]$ListenHost, [int]$ListenPort, [string]$Cert, [string]$Key, [string]$ScheduleFile,
    [switch]$Dns64, [switch]$SystemDnsAudit, [string[]]$ExpectedSystemDNS,
    [string]$Records, [string]$RecordName, [string]$LabResolver, [string]$LabTransport, [string]$MtuIP, [string]$MtuSizes, [string]$LoopbackLAN, [string]$LoopbackWAN, [int]$LoopbackPort, [switch]$OutboxStatus, [switch]$RetryOutbox,
    [switch]$List, [Alias('h')][switch]$Help, [switch]$Version,
    [switch]$Portable, [string]$RuntimeRoot, [switch]$RuntimeInfo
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
    $prefix = @('run','--project',$PSScriptRoot,'--all-extras')
    if ($env:DNS_CHECKER_OFFLINE -eq '1') { $prefix += '--offline' }
    elseif (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'uv.lock')) { $prefix += '--locked' }
    $prefix += 'python'
}
$map = @{Domain='domain';Config='config';Group='group';Type='type';Transport='transport';Server='server';Count='count';TimeoutMs='timeout-ms';DnsTimeout='dns-timeout';DnsTries='dns-tries';Workers='workers';Ports='ports';ConnectTimeoutMs='connect-timeout-ms';ExpectedIP='expected-ip';OutputDir='output-dir';TcpOnly='tcp-only';NoPing='no-ping';NoSave='no-save';NoHistory='no-history';NoHtml='no-html';NoColor='no-color';Dnssec='dnssec';ExitOnMismatch='exit-on-mismatch';Authoritative='authoritative';Interception='interception';AuthorityResolver='authority-resolver';AuthorityTransport='authority-transport';AuthorityBudget='authority-budget';Watch='watch';WatchInterval='watch-interval';WatchRounds='watch-rounds';ExitOnChange='exit-on-change';Tui='tui';Run='run';Full='full';TlsCaFile='tls-ca-file';List='list';Help='help';Version='version'}
$map += @{PublicIP='public-ip';Trace='trace';Route='route';Http='http';Asn='asn';SQLite='sqlite';Telegram='telegram';Webhook='webhook';LegacyTui='legacy-tui';Textual='textual';PlainTui='plain-tui';PinnedHttps='pinned-https';WanIP='wan-ip';Interface='interface';InterfaceFamily='interface-family';NetworkTimeout='network-timeout';NetworkProfile='network-profile';AgentName='agent-name';Collector='collector';Database='database';RouteMode='route-mode';HttpUrl='http-url';NetworkFull='network-full';Interfaces='interfaces'}
$map += @{Dns64='dns64';SystemDnsAudit='system-dns-audit';ExpectedSystemDNS='expected-system-dns'}
$map += @{Records="records";RecordName="record-name";LabResolver="lab-resolver";LabTransport="lab-transport";MtuIP="mtu-ip";MtuSizes="mtu-sizes";LoopbackLAN="loopback-lan";LoopbackWAN="loopback-wan";LoopbackPort="loopback-port";OutboxStatus="outbox-status";RetryOutbox="retry-outbox"}
$map += @{Portable='portable';RuntimeRoot='runtime-root';RuntimeInfo='runtime-info'}
$runtimeArgs = @()
if ($Portable) { $runtimeArgs += '--portable' }
if ($RuntimeRoot) { $runtimeArgs += @('--runtime-root',$RuntimeRoot) }
$cli = @()
if ($Action) {
    $cli += $Action
    $cli += $runtimeArgs
    if ($Action -eq 'tools') {
        & $python @prefix $engine tools @runtimeArgs @ToolArgs
        exit $LASTEXITCODE
    }
    if ($Action -eq 'compare') { $cli += @($Left,$Right) }
    if ($Action -eq 'import-report') { $cli += $ReportPath }
    $serviceMap = @{Config='config';Database='database';AgentName='agent';NetworkProfile='profile';Domain='domain';ListenHost='host';ListenPort='port';Cert='cert';Key='key';ScheduleFile='schedule-file'}
    foreach ($k in $serviceMap.Keys) {
        if ($PSBoundParameters.ContainsKey($k)) { $cli += @("--$($serviceMap[$k])",[string]$PSBoundParameters[$k]) }
    }
    & $python @prefix $engine @cli
    exit $LASTEXITCODE
}
foreach ($k in $PSBoundParameters.Keys) {
    if (-not $map.ContainsKey($k)) { continue }
    $v = $PSBoundParameters[$k]
    if ($v -is [System.Management.Automation.SwitchParameter]) {
        if ($v.IsPresent) { $cli += "--$($map[$k])" }
    } elseif ($v -is [array]) {
        foreach ($entry in $v) { $cli += @("--$($map[$k])", [string]$entry) }
    } else { $cli += @("--$($map[$k])", [string]$v) }
}
if ($cli.Count -eq 0) { $cli += '--tui' }
& $python @prefix $engine @cli
exit $LASTEXITCODE
