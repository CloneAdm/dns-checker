<#
.SYNOPSIS
  DNS Checker 4.0. Common Python engine, Windows and Linux feature parity.
.DESCRIPTION
  Run -Help for options. Prefers uv; fallback requires Python 3.10+ and requirements.txt.
  Original dependency-free Windows version: check-dns-native.ps1.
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
$venv = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
$prefix = @()
if ($env:DNS_CHECKER_PYTHON) { $python = $env:DNS_CHECKER_PYTHON }
elseif (Get-Command uv -ErrorAction SilentlyContinue) { $python = 'uv'; $prefix = @('run','--project',$PSScriptRoot,'--no-dev','python') }
elseif (Test-Path -LiteralPath $venv) { $python = $venv }
elseif (Get-Command py.exe -ErrorAction SilentlyContinue) { $python = 'py.exe'; $prefix = @('-3') }
elseif (Get-Command python.exe -ErrorAction SilentlyContinue) { $python = 'python.exe' }
else { throw 'Python 3.10+ is required. See README or use check-dns-native.ps1.' }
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
