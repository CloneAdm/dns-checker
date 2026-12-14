<#
.SYNOPSIS
    DNS Checker 3.0 — диагностика DNS, DDNS и ICMP для Windows.
.DESCRIPTION
    Сравнивает записи A/AAAA и время ответа резолверов.
    Проверяет ICMP каждого уникального IP серией из Count запросов.
    Не меняет сетевые настройки. Возможен переход DNS на TCP.
.PARAMETER Config
    Путь к JSON. По умолчанию config.local.json, если существует, иначе config.json.
.PARAMETER Domain
    Имя для разрешения (по умолчанию example.com).
.PARAMETER Group
    All, RU (российские публичные и специализированные DNS), Global, ISP, System, Custom.
.PARAMETER Server
    Дополнительные IP DNS: через запятую или массив PowerShell.
    Group Custom опрашивает только эти адреса.
.PARAMETER Type
    A, AAAA или Both.
.PARAMETER Count
    Количество ICMP-запросов на уникальный IP (по умолчанию 3).
.PARAMETER TimeoutMs
    Тайм-аут ICMP в мс, не тайм-аут DNS.
.PARAMETER TcpOnly
    Использовать TCP для DNS вместо обычного транспорта.
.PARAMETER NoPing
    Пропустить ICMP.
.PARAMETER NoSave
    Не записывать отчёты TXT, CSV и JSON.
.PARAMETER OutputDir
    Папка отчётов, по умолчанию каталог проекта.
.PARAMETER List
    Показать выбранные DNS без запросов.
.PARAMETER Help
    Показать справку и примеры.
.EXAMPLE
    .\check-dns.ps1 -Group RU -Type Both
.EXAMPLE
    .\check-dns.ps1 example.com -Group Custom -Server '192.168.1.1,8.8.8.8'
#>
[CmdletBinding()]
param(
    [Parameter(Position=0)]
    [ValidateNotNullOrEmpty()]
    [string]$Domain,
    [ValidateSet('All','RU','Global','ISP','System','Custom')]
    [string]$Group,
    [string[]]$Server = @(),
    [ValidateSet('A','AAAA','Both')]
    [string]$Type,
    [ValidateRange(1,20)] [int]$Count,
    [ValidateRange(100,15000)] [int]$TimeoutMs,
    [switch]$TcpOnly,
    [switch]$NoPing,
    [switch]$NoSave,
    [string]$OutputDir,
    [string]$Config = '',
    [switch]$List,
    [Alias('h')] [switch]$Help
)

if ($Help) {
    Get-Help $PSCommandPath -Full
    Write-Host "`nExamples:" -ForegroundColor Cyan
    Write-Host '  .\check-dns.ps1 -Group RU -Count 5'
    Write-Host '  .\check-dns.ps1 example.com -Type Both -TcpOnly -NoPing'
    Write-Host "  .\check-dns.ps1 -Group Custom -Server '192.168.1.1,8.8.8.8'"
    Write-Host '  .\check-dns.ps1 -Group ISP -List'
    return
}

function New-Resolver($Name, $Address, $Category) {
    [pscustomobject]@{ Name=$Name; DNS=$Address; Group=$Category }
}
function Write-Section([string]$Text) {
    Write-Host "`n$('=' * 78)" -ForegroundColor DarkCyan
    Write-Host "  $Text" -ForegroundColor Cyan
    Write-Host ('=' * 78) -ForegroundColor DarkCyan
}

# Конфигурация — данные, а не исполняемый код.
if (-not $Config) {
    $Config = Join-Path $PSScriptRoot 'config.local.json'
    if (-not (Test-Path -LiteralPath $Config)) { $Config = Join-Path $PSScriptRoot 'config.json' }
}
$cfg = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'config.json') -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
$overlay = Get-Content -LiteralPath $Config -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
foreach ($prop in $overlay.PSObject.Properties) {
    $cfg | Add-Member -NotePropertyName $prop.Name -NotePropertyValue $prop.Value -Force
}
foreach ($key in @('Domain','Group','Type','Count','TimeoutMs','TcpOnly','NoPing','NoSave','OutputDir','Server')) {
    if (-not $PSBoundParameters.ContainsKey($key)) { Set-Variable -Name $key -Value $cfg.$key }
}
if ($Group -notin @('All','RU','Global','ISP','System','Custom') -or $Type -notin @('A','AAAA','Both')) { throw 'Invalid Group or Type in configuration.' }
if ($Count -isnot [int] -and $Count -isnot [long]) { throw 'Count must be an integer.' }
if ($TimeoutMs -isnot [int] -and $TimeoutMs -isnot [long]) { throw 'TimeoutMs must be an integer.' }
if ($Count -lt 1 -or $Count -gt 20 -or $TimeoutMs -lt 100 -or $TimeoutMs -gt 15000) { throw 'Count or TimeoutMs out of range.' }
foreach ($key in @('TcpOnly','NoPing','NoSave')) { if (-not $PSBoundParameters.ContainsKey($key) -and $cfg.$key -isnot [bool]) { throw "$key must be boolean." } }
if (-not $OutputDir) { throw 'OutputDir must not be empty.' }
if (-not [IO.Path]::IsPathRooted($OutputDir)) { $OutputDir = Join-Path $PSScriptRoot $OutputDir }
$catalog = @(foreach ($r in $cfg.Resolvers) {
    # Отключённые записи пропускаются при обычном выборе каталога.
    if ($r.PSObject.Properties['Enabled'] -and $r.Enabled -eq $false) { continue }
    if (-not $r.Name -or $r.Group -notin @('RU','Global','ISP','System','Custom')) { throw 'Invalid resolver entry.' }
    $parsed = $null
    if ($r.DNS -ne 'SYSTEM' -and -not [Net.IPAddress]::TryParse([string]$r.DNS,[ref]$parsed)) { throw "Invalid resolver: $($r.DNS)" }
    New-Resolver $r.Name $r.DNS $r.Group
})

$selected = @( $catalog | Where-Object { $Group -eq 'All' -or $_.Group -eq $Group } )
foreach ($item in $Server) {
    foreach ($raw in ($item -split ',')) {
        $address = $raw.Trim()
        if (-not $address) { continue }
        $parsed = $null
        if (-not [System.Net.IPAddress]::TryParse($address, [ref]$parsed)) {
            throw "Invalid DNS server IP: $address"
        }
        $address = $parsed.ToString()
        if ($address -notin @($selected.DNS)) {
            $selected += New-Resolver "Custom $address" $address 'Custom'
        }
    }
}
if ($selected.Count -eq 0) { throw 'No DNS servers selected. Use -Server with -Group Custom.' }

Write-Section 'DNS CHECKER 3.0  |  DNS / DDNS / ICMP'
if ($List) {
    $selected | Format-Table Group,Name,DNS -AutoSize
    Write-Host "Total: $($selected.Count)" -ForegroundColor Cyan
    return
}
if (-not (Get-Command Resolve-DnsName -ErrorAction SilentlyContinue)) {
    throw 'Resolve-DnsName is unavailable. Run on Windows with the DnsClient module.'
}
$Domain = $Domain.Trim().TrimEnd('.')
if (-not $Domain -or $Domain.Length -gt 253 -or $Domain -notmatch '^(?:[a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?\.)*[a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?$') { throw 'Specify a hostname, without URL, port or path.' }
# Абсолютное DNS-имя исключает поиск с суффиксом Windows.
$queryName = "$Domain."
$types = if ($Type -eq 'Both') { @('A','AAAA') } else { @($Type) }
$transport = if ($TcpOnly) { 'TCP only' } else { 'Default (TCP fallback possible)' }
$started = Get-Date
$timer = [Diagnostics.Stopwatch]::StartNew()
Write-Host "  Domain    : $Domain" -ForegroundColor White
Write-Host "  Group     : $Group | Resolvers: $($selected.Count) | Types: $Type"
Write-Host "  Transport : $transport"
Write-Host "  ICMP      : $(if ($NoPing) { 'Disabled' } else { "$Count x ${TimeoutMs}ms per unique IP" })"
Write-Host "  Started   : $started"
if ($selected.Group -contains 'ISP') {
    Write-Host '  Note: ISP resolvers may reject requests from outside their own networks.' -ForegroundColor DarkYellow
}

function Get-DnsStatus($err) {
    $id = [string]$err.FullyQualifiedErrorId
    if ($id -match 'RCODE_NAME_ERROR|NXDOMAIN') { return 'NXDOMAIN' }
    if ($id -match 'DNS_INFO_NO_RECORDS|NO_RECORDS') { return 'NO_RECORDS' }
    if ($id -match 'RCODE_REFUSED') { return 'REFUSED' }
    if ($id -match 'RCODE_SERVER_FAILURE') { return 'SERVFAIL' }
    if ($id -match 'TIMEOUT') { return 'TIMEOUT' }
    if ($id -match 'NO_DNS_SERVERS') { return 'NO_SERVERS' }
    return 'ERROR'
}
function Get-DnsColor($status) {
    switch ($status) {
        'OK' { 'Green' }
        'NO_RECORDS' { 'Yellow' }
        'NXDOMAIN' { 'Yellow' }
        default { 'Red' }
    }
}
function Invoke-IpPing([string]$Address) {
    $times = @()
    $states = @()
    $p = New-Object System.Net.NetworkInformation.Ping
    try {
        for ($i=0; $i -lt $Count; $i++) {
            try {
                $reply = $p.Send([System.Net.IPAddress]::Parse($Address), $TimeoutMs)
                $states += [string]$reply.Status
                if ($reply.Status -eq 'Success') { $times += $reply.RoundtripTime }
            } catch {
                $states += "ERROR: $($_.Exception.GetBaseException().Message)"
            }
        }
    } finally { $p.Dispose() }
    $received = $times.Count
    [pscustomobject]@{
        Status = if ($received -eq $Count) {'OK'} elseif ($received -gt 0) {'PARTIAL'} else {'FAIL'}
        RTT_ms = if ($received -gt 0) {[math]::Round(($times | Measure-Object -Average).Average,1)} else {$null}
        Loss_pct = [math]::Round(100 * ($Count-$received)/$Count,1)
        Received = $received
        Detail = ($states | Sort-Object -Unique) -join '; '
    }
}

Write-Section 'PHASE 1 / DNS RESOLUTION'
$total = $selected.Count * @($types).Count
$index = 0
$queries = New-Object 'System.Collections.Generic.List[object]'
$rows = New-Object 'System.Collections.Generic.List[object]'
foreach ($resolver in $selected) {
    foreach ($recordType in $types) {
        $index++
        $pct = [int](100 * ($index-1) / $total)
        $filled = [int][math]::Floor($pct/5)
        $bar = ('#' * $filled) + ('.' * (20-$filled))
        Write-Progress -Id 1 -Activity 'DNS resolution' -Status "$index/$total $($resolver.Name) $recordType" -PercentComplete $pct
        Write-Host ("[{0}] {1,2}/{2,-2} {3,-19} {4,-4} " -f $bar,$index,$total,$resolver.Name,$recordType) -NoNewline -ForegroundColor Gray
        $params = @{ Name=$queryName; Type=$recordType; DnsOnly=$true; NoHostsFile=$true; QuickTimeout=$true; ErrorAction='Stop' }
        if ($resolver.DNS -ne 'SYSTEM') { $params.Server = $resolver.DNS }
        if ($TcpOnly) { $params.TcpOnly = $true }
        $status = 'OK'; $detail = ''; $errorId = ''; $cnames = ''; $records = @()
        $sw = [Diagnostics.Stopwatch]::StartNew()
        try {
            $answer = @(Resolve-DnsName @params)
            $sw.Stop()
            $records = @($answer | Where-Object { [string]$_.Type -eq $recordType -and $_.IPAddress -and [string]$_.Section -eq 'Answer' } | Sort-Object IPAddress -Unique)
            $cnames = (@($answer | Where-Object { [string]$_.Type -eq 'CNAME' -and [string]$_.Section -eq 'Answer' } | ForEach-Object { $_.NameHost }) -join ' -> ')
            if ($records.Count -eq 0) { $status = 'NO_RECORDS'; $detail = 'No requested address record returned.' }
        } catch {
            $sw.Stop()
            $status = Get-DnsStatus $_
            $detail = $_.Exception.Message
            $errorId = $_.FullyQualifiedErrorId
        }
        $ms = [math]::Round($sw.Elapsed.TotalMilliseconds,1)
        $ips = @($records | ForEach-Object { $_.IPAddress })
        $queries.Add([pscustomobject]@{
            Group=$resolver.Group; Provider=$resolver.Name; DNS=$resolver.DNS; Type=$recordType
            Status=$status; DNS_ms=$ms; IPs=($ips -join ', '); CNAME=$cnames; Error=$detail; ErrorId=$errorId
        })
        $display = if ($ips.Count) { $ips -join ', ' } else { $detail }
        Write-Host ("{0,-11} {1,8} ms  {2}" -f $status,$ms,$display) -ForegroundColor (Get-DnsColor $status)
        $entries = if ($records.Count) { $records } else { @([pscustomobject]@{ IPAddress=$null; TTL=$null }) }
        foreach ($r in $entries) {
            $rows.Add([pscustomobject]@{
                Group=$resolver.Group; Provider=$resolver.Name; DNS=$resolver.DNS; Type=$recordType
                IP=$r.IPAddress; TTL=$r.TTL; Status=$status; DNS_ms=$ms; CNAME=$cnames
                Ping='SKIP'; RTT_ms=$null; Loss_pct=$null; Received=$null; PingDetail=''
                Error=$detail; ErrorId=$errorId
            })
        }
    }
}
Write-Progress -Id 1 -Activity 'DNS resolution' -Completed

$uniqueIPs = @($rows | Where-Object { $_.IP } | Select-Object -ExpandProperty IP -Unique)
$pingCache = @{}
if (-not $NoPing -and $uniqueIPs.Count -gt 0) {
    Write-Section 'PHASE 2 / PING UNIQUE IP ADDRESSES'
    $index = 0
    foreach ($address in $uniqueIPs) {
        $index++
        Write-Progress -Id 2 -Activity 'ICMP checks' -Status "$index/$($uniqueIPs.Count) $address" -PercentComplete ([int](100*($index-1)/$uniqueIPs.Count))
        $p = Invoke-IpPing $address
        $pingCache[$address] = $p
        $color = if ($p.Status -eq 'OK') {'Green'} elseif ($p.Status -eq 'PARTIAL') {'Yellow'} else {'Red'}
        Write-Host ("[{0}/{1}] {2,-39} {3,-8} replies {4}/{5} | RTT {6} ms | loss {7}%" -f $index,$uniqueIPs.Count,$address,$p.Status,$p.Received,$Count,$p.RTT_ms,$p.Loss_pct) -ForegroundColor $color
    }
    Write-Progress -Id 2 -Activity 'ICMP checks' -Completed
    foreach ($r in $rows) {
        if ($r.IP -and $pingCache.ContainsKey($r.IP)) {
            $p = $pingCache[$r.IP]
            $r.Ping=$p.Status; $r.RTT_ms=$p.RTT_ms; $r.Loss_pct=$p.Loss_pct; $r.Received=$p.Received; $r.PingDetail=$p.Detail
        }
    }
}

Write-Section 'RESULTS / DNS + ICMP'
$ipWidth = if ($Type -eq 'A') {15} else {39}
$dnsWidth = if (@($selected | Where-Object { $_.DNS.Length -gt 15 }).Count) {39} else {15}
$fmt = '{0,-7} {1,-20} {2,-' + $dnsWidth + '} {3,-4} {4,-' + $ipWidth + '} {5,6} {6,-11} {7,9} {8,-8} {9,8} {10,7}'
Write-Host ($fmt -f 'GROUP','PROVIDER','DNS SERVER','TYPE','RETURNED IP','TTL','DNS STATUS','DNS ms','PING','RTT ms','LOSS %') -ForegroundColor Cyan
Write-Host ('-' * (90+$dnsWidth+$ipWidth)) -ForegroundColor DarkGray
foreach ($r in $rows) {
    $color = Get-DnsColor $r.Status
    if ($r.Status -eq 'OK' -and $r.Ping -eq 'FAIL') { $color='Yellow' }
    if ($r.Status -eq 'OK' -and $r.Ping -eq 'PARTIAL') { $color='Yellow' }
    Write-Host ($fmt -f $r.Group,$r.Provider,$r.DNS,$r.Type,$r.IP,$r.TTL,$r.Status,$r.DNS_ms,$r.Ping,$r.RTT_ms,$r.Loss_pct) -ForegroundColor $color
}

Write-Section 'UNIQUE IP ADDRESSES / DNS AGREEMENT'
$ipSummary = @(foreach ($address in $uniqueIPs) {
    $matching = @($rows | Where-Object IP -eq $address)
    $providers = @($matching | Select-Object -ExpandProperty DNS -Unique)
    $labels = @($matching | Select-Object -ExpandProperty Provider -Unique)
    [pscustomobject]@{ IP=$address; Resolvers=$providers.Count; Ping=$matching[0].Ping; RTT_ms=$matching[0].RTT_ms; Loss_pct=$matching[0].Loss_pct; Providers=($labels -join ', ') }
})
$ipSummary = @($ipSummary | Sort-Object Resolvers -Descending)
if ($ipSummary.Count) {
    foreach ($s in $ipSummary) {
        Write-Host ("  {0} | {1} resolver(s) | Ping: {2}" -f $s.IP,$s.Resolvers,$s.Ping) -ForegroundColor Cyan
        Write-Host "    $($s.Providers)" -ForegroundColor Gray
    }
} else { Write-Host '  No IP addresses returned.' -ForegroundColor Yellow }

Write-Section 'TOP 10 / FASTEST SUCCESSFUL DNS QUERIES'
$ranking = @($queries | Where-Object Status -eq 'OK' | Sort-Object DNS_ms | Select-Object -First 10 Group,Provider,DNS,Type,DNS_ms)
if ($ranking.Count) { $ranking | Format-Table -AutoSize | Out-Host }
else { Write-Host '  No successful DNS queries.' -ForegroundColor Yellow }

$timer.Stop()
$ok = @($queries | Where-Object Status -eq 'OK').Count
$icmpOK = @($ipSummary | Where-Object { $_.Ping -in @('OK','PARTIAL') }).Count
$summary = [pscustomobject]@{
    Domain=$Domain; Group=$Group; Type=$Type; Transport=$transport; Started=$started
    Resolvers=$selected.Count; Queries=$total; Successful=$ok; Other=($total-$ok)
    UniqueIPs=$uniqueIPs.Count; PingEnabled=(-not $NoPing); RespondingIPs=$icmpOK
    ElapsedSeconds=[math]::Round($timer.Elapsed.TotalSeconds,2)
}
Write-Section 'SUMMARY'
Write-Host "  DNS queries     : $total" -ForegroundColor Cyan
Write-Host "  Successful      : $ok" -ForegroundColor Green
Write-Host "  Other outcomes  : $($total-$ok)" -ForegroundColor Yellow
foreach ($g in ($queries | Group-Object Status | Sort-Object Name)) {
    Write-Host ("    {0,-12}: {1}" -f $g.Name,$g.Count) -ForegroundColor (Get-DnsColor $g.Name)
}
Write-Host "  Unique IPs      : $($uniqueIPs.Count)"
if (-not $NoPing) { Write-Host "  ICMP responding : $icmpOK / $($uniqueIPs.Count)" }
Write-Host "  Duration        : $($summary.ElapsedSeconds) seconds"
Write-Host '  ICMP FAIL does not prove service unavailability.' -ForegroundColor DarkYellow
Write-Host '  DNS latency is local elapsed time, not a wire-level RTT.' -ForegroundColor DarkYellow

if (-not $NoSave) {
    if (-not $OutputDir) { $OutputDir=$PSScriptRoot }
    $dir = New-Item -ItemType Directory -Path $OutputDir -Force -ErrorAction Stop
    $base = Join-Path $dir.FullName ('dns-results-' + (Get-Date -Format 'yyyyMMdd-HHmmss-fff'))
    $report = @(
        'DNS CHECKER 3.0'; ($summary | Format-List | Out-String -Width 240)
        'DNS QUERIES'; ($queries | Format-Table Group,Provider,DNS,Type,Status,DNS_ms,IPs,CNAME,Error,ErrorId -AutoSize -Wrap | Out-String -Width 300)
        'DNS + ICMP'; ($rows | Format-Table Group,Provider,DNS,Type,IP,TTL,Status,DNS_ms,Ping,RTT_ms,Loss_pct,PingDetail -AutoSize -Wrap | Out-String -Width 300)
        'UNIQUE IP ADDRESSES'; ($ipSummary | Format-Table -AutoSize -Wrap | Out-String -Width 300)
        'FASTEST SUCCESSFUL QUERIES'; ($ranking | Format-Table -AutoSize | Out-String -Width 240)
    )
    $report | Set-Content -LiteralPath "$base.txt" -Encoding UTF8
    $rows | Export-Csv -LiteralPath "$base.csv" -NoTypeInformation -Encoding UTF8
    [pscustomobject]@{ Summary=$summary; Queries=@($queries.ToArray()); Results=@($rows.ToArray()); UniqueIPs=$ipSummary; Ranking=$ranking } |
        ConvertTo-Json -Depth 6 | Set-Content -LiteralPath "$base.json" -Encoding UTF8
    Write-Section 'REPORTS SAVED'
    foreach ($ext in @('txt','csv','json')) { Write-Host "  $base.$ext" -ForegroundColor Green }
}
