@echo off
setlocal DisableDelayedExpansion
title Network inventory
rem One-file tool: this part unpacks the PowerShell script stored below and runs it. No admin rights needed.
set "NETINV_BAT=%~f0"
set "PSEXE=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if not exist "%PSEXE%" (
  echo Windows PowerShell was not found. Windows 10 or 11 is required.
  pause
  exit /b 1
)
if not defined NETINV_ROOT set "NETINV_ROOT=%SystemDrive%\NetInventory"
mkdir "%NETINV_ROOT%\app" >nul 2>nul
(echo ok>"%NETINV_ROOT%\app\write.test") 2>nul
if not exist "%NETINV_ROOT%\app\write.test" set "NETINV_ROOT=%USERPROFILE%\NetInventory"
del "%NETINV_ROOT%\app\write.test" >nul 2>nul
mkdir "%NETINV_ROOT%\app" >nul 2>nul
"%PSEXE%" -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop'; $t=[IO.File]::ReadAllText($env:NETINV_BAT); $m='#==PAYLOAD'+'==#'; $i=$t.IndexOf($m); if($i -lt 0){throw 'Payload is missing'}; [IO.File]::WriteAllText($env:NETINV_ROOT+'\app\NetInventory.ps1', $t.Substring($i+$m.Length).TrimStart(), (New-Object Text.UTF8Encoding $true))"
if errorlevel 1 goto failed
"%PSEXE%" -NoProfile -ExecutionPolicy Bypass -File "%NETINV_ROOT%\app\NetInventory.ps1" -OutRoot "%NETINV_ROOT%" %*
if errorlevel 1 goto failed
echo.
echo Done. Reports: %NETINV_ROOT%
if not defined NETINV_NOPAUSE pause
exit /b 0
:failed
echo.
echo Failed. See the message above.
if not defined NETINV_NOPAUSE pause
exit /b 1
#==PAYLOAD==#
<#
  Інвентаризація ВЛАСНОЇ мережі. Тільки читання: без логінів, перебору паролів та експлуатації.
  Windows PowerShell 5.1+. Файл має бути збережений як UTF-8 with BOM.
#>
param(
    [string[]]$Targets,                      # конкретні IP замість усієї підмережі
    [int]$InterfaceIndex,                    # конкретний адаптер (Get-NetAdapter)
    [string]$OutRoot = "C:\NetInventory",
    [int]$ConnectTimeoutMs = 800,
    [string]$OuiFile,                        # свій файл manuf від Wireshark; інакше довантажується автоматично
    [switch]$NoOpen
)
$ErrorActionPreference = "Stop"
$sw    = [Diagnostics.Stopwatch]::StartNew()
$stamp = Get-Date -Format "yyyy-MM-dd_HHmmss"

# ---------- 0. Залежності ----------
# Потрібне лише вбудоване у Windows 10/11. Єдине, що довантажується, це довідник виробників Wireshark (на основі даних IEEE).
function Write-Check([string]$name, [bool]$ok, [string]$note) {
    Write-Host ("  [{0}] {1} {2}" -f $(if ($ok) { "OK" } else { "!!" }), $name, $note) -ForegroundColor $(if ($ok) { "Green" } else { "Red" })
}
Write-Host "Перевірка залежностей..." -ForegroundColor Yellow
$okPs  = $PSVersionTable.PSVersion -ge [version]"5.1"
$okNet = [bool]("Net.Sockets.TcpClient" -as [type]) -and [bool]("Net.Security.SslStream" -as [type])
$need  = "Get-NetRoute", "Get-NetAdapter", "Get-NetIPAddress", "Get-NetNeighbor", "Compress-Archive"
$miss  = @($need | Where-Object { -not (Get-Command $_ -ErrorAction SilentlyContinue) })
Write-Check "PowerShell 5.1+" $okPs "($($PSVersionTable.PSVersion))"
Write-Check "Мережеві класи .NET" $okNet ""
Write-Check "Мережеві команди Windows" ($miss.Count -eq 0) ($miss -join ", ")
if (-not $okPs -or -not $okNet -or $miss.Count) { throw "Потрібна Windows 10/11 з PowerShell 5.1. Без цього сканування неможливе." }

if (-not $OuiFile) {
    $appDir  = Join-Path $OutRoot "app"
    $OuiFile = Join-Path $appDir "manuf.txt"
    New-Item -ItemType Directory -Path $appDir -Force | Out-Null
    $fresh = (Test-Path $OuiFile) -and (Get-Item $OuiFile).LastWriteTime -gt (Get-Date).AddDays(-180)
    if (-not $fresh) {
        Write-Host "  Завантажую довідник виробників Wireshark (кілька МБ)..."
        $tmp = "$OuiFile.tmp"; $pp = $ProgressPreference; $ProgressPreference = "SilentlyContinue"
        try {
            [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
            Invoke-WebRequest -Uri "https://www.wireshark.org/download/automated/data/manuf" -OutFile $tmp -UseBasicParsing -TimeoutSec 60
            $good = Select-String -Path $tmp -Pattern "^00:00:0C\s+Cisco" -Quiet
            if ((Get-Item $tmp).Length -lt 1MB -or -not $good) { throw "отримано не той файл" }
            Move-Item $tmp $OuiFile -Force
        } catch { Write-Warning "Довідник не завантажено ($($_.Exception.Message)). Скан піде далі, спробую ще раз наступного запуску." }
        finally { $ProgressPreference = $pp; if (Test-Path $tmp) { Remove-Item $tmp -Force } }
    }
    $hasOui = Test-Path $OuiFile
    Write-Check "Довідник виробників" $hasOui $(if (-not $hasOui) { "(необов'язковий)" })
    if (-not $hasOui) { $OuiFile = "" }
}

# ---------- Мережа ----------
function ConvertTo-IPNumber([string]$ip) {
    $b = [Net.IPAddress]::Parse($ip).GetAddressBytes(); [Array]::Reverse($b); [BitConverter]::ToUInt32($b, 0)
}
function ConvertFrom-IPNumber([uint32]$n) {
    $b = [BitConverter]::GetBytes($n); [Array]::Reverse($b); ([Net.IPAddress]::new($b)).ToString()
}

$routes = @(Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue |
    Sort-Object { $_.RouteMetric + $_.InterfaceMetric })
if ($InterfaceIndex) { $routes = @($routes | Where-Object { $_.InterfaceIndex -eq $InterfaceIndex }) }
else {
    # Фізичний адаптер має перевагу над VPN/віртуальним, щоб не сканувати чужу мережу через тунель
    $phys = @(Get-NetAdapter -Physical | Where-Object { $_.Status -eq "Up" } | ForEach-Object { $_.ifIndex })
    $pr   = @($routes | Where-Object { $phys -contains $_.InterfaceIndex })
    if ($pr.Count) { $routes = $pr }
}
if (-not $routes.Count) { throw "Не знайдено активного підключення зі шлюзом." }
$ifIdx   = $routes[0].InterfaceIndex
$gw      = $routes[0].NextHop
$addr    = @(Get-NetIPAddress -InterfaceIndex $ifIdx -AddressFamily IPv4)[0]
$myIP    = $addr.IPAddress
$adapter = Get-NetAdapter -InterfaceIndex $ifIdx
$prefix  = [int]$addr.PrefixLength
if ($prefix -lt 22) { Write-Warning "Підмережа /$prefix завелика, сканую лише свій блок /24."; $prefix = 24 }
$size    = [uint32][Math]::Pow(2, 32 - $prefix)
$myNum   = ConvertTo-IPNumber $myIP
$netNum  = [uint32]($myNum - ($myNum % $size))
$network = "$(ConvertFrom-IPNumber $netNum)/$prefix"

if (-not $Targets) {
    if ($myIP -notmatch '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)') { throw "$myIP не є приватною адресою, сканування зупинено." }
    $Targets = for ($i = 1; $i -lt $size - 1; $i++) { ConvertFrom-IPNumber ([uint32]($netNum + $i)) }
}
$Targets = @($Targets | ForEach-Object { $_ -split "," } | Where-Object { $_ })
$outDir  = Join-Path $OutRoot $stamp
New-Item -ItemType Directory -Path $outDir -Force | Out-Null
Write-Host "Мережа $network | мій IP $myIP | шлюз $gw | адаптер $($adapter.Name)" -ForegroundColor Cyan

# ---------- 1. Пошук хостів ----------
Write-Host "1/6 Пошук хостів (ping + ARP)..." -ForegroundColor Yellow
$alive = @{}   # IP -> @{Ttl;Ms}
foreach ($try in 1..2) {
    $jobs = foreach ($ip in $Targets) {
        if (-not $alive.ContainsKey($ip)) {
            $p = New-Object Net.NetworkInformation.Ping
            [pscustomobject]@{ IP = $ip; Ping = $p; Task = $p.SendPingAsync($ip, 1000) }
        }
    }
    foreach ($j in $jobs) {
        try {
            $r = $j.Task.GetAwaiter().GetResult()
            if ($r.Status -eq "Success") {
                $ttl = if ($r.Options) { $r.Options.Ttl } else { $null }
                $alive[$j.IP] = @{ Ttl = $ttl; Ms = $r.RoundtripTime }
            }
        } catch {}
        $j.Ping.Dispose()
    }
}
# Get-NetNeighbor, а не "arp -a": вивід arp перекладений мовою Windows
$macMap = @{}
Get-NetNeighbor -InterfaceIndex $ifIdx -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.State -notin "Unreachable", "Incomplete" -and $_.LinkLayerAddress -and
                   $_.LinkLayerAddress -notmatch '^(00-00-00-00-00-00|FF-FF-FF-FF-FF-FF|01-00-5E)' } |
    ForEach-Object {
        if ($Targets -contains $_.IPAddress) {
            $macMap[$_.IPAddress] = $_.LinkLayerAddress.ToUpper()
            if (-not $alive.ContainsKey($_.IPAddress)) { $alive[$_.IPAddress] = @{ Ttl = $null; Ms = $null } }
        }
    }
if ($Targets -contains $myIP) {
    $macMap[$myIP] = $adapter.MacAddress
    if (-not $alive.ContainsKey($myIP)) { $alive[$myIP] = @{ Ttl = 128; Ms = 0 } }
}
$hosts = @($alive.Keys | Sort-Object { [version]$_ })
Write-Host "    знайдено: $($hosts.Count)"

# ---------- 2. Імена: DNS, NetBIOS, SSDP/UPnP ----------
Write-Host "2/6 Імена (DNS, NetBIOS, UPnP)..." -ForegroundColor Yellow
$dns = @{}
$dnsJobs = @(foreach ($h in $hosts) { [pscustomobject]@{ IP = $h; Task = [Net.Dns]::GetHostEntryAsync($h) } })
$limit = (Get-Date).AddSeconds(6)
while ((Get-Date) -lt $limit -and @($dnsJobs | Where-Object { -not $_.Task.IsCompleted }).Count) { Start-Sleep -Milliseconds 100 }
foreach ($j in $dnsJobs) {
    if ($j.Task.Status -eq "RanToCompletion" -and $j.Task.Result.HostName -ne $j.IP) { $dns[$j.IP] = $j.Task.Result.HostName }
}

function Receive-Udp($client, [int]$ms) {
    $end = [Diagnostics.Stopwatch]::StartNew()
    while ($end.ElapsedMilliseconds -lt $ms) {
        if ($client.Available -gt 0) {
            $ep = New-Object Net.IPEndPoint ([Net.IPAddress]::Any, 0)
            try { $d = $client.Receive([ref]$ep); [pscustomobject]@{ IP = $ep.Address.ToString(); Data = $d } } catch {}
        } else { Start-Sleep -Milliseconds 20 }
    }
}

# NetBIOS node status напряму по UDP 137 (nbtstat теж перекладений і повільний)
$netbios = @{}; $workgroup = @{}
$udp = New-Object Net.Sockets.UdpClient 0
try {
    $q = [byte[]](0x12,0x34,0,0,0,1,0,0,0,0,0,0,0x20) + [Text.Encoding]::ASCII.GetBytes("CK" + "A" * 30) + [byte[]](0,0,0x21,0,1)
    foreach ($h in $hosts) { try { [void]$udp.Send($q, $q.Length, $h, 137) } catch {} }
    foreach ($m in @(Receive-Udp $udp 2000)) {
        $d = $m.Data
        if ($d.Length -lt 57) { continue }
        for ($i = 0; $i -lt $d[56]; $i++) {
            $o = 57 + 18 * $i
            if ($o + 18 -gt $d.Length) { break }
            if ($d[$o + 15] -ne 0) { continue }
            $name = [Text.Encoding]::ASCII.GetString($d, $o, 15).Trim()
            if ($d[$o + 16] -band 0x80) { if (-not $workgroup[$m.IP]) { $workgroup[$m.IP] = $name } }
            elseif (-not $netbios[$m.IP]) { $netbios[$m.IP] = $name }
        }
    }
} finally { $udp.Close() }

# SSDP: пристрої самі повідомляють назву, виробника і модель
$upnp = @{}
$udp = $null
try {
    $udp = New-Object Net.Sockets.UdpClient (New-Object Net.IPEndPoint ([Net.IPAddress]::Parse($myIP), 0))
    $msg = [Text.Encoding]::ASCII.GetBytes("M-SEARCH * HTTP/1.1`r`nHOST: 239.255.255.250:1900`r`nMAN: `"ssdp:discover`"`r`nMX: 2`r`nST: ssdp:all`r`n`r`n")
    if (@($hosts | Where-Object { $_ -ne $myIP -and $_ -notlike "127.*" }).Count) { foreach ($i in 1..2) { [void]$udp.Send($msg, $msg.Length, "239.255.255.250", 1900) } }
    foreach ($m in @(Receive-Udp $udp 3500)) {
        if ($hosts -notcontains $m.IP -or $upnp[$m.IP]) { continue }
        $t = [Text.Encoding]::UTF8.GetString($m.Data)
        if ($t -notmatch '(?im)^LOCATION:\s*(http://\S+)') { continue }
        $uri = [Uri]$Matches[1]
        if ($uri.Host -ne $m.IP) { continue }      # не ходимо за посиланнями на інші адреси
        try {
            $x = [Text.Encoding]::UTF8.GetString((Invoke-WebRequest -Uri $uri -UseBasicParsing -TimeoutSec 3 -MaximumRedirection 0).RawContentStream.ToArray())
            $v = foreach ($tag in "friendlyName", "manufacturer", "modelName") {
                if ($x -match "(?s)<$tag>(.*?)</$tag>") { [Net.WebUtility]::HtmlDecode($Matches[1]).Trim() }
            }
            $upnp[$m.IP] = (@($v) | Select-Object -Unique) -join " | "
        } catch {}
    }
} catch { Write-Warning "UPnP-пошук не вдався: $($_.Exception.Message)" } finally { if ($udp) { $udp.Close() } }

# ---------- 3. Порти ----------
# Звичайна hashtable: в [ordered] звернення $ports[80] означало б "елемент №80", а не ключ 80
$ports = @{
    21="FTP"; 22="SSH"; 23="Telnet"; 25="SMTP"; 53="DNS"; 80="HTTP"; 88="Kerberos"; 110="POP3"; 111="RPC"
    135="MS-RPC"; 139="NetBIOS-SSN"; 143="IMAP"; 389="LDAP"; 443="HTTPS"; 445="SMB"; 465="SMTPS"; 515="LPD"
    548="AFP"; 554="RTSP"; 587="SMTP-sub"; 631="IPP"; 636="LDAPS"; 993="IMAPS"; 995="POP3S"; 1433="MSSQL"
    1723="PPTP"; 1883="MQTT"; 2049="NFS"; 2375="Docker API"; 3306="MySQL"; 3389="RDP"; 5000="UPnP/NAS/AirPlay"
    5001="NAS-HTTPS"; 5432="PostgreSQL"; 5555="ADB"; 5900="VNC"; 5985="WinRM"; 5986="WinRM-HTTPS"; 6379="Redis"
    7000="AirPlay"; 8000="HTTP-alt"; 8006="Proxmox"; 8008="Chromecast"; 8009="Chromecast-TLS"; 8080="HTTP-proxy"
    8123="Home Assistant"; 8291="MikroTik Winbox"; 8443="HTTPS-alt"; 8554="RTSP-alt"; 8883="MQTT-TLS"
    8888="HTTP-alt"; 9100="Printer-RAW"; 9200="Elasticsearch"; 27017="MongoDB"; 32400="Plex"; 37777="Dahua DVR"
    62078="iPhone-sync"
}
$httpPorts = 80, 5000, 8000, 8008, 8080, 8123, 8888, 9200, 32400
$tlsPorts  = 443, 465, 636, 993, 995, 5001, 5986, 8006, 8009, 8443, 8883
$silent    = @(9100)                                   # у принтер нічого не пишемо і не читаємо
Write-Host "3/6 Порти: $($hosts.Count) x $($ports.Count)..." -ForegroundColor Yellow
$open  = @{}; foreach ($h in $hosts) { $open[$h] = @() }
$pairs = @(foreach ($p in ($ports.Keys | Sort-Object)) { foreach ($h in $hosts) { , @($h, $p) } })
$batch = 200
for ($i = 0; $i -lt $pairs.Count; $i += $batch) {
    $part = foreach ($pair in $pairs[$i..([Math]::Min($i + $batch, $pairs.Count) - 1)]) {
        $c = New-Object Net.Sockets.TcpClient
        [pscustomobject]@{ H = $pair[0]; P = $pair[1]; C = $c; T = $c.ConnectAsync($pair[0], $pair[1]) }
    }
    $w = [Diagnostics.Stopwatch]::StartNew()
    while ($w.ElapsedMilliseconds -lt $ConnectTimeoutMs -and @($part | Where-Object { -not $_.T.IsCompleted }).Count) { Start-Sleep -Milliseconds 25 }
    foreach ($x in $part) {
        if ($x.T.Status -eq "RanToCompletion") { $open[$x.H] += $x.P }
        $x.C.Close()
    }
    Write-Progress -Activity "Сканування портів" -PercentComplete ([Math]::Min(100, 100 * ($i + $batch) / $pairs.Count))
}
Write-Progress -Activity "Сканування портів" -Completed

# ---------- 4. Банери, HTTP, сертифікати ----------
Write-Host "4/6 Банери та сертифікати..." -ForegroundColor Yellow
function Get-ServiceInfo([string]$h, [int]$p) {
    $res = @{ Text = ""; Cert = ""; CertExpires = $null; Tls = "" }
    $c = New-Object Net.Sockets.TcpClient
    try {
        if (-not $c.ConnectAsync($h, $p).Wait(1500)) { return $res }
        $c.ReceiveTimeout = 1500; $c.SendTimeout = 1500
        $s = $c.GetStream()
        if ($tlsPorts -contains $p) {
            # Сертифікат лише читаємо, не довіряємо йому: облікові дані сюди не надсилаються
            $s = New-Object Net.Security.SslStream ($s, $false, ([Net.Security.RemoteCertificateValidationCallback] { $true }))
            $s.AuthenticateAsClient($h, $null, [Security.Authentication.SslProtocols]"Tls,Tls11,Tls12", $false)
            $crt = New-Object Security.Cryptography.X509Certificates.X509Certificate2 $s.RemoteCertificate
            $res.Cert = $crt.Subject; $res.CertExpires = $crt.NotAfter; $res.Tls = "$($s.SslProtocol)"
        }
        if ($httpPorts -contains $p -or $p -in 443, 5001, 8006, 8443) {
            $rq = [Text.Encoding]::ASCII.GetBytes("GET / HTTP/1.0`r`nHost: $h`r`nConnection: close`r`n`r`n")
            $s.Write($rq, 0, $rq.Length)
        } elseif ($tlsPorts -contains $p) { return $res }
        $ms = New-Object IO.MemoryStream
        $buf = New-Object byte[] 8192
        $w = [Diagnostics.Stopwatch]::StartNew()
        try {
            do {
                $n = $s.Read($buf, 0, $buf.Length)
                if ($n -gt 0) { $ms.Write($buf, 0, $n) }
                $isHttp = $httpPorts -contains $p -or $tlsPorts -contains $p
            } while ($n -gt 0 -and $isHttp -and $ms.Length -lt 65536 -and $w.ElapsedMilliseconds -lt 4000)
        } catch {}
        $res.Text = [Text.Encoding]::UTF8.GetString($ms.ToArray())
    } catch {} finally { $c.Close() }
    return $res
}

$riskText = @{
    21="FTP: паролі передаються відкрито"; 23="Telnet: керування без шифрування, вимкніть"
    445="SMB: перевірте спільні папки та вимкнений SMBv1"; 1723="PPTP: застарілий VPN"
    1883="MQTT без TLS: перевірте, чи потрібен пароль"; 2375="Docker API без TLS: може дати повний контроль над хостом"
    3389="RDP: увімкніть NLA, не відкривайте в інтернет"; 5555="Відкритий порт ADB (налагодження Android). Знайдіть пристрій і вимкніть «Налагодження по мережі»"
    5900="VNC: перевірте пароль і шифрування"; 6379="Redis: перевірте автентифікацію"
    9200="Elasticsearch: перевірте автентифікацію"; 27017="MongoDB: перевірте автентифікацію"
}
$highRisk = 23, 2375, 5555

$oui = @{}
if ($OuiFile) {
    # Рядок: префікс[/біти] TAB скорочення TAB повна назва
    foreach ($line in [IO.File]::ReadLines((Resolve-Path $OuiFile).ProviderPath)) {
        if ($line.Length -eq 0 -or $line[0] -eq '#') { continue }
        $c = $line.Split("`t"); $pfx = $c[0].Trim().Split('/')
        $bits = if ($pfx.Count -gt 1) { [int]$pfx[1] } else { 24 }
        $hex = $pfx[0].Replace(':', '')
        if ($c.Count -gt 1 -and $hex.Length -ge $bits / 4) { $oui[$hex.Substring(0, $bits / 4)] = $c[-1].Trim() }
    }
}

$portRows = New-Object Collections.Generic.List[object]
$risks    = New-Object Collections.Generic.List[object]
$devices  = @(foreach ($h in $hosts) {
    $o = @($open[$h] | Sort-Object)
    $srv = ""; $title = ""
    foreach ($p in $o) {
        $inf = if ($silent -contains $p) { @{ Text = ""; Cert = ""; CertExpires = $null; Tls = "" } } else { Get-ServiceInfo $h $p }
        $line = "$(@($inf.Text -split "`r?`n" | Where-Object { $_.Trim() })[0])" -replace '[^\u0020-\uFFFC]', ''
        if ($line.Length -gt 150) { $line = $line.Substring(0, 150) }
        if (-not $srv   -and $inf.Text -match '(?im)^Server:[ \t]*([^\r\n]+)')      { $srv = $Matches[1].Trim() }
        if (-not $title -and $inf.Text -match '(?is)<title[^>]*>(.*?)</title>')     { $title = ([Net.WebUtility]::HtmlDecode($Matches[1]) -replace '\s+', ' ').Trim() }
        $exp = if ($inf.CertExpires) { $inf.CertExpires.ToString("yyyy-MM-dd") } else { "" }
        $portRows.Add([pscustomobject]@{ IP = $h; Port = $p; Service = $ports[$p]; Banner = $line; TLS = $inf.Tls; Certificate = $inf.Cert; CertExpires = $exp })
        if ($riskText[$p]) { $risks.Add([pscustomobject]@{ Level = $(if ($highRisk -contains $p) { "Високий" } else { "Перевірити" }); IP = $h; Port = $p; Note = $riskText[$p] }) }
        if ($inf.CertExpires -and $inf.CertExpires -lt (Get-Date)) { $risks.Add([pscustomobject]@{ Level = "Довідково"; IP = $h; Port = $p; Note = "Сертифікат прострочений. Для камер, роутерів і подібної техніки це звично; оновіть прошивку" }) }
        if ($inf.Tls -in "Tls", "Tls11") { $risks.Add([pscustomobject]@{ Level = "Перевірити"; IP = $h; Port = $p; Note = "Застарілий протокол $($inf.Tls)" }) }
    }

    $ttl = $alive[$h].Ttl
    $os = if ($null -eq $ttl) { "невідомо (ping закритий)" } elseif ($ttl -gt 128) { "мережевий пристрій/Unix (TTL $ttl)" }
          elseif ($ttl -gt 64) { "Windows (TTL $ttl)" } else { "Linux/Android/Apple (TTL $ttl)" }

    $mac = "$($macMap[$h])"
    $vendor = ""
    if ($mac) {
        if ($mac.Substring(1, 1) -in "2", "6", "A", "E") { $vendor = "(локальна/випадкова MAC)" }
        else { $hex = $mac -replace "-", ""; foreach ($len in 9, 7, 6) { if (-not $vendor) { $vendor = "$($oui[$hex.Substring(0, $len)])" } } }
    }
    $hint = "$($upnp[$h]) $title $srv $($dns[$h]) $vendor"
    $isWin = $o -contains 3389 -or $o -contains 5985 -or ($o -contains 135 -and $o -contains 445)
    $role =
        if     ($h -eq $myIP -or $h -like "127.*")                       { "Цей ПК" }
        elseif ($h -eq $gw)                                              { "Роутер/шлюз" }
        elseif ($o -contains 9100 -or $o -contains 515)                  { "Принтер" }
        elseif ($o -contains 554 -or $o -contains 8554 -or $o -contains 37777) { "Камера/відеореєстратор" }
        elseif ($vendor -match 'Hikvision|Dahua|Uniview|Ezviz|Reolink') { "Камера/відеореєстратор" }
        elseif ($hint -match 'Synology|QNAP|DiskStation|TrueNAS|WD ?My ?Cloud') { "NAS" }
        elseif ($o -contains 8009 -or $hint -match 'Chromecast|Roku|Bravia|webOS|Smart ?TV|MediaRenderer') { "ТВ/медіа" }
        elseif ($isWin)                                                  { "Windows-пристрій" }
        elseif ($vendor -match 'Routerboard|MikroTik|Ruijie|Ubiquiti|Zyxel|Keenetic') { "Мережеве обладнання" }
        elseif ($vendor -match 'Tuya|Espressif|Shelly|Sonoff|Gree |Yeelight|Ajax|Dreame|Roborock|High-Flying') { "Розумний дім/IoT" }
        elseif ($o -contains 62078 -or $o -contains 7000)                { "Apple-пристрій" }
        elseif ($o -contains 1883 -or $o -contains 8123)                 { "Розумний дім/IoT" }
        elseif ($o -contains 5001 -or $o -contains 548 -or $o -contains 2049) { "NAS" }
        elseif ($o -contains 22)                                         { "Linux/сервер" }
        elseif ($o -contains 80 -or $o -contains 443 -or $o -contains 8080) { "Веб-пристрій" }
        elseif ($netbios[$h])                                            { "ПК (NetBIOS)" }
        elseif ($ttl -gt 64 -and $ttl -le 128)                           { "Ймовірно Windows (фаєрвол)" }
        elseif ($vendor -like "(лок*")                                   { "Ймовірно телефон/планшет" }
        else                                                             { "Невизначено" }

    [pscustomobject]@{
        IP = $h; Hostname = "$($dns[$h])"; NetBIOS = "$($netbios[$h])"; Workgroup = "$($workgroup[$h])"; MAC = $mac; Vendor = $vendor
        UPnP = "$($upnp[$h])"; Role = $role; OS_guess = $os; PingMs = $alive[$h].Ms; OpenPorts = ($o -join ", "); HTTP_Server = $srv; HTTP_Title = $title
    }
})
$devices | Format-Table IP, Role, Hostname, NetBIOS, OpenPorts -AutoSize | Out-Host

# ---------- 4б. Офлайн-аналіз відомих ризиків ----------
# Жодних атак: робимо висновки лише з уже зібраних даних (виробник, порти, банери,
# сертифікати) та з локальних налаштувань цього ПК. Посилання на CVE — довідкові.
Write-Host "    Відомі ризики (офлайн-аналіз)..." -ForegroundColor Yellow
function Add-Risk($lvl, $ip, $port, $note) { $risks.Add([pscustomobject]@{ Level = $lvl; IP = $ip; Port = $port; Note = $note }) }
foreach ($d in $devices) {
    $o    = @("$($d.OpenPorts)" -split ', ' | Where-Object { $_ } | ForEach-Object { [int]$_ })
    $web  = @($o | Where-Object { $_ -in 80, 443, 8000, 8080, 8443 })
    $hint = "$($d.Vendor) $($d.UPnP) $($d.HTTP_Server) $($d.HTTP_Title)"
    if ($d.Role -eq "Камера/відеореєстратор" -and $web.Count) {
        if ($hint -match 'Hikvision|Hangzhou') {
            Add-Risk "Перевірити" $d.IP 0 "Камера Hikvision з відкритим вебінтерфейсом. У старих прошивках відомі критичні вади (CVE-2021-36260, CVE-2017-7921). Оновіть прошивку, поставте надійний пароль і не відкривайте камеру в інтернет"
        } elseif ($hint -match 'Dahua') {
            Add-Risk "Перевірити" $d.IP 0 "Камера Dahua з відкритим вебінтерфейсом. У старих прошивках відома вада обходу автентифікації (CVE-2021-33044). Оновіть прошивку і поставте надійний пароль"
        } else {
            Add-Risk "Перевірити" $d.IP 0 "Камера з відкритим вебінтерфейсом. Оновіть прошивку, поставте надійний пароль і не відкривайте її в інтернет"
        }
    }
    if ($o -contains 554 -or $o -contains 8554) {
        Add-Risk "Перевірити" $d.IP 554 "Відкритий потік RTSP. Переконайтеся, що перегляд відео захищений паролем"
    }
    if ($d.IP -eq $gw -and ($o -contains 80) -and -not ($o -contains 443)) {
        Add-Risk "Перевірити" $d.IP 80 "Адмінка роутера доступна лише по HTTP, без шифрування. Увімкніть HTTPS, якщо роутер це вміє"
    }
    if (($o -contains 8291) -and ($d.Vendor -match 'Routerboard|MikroTik')) {
        Add-Risk "Перевірити" $d.IP 8291 "MikroTik Winbox. Оновіть RouterOS: у старих версіях є відома вада (CVE-2018-14847)"
    }
    if ($d.UPnP) {
        Add-Risk "Довідково" $d.IP 0 "Пристрій відповідає по UPnP/SSDP. UPnP може сам відкривати порти в інтернет; якщо він не потрібен, вимкніть його на роутері"
    }
}
# Самоаудит цього ПК: лише читання локальних налаштувань
$me = $devices | Where-Object { $_.IP -eq $myIP } | Select-Object -First 1
if ($me) {
    try {
        if ((Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol) {
            Add-Risk "Високий" $myIP 445 "На цьому ПК увімкнено застарілий SMBv1. Вимкніть його: Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol"
        }
    } catch {}
    if ($open[$myIP] -contains 3389) {
        try {
            $nla = (Get-ItemProperty "HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" -Name UserAuthentication -ErrorAction Stop).UserAuthentication
            if ($nla -ne 1) { Add-Risk "Перевірити" $myIP 3389 "RDP увімкнено без перевірки на рівні мережі (NLA). Увімкніть NLA у властивостях віддаленого робочого стола" }
        } catch {}
    }
    try {
        $offp = @(Get-NetFirewallProfile -ErrorAction Stop | Where-Object { -not $_.Enabled } | ForEach-Object { $_.Name })
        if ($offp.Count) { Add-Risk "Перевірити" $myIP 0 "Брандмауер Windows вимкнено для профілю: $($offp -join ', '). Увімкніть його" }
    } catch {}
}

# ---------- 5. Порівняння з попереднім сканом ----------
Write-Host "5/6 Порівняння та молекули..." -ForegroundColor Yellow
$changes  = New-Object Collections.Generic.List[object]
$prevFile = $null
foreach ($d in (Get-ChildItem $OutRoot -Directory | Where-Object { $_.Name -lt $stamp } | Sort-Object Name -Descending)) {
    $meta = Join-Path $d.FullName "scan.json"
    if (Test-Path $meta) {
        $old = Get-Content $meta -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($old.Network -eq $network -and $old.TargetCount -eq $Targets.Count) { $prevFile = $d.Name; break }
    }
}
if ($prevFile) {
    # Одна MAC може мати кілька IP: тоді ключ включає IP
    $multi = @(@($old.Devices | Group-Object MAC) + @($devices | Group-Object MAC) | Where-Object { $_.Count -gt 1 } | ForEach-Object { $_.Name })
    function Get-DeviceKey($d) { if (-not $d.MAC) { $d.IP } elseif ($multi -contains $d.MAC) { "$($d.MAC) $($d.IP)" } else { $d.MAC } }
    $was = @{}; foreach ($d in $old.Devices) { $was[(Get-DeviceKey $d)] = $d }
    $now = @{}; foreach ($d in $devices)     { $now[(Get-DeviceKey $d)] = $d }
    foreach ($k in $now.Keys) {
        $n = $now[$k]
        if (-not $was[$k]) { $changes.Add([pscustomobject]@{ Change = "Новий"; IP = $n.IP; Details = "$($n.Role) $k" }) }
        elseif ($was[$k].OpenPorts -ne $n.OpenPorts) { $changes.Add([pscustomobject]@{ Change = "Порти"; IP = $n.IP; Details = "було [$($was[$k].OpenPorts)], стало [$($n.OpenPorts)]" }) }
    }
    foreach ($k in $was.Keys) { if (-not $now[$k]) { $changes.Add([pscustomobject]@{ Change = "Зник"; IP = $was[$k].IP; Details = "$($was[$k].Role) $k" }) } }
}

# ---------- Молекули: ядро = роль, атоми = пристрої, малі атоми = відкриті порти ----------
function ConvertTo-HtmlText($t) { [Net.WebUtility]::HtmlEncode("$t") }
function Format-Num([double]$n) { $n.ToString("0.#", [Globalization.CultureInfo]::InvariantCulture) }
function New-MoleculeSvg($group) {
    $items = @($group.Group); $n = $items.Count
    $R = [Math]::Max(170, $n * 170 / (2 * [Math]::PI)); $c = $R + 110; $w = Format-Num (2 * $c); $cc = Format-Num $c
    $lines = ""; $nodes = ""
    for ($i = 0; $i -lt $n; $i++) {
        $d = $items[$i]; $a = 2 * [Math]::PI * $i / $n - [Math]::PI / 2
        $x = $c + $R * [Math]::Cos($a); $y = $c + $R * [Math]::Sin($a)
        $lines += "<line x1='$cc' y1='$cc' x2='$(Format-Num $x)' y2='$(Format-Num $y)' class='b'/>"
        $pl = @("$($d.OpenPorts)" -split ', ' | Where-Object { $_ }); $m = $pl.Count
        for ($k = 0; $k -lt $m; $k++) {
            $pr = if ($k % 2 -and $m -gt 8) { 74 } else { 54 }
            $b = 2 * [Math]::PI * $k / $m - [Math]::PI / 2
            $px = Format-Num ($x + $pr * [Math]::Cos($b)); $py = Format-Num ($y + $pr * [Math]::Sin($b)); $pt = [int]$pl[$k]
            $cls = if ($highRisk -contains $pt) { "hi" } elseif ($riskText[$pt]) { "mid" } else { "ok" }
            $lines += "<line x1='$(Format-Num $x)' y1='$(Format-Num $y)' x2='$px' y2='$py' class='b'/>"
            $nodes += "<g><title>$(ConvertTo-HtmlText "$pt $($ports[$pt])")</title><circle cx='$px' cy='$py' r='14' class='$cls'/><text x='$px' y='$py' class='p'>$pt</text></g>"
        }
        $label = @($d.NetBIOS, $d.Hostname, $d.UPnP | Where-Object { $_ })[0]
        $nodes += "<g><title>$(ConvertTo-HtmlText "$($d.IP) $label")</title><circle cx='$(Format-Num $x)' cy='$(Format-Num $y)' r='30' class='d'/><text x='$(Format-Num $x)' y='$(Format-Num $y)' class='i'>.$(($d.IP -split '\.')[-1])</text></g>"
    }
    "<figure><figcaption>$(ConvertTo-HtmlText $group.Name): $n</figcaption><svg viewBox='0 0 $w $w' role='img'>$lines<circle cx='$cc' cy='$cc' r='38' class='c'/><text x='$cc' y='$cc' class='i'>$n</text>$nodes</svg></figure>"
}
$groups    = @($devices | Group-Object Role | Sort-Object Count -Descending)
$molecules = ($groups | ForEach-Object { New-MoleculeSvg $_ }) -join "`n"

# ---------- Загальна карта ----------
$worst = @{}
foreach ($r in $risks) {
    if ($r.Level -eq "Високий") { $worst[$r.IP] = "hi" }
    elseif ($r.Level -eq "Перевірити" -and -not $worst[$r.IP]) { $worst[$r.IP] = "mid" }
}
function New-OverviewSvg($allGroups) {
    $gs = @($allGroups | Where-Object { $_.Name -ne "Роутер/шлюз" } | ForEach-Object {
        [pscustomobject]@{ Name = $_.Name; Items = @($_.Group); R = [Math]::Max(58, $_.Count * 38 / (2 * [Math]::PI)) } })
    $total = 0; $maxR = 58
    foreach ($g in $gs) { $total += 2 * $g.R + 80; $maxR = [Math]::Max($maxR, $g.R) }
    $R0 = [Math]::Max($maxR + 120, 1.15 * $total / (2 * [Math]::PI))
    $c = $R0 + $maxR + 65; $w = Format-Num (2 * $c); $cc = Format-Num $c
    $lines = ""; $nodes = ""; $ang = - [Math]::PI / 2
    foreach ($g in $gs) {
        $span = 2 * [Math]::PI * (2 * $g.R + 80) / $total
        $a = $ang + $span / 2; $ang += $span
        $x = $c + $R0 * [Math]::Cos($a); $y = $c + $R0 * [Math]::Sin($a); $fx = Format-Num $x; $fy = Format-Num $y
        $lines += "<line x1='$cc' y1='$cc' x2='$fx' y2='$fy' class='b'/>"
        $n = $g.Items.Count
        $nodes += "<circle cx='$fx' cy='$fy' r='20' class='c'/><text x='$fx' y='$fy' class='i'>$n</text>"
        $nodes += "<text x='$fx' y='$(Format-Num ($y + $g.R + 36))' class='l'>$(ConvertTo-HtmlText $g.Name)</text>"
        for ($i = 0; $i -lt $n; $i++) {
            $d = $g.Items[$i]; $b = 2 * [Math]::PI * $i / $n - [Math]::PI / 2
            $px = Format-Num ($x + $g.R * [Math]::Cos($b)); $py = Format-Num ($y + $g.R * [Math]::Sin($b))
            $cls = if ($worst[$d.IP]) { $worst[$d.IP] } else { "d" }
            $lines += "<line x1='$fx' y1='$fy' x2='$px' y2='$py' class='b'/>"
            $nodes += "<g data-ip='$($d.IP)' tabindex='0' role='button' aria-label='$($d.IP)'><circle cx='$px' cy='$py' r='17' class='$cls'/><text x='$px' y='$py' class='a'>.$(($d.IP -split '\.')[-1])</text></g>"
        }
    }
    "<svg viewBox='0 0 $w $w'>$lines<g data-ip='$gw' tabindex='0' role='button' aria-label='Роутер'><circle cx='$cc' cy='$cc' r='44' class='c'/><text x='$cc' y='$cc' class='i'>Роутер</text></g>$nodes</svg>"
}
$overview = New-OverviewSvg $groups

# ---------- 6. Звіти ----------
Write-Host "6/6 Запис звітів..." -ForegroundColor Yellow
$devices  | Export-Csv "$outDir\devices.csv" -NoTypeInformation -Encoding UTF8
$portRows | Export-Csv "$outDir\ports.csv"   -NoTypeInformation -Encoding UTF8
$risks    | Export-Csv "$outDir\risks.csv"   -NoTypeInformation -Encoding UTF8
[pscustomobject]@{ Date = (Get-Date).ToString("s"); Network = $network; TargetCount = $Targets.Count; MyIP = $myIP; Gateway = $gw
    Devices = $devices; Ports = $portRows.ToArray(); Risks = $risks.ToArray(); Changes = $changes.ToArray() } |
    ConvertTo-Json -Depth 5 | Out-File "$outDir\scan.json" -Encoding UTF8

function ConvertTo-Table($rows, [string]$empty) {
    $rows = @($rows | ForEach-Object { $_ } | Where-Object { $null -ne $_ })     # @(List[object]) падає у PowerShell 5.1
    if ($rows.Count) { "<div class='t'>" + (($rows | ConvertTo-Html -Fragment) -join "`n") + "</div>" } else { "<p>$empty</p>" }
}
$chgEmpty = if ($prevFile) { "Змін від скану $prevFile немає." } else { "Це перший скан цієї мережі, порівнювати ні з чим." }

# Однакові поради об'єднуємо в одну з переліком пристроїв
$order = @{ "Високий" = 0; "Перевірити" = 1; "Довідково" = 2 }
$advice = @($risks | ForEach-Object { $_ } | Group-Object Level, Note | Sort-Object { $order[$_.Group[0].Level] } | ForEach-Object {
    $r0  = $_.Group[0]
    $cls = @{ "Високий" = "hi"; "Перевірити" = "mid"; "Довідково" = "info" }[$r0.Level]
    $ips = @($_.Group | ForEach-Object { $_.IP } | Select-Object -Unique | ForEach-Object { "<button data-ip='$_'>$_</button>" }) -join " "
    "<li class='$cls'><b>$($r0.Level).</b> $(ConvertTo-HtmlText $r0.Note)<br>$ips</li>"
}) -join "`n"
if (-not $advice) { $advice = "<li class='info'>Серед перевірених портів ризикованих не знайдено.</li>" }
$nHigh = @($risks | Where-Object { $_.Level -eq "Високий" }).Count
$nMid  = @($risks | Where-Object { $_.Level -eq "Перевірити" }).Count
$verdict = if ($nHigh) { "<p class='v hi'>Є що виправити: пунктів із високим ризиком: $nHigh</p>" }
           elseif ($nMid) { "<p class='v mid'>Критичного не видно, але варто перевірити пунктів: $nMid</p>" }
           else { "<p class='v ok'>Серед перевірених портів проблем не знайдено</p>" }

$devTable = $devices | Select-Object IP, @{n='Тип';e={$_.Role}}, @{n='Назва';e={ @($_.UPnP, $_.NetBIOS, $_.Hostname, $_.HTTP_Title | Where-Object { $_ })[0] }},
    @{n='Виробник';e={$_.Vendor}}, MAC, @{n='Система (припущення)';e={$_.OS_guess}}, @{n='Відкриті порти';e={$_.OpenPorts}}
$data = [pscustomobject]@{ devices = @($devices); ports = $portRows.ToArray(); risks = $risks.ToArray() } | ConvertTo-Json -Depth 5 -Compress
$data = $data.Replace('<', '\u003c')
$js = @'
const panel = document.getElementById('panel');
function line(label, value) {
  if (value === null || value === undefined || value === '') return;
  const p = document.createElement('p'), b = document.createElement('b');
  b.textContent = label + ': '; p.append(b, String(value)); panel.append(p);
}
function show(ip) {
  const d = DATA.devices.find(x => x.IP === ip);
  if (!d) return;
  panel.replaceChildren();
  const h = document.createElement('h3'); h.textContent = d.IP; panel.append(h);
  line('Тип', d.Role);
  line('Назва', [d.UPnP, d.NetBIOS, d.Hostname].filter(Boolean).join(', '));
  line('Виробник', d.Vendor); line('MAC', d.MAC);
  line('Система (припущення)', d.OS_guess);
  line('Сторінка', d.HTTP_Title);
  const ports = DATA.ports.filter(x => x.IP === ip).map(x => x.Port + ' ' + x.Service);
  line('Відкриті порти', ports.join(', ') || 'не знайдено');
  const notes = [...new Set(DATA.risks.filter(x => x.IP === ip).map(x => x.Note))];
  line('Поради', notes.join('; ') || 'немає');
  document.querySelectorAll('svg [data-ip]').forEach(e => e.classList.toggle('sel', e.dataset.ip === ip));
}
document.addEventListener('click', e => {
  const t = e.target.closest('[data-ip]');
  if (!t) return;
  show(t.dataset.ip);
  if (t.tagName === 'BUTTON') panel.scrollIntoView({ block: 'center' });
});
document.addEventListener('keydown', e => {
  const t = e.target.closest('g[data-ip]');
  if (t && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); show(t.dataset.ip); }
});
document.getElementById('q').addEventListener('input', e => {
  const q = e.target.value.toLowerCase();
  document.querySelectorAll('#dev tr').forEach((r, i) => { r.hidden = i > 0 && !r.textContent.toLowerCase().includes(q); });
});
'@
$html = @"
<!DOCTYPE html><html lang="uk"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Мережа $network</title><style>
body{font:15px/1.45 Segoe UI,Arial,sans-serif;margin:24px auto;padding:0 20px;max-width:1300px;color:#1d2733;background:#fff}
h1{margin-bottom:4px}h2{margin-top:36px}table{border-collapse:collapse}td,th{border:1px solid #cbd3dc;padding:5px 8px;text-align:left;vertical-align:top}th{background:#eef2f6}
.t{overflow-x:auto}.v{font-size:19px;font-weight:600;padding:12px 16px;color:#fff}p.hi{background:#b3261e}p.mid{background:#a86400}p.ok{background:#3d7044}
.map{display:grid;grid-template-columns:minmax(0,1fr) 300px;gap:20px;align-items:start}#panel{position:sticky;top:16px;border:1px solid #cbd3dc;padding:4px 16px 12px;overflow-wrap:anywhere}#panel p{margin:8px 0}
@media(max-width:800px){.map{grid-template-columns:1fr}}
ul.adv{list-style:none;padding:0}.adv li{border:1px solid #cbd3dc;padding:10px 14px;margin:8px 0}li.hi b{color:#b3261e}li.mid b{color:#a86400}
button{font:inherit;font-size:13px;margin:6px 2px 0 0;padding:2px 8px;border:1px solid #9aa7b4;background:#f5f7fa;color:#1d2733;cursor:pointer}
.m{display:flex;flex-wrap:wrap;gap:16px}figure{margin:0;border:1px solid #cbd3dc;padding:10px;flex:1 1 360px;max-width:620px}figcaption{font-weight:600}
svg{width:100%;height:auto}svg text{text-anchor:middle;dominant-baseline:central;fill:#fff}svg text.l{fill:#1d2733;font-size:16px;font-weight:600}
.b{stroke:#9aa7b4;stroke-width:2}circle.c{fill:#1d2733}circle.d{fill:#2563a8}circle.ok{fill:#4b7f52}circle.mid{fill:#a86400}circle.hi{fill:#b3261e}
.i{font-size:16px;font-weight:600}.a{font-size:12px}.p{font-size:9px}g[data-ip]{cursor:pointer}g[data-ip]:focus{outline:none}g.sel circle,g[data-ip]:focus circle{stroke:#1d2733;stroke-width:4}
#q{font:inherit;padding:6px 10px;width:min(360px,100%);margin-bottom:10px;box-sizing:border-box}
</style></head><body>
<h1>Моя мережа $network</h1>
<p>$(Get-Date -Format "yyyy-MM-dd HH:mm"). Пристроїв (адрес): $($devices.Count). Відкритих портів: $($portRows.Count). Роутер: $gw. Цей ПК: $myIP.</p>
$verdict
<h2>Карта мережі</h2><p>Натисни на кружечок, щоб побачити пристрій. Червоний: високий ризик, помаранчевий: перевірити, синій: зауважень немає.</p>
<div class="map"><div>$overview</div><aside id="panel" aria-live="polite"><h3>Пристрій</h3><p>Вибери пристрій на карті.</p></aside></div>
<h2>Що зробити</h2><p>Поради зроблено за зібраними даними (банери, порти, сертифікати) та локальними налаштуваннями цього ПК. Пристрої не атакуються. Посилання на CVE — довідкові: вони означають, що для такого типу пристрою відомі вади, а не що саме цей пристрій зламаний.</p><ul class="adv">$advice</ul>
<h2>Що змінилося</h2>$(ConvertTo-Table ($changes | ForEach-Object { $_ } | Select-Object @{n='Зміна';e={$_.Change}}, IP, @{n='Деталі';e={$_.Details}}) $chgEmpty)
<h2>Пристрої</h2><input id="q" type="search" placeholder="Пошук: IP, назва, виробник, порт" aria-label="Пошук пристроїв"><div id="dev">$(ConvertTo-Table $devTable "Немає.")</div>
<h2>Молекули за типами</h2><p>Центр: тип пристрою. Сині атоми: пристрої. Малі атоми: відкриті порти.</p><div class="m">$molecules</div>
<h2>Усі відкриті порти</h2>$(ConvertTo-Table $portRows "Відкритих портів немає.")
<p>Тип і система є припущеннями за портами, виробником і відповідями. Карта показує логічні групи, а не кабелі. Перевіряються лише поширені TCP-порти. Аналіз ризиків офлайновий і нічого не атакує: він лише зіставляє зібрані дані з відомими проблемами.</p>
<script>const DATA = $data;
$js</script></body></html>
"@
$html | Out-File "$outDir\report.html" -Encoding UTF8
$zip = Join-Path $OutRoot "report_$stamp.zip"
Compress-Archive -Path "$outDir\*" -DestinationPath $zip -Force
if (-not $NoOpen) { Start-Process "$outDir\report.html" }
Write-Host "Готово за $([int]$sw.Elapsed.TotalSeconds) с: $zip" -ForegroundColor Green
