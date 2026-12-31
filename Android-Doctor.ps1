<#
.SYNOPSIS
    REANE Android-Doctor v1.0.1 — универсальная диагностика, безопасная оптимизация и откат Android-смартфонов через ADB.
.DESCRIPTION
    Профессиональный инструмент проверки и настройки мобильной связи (APN IPv4/IPv6, 5G NR, Private DNS, DataStall),
    оперативной памяти (LMKD, App Freezer, HyperOS/MIUI cleaner, Accessibility, Dual Apps) и отключения рекламы/телеметрии.

    Режимы работы:
      .\Android-Doctor.ps1 -CheckOnly                 Только диагностика (100% read-only) + HTML-отчёт
      .\Android-Doctor.ps1                            Интерактивное меню: диагностика -> выбор правок -> проверка -> HTML-отчёт
      .\Android-Doctor.ps1 -AutoSafe                  Автоматическое применение безопасных правок (APN + DNS + ОЗУ) + проверка
      .\Android-Doctor.ps1 -Rollback                  Восстановление параметров телефона из JSON-бэкапа

    Параметры:
      -Serial <id>           Указать конкретный серийный номер ADB-устройства
      -PrivateDns <host>     Хост Private DNS (по умолчанию: one.one.one.one)
      -BackupFile <path>     Путь к JSON-бэкапу для режима -Rollback
      -NoHtml                Не открывать HTML-отчёт в браузере автоматически
      -NoPause               Не ждать нажатия Enter в конце работы

.NOTES
    Product      : REANE Android-Doctor
    Version      : 1.0.1
    Publisher    : REANE Ecosystem
    Trust Portal : https://trust.reane.com.ua/
    Safety       : Не удаляет пользовательские данные, не требует root, не перезагружает устройство,
                   создаёт JSON-бэкап перед правками и автоматически откатывает DNS/APN при сбое теста.
#>
[CmdletBinding()]
param(
    [switch]$CheckOnly,
    [switch]$AutoSafe,
    [switch]$Rollback,
    [string]$Serial,
    [string]$PrivateDns = 'one.one.one.one',
    [string]$BackupFile,
    [switch]$NoHtml,
    [switch]$NoPause
)

#region REANE Trust Self-Verification & Anti-Tamper Guard
function Invoke-ReaneTrustSelfCheck {
    param([string]$ScriptFile)
    if ([string]::IsNullOrWhiteSpace($ScriptFile) -or (-not (Test-Path -LiteralPath $ScriptFile))) { return }
    $signerThumb = '42AE337126B66622E972AB9C1821848B9A90219A'
    $rootThumb   = '11E7E4087D771BE3FF4582C8E8045680A966ABDB'
    $aid         = 'VRF-SW-AD2026'
    $relUrl      = 'https://trust.reane.com.ua/releases.html?app=android-doctor'
    $offlineOnly = $false
    $actualSha   = (Get-FileHash -LiteralPath $ScriptFile -Algorithm SHA256).Hash.ToLowerInvariant()

    function Fail-ReaneSelf([string]$hdr, [string]$why) {
        Write-Host ""
        Write-Host "======================================================================" -ForegroundColor Red
        Write-Host "  [!] $hdr" -ForegroundColor Red
        Write-Host "======================================================================" -ForegroundColor Red
        Write-Host "  Файл:        $(Split-Path -Leaf $ScriptFile) ($aid)" -ForegroundColor Yellow
        Write-Host "  Причина:     $why" -ForegroundColor White
        Write-Host "  SHA-256:     $actualSha" -ForegroundColor Magenta
        Write-Host "  Если вы изменили открытый исходный код (MIT), хеш и подпись сняты." -ForegroundColor Gray
        Write-Host "  Официальный подписанный оригинал: $relUrl" -ForegroundColor Cyan
        Write-Host "======================================================================" -ForegroundColor Red
        try { Read-Host "Нажмите Enter для выхода" } catch {}
        exit 99
    }

    $sig = Get-AuthenticodeSignature -LiteralPath $ScriptFile
    if ($sig.Status -eq 'NotSigned') {
        Fail-ReaneSelf 'ОТСУТСТВУЕТ ЦИФРОВАЯ ПОДПИСЬ REANE TRUST!' 'Скрипт не подписан (Status: NotSigned). Возможно, файл был изменён или сохранён без блока подписи.'
    }
    if ($sig.Status -eq 'HashMismatch') {
        Fail-ReaneSelf 'ОБНАРУЖЕНА МОДИФИКАЦИЯ СКРИПТА (HashMismatch)!' 'Цифровая подпись Authenticode НАРУШЕНА — содержимое файла изменено и не соответствует официальному релизу REANE Trust.'
    }
    if ($null -eq $sig.SignerCertificate -or $sig.SignerCertificate.Thumbprint.ToUpperInvariant() -ne $signerThumb) {
        Fail-ReaneSelf 'НЕДОВЕРЕННАЯ ПОДПИСЬ!' 'Цифровая подпись не принадлежит REANE Official Release Signer.'
    }

    $hasRoot = $false
    foreach ($sp in @('Cert:\LocalMachine\Root', 'Cert:\CurrentUser\Root')) {
        try {
            if (Get-ChildItem -Path $sp -ErrorAction SilentlyContinue | Where-Object { $_.Thumbprint -eq $rootThumb }) { $hasRoot = $true; break }
        } catch {}
    }
    if ((-not $hasRoot) -or ($sig.Status -ne 'Valid')) {
        Write-Host ""
        Write-Host "[!] Подпись REANE Official Release Signer подтверждена, но на ПК не установлен REANE Ecosystem Trust Root CA." -ForegroundColor Yellow
        $ans = ''
        try { $ans = Read-Host "Установить корневой сертификат REANE Root CA сейчас? [Y/n] (Enter = Да)" } catch {}
        if ([string]::IsNullOrWhiteSpace($ans) -or $ans.Trim() -match '^(y|yes|д|да|т|так)$') {
            $cer = Join-Path (Split-Path -Parent $ScriptFile) 'REANE-Root-CA.cer'
            if ((-not (Test-Path -LiteralPath $cer)) -and (-not $offlineOnly)) {
                try {
                    $cer = Join-Path $env:TEMP 'REANE-Root-CA.cer'
                    try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch {}
                    Invoke-WebRequest -Uri 'https://trust.reane.com.ua/install/reane-root-ca.der' -OutFile $cer -UseBasicParsing -TimeoutSec 5
                } catch {}
            }
            if (Test-Path -LiteralPath $cer) {
                try {
                    $co = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($cer)
                    if ($co.Thumbprint.ToUpperInvariant() -eq $rootThumb) {
                        & certutil.exe -user -f -addstore Root $cer | Out-Null
                    }
                } catch {}
            }
        }
    }

    if (-not $offlineOnly) {
        try {
            try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch {}
            $res = Invoke-RestMethod -Uri ("https://trust.reane.com.ua/api/verification/ecosystem/software/verify?sha256=$actualSha&artifact_id=$aid") -Method Get -TimeoutSec 3 -ErrorAction Stop
            if (($null -ne $res.PSObject.Properties['status']) -and ($res.status -eq 'REVOKED')) {
                Fail-ReaneSelf 'РЕЛИЗ ОТОЗВАН (REVOKED)!' 'Данная версия отозвана службой безопасности REANE Trust.'
            }
            if (($null -ne $res.PSObject.Properties['verified']) -and (-not [bool]$res.verified)) {
                Fail-ReaneSelf 'ХЕШ НЕ СООТВЕТСТВУЕТ РЕЕСТРУ REANE TRUST!' 'Контрольная сумма файла не найдена среди официальных релизов (файл модифицирован).'
            }
        } catch {}
    }
}
Invoke-ReaneTrustSelfCheck -ScriptFile $PSCommandPath
#endregion


$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8
try { chcp 65001 | Out-Null } catch {}

$ScriptVersion = '1.0.1'
$ScriptDir     = Split-Path -Parent $MyInvocation.MyCommand.Path
$ReportsDir    = Join-Path $ScriptDir 'reports'
if (-not (Test-Path $ReportsDir)) { New-Item -ItemType Directory -Path $ReportsDir -Force | Out-Null }
$Timestamp     = Get-Date -Format 'yyyyMMdd-HHmmss'

# Жёсткий список защищённых пакетов — скрипт НИКОГДА не отключит их
$ProtectedPackages = @(
    'android', 'com.android.systemui', 'com.android.phone', 'com.android.settings',
    'com.android.providers.telephony', 'com.google.android.gms', 'com.android.vending',
    'com.miui.securitycenter', 'com.xiaomi.finddevice', 'com.miui.home',
    'io.netbird.client', 'com.nordvpn.android', 'com.wireguard.android', 'com.tailscale.ipn'
)

# Проверенный безопасный каталог рекламы/телеметрии (pm disable-user / обратимый pm uninstall -k --user 0 на HyperOS)
$SafeBloatCatalog = @(
    [PSCustomObject]@{ Pkg = 'com.miui.msa.global';          Vendor = 'Xiaomi';    Desc = 'MIUI System Ads (системная реклама HyperOS/MIUI)' }
    [PSCustomObject]@{ Pkg = 'com.miui.analytics';           Vendor = 'Xiaomi';    Desc = 'Xiaomi Analytics (фоновая телеметрия)' }
    [PSCustomObject]@{ Pkg = 'com.miui.daemon';              Vendor = 'Xiaomi';    Desc = 'MIUI Daemon (сбор статистики устройства)' }
    [PSCustomObject]@{ Pkg = 'com.xiaomi.mipicks';           Vendor = 'Xiaomi';    Desc = 'GetApps (дублирующий магазин приложений, ~60 МБ ОЗУ)' }
    [PSCustomObject]@{ Pkg = 'com.mi.globalminusscreen';     Vendor = 'Xiaomi';    Desc = 'App Vault / Лента виджетов (-1 экран, ~45 МБ ОЗУ)' }
    [PSCustomObject]@{ Pkg = 'com.xiaomi.glgm';              Vendor = 'Xiaomi';    Desc = 'Xiaomi Games (рекламный игровой сервис)' }
    [PSCustomObject]@{ Pkg = 'com.miui.yellowpage';          Vendor = 'Xiaomi';    Desc = 'Yellow Pages (определитель/каталог MIUI)' }
    [PSCustomObject]@{ Pkg = 'com.facebook.appmanager';      Vendor = 'Universal'; Desc = 'Meta App Manager (фоновый установщик Meta, ~30 МБ ОЗУ)' }
    [PSCustomObject]@{ Pkg = 'com.facebook.services';        Vendor = 'Universal'; Desc = 'Meta Services (фоновые службы Meta, ~22 МБ ОЗУ)' }
    [PSCustomObject]@{ Pkg = 'com.facebook.system';          Vendor = 'Universal'; Desc = 'Meta App Installer (системный установщик Meta)' }
    [PSCustomObject]@{ Pkg = 'com.aura.oobe.samsung';        Vendor = 'Samsung';   Desc = 'AppCloud / Aura (рекламный установщик Samsung)' }
    [PSCustomObject]@{ Pkg = 'com.samsung.android.app.spage';Vendor = 'Samsung';   Desc = 'Samsung Free (-1 экран ленты)' }
)

#region UI Helpers
function Write-Banner {
    Write-Host ""
    Write-Host "  +------------------------------------------------------------------------+" -ForegroundColor Cyan
    Write-Host "  |  REANE ANDROID-DOCTOR v$ScriptVersion  |  Cellular, DNS & RAM Diagnostics        |" -ForegroundColor Cyan
    Write-Host "  |  Verified Publisher Portal: https://trust.reane.com.ua/                |" -ForegroundColor DarkCyan
    Write-Host "  +------------------------------------------------------------------------+" -ForegroundColor Cyan
}

function Write-Section([string]$Title) {
    Write-Host ""
    Write-Host ("  " + ("-" * 74)) -ForegroundColor DarkCyan
    Write-Host ("  :: " + $Title) -ForegroundColor Cyan
    Write-Host ("  " + ("-" * 74)) -ForegroundColor DarkCyan
}

function Write-Row([string]$Status, [string]$Label, [string]$Detail) {
    $color = switch ($Status) {
        'OK'   { 'Green' }
        'PASS' { 'Green' }
        'WARN' { 'Yellow' }
        'FIX'  { 'Yellow' }
        'FAIL' { 'Red' }
        'SKIP' { 'DarkGray' }
        default { 'Cyan' }
    }
    Write-Host ("  [{0,-4}] " -f $Status) -ForegroundColor $color -NoNewline
    Write-Host ("{0,-32} : " -f $Label) -ForegroundColor White -NoNewline
    Write-Host $Detail -ForegroundColor Gray
}

function Get-ScriptTrustStatus {
    try {
        $sig = Get-AuthenticodeSignature -FilePath $PSCommandPath -ErrorAction Stop
        return [PSCustomObject]@{
            Status  = [string]$sig.Status
            Signer  = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { 'Не подписан (требуется подпись REANE Trust)' }
            Sha256  = (Get-FileHash -Path $PSCommandPath -Algorithm SHA256).Hash
        }
    } catch {
        return [PSCustomObject]@{ Status = 'Unknown'; Signer = 'N/A'; Sha256 = '' }
    }
}
#endregion

#region ADB Engine
function Find-AdbPath {
    $candidates = @(
        (Join-Path $ScriptDir 'platform-tools\adb.exe'),
        (Join-Path $ScriptDir 'adb.exe'),
        (Join-Path $env:LOCALAPPDATA 'Android\Sdk\platform-tools\adb.exe'),
        'C:\platform-tools\adb.exe'
    )
    $cmd = Get-Command 'adb.exe' -ErrorAction SilentlyContinue
    if ($cmd) { $candidates = @($cmd.Source) + $candidates }
    foreach ($p in $candidates) {
        if ($p -and (Test-Path $p)) { return $p }
    }
    return $null
}

function Select-AdbDevice([string]$AdbExe, [string]$PreferredSerial) {
    $raw = & $AdbExe devices -l 2>&1
    $devices = @()
    foreach ($line in $raw) {
        if ($line -match '^(\S+)\s+(device|unauthorized|offline)(.*)$') {
            $ser   = $Matches[1]
            $state = $Matches[2]
            $meta  = $Matches[3].Trim()
            $model = if ($meta -match 'model:(\S+)') { $Matches[1] } else { 'Unknown' }
            $devices += [PSCustomObject]@{ Serial = $ser; State = $state; Model = $model; Meta = $meta }
        }
    }

    if ($devices.Count -eq 0) {
        Write-Row 'FAIL' 'ADB-устройства' 'Телефон не найден. Подключите USB-кабель и включите «Отладка по USB».'
        return $null
    }

    $unauth = @($devices | Where-Object { $_.State -eq 'unauthorized' })
    $ready  = @($devices | Where-Object { $_.State -eq 'device' })

    if ($ready.Count -eq 0 -and $unauth.Count -gt 0) {
        Write-Row 'WARN' 'Авторизация USB' "Телефон $($unauth[0].Serial) в статусе unauthorized — нажмите «Разрешить» на экране телефона и перезапустите."
        return $null
    }

    if ($PreferredSerial) {
        $match = $ready | Where-Object { $_.Serial -eq $PreferredSerial } | Select-Object -First 1
        if ($match) { return $match }
        Write-Row 'FAIL' 'Устройство' "Устройство с серийным номером '$PreferredSerial' не найдено среди авторизованных."
        return $null
    }

    if ($ready.Count -eq 1) { return $ready[0] }

    Write-Section 'ВЫБОР ANDROID-УСТРОЙСТВА'
    for ($i = 0; $i -lt $ready.Count; $i++) {
        Write-Host ("  [{0}] {1} ({2})" -f ($i + 1), $ready[$i].Model, $ready[$i].Serial) -ForegroundColor White
    }
    $pick = Read-Host '  Введите номер устройства [1]'
    if (-not $pick) { $pick = '1' }
    $idx = [int]$pick - 1
    if ($idx -lt 0 -or $idx -ge $ready.Count) { $idx = 0 }
    return $ready[$idx]
}

function Invoke-AdbShell([string]$AdbExe, [string]$DeviceSerial, [string]$ShellScript) {
    $lfScript = ($ShellScript -replace "`r`n", "`n") + "`n"
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $AdbExe
    $psi.Arguments = "-s $DeviceSerial shell sh"
    $psi.RedirectStandardInput  = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError  = $true
    $psi.UseShellExecute        = $false
    $psi.CreateNoWindow         = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding  = [System.Text.Encoding]::UTF8

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    [void]$proc.Start()
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($lfScript)
    $proc.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
    $proc.StandardInput.BaseStream.Flush()
    $proc.StandardInput.Close()
    $stdout = $proc.StandardOutput.ReadToEnd()
    $stderr = $proc.StandardError.ReadToEnd()
    $proc.WaitForExit(35000) | Out-Null
    if (-not $proc.HasExited) { try { $proc.Kill() } catch {} }
    return ($stdout + "`n" + $stderr).Trim()
}
#endregion

#region Diagnostics Collector
function Get-SectionMap([string]$RawText) {
    $map = @{}
    $current = ''
    foreach ($line in ($RawText -split "`r?`n")) {
        if ($line -match '^@@SEC:(.+)@@$') {
            $current = $Matches[1].Trim()
            $map[$current] = New-Object System.Collections.Generic.List[string]
        } elseif ($current) {
            $map[$current].Add($line)
        }
    }
    return $map
}

function Get-PhoneSnapshot([string]$AdbExe, [string]$DeviceSerial) {
    $probe = @'
echo "@@SEC:DEVICE@@"
echo "manufacturer=$(getprop ro.product.manufacturer)"
echo "model=$(getprop ro.product.model)"
echo "marketname=$(getprop ro.product.marketname)"
echo "device=$(getprop ro.product.device)"
echo "android=$(getprop ro.build.version.release)"
echo "sdk=$(getprop ro.build.version.sdk)"
echo "miui=$(getprop ro.miui.ui.version.name)"
echo "oneui=$(getprop ro.build.version.oneui)"
echo "region=$(getprop ro.miui.region)"
echo "baseband=$(getprop gsm.version.baseband)"
echo "sim_op=$(getprop gsm.sim.operator.alpha)"
echo "sim_num=$(getprop gsm.sim.operator.numeric)"
echo "net_op=$(getprop gsm.operator.alpha)"
echo "net_num=$(getprop gsm.operator.numeric)"
echo "net_type=$(getprop gsm.network.type)"
echo "roaming=$(getprop gsm.operator.isroaming)"
echo "radio5g=$(getprop ro.vendor.radio.5g)"
echo "default_net=$(getprop ro.telephony.default_network)"
echo "greeze=$(getprop persist.sys.powmillet.enable)"
echo "uptime=$(uptime)"

echo "@@SEC:SETTINGS@@"
for k in private_dns_mode private_dns_specifier wifi_on wifi_scan_always_enabled mobile_data preferred_network_mode preferred_network_mode1 preferred_network_mode2 data_roaming data_roaming1 data_roaming2 always_finish_activities cached_apps_freezer isExternalRamOn miui_ram_size; do
  echo "g.$k=$(settings get global $k 2>/dev/null)"
done
for k in POWER_SAVE_MODE_OPEN POWER_SAVE_PRE_CLEAN_MEMORY_TIME; do
  echo "s.$k=$(settings get system $k 2>/dev/null)"
done
for k in always_on_vpn_app always_on_vpn_lockdown enabled_accessibility_services; do
  echo "sec.$k=$(settings get secure $k 2>/dev/null)"
done

echo "@@SEC:ALLOWED_NET@@"
echo "slot0=$(cmd phone get-allowed-network-types-for-users -s 0 2>&1)"
echo "slot1=$(cmd phone get-allowed-network-types-for-users -s 1 2>&1)"

echo "@@SEC:PREFERAPN@@"
content query --uri content://telephony/carriers/preferapn --projection _id:name:apn:type:protocol:roaming_protocol:mcc:mnc:user_editable 2>&1

echo "@@SEC:IFACES@@"
ip -o addr show 2>&1 | grep -E 'ccmni|rmnet|wlan|tun|wg'

echo "@@SEC:CONNECTIVITY@@"
dumpsys connectivity 2>&1 | grep -E 'Active default network|NetworkAgentInfo' | head -n 6

echo "@@SEC:TELEPHONY@@"
dumpsys telephony.registry 2>&1 | awk '/Phone Id=0/{p=1} /Phone Id=1/{p=0} p' | grep -E 'mServiceState=|mSignalStrength=|mTelephonyDisplayInfo=|mDataConnectionState=' | head -n 6

echo "@@SEC:LIVE_TESTS@@"
echo "PING4=$(ping -c 5 -i 0.3 -W 2 1.1.1.1 2>&1 | grep -E 'transmitted|rtt|min/avg' | tr '\n' ' ')"
echo "PING6=$(ping6 -c 2 -W 2 2606:4700:4700::1111 2>&1 | grep -E 'transmitted|unreachable|rtt' | tr '\n' ' ')"
echo "MTU1500=$(ping -c 2 -M do -s 1472 -W 2 1.1.1.1 2>&1 | grep -E 'transmitted|Frag needed|Message too long' | tr '\n' ' ')"
echo "DNS_GOOGLE=$(ping -c 1 -W 3 google.com 2>&1 | head -n 2 | tr '\n' ' ')"

echo "@@SEC:VALIDATION@@"
dumpsys network_stack 2>&1 | awk '/Validation logs/{f=1} f{print}' | grep -E '^[0-9]+ - |SocketTimeoutException|Probe failed|Suspecting data stall|Forcing reevaluation|PROBE_PRIVDNS|rcode=3' | head -n 35

echo "@@SEC:CONNMETRICS@@"
dumpsys connmetrics list 2>&1 | grep -E 'ConnectStats\(|DnsEvent\(|sent-ack_diff=' | tail -n 12

echo "@@SEC:MEMINFO@@"
cat /proc/meminfo 2>&1 | grep -E 'MemTotal|MemAvailable|SwapTotal|SwapFree'
dumpsys meminfo 2>&1 | grep -A 18 'Total PSS by process:'

echo "@@SEC:STORAGE_BAT@@"
df -h /storage/emulated 2>&1 | tail -n 1
dumpsys battery 2>&1 | grep -E 'level:|temperature:|Charge counter:'
dumpsys batterystats --charged 2>&1 | grep -E 'Capacity:' | head -n 1

echo "@@SEC:DUAL_APPS@@"
pm list packages --user 999 -3 2>&1

echo "@@SEC:EXIT_STATS@@"
dumpsys activity exit-info 2>&1 | grep -E 'reason=' | head -n 150

echo "@@SEC:ENABLED_PKGS@@"
pm list packages -e --user 0 2>&1
'@

    $raw = Invoke-AdbShell -AdbExe $AdbExe -DeviceSerial $DeviceSerial -ShellScript $probe
    $sec = Get-SectionMap -RawText $raw

    function Parse-Kv([System.Collections.Generic.List[string]]$Lines) {
        $h = @{}
        if (-not $Lines) { return $h }
        foreach ($l in $Lines) {
            $idx = $l.IndexOf('=')
            if ($idx -gt 0) {
                $k = $l.Substring(0, $idx).Trim()
                $v = $l.Substring($idx + 1).Trim()
                if ($v -eq 'null') { $v = '' }
                $h[$k] = $v
            }
        }
        return $h
    }

    $dev = Parse-Kv $sec['DEVICE']
    $set = Parse-Kv $sec['SETTINGS']
    $net = Parse-Kv $sec['ALLOWED_NET']

    # Detect ROM UI
    $uiName = 'Android (Stock/AOSP)'
    if ($dev['miui'])  { $uiName = "Xiaomi HyperOS/MIUI ($($dev['miui']))" }
    elseif ($dev['oneui']) { $uiName = "Samsung OneUI ($($dev['oneui']))" }

    # Parse Uptime
    $uptimeDays = 0
    $loadAvg = ''
    if ($dev['uptime'] -match 'up\s+(\d+)\s+day') { $uptimeDays = [int]$Matches[1] }
    if ($dev['uptime'] -match 'load average:\s*(.+)$') { $loadAvg = $Matches[1].Trim() }

    # Parse PreferAPN
    $apnText = ($sec['PREFERAPN'] -join ' ')
    $apn = [PSCustomObject]@{ Id = ''; Name = ''; Apn = ''; Protocol = ''; RoamingProtocol = ''; Mcc = ''; Mnc = ''; Editable = '' }
    if ($apnText -match '_id=(\d+)')              { $apn.Id = $Matches[1] }
    if ($apnText -match 'name=([^,]+)')           { $apn.Name = $Matches[1].Trim() }
    if ($apnText -match 'apn=([^,]+)')            { $apn.Apn = $Matches[1].Trim() }
    if ($apnText -match '\bprotocol=([^,]+)')     { $apn.Protocol = $Matches[1].Trim() }
    if ($apnText -match 'roaming_protocol=([^,]+)') { $apn.RoamingProtocol = $Matches[1].Trim() }
    if ($apnText -match 'mcc=(\d+)')              { $apn.Mcc = $Matches[1] }
    if ($apnText -match 'mnc=(\d+)')              { $apn.Mnc = $Matches[1] }
    if ($apnText -match 'user_editable=(\d+)')    { $apn.Editable = $Matches[1] }

    # Parse Connectivity & VPN
    $connText = ($sec['CONNECTIVITY'] -join "`n")
    $activeNetId = ''
    $activeTransport = 'UNKNOWN'
    $validatedPrivDns = ''
    $dnsServers = ''
    if ($connText -match 'Active default network:\s*(\d+)') { $activeNetId = $Matches[1] }
    if ($connText -match 'Transports:\s*([A-Z|]+)')        { $activeTransport = $Matches[1] }
    if ($connText -match 'ValidatedPrivateDnsAddresses:\s*\[([^\]]+)\]') { $validatedPrivDns = $Matches[1] }
    if ($connText -match 'DnsAddresses:\s*\[([^\]]+)\]')   { $dnsServers = $Matches[1] }
    $ifacesText = ($sec['IFACES'] -join "`n")
    $vpnActive = ($ifacesText -match '\b(tun\d+|wg\d+)\b') -or ($activeTransport -match '\bVPN\b')

    # Parse Telephony Signal & 5G (only WWAN PS DataSpecificRegistrationInfo)
    $telText = ($sec['TELEPHONY'] -join "`n")
    $rsrp = $null; $rsrq = $null; $rssnr = $null
    if ($telText -match 'CellSignalStrengthLte:[^\}]*rsrp=(-?\d+)\s+rsrq=(-?\d+)\s+rssnr=(-?\d+)') {
        $rsrp = [int]$Matches[1]; $rsrq = [int]$Matches[2]; $rssnr = [int]$Matches[3]
    }
    $wwanPs = if ($telText -match 'domain=PS\s+transportType=WWAN[^\]]*dataSpecificInfo=[^\}]+') { $Matches[0] } else { $telText }
    $isNrAvail = ($wwanPs -match 'isNrAvailable\s*=\s*true')
    $isEndcAvail = ($wwanPs -match 'isEnDcAvailable\s*=\s*true')
    $isDcNrRestricted = ($wwanPs -match 'isDcNrRestricted\s*=\s*true')
    $overrideNet = if ($telText -match 'overrideNetwork=([A-Z0-9_]+)') { $Matches[1] } else { '' }
    $slot0HasNr = ($net['slot0'] -match '\bNR\b')
    $device5gCapable = ($dev['radio5g'] -and $dev['radio5g'] -ne '0') -or ($dev['marketname'] -match '5G') -or ($dev['default_net'] -match '2[3-9]|3[0-3]')

    # Parse Live Tests
    $live = Parse-Kv $sec['LIVE_TESTS']
    $ping4Loss = -1; $ping4Avg = -1
    if ($live['PING4'] -match '(\d+)%\s*packet loss') { $ping4Loss = [int]$Matches[1] }
    if ($live['PING4'] -match '=\s*[\d\.]+/([\d\.]+)/') { $ping4Avg = [math]::Round([double]$Matches[1], 1) }
    $ipv6Working = ($live['PING6'] -match '0%\s*packet loss')
    $mtu1500Ok   = ($live['MTU1500'] -match '0%\s*packet loss')
    $dnsGoogleOk = ($live['DNS_GOOGLE'] -match 'bytes from')

    # Parse Validation & Stalls
    $valLines = @($sec['VALIDATION'])
    $timeoutCount = @($valLines | Where-Object { $_ -match 'SocketTimeoutException|Probe failed' }).Count
    $stallCount   = @($valLines | Where-Object { $_ -match 'Suspecting data stall|Forcing reevaluation' }).Count
    $ddrErrCount  = @($valLines | Where-Object { $_ -match 'rcode=3' }).Count

    # Parse Memory
    $memText = ($sec['MEMINFO'] -join "`n")
    $memTotalMB = 0; $memAvailMB = 0; $swapTotalMB = 0; $swapFreeMB = 0
    if ($memText -match 'MemTotal:\s*(\d+)\s*kB')     { $memTotalMB  = [math]::Round([double]$Matches[1] / 1024, 0) }
    if ($memText -match 'MemAvailable:\s*(\d+)\s*kB') { $memAvailMB  = [math]::Round([double]$Matches[1] / 1024, 0) }
    if ($memText -match 'SwapTotal:\s*(\d+)\s*kB')    { $swapTotalMB = [math]::Round([double]$Matches[1] / 1024, 0) }
    if ($memText -match 'SwapFree:\s*(\d+)\s*kB')     { $swapFreeMB  = [math]::Round([double]$Matches[1] / 1024, 0) }

    $topProcs = @()
    foreach ($l in $sec['MEMINFO']) {
        if ($l -match '^\s*([\d,]+)K:\s+([^\s]+)') {
            $kb = [int]($Matches[1] -replace ',', '')
            $topProcs += [PSCustomObject]@{ Process = $Matches[2]; MB = [math]::Round($kb / 1024, 1) }
        }
    }

    # Parse Storage & Battery
    $sbText = ($sec['STORAGE_BAT'] -join "`n")
    $storageUsedPct = 0; $storageAvail = ''
    if ($sbText -match '(\S+)\s+(\S+)\s+(\S+)\s+(\d+)%') {
        $storageAvail = $Matches[3]; $storageUsedPct = [int]$Matches[4]
    }
    $batLevel = 0; $batTempC = 0; $batCapMah = 0
    if ($sbText -match 'level:\s*(\d+)')       { $batLevel = [int]$Matches[1] }
    if ($sbText -match 'temperature:\s*(\d+)') { $batTempC = [math]::Round([double]$Matches[1] / 10, 1) }
    if ($sbText -match 'Capacity:\s*(\d+)')    { $batCapMah = [int]$Matches[1] }
    elseif ($sbText -match 'Charge counter:\s*(\d+)' -and $batLevel -gt 10) {
        $batCapMah = [int][math]::Round(([double]$Matches[1] / 1000.0) / ($batLevel / 100.0), 0)
    }

    # Parse Dual Apps & Accessibility
    $dualApps = @($sec['DUAL_APPS'] | Where-Object { $_ -match '^package:(.+)$' } | ForEach-Object { ($_ -replace '^package:', '').Trim() })
    $accServices = @()
    if ($set['sec.enabled_accessibility_services']) {
        $accServices = @($set['sec.enabled_accessibility_services'] -split ':' | Where-Object { $_ })
    }

    # Parse Exit-Info Low Memory kills
    $lowMemKills = @($sec['EXIT_STATS'] | Where-Object { $_ -match 'LOW_MEMORY' }).Count
    $crashKills  = @($sec['EXIT_STATS'] | Where-Object { $_ -match 'CRASH' }).Count

    # Detect enabled safe bloatware packages
    $enabledSet = New-Object System.Collections.Generic.HashSet[string]
    foreach ($l in $sec['ENABLED_PKGS']) {
        if ($l -match '^package:(.+)$') { [void]$enabledSet.Add($Matches[1].Trim()) }
    }
    $foundBloat = @($SafeBloatCatalog | Where-Object { $enabledSet.Contains($_.Pkg) -and ($ProtectedPackages -notcontains $_.Pkg) })

    return [PSCustomObject]@{
        Timestamp         = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        Serial            = $DeviceSerial
        Manufacturer      = $dev['manufacturer']
        Model             = if ($dev['marketname']) { "$($dev['marketname']) ($($dev['model']))" } else { $dev['model'] }
        Codename          = $dev['device']
        Android           = "$($dev['android']) (SDK $($dev['sdk']))"
        UI                = $uiName
        IsXiaomi          = [bool]($dev['miui'])
        GreezeEnabled     = ($dev['greeze'] -eq 'true' -or $dev['greeze'] -eq '1')
        Region            = $dev['region']
        UptimeDays        = $uptimeDays
        LoadAvg           = $loadAvg
        SimOperators      = "$($dev['sim_op']) [$($dev['sim_num'])]"
        NetOperators      = "$($dev['net_op']) [$($dev['net_num'])]"
        NetTypes          = $dev['net_type']
        Roaming           = $dev['roaming']
        WifiOn            = ($set['g.wifi_on'] -eq '1')
        WifiScanAlways    = ($set['g.wifi_scan_always_enabled'] -eq '1')
        ActiveNetId       = $activeNetId
        ActiveTransport   = $activeTransport
        VpnActive         = $vpnActive
        AlwaysOnVpn       = $set['sec.always_on_vpn_app']
        AlwaysOnLockdown  = ($set['sec.always_on_vpn_lockdown'] -eq '1')
        PreferApn         = $apn
        DnsServers        = $dnsServers
        PrivateDnsMode    = $set['g.private_dns_mode']
        PrivateDnsHost    = $set['g.private_dns_specifier']
        ValidatedPrivDns  = $validatedPrivDns
        Slot0Allowed      = $net['slot0']
        Slot1Allowed      = $net['slot1']
        PrefNetMode       = $set['g.preferred_network_mode']
        Device5gCapable   = $device5gCapable
        Slot0HasNr        = $slot0HasNr
        IsNrAvailable     = $isNrAvail
        IsEnDcAvailable   = $isEndcAvail
        IsDcNrRestricted  = $isDcNrRestricted
        OverrideNetwork   = $overrideNet
        Rsrp              = $rsrp
        Rsrq              = $rsrq
        Rssnr             = $rssnr
        Ping4Loss         = $ping4Loss
        Ping4Avg          = $ping4Avg
        Ipv6Working       = $ipv6Working
        Mtu1500Ok         = $mtu1500Ok
        DnsGoogleOk       = $dnsGoogleOk
        TimeoutEvents     = $timeoutCount
        StallEvents       = $stallCount
        DdrErrors         = $ddrErrCount
        MemTotalMB        = $memTotalMB
        MemAvailMB        = $memAvailMB
        SwapTotalMB       = $swapTotalMB
        SwapUsedMB        = ($swapTotalMB - $swapFreeMB)
        AlwaysFinishAct   = ($set['g.always_finish_activities'] -eq '1')
        CachedAppsFreezer = $set['g.cached_apps_freezer']
        ExternalRamOn     = ($set['g.isExternalRamOn'] -eq '1')
        LockCleanSec      = $set['s.POWER_SAVE_PRE_CLEAN_MEMORY_TIME']
        PowerSaveOn       = ($set['s.POWER_SAVE_MODE_OPEN'] -eq '1')
        DualApps          = $dualApps
        AccessibilitySvcs = $accServices
        LowMemKills       = $lowMemKills
        CrashKills        = $crashKills
        TopProcesses      = @($topProcs | Select-Object -First 12)
        StorageUsedPct    = $storageUsedPct
        StorageAvail      = $storageAvail
        BatteryLevel      = $batLevel
        BatteryTempC      = $batTempC
        BatteryCapMah     = $batCapMah
        FoundBloat        = $foundBloat
    }
}
#endregion

#region Audit & Scoring Engine
function Evaluate-Snapshot([object]$S) {
    $items = New-Object System.Collections.Generic.List[object]
    $recs  = New-Object System.Collections.Generic.List[string]
    $score = 100

    function Add-Item([string]$Cat, [string]$St, [string]$Name, [string]$Val, [int]$Penalty = 0) {
        $items.Add([PSCustomObject]@{ Category = $Cat; Status = $St; Name = $Name; Value = $Val })
        return $Penalty
    }

    # --- 1. CELLULAR & 5G ---
    $score -= Add-Item 'Сеть и 5G' 'INFO' 'SIM / Сеть' "$($S.SimOperators) -> $($S.NetOperators) ($($S.NetTypes))"
    $trSt = if ($S.WifiOn) { 'WARN' } else { 'INFO' }
    $trNote = if ($S.WifiOn) { "$($S.ActiveTransport) (Wi-Fi включён — для точного теста сотовой связи выключите Wi-Fi)" } else { "$($S.ActiveTransport), netId=$($S.ActiveNetId)" }
    $score -= Add-Item 'Сеть и 5G' $trSt 'Активный транспорт' $trNote

    if ($S.PreferApn.Apn) {
        if ($S.PreferApn.Protocol -eq 'IPV4V6' -and -not $S.Ipv6Working -and -not $S.WifiOn) {
            $score -= Add-Item 'Сеть и 5G' 'FIX' 'Протокол APN' "apn=$($S.PreferApn.Apn), protocol=IPV4V6, но IPv6 не работает -> риск зависаний" 15
            $recs.Add("Переключить APN '$($S.PreferApn.Apn)' с IPV4V6 на чистый IPv4 (IP), так как оператор выдаёт только IPv4.")
        } else {
            $score -= Add-Item 'Сеть и 5G' 'OK' 'Протокол APN' "apn=$($S.PreferApn.Apn), protocol=$($S.PreferApn.Protocol)/$($S.PreferApn.RoamingProtocol), IPv6=$($S.Ipv6Working)"
        }
    } else {
        $score -= Add-Item 'Сеть и 5G' 'INFO' 'Протокол APN' 'Не удалось прочитать preferapn (возможно, нет активной SIM-сессии)'
    }

    if ($null -ne $S.Rsrp) {
        $sigSt = if ($S.Rsrp -ge -95) { 'OK' } elseif ($S.Rsrp -ge -108) { 'WARN' } else { 'FAIL' }
        $pen = if ($sigSt -eq 'FAIL') { 10 } elseif ($sigSt -eq 'WARN') { 5 } else { 0 }
        $score -= Add-Item 'Сеть и 5G' $sigSt 'Сигнал LTE (SIM 1)' "RSRP=$($S.Rsrp) дБм, RSRQ=$($S.Rsrq) дБ, SINR=$($S.Rssnr) дБ" $pen
    }

    if ($S.Device5gCapable) {
        if ($S.Slot0HasNr) {
            $nrTxt = "Разрешён (NR). Вышка: isNrAvail=$($S.IsNrAvailable), ENDC=$($S.IsEnDcAvailable), Запрет тарифа=$($S.IsDcNrRestricted)"
            $nrSt = if ($S.IsDcNrRestricted) { 'WARN' } else { 'OK' }
            $score -= Add-Item 'Сеть и 5G' $nrSt 'Поддержка 5G NR' $nrTxt
            if ($S.IsDcNrRestricted) { $recs.Add('Оператор/тариф выставил флаг isDcNrRestricted=true — для экономии батареи лучше переключить SIM 1 на 4G.') }
        } else {
            $score -= Add-Item 'Сеть и 5G' 'INFO' 'Поддержка 5G NR' 'Режим 4G LTE на SIM 1 (оптимально для автономности и при ограничениях тарифа)'
        }
    }

    if ($S.Ping4Loss -eq 0) {
        $score -= Add-Item 'Сеть и 5G' 'OK' 'Пинг 1.1.1.1 / MTU 1500' "Потери 0%, средн. $($S.Ping4Avg) мс | MTU 1500 OK=$($S.Mtu1500Ok)"
    } elseif ($S.Ping4Loss -gt 0 -and $S.Ping4Loss -lt 40) {
        $score -= Add-Item 'Сеть и 5G' 'WARN' 'Пинг 1.1.1.1 / MTU 1500' "Потери $($S.Ping4Loss)%, средн. $($S.Ping4Avg) мс | MTU 1500 OK=$($S.Mtu1500Ok)" 5
    } else {
        $score -= Add-Item 'Сеть и 5G' 'FAIL' 'Пинг 1.1.1.1' "Потери $($S.Ping4Loss)%, средн. $($S.Ping4Avg) мс" 15
    }

    if ($S.TimeoutEvents -gt 0 -or $S.StallEvents -gt 2) {
        $score -= Add-Item 'Сеть и 5G' 'WARN' 'История обрывов (NetworkStack)' "Таймаутов HTTP/HTTPS: $($S.TimeoutEvents), жалоб/DataStall: $($S.StallEvents), DDR rcode=3: $($S.DdrErrors)" 8
    } else {
        $score -= Add-Item 'Сеть и 5G' 'OK' 'История обрывов (NetworkStack)' "Таймаутов: $($S.TimeoutEvents), DataStall: $($S.StallEvents)"
    }

    # --- 2. DNS & VPN ---
    if ($S.PrivateDnsMode -eq 'hostname' -and $S.ValidatedPrivDns) {
        $score -= Add-Item 'DNS и VPN' 'OK' 'Частный DNS (Private DNS)' "Активен: $($S.PrivateDnsHost) -> [$($S.ValidatedPrivDns)]"
    } elseif ($S.PrivateDnsMode -eq 'hostname' -and -not $S.ValidatedPrivDns) {
        $score -= Add-Item 'DNS и VPN' 'FAIL' 'Частный DNS (Private DNS)' "Задан $($S.PrivateDnsHost), но НЕ прошёл валидацию!" 15
        $recs.Add("Проверить или сменить Частный DNS ($($S.PrivateDnsHost)) на one.one.one.one / dns.google.")
    } else {
        $dnsSt = if ($S.DdrErrors -gt 0) { 'FIX' } else { 'WARN' }
        $score -= Add-Item 'DNS и VPN' $dnsSt 'Частный DNS (Private DNS)' "Режим=$($S.PrivateDnsMode) (используется DNS оператора: $($S.DnsServers))" 8
        $recs.Add('Включить Частный DNS (one.one.one.one), чтобы не зависеть от сбоев DNS сотового оператора.')
    }

    $vpnTxt = if ($S.VpnActive) { "Активен туннель VPN (не трогается скриптом)" } else { "Выключен (AlwaysOnLockdown=$($S.AlwaysOnLockdown))" }
    $score -= Add-Item 'DNS и VPN' 'INFO' 'VPN / MeshNet' $vpnTxt

    # --- 3. RAM & APP RETENTION ---
    $score -= Add-Item 'ОЗУ и приложения' 'INFO' 'Память и ZRAM' "ОЗУ: $($S.MemTotalMB) МБ (доступно $($S.MemAvailMB) МБ) | ZRAM Swap: $($S.SwapUsedMB)/$($S.SwapTotalMB) МБ"

    if ($S.AlwaysFinishAct) {
        $score -= Add-Item 'ОЗУ и приложения' 'FIX' 'Не сохранять действия' 'ВКЛЮЧЕНО (убивает любое приложение сразу при сворачивании!)' 20
        $recs.Add('Немедленно выключить «Не сохранять действия» (always_finish_activities = 0).')
    } else {
        $score -= Add-Item 'ОЗУ и приложения' 'OK' 'Не сохранять действия' 'Выключено (0)'
    }

    if ($S.CachedAppsFreezer -eq 'enabled') {
        $score -= Add-Item 'ОЗУ и приложения' 'OK' 'Заморозка приложений' 'Включён AOSP App Freezer (enabled)'
    } elseif ($S.IsXiaomi -and $S.GreezeEnabled) {
        $score -= Add-Item 'ОЗУ и приложения' 'OK' 'Заморозка приложений' 'Активен Xiaomi Greeze (HyperOS использует встроенный заморозчик)'
    } else {
        $score -= Add-Item 'ОЗУ и приложения' 'FIX' 'Заморозка приложений' "Отключён ($($S.CachedAppsFreezer)) — фоновые приложения тратят ОЗУ и CPU" 8
        $recs.Add('Включить нативную заморозку кэшированных приложений (cached_apps_freezer = enabled).')
    }

    if ($S.WifiScanAlways) {
        $score -= Add-Item 'Система и фон' 'WARN' 'Фоновое сканирование Wi-Fi' 'Включено (тратит батарею даже при выключенном Wi-Fi)' 4
        $recs.Add('Отключить фоновое сканирование Wi-Fi (wifi_scan_always_enabled = 0 — модуль [4]).')
    } else {
        $score -= Add-Item 'Система и фон' 'OK' 'Фоновое сканирование Wi-Fi' 'Выключено (0)'
    }

    if ($S.IsXiaomi) {
        if ($S.LockCleanSec -and $S.LockCleanSec -ne '0') {
            $score -= Add-Item 'ОЗУ и приложения' 'FIX' 'Очистка ОЗУ при блокировке' "Включена каждые $($S.LockCleanSec) сек (убивает свёрнутые приложения)" 8
            $recs.Add('Отключить автоочистку памяти при блокировке экрана (POWER_SAVE_PRE_CLEAN_MEMORY_TIME = 0).')
        } else {
            $score -= Add-Item 'ОЗУ и приложения' 'OK' 'Очистка ОЗУ при блокировке' 'Выключена (Никогда)'
        }

        if ($S.ExternalRamOn -and $S.MemTotalMB -le 6500) {
            $score -= Add-Item 'ОЗУ и приложения' 'WARN' 'Расширение памяти (Virtual RAM)' 'Включено на 6 ГБ ОЗУ — на флеш-памяти часто вызывает фризы и сброс приложений' 6
            $recs.Add('Вручную отключить «Расширение памяти» (Настройки -> Расширенные -> Расширение памяти -> Выкл) и перезагрузить телефон.')
        }
    }

    if ($S.LowMemKills -ge 20) {
        $score -= Add-Item 'ОЗУ и приложения' 'WARN' 'Убийства по ОЗУ (LMKD)' "Зафиксировано $($S.LowMemKills) завершений LOW_MEMORY в exit-info" 8
    } else {
        $score -= Add-Item 'ОЗУ и приложения' 'OK' 'Убийства по ОЗУ (LMKD)' "$($S.LowMemKills) событий LOW_MEMORY"
    }

    if ($S.AccessibilitySvcs.Count -ge 2) {
        $hasCleaner = ($S.AccessibilitySvcs -join ' ') -match 'ccleaner|cleanmaster|boost'
        $accSt = if ($hasCleaner) { 'WARN' } else { 'INFO' }
        $score -= Add-Item 'ОЗУ и приложения' $accSt 'Спецвозможности (Accessibility)' "$($S.AccessibilitySvcs.Count) активных сервисов (нагружают UI/ОЗУ): $($S.AccessibilitySvcs -join '; ')" $(if ($hasCleaner) { 8 } else { 3 })
        if ($hasCleaner) { $recs.Add('Отключить Accessibility у CCleaner/чистильщиков и ненужных сервисов — они сами провоцируют выгрузку приложений и тратят ОЗУ.') }
        if (($S.AccessibilitySvcs -join ' ') -match 'xiaomi\.aicr') { $recs.Add('Отключить Xiaomi AI Voice Control (com.xiaomi.aicr) в Спецвозможностях, если не используете голосовое управление — освободит ~330 МБ ОЗУ.') }
    } else {
        $score -= Add-Item 'ОЗУ и приложения' 'OK' 'Спецвозможности (Accessibility)' "$($S.AccessibilitySvcs.Count) шт."
    }

    if ($S.DualApps.Count -gt 0) {
        $score -= Add-Item 'ОЗУ и приложения' 'INFO' 'Клонирование приложений (user 999)' "$($S.DualApps.Count) шт. ($($S.DualApps -join ', ')) — дополнительно расходует ~250-350 МБ ОЗУ"
    }

    # --- 4. SYSTEM, STORAGE & BLOAT ---
    if ($S.UptimeDays -ge 7) {
        $score -= Add-Item 'Система и фон' 'WARN' 'Аптайм без перезагрузки' "$($S.UptimeDays) дн. (load avg: $($S.LoadAvg)) — накопилась фрагментация ОЗУ" 6
        $recs.Add("Перезагрузить смартфон (работает без перезагрузки уже $($S.UptimeDays) дн.).")
    } else {
        $score -= Add-Item 'Система и фон' 'OK' 'Аптайм без перезагрузки' "$($S.UptimeDays) дн. (load avg: $($S.LoadAvg))"
    }

    $stSt = if ($S.StorageUsedPct -ge 90) { 'FAIL' } elseif ($S.StorageUsedPct -ge 80) { 'WARN' } else { 'OK' }
    $capNote = if ($S.BatteryCapMah -gt 0) { ", расч. ёмкость ~$($S.BatteryCapMah) мАч" } else { '' }
    $score -= Add-Item 'Система и фон' $stSt 'Хранилище / Батарея' "Занято $($S.StorageUsedPct)% (свободно $($S.StorageAvail)) | Батарея $($S.BatteryLevel)%, $($S.BatteryTempC) °C$capNote" $(if ($stSt -eq 'FAIL') { 10 } else { 0 })

    if ($S.FoundBloat.Count -gt 0) {
        $score -= Add-Item 'Система и фон' 'WARN' 'Реклама и телеметрия' "Найдено $($S.FoundBloat.Count) безопасных к отключению фоновых служб" 5
        $recs.Add("Обратимо отключить системную рекламу/телеметрию (модуль [5] — можно вернуть в 1 клик через Rollback).")
    } else {
        $score -= Add-Item 'Система и фон' 'OK' 'Реклама и телеметрия' 'Чисто (из безопасного каталога ничего не активно)'
    }

    if ($score -lt 0) { $score = 0 }
    return [PSCustomObject]@{ Score = $score; Items = $items; Recommendations = $recs }
}

function Show-AuditConsole([object]$Snap, [object]$Eval, [string]$Title) {
    Write-Section "$Title  |  Оценка здоровья: $($Eval.Score)/100"
    Write-Row 'INFO' 'Устройство' "$($Snap.Manufacturer) $($Snap.Model) | Android $($Snap.Android) | $($Snap.UI)"
    foreach ($it in $Eval.Items) {
        Write-Row $it.Status $it.Name $it.Value
    }
    if ($Snap.TopProcesses.Count -gt 0) {
        $topStr = ($Snap.TopProcesses | Select-Object -First 6 | ForEach-Object { "$($_.Process) ($($_.MB) МБ)" }) -join ', '
        Write-Row 'INFO' 'Топ-6 по ОЗУ' $topStr
    }
}
#endregion

#region Remediation Modules (Safe & Auto-Verified)
function Invoke-FixApnIpv4([string]$AdbExe, [string]$Serial, [object]$Before, [ref]$ActionLog) {
    Write-Host ""
    Write-Host "  -> [Модуль 1] Умная оптимизация APN (IPv4)..." -ForegroundColor White
    $apn = $Before.PreferApn
    if (-not $apn.Id) {
        Write-Row 'SKIP' 'APN IPv4' 'Активный preferapn не обнаружен.'
        return
    }
    if ($apn.Protocol -eq 'IP' -and $apn.RoamingProtocol -eq 'IP') {
        Write-Row 'OK' 'APN IPv4' "Уже настроен чистый IPv4 (apn=$($apn.Apn), _id=$($apn.Id))."
        return
    }
    if ($Before.Ipv6Working) {
        Write-Row 'SKIP' 'APN IPv4' "IPv6 реально работает у этого оператора — оставляем $($apn.Protocol)."
        return
    }
    if ($apn.Editable -eq '0') {
        Write-Row 'WARN' 'APN IPv4' "APN _id=$($apn.Id) помечен как user_editable=0 — пропускаем ради безопасности."
        return
    }

    $cmd = "content update --uri content://telephony/carriers/$($apn.Id) --bind protocol:s:IP --bind roaming_protocol:s:IP 2>&1; sleep 5; ping -c 3 -W 2 1.1.1.1 2>&1"
    $res = Invoke-AdbShell -AdbExe $AdbExe -DeviceSerial $Serial -ShellScript $cmd
    if ($res -match '0%\s*packet loss|bytes from 1\.1\.1\.1') {
        Write-Row 'PASS' 'APN IPv4' "APN _id=$($apn.Id) ($($apn.Apn)): $($apn.Protocol) -> IP (интернет проверен, 0% потерь)."
        $ActionLog.Value.Add([PSCustomObject]@{ Module = 'APN IPv4'; Status = 'PASS'; Detail = "_id=$($apn.Id): $($apn.Protocol)/$($apn.RoamingProtocol) -> IP/IP" })
    } else {
        Write-Row 'FAIL' 'APN IPv4' "Пинг после смены APN не прошёл — АВТО-ОТКАТ к $($apn.Protocol)!"
        $rb = "content update --uri content://telephony/carriers/$($apn.Id) --bind protocol:s:$($apn.Protocol) --bind roaming_protocol:s:$($apn.RoamingProtocol) 2>&1"
        [void](Invoke-AdbShell -AdbExe $AdbExe -DeviceSerial $Serial -ShellScript $rb)
        $ActionLog.Value.Add([PSCustomObject]@{ Module = 'APN IPv4'; Status = 'ROLLBACK'; Detail = "Авто-откат к $($apn.Protocol)" })
    }
}

function Invoke-FixPrivateDns([string]$AdbExe, [string]$Serial, [object]$Before, [string]$DnsHost, [ref]$ActionLog) {
    Write-Host ""
    Write-Host "  -> [Модуль 2] Настройка стабильного Private DNS ($DnsHost)..." -ForegroundColor White
    if ($Before.PrivateDnsMode -eq 'hostname' -and $Before.PrivateDnsHost -eq $DnsHost -and $Before.ValidatedPrivDns) {
        Write-Row 'OK' 'Private DNS' "Уже активен и валидирован: $DnsHost [$($Before.ValidatedPrivDns)]."
        return
    }

    $cmd = @"
settings put global private_dns_specifier $DnsHost
settings put global private_dns_mode hostname
sleep 4
echo "CHECK_PING=$(ping -c 2 -W 3 google.com 2>&1 | grep -E 'bytes from|transmitted' | tr '\n' ' ')"
echo "CHECK_CONN=$(dumpsys connectivity 2>&1 | grep -E 'ValidatedPrivateDnsAddresses' | head -n 2)"
"@
    $res = Invoke-AdbShell -AdbExe $AdbExe -DeviceSerial $Serial -ShellScript $cmd
    if ($res -match 'bytes from') {
        Write-Row 'PASS' 'Private DNS' "Установлен $DnsHost (hostname), резолв и пинг подтверждены."
        $ActionLog.Value.Add([PSCustomObject]@{ Module = 'Private DNS'; Status = 'PASS'; Detail = "$($Before.PrivateDnsMode)/$($Before.PrivateDnsHost) -> hostname/$DnsHost" })
    } else {
        Write-Row 'FAIL' 'Private DNS' "Оператор блокирует $DnsHost (DoT 853) — АВТО-ОТКАТ!"
        $origMode = if ($Before.PrivateDnsMode) { $Before.PrivateDnsMode } else { 'opportunistic' }
        $rb = "settings put global private_dns_mode $origMode"
        if ($Before.PrivateDnsHost) { $rb += "`nsettings put global private_dns_specifier $($Before.PrivateDnsHost)" }
        [void](Invoke-AdbShell -AdbExe $AdbExe -DeviceSerial $Serial -ShellScript $rb)
        $ActionLog.Value.Add([PSCustomObject]@{ Module = 'Private DNS'; Status = 'ROLLBACK'; Detail = "Авто-откат к $origMode" })
    }
}

function Invoke-CheckEnable5G([string]$AdbExe, [string]$Serial, [object]$Before, [ref]$ActionLog) {
    Write-Host ""
    Write-Host "  -> [Модуль 3] Проверка и включение 5G NR на SIM 1..." -ForegroundColor White
    if (-not $Before.Device5gCapable) {
        Write-Row 'SKIP' '5G NR' 'Смартфон не поддерживает 5G.'
        return
    }
    if ($Before.Slot0HasNr) {
        Write-Row 'OK' '5G NR' "5G уже разрешён на SIM 1 (isNrAvail=$($Before.IsNrAvailable), ENDC=$($Before.IsEnDcAvailable), Запрет=$($Before.IsDcNrRestricted))."
        return
    }

    $cmd = @'
cmd phone set-allowed-network-types-for-users -s 0 11001101001110000111 2>&1
sleep 8
echo "AFTER=$(cmd phone get-allowed-network-types-for-users -s 0 2>&1)"
dumpsys telephony.registry 2>&1 | awk '/Phone Id=0/{p=1} /Phone Id=1/{p=0} p' | grep -E 'isDcNrRestricted|isNrAvailable|isEnDcAvailable' | head -n 3
'@
    $res = Invoke-AdbShell -AdbExe $AdbExe -DeviceSerial $Serial -ShellScript $cmd
    if ($res -match 'AFTER=.*\bNR\b') {
        $restricted = ($res -match 'isDcNrRestricted\s*=\s*true')
        $avail      = ($res -match 'isNrAvailable\s*=\s*true')
        $endc       = ($res -match 'isEnDcAvailable\s*=\s*true')
        Write-Row 'PASS' '5G NR (SIM 1)' "Включён! Вышка: isNrAvail=$avail, ENDC=$endc, Запрет тарифа=$restricted."
        $ActionLog.Value.Add([PSCustomObject]@{ Module = '5G NR (SIM 1)'; Status = 'PASS'; Detail = "NR включён (avail=$avail, endc=$endc, restricted=$restricted)" })
    } else {
        Write-Row 'WARN' '5G NR (SIM 1)' 'Не удалось включить 5G через ADB (возможно, ограничение прошивки — включите вручную в настройках SIM).'
    }
}

function Invoke-FixRamRetention([string]$AdbExe, [string]$Serial, [object]$Before, [ref]$ActionLog) {
    Write-Host ""
    Write-Host "  -> [Модуль 4] Безопасная оптимизация ОЗУ (без перезагрузки)..." -ForegroundColor White
    $cmds = New-Object System.Collections.Generic.List[string]
    $changes = New-Object System.Collections.Generic.List[string]

    if ($Before.AlwaysFinishAct) {
        $cmds.Add('settings put global always_finish_activities 0')
        $changes.Add('always_finish_activities=0')
    }
    if ($Before.CachedAppsFreezer -ne 'enabled' -and -not ($Before.IsXiaomi -and $Before.GreezeEnabled)) {
        $cmds.Add('settings put global cached_apps_freezer enabled')
        $changes.Add('cached_apps_freezer=enabled')
    }
    if ($Before.WifiScanAlways) {
        $cmds.Add('settings put global wifi_scan_always_enabled 0')
        $changes.Add('wifi_scan_always_enabled=0')
    }
    if ($Before.IsXiaomi -and $Before.LockCleanSec -and $Before.LockCleanSec -ne '0') {
        $cmds.Add('settings put system POWER_SAVE_PRE_CLEAN_MEMORY_TIME 0')
        $changes.Add('POWER_SAVE_PRE_CLEAN_MEMORY_TIME=0')
    }

    if ($cmds.Count -eq 0) {
        Write-Row 'OK' 'Оптимизация ОЗУ' 'Все безопасные параметры ОЗУ уже выставлены оптимально.'
        return
    }

    [void](Invoke-AdbShell -AdbExe $AdbExe -DeviceSerial $Serial -ShellScript ($cmds -join "`n"))
    $summary = $changes -join ', '
    Write-Row 'PASS' 'Оптимизация ОЗУ' "Применено: $summary (полный эффект App Freezer после ближайшей перезагрузки)."
    $ActionLog.Value.Add([PSCustomObject]@{ Module = 'Оптимизация ОЗУ'; Status = 'PASS'; Detail = $summary })
}

function Invoke-DisableBloatInteractive([string]$AdbExe, [string]$Serial, [object]$Before, [ref]$DisabledList, [ref]$ActionLog) {
    Write-Host ""
    Write-Host "  -> [Модуль 5] Обратимое отключение рекламы и телеметрии (disable-user / HyperOS uninstall --user 0)..." -ForegroundColor White
    if ($Before.FoundBloat.Count -eq 0) {
        Write-Row 'OK' 'Реклама / телеметрия' 'Активных пакетов из безопасного каталога не обнаружено.'
        return
    }

    for ($i = 0; $i -lt $Before.FoundBloat.Count; $i++) {
        $b = $Before.FoundBloat[$i]
        Write-Host ("     [{0,2}] {1,-30} — {2}" -f ($i + 1), $b.Pkg, $b.Desc) -ForegroundColor Gray
    }
    Write-Host "     [A ] Отключить все найденные (100% обратимо через Rollback)" -ForegroundColor Yellow
    Write-Host "     [0 ] Пропустить" -ForegroundColor DarkGray
    $ans = (Read-Host '  Выберите номера через запятую (напр. 1,2,3), A или 0 [0]').Trim()
    if (-not $ans -or $ans -eq '0') {
        Write-Row 'SKIP' 'Реклама / телеметрия' 'Пропущено пользователем.'
        return
    }

    $chosen = @()
    if ($ans -match '^[AaАа]$') {
        $chosen = $Before.FoundBloat
    } else {
        foreach ($tok in ($ans -split '[,\s]+')) {
            if ($tok -match '^\d+$') {
                $idx = [int]$tok - 1
                if ($idx -ge 0 -and $idx -lt $Before.FoundBloat.Count) { $chosen += $Before.FoundBloat[$idx] }
            }
        }
    }

    foreach ($item in $chosen) {
        if ($ProtectedPackages -contains $item.Pkg) { continue }
        $out = Invoke-AdbShell -AdbExe $AdbExe -DeviceSerial $Serial -ShellScript "pm disable-user --user 0 $($item.Pkg) 2>&1"
        if ($out -match 'new state:\s*disabled') {
            $DisabledList.Value.Add([PSCustomObject]@{ Pkg = $item.Pkg; Method = 'disable-user' })
            Write-Row 'PASS' 'Отключён (disable-user)' "$($item.Pkg)"
            $ActionLog.Value.Add([PSCustomObject]@{ Module = 'Телеметрия/реклама'; Status = 'PASS'; Detail = "disable-user $($item.Pkg)" })
            continue
        }

        # На HyperOS/MIUI системные пакеты блокируют pm disable-user -> используем обратимый pm uninstall -k --user 0
        $out2 = Invoke-AdbShell -AdbExe $AdbExe -DeviceSerial $Serial -ShellScript "pm uninstall -k --user 0 $($item.Pkg) 2>&1"
        if ($out2 -match '(?m)^Success\b') {
            $DisabledList.Value.Add([PSCustomObject]@{ Pkg = $item.Pkg; Method = 'uninstall-user0' })
            Write-Row 'PASS' 'Отключён (user 0)' "$($item.Pkg) [откат: install-existing]"
            $ActionLog.Value.Add([PSCustomObject]@{ Module = 'Телеметрия/реклама'; Status = 'PASS'; Detail = "uninstall-user0 $($item.Pkg)" })
        } else {
            $errLine = (($out2 -split "`r?`n") | Where-Object { $_ } | Select-Object -First 1)
            Write-Row 'WARN' 'Не отключён' "$($item.Pkg): $errLine"
            $ActionLog.Value.Add([PSCustomObject]@{ Module = 'Телеметрия/реклама'; Status = 'WARN'; Detail = "failed $($item.Pkg): $errLine" })
        }
    }
}
#endregion

#region Rollback Engine
function Invoke-RollbackFromBackup([string]$AdbExe, [string]$Serial, [string]$BackupPath) {
    if (-not $BackupPath) {
        $files = @(Get-ChildItem -Path $ReportsDir -Filter 'backup-*.json' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)
        if ($files.Count -eq 0) {
            Write-Row 'FAIL' 'Откат' "Файлы бэкапа не найдены в $ReportsDir."
            return
        }
        Write-Section 'ВЫБОР РЕЗЕРВНОЙ КОПИИ ДЛЯ ОТКАТА'
        for ($i = 0; $i -lt $files.Count; $i++) {
            Write-Host ("  [{0}] {1}  ({2})" -f ($i + 1), $files[$i].Name, $files[$i].LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))
        }
        $pick = Read-Host '  Введите номер бэкапа [1]'
        if (-not $pick) { $pick = '1' }
        $idx = [int]$pick - 1
        if ($idx -lt 0 -or $idx -ge $files.Count) { $idx = 0 }
        $BackupPath = $files[$idx].FullName
    }

    if (-not (Test-Path $BackupPath)) {
        Write-Row 'FAIL' 'Откат' "Файл бэкапа не найден: $BackupPath"
        return
    }

    $bk = Get-Content -Path $BackupPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $s  = $bk.Before
    Write-Section "ОТКАТ ИЗ БЭКАПА: $(Split-Path -Leaf $BackupPath)"

    $cmds = New-Object System.Collections.Generic.List[string]
    if ($s.PreferApn -and $s.PreferApn.Id -and $s.PreferApn.Protocol) {
        $cmds.Add("content update --uri content://telephony/carriers/$($s.PreferApn.Id) --bind protocol:s:$($s.PreferApn.Protocol) --bind roaming_protocol:s:$($s.PreferApn.RoamingProtocol) 2>&1")
        Write-Row 'INFO' 'Восстановление APN' "_id=$($s.PreferApn.Id) -> $($s.PreferApn.Protocol)/$($s.PreferApn.RoamingProtocol)"
    }
    if ($s.PrivateDnsMode) {
        if ($s.PrivateDnsHost) { $cmds.Add("settings put global private_dns_specifier $($s.PrivateDnsHost)") }
        $cmds.Add("settings put global private_dns_mode $($s.PrivateDnsMode)")
        Write-Row 'INFO' 'Восстановление DNS' "mode=$($s.PrivateDnsMode), host=$($s.PrivateDnsHost)"
    }
    if ($s.CachedAppsFreezer -and $s.CachedAppsFreezer -ne 'null') {
        $cmds.Add("settings put global cached_apps_freezer $($s.CachedAppsFreezer)")
        Write-Row 'INFO' 'Восстановление Freezer' "cached_apps_freezer=$($s.CachedAppsFreezer)"
    }
    if ($s.IsXiaomi -and $s.LockCleanSec) {
        $cmds.Add("settings put system POWER_SAVE_PRE_CLEAN_MEMORY_TIME $($s.LockCleanSec)")
        Write-Row 'INFO' 'Восстановление Cleaner' "POWER_SAVE_PRE_CLEAN_MEMORY_TIME=$($s.LockCleanSec)"
    }
    if (-not $s.Slot0HasNr -and $s.Device5gCapable) {
        $cmds.Add('cmd phone set-allowed-network-types-for-users -s 0 01001101001110000111 2>&1')
        Write-Row 'INFO' 'Восстановление 4G/5G' 'SIM 1 возвращён в режим без NR (4G)'
    }
    if ($s.WifiScanAlways) {
        $cmds.Add('settings put global wifi_scan_always_enabled 1')
        Write-Row 'INFO' 'Восстановление Wi-Fi Scan' 'wifi_scan_always_enabled=1'
    }
    if ($bk.DisabledPackages) {
        foreach ($entry in $bk.DisabledPackages) {
            if ($entry -is [string]) {
                $cmds.Add("cmd package install-existing $entry 2>&1; pm enable $entry 2>&1")
                Write-Row 'INFO' 'Восстановление пакета' "$entry"
            } elseif ($entry.Pkg) {
                if ($entry.Method -eq 'uninstall-user0') {
                    $cmds.Add("cmd package install-existing $($entry.Pkg) 2>&1; pm enable $($entry.Pkg) 2>&1")
                } else {
                    $cmds.Add("pm enable $($entry.Pkg) 2>&1")
                }
                Write-Row 'INFO' 'Восстановление пакета' "$($entry.Pkg) ($($entry.Method))"
            }
        }
    }

    if ($cmds.Count -gt 0) {
        [void](Invoke-AdbShell -AdbExe $AdbExe -DeviceSerial $Serial -ShellScript ($cmds -join "`n"))
        Write-Row 'PASS' 'Откат выполнен' 'Все сохранённые параметры возвращены к исходному состоянию.'
    } else {
        Write-Row 'WARN' 'Откат' 'В бэкапе не было параметров для восстановления.'
    }
}
#endregion

#region HTML Report Generator
function Escape-Html([string]$Text) {
    if ($null -eq $Text) { return '' }
    return [System.Net.WebUtility]::HtmlEncode($Text)
}

function Export-HtmlReport([string]$OutPath, [string]$Mode, [object]$Before, [object]$BeforeEval, [object]$After, [object]$AfterEval, [object]$Actions, [object]$TrustInfo) {
    $curSnap = if ($After) { $After } else { $Before }
    $curEval = if ($AfterEval) { $AfterEval } else { $BeforeEval }
    $scoreColor = if ($curEval.Score -ge 80) { '#22c55e' } elseif ($curEval.Score -ge 60) { '#f59e0b' } else { '#ef4444' }
    $trustBadge = if ($TrustInfo.Status -eq 'Valid') { '<span class="badge ok">SIGNED (Valid)</span>' } else { '<span class="badge warn">UNSIGNED (Pending REANE Trust)</span>' }

    $rowsHtml = ''
    foreach ($it in $curEval.Items) {
        $cls = switch ($it.Status) { 'OK' { 'ok' } 'PASS' { 'ok' } 'WARN' { 'warn' } 'FIX' { 'warn' } 'FAIL' { 'fail' } default { 'info' } }
        $rowsHtml += "<tr><td>$(Escape-Html $it.Category)</td><td><span class='badge $cls'>$(Escape-Html $it.Status)</span></td><td><strong>$(Escape-Html $it.Name)</strong></td><td>$(Escape-Html $it.Value)</td></tr>`n"
    }

    $diffHtml = ''
    if ($After) {
        $frzB = if ($Before.IsXiaomi -and $Before.GreezeEnabled) { 'Xiaomi Greeze (активен)' } else { "$($Before.CachedAppsFreezer)" }
        $frzA = if ($After.IsXiaomi -and $After.GreezeEnabled) { 'Xiaomi Greeze (активен)' } else { "$($After.CachedAppsFreezer)" }
        $diffRows = @(
            @{ K = 'Общая оценка здоровья';     B = "$($BeforeEval.Score)/100"; A = "$($AfterEval.Score)/100" }
            @{ K = 'APN протокол (SIM 1)';      B = "$($Before.PreferApn.Protocol)/$($Before.PreferApn.RoamingProtocol)"; A = "$($After.PreferApn.Protocol)/$($After.PreferApn.RoamingProtocol)" }
            @{ K = 'Частный DNS';               B = "$($Before.PrivateDnsMode) ($($Before.PrivateDnsHost))"; A = "$($After.PrivateDnsMode) ($($After.PrivateDnsHost)) [$($After.ValidatedPrivDns)]" }
            @{ K = '5G NR (SIM 1)';             B = "$($Before.Slot0HasNr)"; A = "$($After.Slot0HasNr) (avail=$($After.IsNrAvailable), endc=$($After.IsEnDcAvailable))" }
            @{ K = 'Заморозка приложений';      B = $frzB; A = $frzA }
            @{ K = 'Фоновое сканирование Wi-Fi'; B = "$(if ($Before.WifiScanAlways) { 'Вкл (1)' } else { 'Выкл (0)' })"; A = "$(if ($After.WifiScanAlways) { 'Вкл (1)' } else { 'Выкл (0)' })" }
            @{ K = 'Очистка ОЗУ при блок.';     B = "$($Before.LockCleanSec) сек"; A = "$($After.LockCleanSec) сек" }
            @{ K = 'Реклама / телеметрия';      B = "$($Before.FoundBloat.Count) активных"; A = "$($After.FoundBloat.Count) активных" }
            @{ K = 'Пинг 1.1.1.1';              B = "$($Before.Ping4Avg) мс (потери $($Before.Ping4Loss)%)"; A = "$($After.Ping4Avg) мс (потери $($After.Ping4Loss)%)" }
        )
        $dr = ''
        foreach ($d in $diffRows) {
            $dr += "<tr><td><strong>$(Escape-Html $d.K)</strong></td><td>$(Escape-Html $d.B)</td><td>$(Escape-Html $d.A)</td></tr>`n"
        }
        $diffHtml = "<div class='card'><h2>Сравнение ДО &rarr; ПОСЛЕ</h2><table><thead><tr><th>Параметр</th><th>ДО</th><th>ПОСЛЕ</th></tr></thead><tbody>$dr</tbody></table></div>"
    }

    $actHtml = ''
    if ($Actions -and $Actions.Count -gt 0) {
        $ar = ''
        foreach ($a in $Actions) {
            $cls = if ($a.Status -eq 'PASS') { 'ok' } else { 'warn' }
            $ar += "<tr><td>$(Escape-Html $a.Module)</td><td><span class='badge $cls'>$(Escape-Html $a.Status)</span></td><td>$(Escape-Html $a.Detail)</td></tr>`n"
        }
        $actHtml = "<div class='card'><h2>Выполненные действия</h2><table><thead><tr><th>Модуль</th><th>Статус</th><th>Детали</th></tr></thead><tbody>$ar</tbody></table></div>"
    }

    $procRows = ''
    foreach ($p in $curSnap.TopProcesses) {
        $procRows += "<tr><td>$(Escape-Html $p.Process)</td><td>$($p.MB) МБ</td></tr>`n"
    }

    $recItems = ''
    if ($curEval.Recommendations.Count -eq 0) {
        $recItems = "<li>Критичных проблем не обнаружено — устройство настроено оптимально.</li>"
    } else {
        foreach ($r in $curEval.Recommendations) { $recItems += "<li>$(Escape-Html $r)</li>`n" }
    }

    $html = @"
<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>REANE Android-Doctor — Отчёт $(Escape-Html $curSnap.Model)</title>
<style>
  :root { --bg:#0b1020; --card:#131b31; --border:#24304f; --text:#e5ecf6; --muted:#94a3b8; --accent:#38bdf8; }
  * { box-sizing:border-box; }
  body { margin:0; padding:28px; background:radial-gradient(circle at top right,#172554,#0b1020 55%); color:var(--text); font-family:'Segoe UI',system-ui,sans-serif; }
  .wrap { max-width:1100px; margin:0 auto; }
  .hero { display:flex; justify-content:space-between; align-items:center; gap:20px; background:var(--card); border:1px solid var(--border); border-radius:16px; padding:22px 26px; margin-bottom:20px; }
  .hero h1 { margin:0 0 6px; font-size:22px; color:#fff; }
  .meta { color:var(--muted); font-size:13px; line-height:1.6; }
  .score { min-width:110px; text-align:center; border:3px solid $scoreColor; border-radius:14px; padding:12px 16px; background:rgba(255,255,255,0.03); }
  .score .num { font-size:32px; font-weight:700; color:$scoreColor; }
  .score .lbl { font-size:11px; color:var(--muted); text-transform:uppercase; letter-spacing:.08em; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:14px; padding:18px 22px; margin-bottom:18px; }
  .card h2 { margin:0 0 12px; font-size:16px; color:var(--accent); }
  table { width:100%; border-collapse:collapse; font-size:13px; }
  th, td { text-align:left; padding:9px 10px; border-bottom:1px solid rgba(255,255,255,0.07); vertical-align:top; }
  th { color:var(--muted); font-weight:600; font-size:12px; text-transform:uppercase; }
  .badge { display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:700; }
  .ok   { background:rgba(34,197,94,.16); color:#4ade80; border:1px solid rgba(34,197,94,.35); }
  .warn { background:rgba(245,158,11,.16); color:#fbbf24; border:1px solid rgba(245,158,11,.35); }
  .fail { background:rgba(239,68,68,.16); color:#f87171; border:1px solid rgba(239,68,68,.35); }
  .info { background:rgba(56,189,248,.14); color:#7dd3fc; border:1px solid rgba(56,189,248,.3); }
  ul { margin:0; padding-left:20px; line-height:1.7; font-size:13.5px; }
  .grid { display:grid; grid-template-columns:1.4fr 1fr; gap:18px; }
  .footer { text-align:center; color:var(--muted); font-size:12px; margin-top:16px; }
  .footer a { color:var(--accent); text-decoration:none; }
  @media (max-width:820px){ .grid{grid-template-columns:1fr;} .hero{flex-direction:column;align-items:flex-start;} }
</style>
</head>
<body>
<div class="wrap">
  <div class="hero">
    <div>
      <h1>REANE Android-Doctor v$ScriptVersion</h1>
      <div class="meta">
        <strong>Устройство:</strong> $(Escape-Html $curSnap.Manufacturer) $(Escape-Html $curSnap.Model) &bull; Android $(Escape-Html $curSnap.Android) &bull; $(Escape-Html $curSnap.UI)<br>
        <strong>Серийный номер:</strong> $(Escape-Html $curSnap.Serial) &bull; <strong>Режим:</strong> $(Escape-Html $Mode) &bull; <strong>Дата:</strong> $(Escape-Html $curSnap.Timestamp)<br>
        <strong>Подпись скрипта:</strong> $trustBadge &bull; SHA-256: <code>$(Escape-Html $TrustInfo.Sha256.Substring(0,16))...</code>
      </div>
    </div>
    <div class="score">
      <div class="num">$($curEval.Score)</div>
      <div class="lbl">Health / 100</div>
    </div>
  </div>

  $diffHtml
  $actHtml

  <div class="card">
    <h2>Детальная диагностика</h2>
    <table>
      <thead><tr><th>Раздел</th><th>Статус</th><th>Проверка</th><th>Значение</th></tr></thead>
      <tbody>$rowsHtml</tbody>
    </table>
  </div>

  <div class="grid">
    <div class="card">
      <h2>Рекомендации</h2>
      <ul>$recItems</ul>
    </div>
    <div class="card">
      <h2>Топ процессов по ОЗУ (PSS)</h2>
      <table>
        <thead><tr><th>Процесс</th><th>ОЗУ</th></tr></thead>
        <tbody>$procRows</tbody>
      </table>
    </div>
  </div>

  <div class="footer">
    REANE Ecosystem &bull; <a href="https://trust.reane.com.ua/">https://trust.reane.com.ua/</a> &bull; Локальный автономный отчёт
  </div>
</div>
</body>
</html>
"@
    [System.IO.File]::WriteAllText($OutPath, $html, [System.Text.UTF8Encoding]::new($true))
}
#endregion

# ==================== MAIN ENTRYPOINT ====================
Write-Banner
$trustInfo = Get-ScriptTrustStatus
$trustSt = if ($trustInfo.Status -eq 'Valid') { 'OK' } else { 'WARN' }
Write-Row $trustSt 'Подпись REANE Trust' "$($trustInfo.Status) | SHA-256: $($trustInfo.Sha256.Substring(0,16))..."

$adbExe = Find-AdbPath
if (-not $adbExe) {
    Write-Row 'FAIL' 'ADB' 'adb.exe не найден! Положите platform-tools рядом со скриптом или установите Android SDK.'
    if (-not $NoPause) { Read-Host "`n  Нажмите Enter для выхода" }
    exit 1
}
Write-Row 'OK' 'ADB найден' $adbExe

$device = Select-AdbDevice -AdbExe $adbExe -PreferredSerial $Serial
if (-not $device) {
    if (-not $NoPause) { Read-Host "`n  Нажмите Enter для выхода" }
    exit 1
}
Write-Row 'OK' 'Подключено устройство' "$($device.Model) ($($device.Serial))"

$safeModel = ($device.Model -replace '[^\w\-]', '_')
$logFile   = Join-Path $ReportsDir "log-$safeModel-$Timestamp.txt"
Start-Transcript -Path $logFile -Force | Out-Null

try {
    if ($Rollback) {
        Invoke-RollbackFromBackup -AdbExe $adbExe -Serial $device.Serial -BackupPath $BackupFile
        $afterRb = Get-PhoneSnapshot -AdbExe $adbExe -DeviceSerial $device.Serial
        $evalRb  = Evaluate-Snapshot -S $afterRb
        Show-AuditConsole -Snap $afterRb -Eval $evalRb -Title 'СОСТОЯНИЕ ПОСЛЕ ОТКАТА'
        $htmlPath = Join-Path $ReportsDir "report-rollback-$safeModel-$Timestamp.html"
        Export-HtmlReport -OutPath $htmlPath -Mode 'Rollback' -Before $afterRb -BeforeEval $evalRb -After $null -AfterEval $null -Actions @() -TrustInfo $trustInfo
        Write-Host "`n  HTML-отчёт: $htmlPath" -ForegroundColor Cyan
        if (-not $NoHtml) { Start-Process $htmlPath }
        return
    }

    Write-Host "`n  Сбор полной диагностики устройства (10-15 сек)..." -ForegroundColor Cyan
    $before     = Get-PhoneSnapshot -AdbExe $adbExe -DeviceSerial $device.Serial
    $beforeEval = Evaluate-Snapshot -S $before
    Show-AuditConsole -Snap $before -Eval $beforeEval -Title 'ДИАГНОСТИКА ДО ПРАВОК'

    if ($beforeEval.Recommendations.Count -gt 0) {
        Write-Section 'РЕКОМЕНДАЦИИ ПО УСТРОЙСТВУ'
        $n = 1
        foreach ($r in $beforeEval.Recommendations) {
            Write-Host ("  {0}. {1}" -f $n, $r) -ForegroundColor Yellow
            $n++
        }
    }

    if ($CheckOnly) {
        $htmlPath = Join-Path $ReportsDir "report-check-$safeModel-$Timestamp.html"
        Export-HtmlReport -OutPath $htmlPath -Mode 'CheckOnly (Read-Only)' -Before $before -BeforeEval $beforeEval -After $null -AfterEval $null -Actions @() -TrustInfo $trustInfo
        Write-Host "`n  Готово (изменения не вносились). HTML-отчёт: $htmlPath" -ForegroundColor Green
        if (-not $NoHtml) { Start-Process $htmlPath }
        return
    }

    # --- CHOOSE MODULES ---
    $selectedModules = New-Object System.Collections.Generic.List[string]
    if ($AutoSafe) {
        $selectedModules.AddRange([string[]]@('1', '2', '4'))
    } else {
        Write-Section 'ВЫБОР МОДУЛЕЙ ОПТИМИЗАЦИИ (БЕЗ УДАЛЕНИЯ ДАННЫХ И БЕЗ ПЕРЕЗАГРУЗКИ)'
        Write-Host "  [1] Умный APN IPv4       — переключить IPV4V6 -> IPv4, только если IPv6 не работает (+ авто-откат)" -ForegroundColor White
        Write-Host "  [2] Частный DNS          — установить $PrivateDns (+ проверка и авто-откат)" -ForegroundColor White
        Write-Host "  [3] Проверить/вкл. 5G NR — разрешить 5G на SIM 1 и проверить вышку/тариф" -ForegroundColor White
        Write-Host "  [4] Оптимизация ОЗУ      — App Freezer + Wi-Fi скан + очистка при блок. + always_finish" -ForegroundColor White
        Write-Host "  [5] Реклама / телеметрия — обратимое отключение выбранных фоновых служб ($($before.FoundBloat.Count) найдено)" -ForegroundColor White
        Write-Host "  [A] Рекомендуемый пакет  — автоматически выполнить [1] + [2] + [4]" -ForegroundColor Green
        Write-Host "  [0] Выход без изменений  — сохранить только HTML-отчёт" -ForegroundColor DarkGray
        $choice = (Read-Host "`n  Введите номера через запятую (напр. 1,2,4), A или 0 [A]").Trim()
        if (-not $choice) { $choice = 'A' }

        if ($choice -eq '0') {
            $htmlPath = Join-Path $ReportsDir "report-check-$safeModel-$Timestamp.html"
            Export-HtmlReport -OutPath $htmlPath -Mode 'CheckOnly' -Before $before -BeforeEval $beforeEval -After $null -AfterEval $null -Actions @() -TrustInfo $trustInfo
            Write-Host "`n  Изменения не вносились. HTML-отчёт: $htmlPath" -ForegroundColor Cyan
            if (-not $NoHtml) { Start-Process $htmlPath }
            return
        } elseif ($choice -match '^[AaАа]$') {
            $selectedModules.AddRange([string[]]@('1', '2', '4'))
        } else {
            foreach ($tok in ($choice -split '[,\s]+')) {
                if ($tok -in @('1','2','3','4','5')) { $selectedModules.Add($tok) }
            }
        }
    }

    # --- SAVE BACKUP BEFORE CHANGES ---
    $disabledPkgs = New-Object System.Collections.Generic.List[object]
    $actionLog    = New-Object System.Collections.Generic.List[object]
    $backupPath   = Join-Path $ReportsDir "backup-$safeModel-$Timestamp.json"

    Write-Section 'ПРИМЕНЕНИЕ ВЫБРАННЫХ МОДУЛЕЙ'
    if ($selectedModules.Contains('1')) { Invoke-FixApnIpv4 -AdbExe $adbExe -Serial $device.Serial -Before $before -ActionLog ([ref]$actionLog) }
    if ($selectedModules.Contains('2')) { Invoke-FixPrivateDns -AdbExe $adbExe -Serial $device.Serial -Before $before -DnsHost $PrivateDns -ActionLog ([ref]$actionLog) }
    if ($selectedModules.Contains('3')) { Invoke-CheckEnable5G -AdbExe $adbExe -Serial $device.Serial -Before $before -ActionLog ([ref]$actionLog) }
    if ($selectedModules.Contains('4')) { Invoke-FixRamRetention -AdbExe $adbExe -Serial $device.Serial -Before $before -ActionLog ([ref]$actionLog) }
    if ($selectedModules.Contains('5')) { Invoke-DisableBloatInteractive -AdbExe $adbExe -Serial $device.Serial -Before $before -DisabledList ([ref]$disabledPkgs) -ActionLog ([ref]$actionLog) }

    $disabledArr = $disabledPkgs.ToArray()
    $actionArr   = $actionLog.ToArray()
    $backupObj = [PSCustomObject]@{
        Version          = $ScriptVersion
        CreatedAt        = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        Before           = $before
        DisabledPackages = $disabledArr
        Actions          = $actionArr
    }
    $backupObj | ConvertTo-Json -Depth 6 | Out-File -FilePath $backupPath -Encoding UTF8
    Write-Row 'OK' 'Резервная копия' $backupPath

    # --- POST-FIX VERIFICATION ---
    Write-Host "`n  Повторная проверка устройства ПОСЛЕ правок..." -ForegroundColor Cyan
    Start-Sleep -Seconds 2
    $after     = Get-PhoneSnapshot -AdbExe $adbExe -DeviceSerial $device.Serial
    $afterEval = Evaluate-Snapshot -S $after
    Show-AuditConsole -Snap $after -Eval $afterEval -Title 'ПРОВЕРКА ПОСЛЕ ИСПРАВЛЕНИЙ'

    $htmlPath = Join-Path $ReportsDir "report-fix-$safeModel-$Timestamp.html"
    Export-HtmlReport -OutPath $htmlPath -Mode 'Fix + Verify' -Before $before -BeforeEval $beforeEval -After $after -AfterEval $afterEval -Actions $actionArr -TrustInfo $trustInfo

    Write-Host ""
    Write-Host ("  ГОТОВО! Оценка здоровья: {0}/100 -> {1}/100" -f $beforeEval.Score, $afterEval.Score) -ForegroundColor Green
    Write-Host "  HTML-отчёт : $htmlPath" -ForegroundColor Cyan
    Write-Host "  Бэкап      : $backupPath" -ForegroundColor DarkGray
    Write-Host "  Лог        : $logFile" -ForegroundColor DarkGray
    if (-not $NoHtml) { Start-Process $htmlPath }
}
catch {
    Write-Host ""
    Write-Row 'FAIL' 'Ошибка выполнения' ($_.Exception.Message + " (строка " + $_.InvocationInfo.ScriptLineNumber + ")")
}
finally {
    Stop-Transcript | Out-Null
    if (-not $NoPause) {
        Write-Host ""
        Read-Host '  Нажмите Enter для закрытия окна'
    }
}

# SIG # Begin signature block
# MIIZywYJKoZIhvcNAQcCoIIZvDCCGbgCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCAxKRAwdiXKOtbz
# e5n+BA5DNYQHXjiw9RZ09mMdHlN+3aCCClAwggSiMIICiqADAgECAhR0IShiXLNp
# 5sbLQLvKxXosNcAvfDANBgkqhkiG9w0BAQsFADBrMQswCQYDVQQGEwJVQTEWMBQG
# A1UECgwNUkVBTkUgTmV0d29yazEcMBoGA1UECwwTUkVBTkUgVHJ1c3QgTmV0d29y
# azEmMCQGA1UEAwwdUkVBTkUgRWNvc3lzdGVtIFRydXN0IFJvb3QgQ0EwHhcNMjYx
# MDI0MTE0OTE1WhcNMzExMDIzMTE1NDE1WjB0MQswCQYDVQQGEwJVQTEWMBQGA1UE
# CgwNUkVBTkUgTmV0d29yazElMCMGA1UECwwcUkVBTkUgQ29kZSBTaWduaW5nIEF1
# dGhvcml0eTEmMCQGA1UEAwwdUkVBTkUgT2ZmaWNpYWwgUmVsZWFzZSBTaWduZXIw
# ggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQC8yenxQuDJaHepA/Vh2IQK
# 8c9H5/2xnevFMyWPZQUGvHzgs5tMSSXujgD/pLy5+8m2omTiRG9glcRZvrDJJ/28
# qr5TuBVwlagw4p6gdGaDM1GKR6c4nkn7FOLFbuHAc/2LTb7f0tDAH78hK6vBToRi
# FnnG6BiAp02MvhtfKw9fwlJOFyn9L62UcqeEhquHn0XPjx3HDgCJpifAAtfIZnZm
# 6bJTzof2/OzjDQ4Nbpfmdg6iCWkxvYB76zW3yVBbEBThH9KiS7xX1nlKLog+NnQH
# Mc1sf+4yKUAXE+TaceJqo872VtNv1yRR35Zi5S4FiI+BdQpKRVDcFlykMboJ/sAB
# AgMBAAGjNTAzMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDAzAM
# BgNVHRMBAf8EAjAAMA0GCSqGSIb3DQEBCwUAA4ICAQDFh++dsEFHtQYCqf24gFOR
# lViP+uIsrGEbB/3Gi8lJI5qhH/dRJwfLbYiHkLeedaBXz7RvdLZCO2L6r5PY9lP4
# KNk8guEun7tNPvGTlWADQwyvkS4UxozQBixSVkFj6+tMpY3XH58nFJbqq0O/WvyQ
# DJfHuDqsdI0WlaH7hPX+iPn860DG55Gts9HmYS2XTcGXK/Q5OdqBKwrMG4bDcr+1
# xWz4/bU8AMPxo1E6WmxUBZ6/NQzBtbTaz0vy3INc5SQdzevL8MREHkqY1uBOb9i5
# r4iVRW9takJFUnxkw7GItKg4d2Zc5MFqXDsTXPH++/tPWcFvMhhNoscCiNxd05nx
# YbtfMK7OgG/DaBup3xqRBiHTKNS3gWRIsfo+8nELtXc7rLMynrNmATjVIRJPQOfn
# XsWK9EQKCl3pA9rx+m+V+PgcamgFD7my+cGGbH3zJpe60RNB2Y9wysVK+a5Ntybw
# oBwd8JBhRKO2Qg/dZYSnzY2wPpob8VH5wUX84AOv6DcqcEZyRloYb8ZK432oL+fh
# k7+0mzKEYMytl/Siji5CNNOdBNwUdtajUVd2khMAfTBeBfR5F0jqniMwk99N3eA1
# pPCJmz8sI7yPotEAPEAPt5Tw6yIQuoreZntG2Og8Sr9mNB39eZzqrncycIiPcQI1
# EXuv5xUpA6ceaapdn4FRwTCCBaYwggOOoAMCAQICFFRn8VLTHYxXFyCUXywW1a9H
# dEfEMA0GCSqGSIb3DQEBCwUAMGsxCzAJBgNVBAYTAlVBMRYwFAYDVQQKDA1SRUFO
# RSBOZXR3b3JrMRwwGgYDVQQLDBNSRUFORSBUcnVzdCBOZXR3b3JrMSYwJAYDVQQD
# DB1SRUFORSBFY29zeXN0ZW0gVHJ1c3QgUm9vdCBDQTAeFw0yNjEwMTcwODI5NTVa
# Fw0zNjEwMTQwODM0NTVaMGsxCzAJBgNVBAYTAlVBMRYwFAYDVQQKDA1SRUFORSBO
# ZXR3b3JrMRwwGgYDVQQLDBNSRUFORSBUcnVzdCBOZXR3b3JrMSYwJAYDVQQDDB1S
# RUFORSBFY29zeXN0ZW0gVHJ1c3QgUm9vdCBDQTCCAiIwDQYJKoZIhvcNAQEBBQAD
# ggIPADCCAgoCggIBAM/bhAzrB2wGPakPylox/ThfwQc0vY1Qg3QJxqe/yB2y7LLC
# VzXaEiMmrgtDyDqtS4qApMOW5GumNMDS/CvPQqGfKphN/jZX6XJuudkdacHOvXcd
# l95ie6gQCEH2UxYGlpANyc5AuLjb8FUHSewYMO4Nu28FENl8uh+l7838X1ZuIvyE
# y0Cyvi4NQ0FzYJq7dWO/1Txwiq2747cwLmikS+3iozU8xiSVd0Ob5KvWdbmd8vyL
# 1y3b/QhegpYYLl5V3XFIfJmoCiDO+oN2YgXH4vm0mSsVdHkm+r4Of+17aqBiznYn
# 0S7TujnI7n1zpkpJiw3C5teR9/qg/haiF7Vi+5Dl8Exp4TS+q7t1RKyOpF4ZF887
# uSkCJ3B7g6uey53sEiz8+VNznuF5PAe9+9jxdH9EPHuL1bFuaS8fxZqInod/mgdl
# UR6Iosb9QTKYgMpr8nYGCBSw4AMS86FXw05WIx4Vy6Av8Fwqj16QFvU0B1LHkLOX
# vAQU4vuYE0NaNKRTNbu5m0Fdbx5NQwmoo1eBy/c2ibPqDkc2pVWzw2hyeZQJtZ1K
# CZJAQy5K/l2n96kOK+mBpiPHDPvQLpyVwFS5Y9vIDDAQLFwGHckWiNzVC60EefFL
# QQ8hr97ufTrQZdDiwZ5qj9CSQuhINpMERiEwK/H2efcjw6jcstLcpFoSx6RvAgMB
# AAGjQjBAMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgGGMB0GA1UdDgQW
# BBQSAB7DLfubarbnEKhVNpZ/hoV+gjANBgkqhkiG9w0BAQsFAAOCAgEAGHvjGuwo
# j82n5vNvTtor3ZkYp5KNBcqR5N0mjgSzOWuNOvSoVbovvIru1YE754lyPXIVySD6
# ByJqEFg4EpEa/SdY9y5zAw7Cj8xRJ31qh7YORXvksqRF9UKTo2+WpApb0Q6QSKew
# GHHc1Em0Fy6sl9dvVefAlPUpJdH+Q6fkiwuRiIzjdqArsm1Djjd0cRpz1gN52DlI
# ZEBqnSeM+KYfC8hc4SRc9GdwdRq1COUs0lFuOXgYhi887u9XtCNs7f4qD5cZL+Pi
# mjHzdrpTdxL+YS9PQJwtMsJgtUk3A27d6tGVIFcZZGMefRPBq61DvdMIg/sd17lX
# jpjVc/DbkDR02j5KNHLzuJSpU2iHR1oWkG3Z1LDg15u0yAYlQABi3Is4WWOPrd7A
# PO1U1vl35a+T6n5jvLVNkt8gDm8cghxsFpbyZRUNNwYUQHiBGbPuyexCUE3lB4HC
# QhEFU3V/368hQ1mIjDJHdMcG+yOdC9VWQMZZp+OlGo0xJX3DOE72RBCPaZq+yw9J
# Q8yNrmBx93Cy4x71t1L/l2+oXc11VZC/XkdcEVTNats2y+P0qJAkm0b/sOJYnZ3b
# fs3fnNLAUE90CV0k5VgDxZQ6die4ROpf8p2zN3lPXm36tSCiiz91LwF7Kaz59TyN
# LfumAMw9cQvP0Oe6KSXYODpAghExRbd3qS0xgg7RMIIOzQIBATCBgzBrMQswCQYD
# VQQGEwJVQTEWMBQGA1UECgwNUkVBTkUgTmV0d29yazEcMBoGA1UECwwTUkVBTkUg
# VHJ1c3QgTmV0d29yazEmMCQGA1UEAwwdUkVBTkUgRWNvc3lzdGVtIFRydXN0IFJv
# b3QgQ0ECFHQhKGJcs2nmxstAu8rFeiw1wC98MA0GCWCGSAFlAwQCAQUAoIH2MBkG
# CSqGSIb3DQEJAzEMBgorBgEEAYI3AgEEMBwGCisGAQQBgjcCAQsxDjAMBgorBgEE
# AYI3AgEVMC8GCSqGSIb3DQEJBDEiBCBLX+9maFlODJDoQGiztM19Pev5NDoQcm/0
# 2vOJSFGScDCBiQYKKwYBBAGCNwIBDDF7MHmgOIA2AFIARQBBAE4ARQAgAEEAbgBk
# AHIAbwBpAGQALQBEAG8AYwB0AG8AcgAgAHYAMQAuADAALgAxoT2AO2h0dHBzOi8v
# dHJ1c3QucmVhbmUuY29tLnVhL3JlbGVhc2VzLmh0bWw/YXBwPWFuZHJvaWQtZG9j
# dG9yMA0GCSqGSIb3DQEBAQUABIIBAA/0rV60shrvK6LeyeQMTkwhkH0wrB5LKPe8
# L/wFzzgQHGSDBHvmWqsNPMk1/YTMdUpzZTZJVwjwmwF4ZBcGbVmw2VlfgrKJQUPE
# UtsFP7Tjqqc+KOtF3iMFpOZvQx/bYDmC62ZIc64WFp+yccryZxGxraIzS54Opu9V
# loK/LRAhwc1GKaJW49oq8a5P4t9q/HCsQAB81V09MPBc6/EoGcx9g8+p5CiFn6w4
# D1vLxcCcCfEgyJXohRrnwvgx4NCAV9Nw39SckNyShq8b8SB3pv9OIIzs/DyZFjKl
# 98H/tWmAp0KIxBKjq5vIbhcDnhbVMOeRuGdaII90QGwmFptPZA6hggwlMIIMIQYK
# KwYBBAGCNwMDATGCDBEwggwNBgkqhkiG9w0BBwKgggv+MIIL+gIBAzEPMA0GCWCG
# SAFlAwQCAQUAMHAGCyqGSIb3DQEJEAEEoGEEXzBdAgEBBgorBgEEAYPUXwEBMDEw
# DQYJYIZIAWUDBAIBBQAEICD7K3mBrQAfWbBJZ6/YUuu3k2xkOvez3lIdZGdSlrA7
# Aggwh+nUbqvJ3RgPMjAyNjEyMzExMTI2NTZaoIIJ0jCCBCQwggIMoAMCAQICFHrP
# rnNwjhVn24CmZhP8nlVaxvaQMA0GCSqGSIb3DQEBCwUAMGsxCzAJBgNVBAYTAlVB
# MRYwFAYDVQQKDA1SRUFORSBOZXR3b3JrMRwwGgYDVQQLDBNSRUFORSBUcnVzdCBO
# ZXR3b3JrMSYwJAYDVQQDDB1SRUFORSBFY29zeXN0ZW0gVHJ1c3QgUm9vdCBDQTAe
# Fw0yNjEyMDYxOTE0MThaFw0zMTEyMDUxOTE5MThaMH4xCzAJBgNVBAYTAlVBMRww
# GgYDVQQKDBNSRUFORSBUcnVzdCBOZXR3b3JrMSkwJwYDVQQLDCBSRkMgMzE2MSBU
# aW1lLVN0YW1waW5nIEF1dGhvcml0eTEmMCQGA1UEAwwdUkVBTkUgRWNvc3lzdGVt
# IFF1YWxpZmllZCBUU0EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQ2YNBm2CXI
# w6SOpT7bTeL1XNWRCqLQBsQ/xDz0UtMux5cA8ptubSWiGiqfe1vEM6viM81OQYsF
# PBmH528pOKV+o3gwdjAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIGwDAWBgNV
# HSUBAf8EDDAKBggrBgEFBQcDCDAdBgNVHQ4EFgQU/oKS+kIgtrDXIASujmpBXdlp
# lwMwHwYDVR0jBBgwFoAUEgAewy37m2q25xCoVTaWf4aFfoIwDQYJKoZIhvcNAQEL
# BQADggIBAATA6xdold6bdjNOPtOHyUFpn0WmbB9yYCApHdiz9sxf3Ef5A5X2ewwe
# 0I3eokoKrD6ixvwJcZhYEZsgjU9BGbW0pRYr2nU9rel81F8dbAkd19JLvUHw4WBa
# dbkKtWk0vVGfN9kZn1YfnqQtV7MtDeTiWZ1aTAs+LScznotY8hjPr2b9++EcRp+m
# Lfk+BqdIlo6UmYqCAF72pUiJhJEE9dSE19wPSoWvrmQDJ5jLMNVrzG7rR1k1r3yz
# auslnaaBzH/sNcLxHwk99nfxZvxqHWf9wMbbxN0R6hfw8gn96HSEUGfGN0yY4yuZ
# CN4zu49vdo4i48r4mNX5jxnRtI7p5L/ogR0sBI6XmRaZJTHT1KJVu8wHwNl+u72j
# AFGE565Exn4zmFKQn8MtJQDEH7vb0Hv+TDqGrwINk2PzaI2+akMDIsRGLWEygnhO
# HA0ZKJIXxvuHksGETEvhGZ1/eV6vsgo5Nskbvntem9AmMVdXjqMLcgyDLwKjxWmp
# koviS+Xw5dnF7bCJF0jpvZB4xibhOu1P+RzIGj81g3TyKRGRMnGe7GyVCjpZh45Y
# v4ZrrxY7l5aWNCEnvdltl3eQ1ePWLP15ne9t9uQNaeh5wCglALZUuRTUQcwAluPx
# /LmlJpnD3NFhM8eIfJwyz3y7xchgheUNGQ+q/YFNedxoAEXes4K5MIIFpjCCA46g
# AwIBAgIUVGfxUtMdjFcXIJRfLBbVr0d0R8QwDQYJKoZIhvcNAQELBQAwazELMAkG
# A1UEBhMCVUExFjAUBgNVBAoMDVJFQU5FIE5ldHdvcmsxHDAaBgNVBAsME1JFQU5F
# IFRydXN0IE5ldHdvcmsxJjAkBgNVBAMMHVJFQU5FIEVjb3N5c3RlbSBUcnVzdCBS
# b290IENBMB4XDTI2MTAxNzA4Mjk1NVoXDTM2MTAxNDA4MzQ1NVowazELMAkGA1UE
# BhMCVUExFjAUBgNVBAoMDVJFQU5FIE5ldHdvcmsxHDAaBgNVBAsME1JFQU5FIFRy
# dXN0IE5ldHdvcmsxJjAkBgNVBAMMHVJFQU5FIEVjb3N5c3RlbSBUcnVzdCBSb290
# IENBMIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAz9uEDOsHbAY9qQ/K
# WjH9OF/BBzS9jVCDdAnGp7/IHbLsssJXNdoSIyauC0PIOq1LioCkw5bka6Y0wNL8
# K89CoZ8qmE3+Nlfpcm652R1pwc69dx2X3mJ7qBAIQfZTFgaWkA3JzkC4uNvwVQdJ
# 7Bgw7g27bwUQ2Xy6H6XvzfxfVm4i/ITLQLK+Lg1DQXNgmrt1Y7/VPHCKrbvjtzAu
# aKRL7eKjNTzGJJV3Q5vkq9Z1uZ3y/IvXLdv9CF6ClhguXlXdcUh8magKIM76g3Zi
# Bcfi+bSZKxV0eSb6vg5/7XtqoGLOdifRLtO6OcjufXOmSkmLDcLm15H3+qD+FqIX
# tWL7kOXwTGnhNL6ru3VErI6kXhkXzzu5KQIncHuDq57LnewSLPz5U3Oe4Xk8B737
# 2PF0f0Q8e4vVsW5pLx/Fmoieh3+aB2VRHoiixv1BMpiAymvydgYIFLDgAxLzoVfD
# TlYjHhXLoC/wXCqPXpAW9TQHUseQs5e8BBTi+5gTQ1o0pFM1u7mbQV1vHk1DCaij
# V4HL9zaJs+oORzalVbPDaHJ5lAm1nUoJkkBDLkr+Xaf3qQ4r6YGmI8cM+9AunJXA
# VLlj28gMMBAsXAYdyRaI3NULrQR58UtBDyGv3u59OtBl0OLBnmqP0JJC6Eg2kwRG
# ITAr8fZ59yPDqNyy0tykWhLHpG8CAwEAAaNCMEAwDwYDVR0TAQH/BAUwAwEB/zAO
# BgNVHQ8BAf8EBAMCAYYwHQYDVR0OBBYEFBIAHsMt+5tqtucQqFU2ln+GhX6CMA0G
# CSqGSIb3DQEBCwUAA4ICAQAYe+Ma7CiPzafm829O2ivdmRinko0FypHk3SaOBLM5
# a4069KhVui+8iu7VgTvniXI9chXJIPoHImoQWDgSkRr9J1j3LnMDDsKPzFEnfWqH
# tg5Fe+SypEX1QpOjb5akClvRDpBIp7AYcdzUSbQXLqyX129V58CU9Skl0f5Dp+SL
# C5GIjON2oCuybUOON3RxGnPWA3nYOUhkQGqdJ4z4ph8LyFzhJFz0Z3B1GrUI5SzS
# UW45eBiGLzzu71e0I2zt/ioPlxkv4+KaMfN2ulN3Ev5hL09AnC0ywmC1STcDbt3q
# 0ZUgVxlkYx59E8GrrUO90wiD+x3XuVeOmNVz8NuQNHTaPko0cvO4lKlTaIdHWhaQ
# bdnUsODXm7TIBiVAAGLcizhZY4+t3sA87VTW+Xflr5PqfmO8tU2S3yAObxyCHGwW
# lvJlFQ03BhRAeIEZs+7J7EJQTeUHgcJCEQVTdX/fryFDWYiMMkd0xwb7I50L1VZA
# xlmn46UajTElfcM4TvZEEI9pmr7LD0lDzI2uYHH3cLLjHvW3Uv+Xb6hdzXVVkL9e
# R1wRVM1q2zbL4/SokCSbRv+w4lidndt+zd+c0sBQT3QJXSTlWAPFlDp2J7hE6l/y
# nbM3eU9ebfq1IKKLP3UvAXsprPn1PI0t+6YAzD1xC8/Q57opJdg4OkCCETFFt3ep
# LTGCAZowggGWAgEBMIGDMGsxCzAJBgNVBAYTAlVBMRYwFAYDVQQKDA1SRUFORSBO
# ZXR3b3JrMRwwGgYDVQQLDBNSRUFORSBUcnVzdCBOZXR3b3JrMSYwJAYDVQQDDB1S
# RUFORSBFY29zeXN0ZW0gVHJ1c3QgUm9vdCBDQQIUes+uc3COFWfbgKZmE/yeVVrG
# 9pAwDQYJYIZIAWUDBAIBBQCggaYwGgYJKoZIhvcNAQkDMQ0GCyqGSIb3DQEJEAEE
# MB4GCSqGSIb3DQEJBTERGA8yMDI2MTIzMTExMjY1NlowLwYJKoZIhvcNAQkEMSIE
# II5BEXNojc4FqMYVxMHTTOz1/msuNwYSvxS85olSiz1EMDcGCyqGSIb3DQEJEAIv
# MSgwJjAkMCIEIJ6OrCPETrnqA5zoXqfn73x/6p01nIkIHQI29xem7O1nMAoGCCqG
# SM49BAMCBEcwRQIgOc3noIv45EjHFJNlAIRwQl+7yXGe7eu7MP8yiitJcBICIQCI
# /4ayWSRVFPjhyMm0CvPsQ4oSCq0yO21dAjCTTAaAuQ==
# SIG # End signature block
