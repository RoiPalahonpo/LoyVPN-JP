<#
.SYNOPSIS
    洛伊日本節點一鍵開關（純文字透明 PowerShell 版）
    只呼叫 Windows 內建 SSTP VPN，連線日本筑波大學公開學術節點 (*.opengw.net)。
    不裝任何驅動、不需系統管理員權限、不碰任何帳號密碼。

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\LoyVPN-JP.ps1          # 自動切換（未連→連日本；已連→斷線）
    powershell -ExecutionPolicy Bypass -File .\LoyVPN-JP.ps1 -Clean   # 斷線並清除本機 RoiVPN-JP 設定檔
#>
param(
    [switch]$Clean
)

$ErrorActionPreference = "Stop"
$ProfileName = "RoiVPN-JP"
$FallbackHosts = @(
    "public-vpn-152.opengw.net",
    "public-vpn-150.opengw.net",
    "public-vpn-75.opengw.net",
    "public-vpn-151.opengw.net"
)

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Get-ExitInfo {
    try {
        $r = Invoke-RestMethod -Uri "https://ipwho.is/" -TimeoutSec 6
        if ($r.country_code -eq "JP") {
            return "日本 (JP) $($r.city) · $($r.ip)"
        }
        $p = ($r.ip -split '\.')
        $masked = if ($p.Count -eq 4) { "$($p[0]).$($p[1]).*.*" } else { "(已隱碼)" }
        return "$($r.country) ($($r.country_code)) · $masked"
    } catch {
        return "暫無法查詢"
    }
}

function Test-Sstp443([string]$TargetHost) {
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $ar = $tcp.BeginConnect($TargetHost, 443, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne(2000, $false)) { $tcp.Close(); return $false }
        $tcp.EndConnect($ar)
        $tcp.Close()
        return $true
    } catch {
        return $false
    }
}

function Get-LiveTsukubaJpHosts {
    $hosts = @()
    try {
        $raw = (Invoke-WebRequest -Uri "https://www.vpngate.net/api/iphone/" -UseBasicParsing -TimeoutSec 10).Content
        $lines = $raw -split "`r?`n" | Where-Object { $_ -and -not $_.StartsWith("*") }
        if ($lines.Count -gt 1) {
            $lines[0] = $lines[0].TrimStart("#")
            $rows = $lines | ConvertFrom-Csv
            $jp = $rows | Where-Object {
                $_.CountryShort -eq "JP" -and $_.HostName -match '^public-vpn-\d{1,5}$'
            } | Sort-Object { [int64]$_.Score } -Descending | Select-Object -First 8
            foreach ($r in $jp) {
                $fqdn = "$($r.HostName).opengw.net"
                if (Test-Sstp443 $fqdn) { $hosts += $fqdn }
            }
        }
    } catch {}
    if ($hosts.Count -eq 0) { $hosts = $FallbackHosts }
    return $hosts
}

if ($Clean) {
    rasdial.exe $ProfileName /DISCONNECT | Out-Null
    $v = Get-VpnConnection -Name $ProfileName -ErrorAction SilentlyContinue
    if ($v) { Remove-VpnConnection -Name $ProfileName -Force -Confirm:$false }
    Write-Host "[完成] 已斷線並移除本機 $ProfileName 設定檔。" -ForegroundColor Green
    exit 0
}

$current = Get-VpnConnection -Name $ProfileName -ErrorAction SilentlyContinue
if ($current -and $current.ConnectionStatus -eq "Connected") {
    Write-Host "[斷線中] 正在中斷日本節點 ($($current.ServerAddress))..." -ForegroundColor Yellow
    rasdial.exe $ProfileName /DISCONNECT | Out-Null
    Write-Host "[已斷線] 目前網路出口：$(Get-ExitInfo)" -ForegroundColor Green
    exit 0
}

Write-Host "[查詢中] 正在從日本筑波大學 VPNGate 挑選可用 SSTP 節點..." -ForegroundColor Cyan
$candidates = Get-LiveTsukubaJpHosts

foreach ($h in ($candidates | Select-Object -First 3)) {
    if ($h -notmatch '^public-vpn-\d{1,5}\.opengw\.net$') { continue }
    Write-Host "[連線中] 嘗試節點：$h ..." -ForegroundColor Cyan
    $ex = Get-VpnConnection -Name $ProfileName -ErrorAction SilentlyContinue
    if ($ex) { Remove-VpnConnection -Name $ProfileName -Force -Confirm:$false }
    Add-VpnConnection -Name $ProfileName -ServerAddress $h -TunnelType Sstp `
        -EncryptionLevel Optional -AuthenticationMethod MSChapv2 -RememberCredential -Force | Out-Null
    rasdial.exe $ProfileName vpn vpn | Out-Null
    $check = Get-VpnConnection -Name $ProfileName -ErrorAction SilentlyContinue
    if ($check -and $check.ConnectionStatus -eq "Connected") {
        Write-Host "[成功] 已連上日本節點：$h" -ForegroundColor Green
        Write-Host "[出口] $(Get-ExitInfo)" -ForegroundColor Green
        Write-Host "[提醒] 請僅用於載入日幣商城結帳，課完再跑一次本腳本即可一鍵斷線！" -ForegroundColor Yellow
        exit 0
    }
    Write-Host "[跳過] $h 滿載或連線失敗，自動切換下一個節點..." -ForegroundColor DarkYellow
}

Write-Host "[失敗] 連續 3 個節點未連上，請稍後再試。" -ForegroundColor Red
exit 1
