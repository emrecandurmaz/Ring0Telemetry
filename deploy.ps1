param(
    [ValidateSet("Install", "Uninstall")]
    [string]$Action = "Install"
)

$ErrorActionPreference = "Stop"
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$sys = Join-Path $dir "Ring0Telemetry.sys"
$cer = Join-Path $dir "Ring0TelemetryTest.cer"

if (-not (Test-Path $sys)) {
    $sys = Join-Path $dir "driver\build\x64\Release\Ring0Telemetry.sys"
    $cer = Join-Path $dir "driver\build\x64\Release\Ring0TelemetryTest.cer"
}

if ($Action -eq "Install") {
    Import-Certificate -FilePath $cer -CertStoreLocation "Cert:\LocalMachine\Root" | Out-Null
    Import-Certificate -FilePath $cer -CertStoreLocation "Cert:\LocalMachine\TrustedPublisher" | Out-Null

    sc.exe stop Ring0Telemetry 2>$null | Out-Null
    sc.exe delete Ring0Telemetry 2>$null | Out-Null
    sc.exe create Ring0Telemetry type= kernel binPath= "`"$sys`"" | Out-Null
    sc.exe start Ring0Telemetry
    Write-Host "[+] Ring0Telemetry cekirdek surucusu baslatildi." -ForegroundColor Green
}
else {
    sc.exe stop Ring0Telemetry 2>$null | Out-Null
    sc.exe delete Ring0Telemetry 2>$null | Out-Null
    Write-Host "[+] Ring0Telemetry kaldirildi." -ForegroundColor Yellow
}