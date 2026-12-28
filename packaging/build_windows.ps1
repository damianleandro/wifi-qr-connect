<#
.SYNOPSIS
  Construye la aplicación de escritorio ConectorWiFiQR.exe para Windows.
.PARAMETER OneFile
  Si se especifica, genera un único archivo ejecutable ConectorWiFiQR.exe en lugar de una carpeta portable.
#>
param(
    [switch]$OneFile
)

$ErrorActionPreference = "Stop"
$RootDir = Split-Path -Parent $PSScriptRoot
Set-Location $RootDir

if (-not (Test-Path ".venv\Scripts\python.exe")) {
    Write-Host "==> Creando entorno virtual .venv..."
    python -m venv .venv
}

$Python = Join-Path $RootDir ".venv\Scripts\python.exe"

Write-Host "==> Instalando dependencias de escritorio (pywebview + PyInstaller)..."
& $Python -m pip install --upgrade pip
& $Python -m pip install -e ".[desktop,build]"

if ($OneFile) {
    $env:WIFI_QR_ONEFILE = "1"
} else {
    $env:WIFI_QR_ONEFILE = "0"
}

Write-Host "==> Compilando ConectorWiFiQR.exe..."
& $Python -m PyInstaller --noconfirm --clean "packaging\wifi-qr-connect.spec" `
    --distpath "dist" `
    --workpath "build\pyinstaller"

if ($OneFile) {
    $ExePath = Join-Path $RootDir "dist\ConectorWiFiQR.exe"
    Write-Host "==> Ejecutable único creado en: $ExePath"
} else {
    $AppDir = Join-Path $RootDir "dist\ConectorWiFiQR"
    $ZipPath = Join-Path $RootDir "dist\ConectorWiFiQR-windows-x64.zip"
    if (Test-Path $ZipPath) { Remove-Item $ZipPath -Force }
    Compress-Archive -Path $AppDir -DestinationPath $ZipPath
    Write-Host "==> App portable creada en: $AppDir\ConectorWiFiQR.exe"
    Write-Host "==> Archivo ZIP distribuible: $ZipPath"
}
