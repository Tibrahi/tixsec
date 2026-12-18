# TIXSEC Windows installer (run in an elevated PowerShell).
# Requires no Rust, Git, package manager, database, or separate runtime.
$ErrorActionPreference = "Stop"

if (-not ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "Run this script from an elevated PowerShell: right-click PowerShell -> Run as administrator."
    exit 1
}

$Source = if ($env:TIXSEC_BINARY) { $env:TIXSEC_BINARY } else { Join-Path $PSScriptRoot "..\target\release\tixsec.exe" }
if (-not (Test-Path $Source)) {
    Write-Error "TIXSEC binary not found at $Source. Pass -TIXSEC_BINARY or place tixsec.exe next to this script."
    exit 1
}

$InstallDir = "C:\Program Files\TixSec"
$StateDir = "C:\ProgramData\TixSec"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path $StateDir | Out-Null
Copy-Item -Force $Source (Join-Path $InstallDir "tixsec.exe")

$env:TIXSEC_STATE_DIR = ""
& (Join-Path $InstallDir "tixsec.exe") install
if ($LASTEXITCODE -ne 0) {
    Write-Error "TIXSEC service installation did not complete (exit $LASTEXITCODE)."
    exit $LASTEXITCODE
}
Write-Host "TIXSEC installed. Check status with: tixsec status"
