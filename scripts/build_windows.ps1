$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$flet = Join-Path $root ".venv\Scripts\flet.exe"
if (-not (Test-Path $flet)) {
    throw "Flet CLI not found. Create .venv and install the project dependencies first."
}

& $flet pack "src\main.py" `
    --name "Personal Vault" `
    --product-name "Personal Vault" `
    --product-version "0.3.1" `
    --file-version "0.3.1.0" `
    --file-description "Personal Vault encrypted password manager" `
    --company-name "Personal Vault" `
    --copyright "Copyright (C) 2026 Personal Vault" `
    --icon "assets\PersonalVault.ico" `
    --yes

if ($LASTEXITCODE -ne 0) {
    throw "Flet/PyInstaller packaging failed with exit code $LASTEXITCODE."
}

$exe = Join-Path $root "dist\Personal Vault.exe"
if (-not (Test-Path $exe)) {
    throw "Packaging completed but the expected executable was not created: $exe"
}

Get-Item $exe | Select-Object FullName, Length, LastWriteTime
