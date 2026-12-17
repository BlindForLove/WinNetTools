<#
.SYNOPSIS
    Construye el ejecutable autocontenido dist\NetworkGUI.exe con Flet Pack (PyInstaller).
#>

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $RepoRoot

function Resolve-Python {
    $candidates = @(
        (Get-Command python -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -ErrorAction SilentlyContinue),
        (Get-Command py -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -ErrorAction SilentlyContinue)
    )
    foreach ($c in $candidates) {
        if ($c -and (Test-Path $c)) {
            return $c
        }
    }
    throw "No se encontró Python 3 en el sistema."
}

$VenvDir = Join-Path $RepoRoot ".venv"
$VenvPython = Join-Path $VenvDir "Scripts\python.exe"
$VenvPip = Join-Path $VenvDir "Scripts\pip.exe"
$VenvFlet = Join-Path $VenvDir "Scripts\flet.exe"

if (-not (Test-Path $VenvPython)) {
    $SysPython = Resolve-Python
    Write-Host "[1/4] Creando entorno virtual en .venv con $SysPython..." -ForegroundColor Cyan
    & $SysPython -m venv $VenvDir
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} else {
    Write-Host "[1/4] Usando entorno virtual existente en .venv" -ForegroundColor Cyan
}

Write-Host "[2/4] Instalando dependencias de requirements.txt..." -ForegroundColor Cyan
& $VenvPython -m pip install --upgrade pip --quiet
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& $VenvPip install -r requirements.txt --quiet
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$IconPath = Join-Path $RepoRoot "assets\icon.ico"
$IconPngPath = Join-Path $RepoRoot "assets\icon.png"
if (-not (Test-Path $IconPath) -or -not (Test-Path $IconPngPath)) {
    Write-Host "[3/4] Generando assets\icon.ico y assets\icon.png desde assets\icon.svg..." -ForegroundColor Cyan
    & $VenvPip install -r requirements-dev.txt --quiet
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & $VenvPython tools\make_icon.py
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} else {
    Write-Host "[3/4] Iconos assets\icon.ico y assets\icon.png ya presentes." -ForegroundColor Cyan
}

Write-Host "[4/4] Compilando dist\NetworkGUI.exe con flet pack (un solo archivo, UAC admin, cliente offline incluido)..." -ForegroundColor Cyan
$env:PYTHONPATH = Join-Path $RepoRoot "src"

& $VenvFlet pack run.py `
    -y `
    --name NetworkGUI `
    --icon assets\icon.ico `
    --uac-admin `
    --add-data "assets\icon.ico;assets" `
    --add-data "assets\icon.png;assets" `
    --product-name "NetworkGUI" `
    --file-description "Panel de interfaces de red para Windows" `
    --product-version "1.0.0" `
    --file-version "1.0.0.0" `
    --pyinstaller-build-args=--paths=src `
    --pyinstaller-build-args=--clean

if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$ExePath = Join-Path $RepoRoot "dist\NetworkGUI.exe"
if (Test-Path $ExePath) {
    $SizeMB = [math]::Round((Get-Item $ExePath).Length / 1MB, 2)
    Write-Host "Compilación completada: $ExePath ($SizeMB MB)" -ForegroundColor Green
} else {
    throw "No se encontró el ejecutable esperado en $ExePath"
}
