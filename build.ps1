<#
.SYNOPSIS
    Construye el ejecutable autocontenido dist\NetworkGUI.exe con Flet Pack (PyInstaller).
#>

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $RepoRoot

function Resolve-Python {
    $candidates = @(
        "C:\Users\taller\AppData\Local\Programs\Python\Python310\python.exe",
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
if (-not (Test-Path $IconPath)) {
    Write-Host "[3/4] Generando assets\icon.ico a partir del diseño de assets\icon.svg..." -ForegroundColor Cyan
    & $VenvPip install pillow --quiet
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    $IconScript = @'
import os
from PIL import Image, ImageDraw, ImageFont

size = 512
img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
draw = ImageDraw.Draw(img)
radius = int(round(14 / 64 * size))
draw.rounded_rectangle([(0, 0), (size - 1, size - 1)], radius=radius, fill=(0x93, 0x33, 0xEA, 255))

font_size = int(round(34 / 64 * size))
font = None
for fp in (r"C:\Windows\Fonts\seguisb.ttf", r"C:\Windows\Fonts\segoeuib.ttf", r"C:\Windows\Fonts\arialbd.ttf"):
    if os.path.isfile(fp):
        font = ImageFont.truetype(fp, font_size)
        break
if font is None:
    font = ImageFont.load_default()

bbox = draw.textbbox((0, 0), "N", font=font)
tw = bbox[2] - bbox[0]
th = bbox[3] - bbox[1]
draw.text(((size - tw) / 2 - bbox[0], (size - th) / 2 - bbox[1]), "N", fill=(255, 255, 255, 255), font=font)

sizes = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
img.save(r"assets\icon.ico", format="ICO", sizes=sizes)
'@
    $IconScript | & $VenvPython -
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} else {
    Write-Host "[3/4] Icono assets\icon.ico ya presente." -ForegroundColor Cyan
}

Write-Host "[4/4] Compilando dist\NetworkGUI.exe con flet pack (un solo archivo, UAC admin, cliente offline incluido)..." -ForegroundColor Cyan
$env:PYTHONPATH = Join-Path $RepoRoot "src"

& $VenvFlet pack run.py `
    -y `
    --name NetworkGUI `
    --icon assets\icon.ico `
    --uac-admin `
    --add-data "assets\icon.ico;assets" `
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
