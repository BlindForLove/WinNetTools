<#
.SYNOPSIS
    Construye el ejecutable autocontenido dist\WinNetTools.exe con Flet Pack (PyInstaller).
#>

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $RepoRoot

function Test-ValidPython {
    param([string]$ExePath)
    if (-not $ExePath -or -not (Test-Path $ExePath)) {
        return $false
    }
    if ($ExePath -like "*\WindowsApps\*") {
        return $false
    }
    try {
        & $ExePath -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" 2>$null | Out-Null
        return ($LASTEXITCODE -eq 0)
    } catch {
        return $false
    }
}

function Resolve-Python {
    # 1. Preferir el lanzador `py` de Windows con Python 3.10+
    $pyCmds = Get-Command py -All -ErrorAction SilentlyContinue
    foreach ($cmd in $pyCmds) {
        $pyPath = $cmd.Source
        if (-not $pyPath -or $pyPath -like "*\WindowsApps\*" -or -not (Test-Path $pyPath)) {
            continue
        }
        foreach ($tag in @("-3", "-3.13", "-3.12", "-3.11", "-3.10")) {
            try {
                $resolved = (& $pyPath $tag -c "import sys; print(sys.executable)" 2>$null | Select-Object -First 1)
                if ($LASTEXITCODE -eq 0 -and $resolved) {
                    $resolved = $resolved.Trim()
                    if (Test-ValidPython $resolved) {
                        return $resolved
                    }
                }
            } catch {
                continue
            }
        }
    }

    # 2. Buscar ejecutables python / python3 reales omitiendo stubs de WindowsApps
    foreach ($name in @("python", "python3")) {
        $cmds = Get-Command $name -All -ErrorAction SilentlyContinue
        foreach ($cmd in $cmds) {
            $exe = $cmd.Source
            if (Test-ValidPython $exe) {
                return $exe
            }
        }
    }

    throw "No se encontró una instalación válida de Python 3.10 o superior (se omitieron los accesos directos de WindowsApps)."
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
    if (-not (Test-ValidPython $VenvPython)) {
        throw "El entorno virtual existente en .venv no usa Python 3.10 o superior. Elimina .venv y vuelve a ejecutar build.ps1."
    }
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

$OuiPath = Join-Path $RepoRoot "src\winnettools\data\oui.tsv.gz"
if (-not (Test-Path $OuiPath)) {
    throw "Falta src\winnettools\data\oui.tsv.gz (fabricantes por MAC). Genéralo con: .\.venv\Scripts\python.exe tools\update_oui.py"
}

Write-Host "[4/4] Compilando dist\WinNetTools.exe con flet pack (un solo archivo, UAC admin, cliente offline incluido)..." -ForegroundColor Cyan
$env:PYTHONPATH = Join-Path $RepoRoot "src"
$AppVersion = (& $VenvPython -c "import sys; sys.path.insert(0, 'src'); import winnettools; print(winnettools.__version__)").Trim()
if ($AppVersion -notmatch '^\d+\.\d+\.\d+$') { throw "Versión no válida en src/winnettools/__init__.py: '$AppVersion'" }
Write-Host "      Versión: $AppVersion" -ForegroundColor Cyan

& $VenvFlet pack run.py `
    -y `
    --name WinNetTools `
    --icon assets\icon.ico `
    --uac-admin `
    --add-data "assets\icon.ico;assets" `
    --add-data "assets\icon.png;assets" `
    --add-data "src\winnettools\data\oui.tsv.gz;winnettools\data" `
    --product-name "WinNetTools" `
    --file-description "Panel de interfaces de red para Windows" `
    --product-version $AppVersion `
    --file-version "$AppVersion.0" `
    --pyinstaller-build-args=--paths=src `
    --pyinstaller-build-args=--clean
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

# Huella SHA-256 para el actualizador (se publica junto al .exe en cada release)
$Hash = (Get-FileHash (Join-Path $RepoRoot "dist\WinNetTools.exe") -Algorithm SHA256).Hash.ToLower()
Set-Content -Path (Join-Path $RepoRoot "dist\WinNetTools.exe.sha256") -Value "$Hash  WinNetTools.exe" -Encoding ascii
Write-Host "      SHA-256: $Hash" -ForegroundColor Cyan

if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$ExePath = Join-Path $RepoRoot "dist\WinNetTools.exe"
if (Test-Path $ExePath) {
    $SizeMB = [math]::Round((Get-Item $ExePath).Length / 1MB, 2)
    Write-Host "Compilación completada: $ExePath ($SizeMB MB)" -ForegroundColor Green
} else {
    throw "No se encontró el ejecutable esperado en $ExePath"
}
