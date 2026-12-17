<img src="assets/icon.svg" width="64" height="64" alt="NetworkGUI">

# NetworkGUI

Aplicación de escritorio para **Windows 10/11** que permite consultar las interfaces de red del equipo (Ethernet, Wi-Fi y adaptadores virtuales/VPN) y alternar de forma sencilla entre **DHCP (IP automática)** y **configuración IPv4 manual/estática**, además de gestionar las **redes Wi-Fi guardadas**.

## Características

- **Panel de interfaces de red**:
  - Lista adaptadores Ethernet, Wi-Fi y otros (con interruptor para mostrar u ocultar adaptadores virtuales como Hyper-V o VPN).
  - Muestra estado de conexión, modo actual (`DHCP` / `Estática`), IPv4, máscara/prefijo CIDR, puerta de enlace, servidores DNS, dirección MAC, velocidad de enlace, SSID conectado (Wi-Fi) y estadísticas de tráfico (`psutil`).
  - Actualización manual y modo de auto-actualización cada 5 segundos (sin sobreescribir cambios en curso en el formulario).
- **Configuración IPv4 (DHCP / Manual)**:
  - Cambio rápido entre **DHCP** (IP y DNS automáticos) e **IP estática**.
  - Acepta máscara decimal (`255.255.255.0`) o prefijo CIDR (`/24` o `24`) con validación estricta mediante `ipaddress` (IP válida, máscara contigua, puerta de enlace dentro de la misma subred y DNS válidos).
  - Botones de **Renovar IP** (`ipconfig /renew`) y **Liberar IP** (`ipconfig /release`).
  - **Perfiles predefinidos** guardados en `%APPDATA%\NetworkGUI\profiles.json` para cargar y reutilizar configuraciones frecuentes.
- **Redes Wi-Fi guardadas** *(visible cuando el equipo dispone de adaptador Wi-Fi)*:
  - Listado con buscador en tiempo real y marca de la red conectada actualmente.
  - Consulta de SSID, autenticación, cifrado, modo de conexión y contraseña guardada (enmascarada por defecto con botones **Mostrar** y **Copiar**).
  - Opciones para **Conectar** a un perfil guardado o **Eliminar perfil** con confirmación previa.
- **Interfaz moderna y fluida**:
  - Construida con **CustomTkinter** (compatible automáticamente con el modo claro/oscuro de Windows).
  - Todas las consultas PowerShell/`netsh`/`ipconfig` se ejecutan en segundo plano sin bloquear la interfaz ni abrir ventanas de consola.

## Requisitos de administrador

Modificar la dirección IP, renovar/liberar concesiones DHCP o consultar las contraseñas Wi-Fi almacenadas requiere **privilegios de administrador** en Windows:

- El ejecutable compilado (`dist\NetworkGUI.exe`) incluye el manifiesto `--uac-admin`, por lo que Windows solicitará elevación UAC automáticamente al abrirlo.
- Al ejecutar desde código fuente sin elevar, la aplicación se abre en **modo solo lectura** y muestra un banner con el botón **Reiniciar como administrador**.

## Ejecutar desde código fuente

Requisitos: **Windows 10/11** y **Python 3.10+**.

```powershell
# 1. Crear entorno virtual e instalar dependencias
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt

# 2. Iniciar la aplicación
.\.venv\Scripts\python.exe run.py
```

También puede lanzarse como módulo indicando `src` en `PYTHONPATH`:

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m networkgui
```

## Compilar el ejecutable (`dist\NetworkGUI.exe`)

Ejecute el script de compilación incluido en PowerShell:

```powershell
.\build.ps1
```

El script crea `.venv` (si no existe), instala las dependencias de `requirements.txt`, asegura que exista `assets\icon.ico` y genera el ejecutable autocontenido en `dist\NetworkGUI.exe` usando PyInstaller (`--onefile --windowed --uac-admin --collect-data customtkinter`).

## Estructura del proyecto

```text
networkgui/
├── assets/
│   ├── icon.svg
│   └── icon.ico
├── src/networkgui/
│   ├── __init__.py
│   ├── __main__.py
│   ├── app.py          # Interfaz CustomTkinter
│   ├── netinfo.py      # Lectura de adaptadores mediante PowerShell + psutil
│   ├── netconfig.py    # Validación IPv4 y aplicación con netsh/ipconfig
│   ├── profiles.py     # Perfiles IP guardados en %APPDATA%\NetworkGUI\profiles.json
│   └── wifi.py         # Lectura y gestión de perfiles Wi-Fi con netsh wlan
├── run.py              # Punto de entrada
├── requirements.txt
├── build.ps1           # Script de compilación a .exe
└── README.md
```
