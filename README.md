<img src="assets/icon.svg" width="64" height="64" alt="NetworkGUI">

# NetworkGUI

Aplicación de escritorio para **Windows 10/11** que permite consultar las interfaces de red del equipo (Ethernet, Wi-Fi y adaptadores virtuales/VPN), alternar entre **DHCP (IP automática)** y **configuración IPv4 manual/estática**, gestionar **perfiles IP reutilizables**, consultar y editar la **tabla de rutas IPv4**, inspeccionar **puertos abiertos y conexiones activas por proceso**, ejecutar **diagnósticos de ping/tracert por interfaz** y administrar las **redes Wi-Fi guardadas**.

## Características

- **Interfaz moderna Material Design 3**:
  - Construida con **Flet** (motor Flutter nativo, Material 3) con soporte automático para **tema claro y oscuro** del sistema y selector manual en la barra superior.
  - Navegación lateral mediante `NavigationRail` (**Interfaces**, **Wi-Fi** cuando existe adaptador Wi-Fi, **Perfiles**, **Rutas**, **Puertos** y **Diagnóstico**).
  - Todas las consultas PowerShell/`netsh`/`ipconfig`/`ping`/`tracert` se ejecutan en segundo plano sin bloquear la interfaz ni abrir ventanas de consola.
- **Panel de interfaces de red**:
  - Vista maestro-detalle con tarjetas interactivas para adaptadores Ethernet, Wi-Fi y otros (con interruptor **Mostrar virtuales** para adaptadores Hyper-V, VPN, etc.).
  - Muestra estado de conexión, modo actual (`DHCP` / `Estática`), IPv4, máscara/prefijo CIDR, puerta de enlace, servidores DNS, dirección MAC, velocidad de enlace, SSID conectado (Wi-Fi) y tráfico enviado/recibido (`psutil`), con copia rápida al portapapeles de IP y MAC.
  - Accesos directos en la ficha de cada interfaz a **Rutas de esta interfaz** (con contador) y **Ping desde aquí**.
  - Actualización manual y modo **Auto** cada 5 segundos (sin sobrescribir cambios en curso en el formulario).
- **Configuración IPv4 (DHCP / Manual)**:
  - Cambio rápido entre **DHCP** (IP y DNS automáticos) y **Manual** (IP estática).
  - Acepta máscara decimal (`255.255.255.0`) o prefijo CIDR (`/24` o `24`) con validación en tiempo real mediante `ipaddress` (IP válida, máscara contigua, puerta de enlace dentro de la misma subred y DNS válidos).
  - Botones de **Aplicar**, **Renovar IP** (`ipconfig /renew`) y **Liberar IP** (`ipconfig /release`) con diálogo de confirmación.
- **Perfiles IP guardados**:
  - Página dedicada para gestionar perfiles almacenados en `%APPDATA%\NetworkGUI\profiles.json`: guardar la configuración actual del formulario, cargarla para editarla, aplicarla directamente a la interfaz seleccionada o eliminar perfiles.
- **Tabla de rutas IPv4** *(Rutas)*:
  - Consulta mediante PowerShell (`Get-NetRoute`) con soporte para rutas activas y persistentes, resaltando la ruta por defecto (`0.0.0.0/0`).
  - Filtros por interfaz, buscador en tiempo real e interruptor **Ocultar multicast/broadcast** activado por defecto.
  - Añadir rutas persistentes o activas (`netsh interface ipv4 add route`) con validación CIDR/IP+máscara y eliminación con confirmación (con advertencia destacada al eliminar `0.0.0.0/0`).
- **Puertos abiertos y conexiones activas** *(Puertos)*:
  - Consulta en una sola llamada de PowerShell (`Get-NetTCPConnection` + `Get-NetUDPEndpoint` cruzado con `Get-Process`, con respaldo automático en `psutil`) para ver qué programa escucha en cada puerto local o mantiene conexiones TCP activas (**Escuchando** / **Conexiones activas**).
  - Buscador en tiempo real (puerto, proceso o dirección), chips de filtro (**TCP**, **UDP**, **Solo localhost** y **Desarrollo** para puertos habituales como `3000-3010`, `4200`, `5000`, `5173`, `5432`, `6379`, `8000`, `8080`, `8443`, `9229`, `27017`, `3306`, `1433`, marcados con insignia **Dev**), interruptor **Ocultar sistema** activado por defecto y ordenación por columnas.
  - Indicador de alcance (**Solo local**, **Todas las interfaces** con aviso de exposición en red, o **Interfaz específica**), tooltip con la ruta completa del ejecutable, acciones rápidas para **Abrir en navegador** (`http://localhost:<puerto>`), **Copiar URL** y **Terminar proceso** con diálogo de confirmación (protegiendo procesos críticos del sistema y la propia aplicación).
  - Compatible con la actualización automática cada 5 segundos cuando el interruptor global **Auto** está activado.
- **Diagnóstico de red** *(Diagnóstico)*:
  - **Ping desde interfaz específica** (`ping -S <ip_origen>`) con selección de adaptador activo, accesos rápidos (puerta de enlace, `8.8.8.8`, `1.1.1.1`), número de paquetes o modo **Continuo (`-t`)**, tamaño de paquete y tiempo de espera.
  - Consola monospace en tiempo real con auto-scroll, botón **Detener** inmediato, estadísticas en vivo (enviados, recibidos, perdidos %, mín/media/máx ms) y gráfica de latencia de los últimos 50 paquetes.
  - Acción secundaria **Tracert** (`tracert -d`, utilizando la tabla de rutas del sistema). No requiere privilegios de administrador.
- **Redes Wi-Fi guardadas** *(visible cuando el equipo dispone de adaptador Wi-Fi)*:
  - Buscador en tiempo real, indicador **Conectada** en la red activa y subtítulo de seguridad.
  - Consulta de SSID, autenticación, cifrado, modo de conexión y contraseña guardada (campo oculto con opción de revelar y botón **Copiar**).
  - Opciones para **Conectar** a un perfil guardado o **Eliminar** con confirmación previa.

## Requisitos de administrador

Modificar la dirección IP, renovar/liberar concesiones DHCP, añadir/eliminar rutas IPv4, consultar las contraseñas Wi-Fi almacenadas o terminar procesos de otros usuarios/servicios requiere **privilegios de administrador** en Windows (las consultas de puertos/conexiones y las herramientas de diagnóstico `ping`/`tracert` funcionan sin elevación):

- El ejecutable compilado (`dist\NetworkGUI.exe`) incluye el manifiesto `--uac-admin`, por lo que Windows solicitará elevación UAC automáticamente al abrirlo.
- Al ejecutar desde código fuente sin elevar, la aplicación se abre en **modo solo lectura** y muestra un banner superior con el botón **Reiniciar como administrador**.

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
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

El script crea `.venv` (si no existe), instala las dependencias de `requirements.txt` (incluyendo `flet[desktop,cli]`), asegura que exista `assets\icon.ico` y genera un ejecutable autocontenido de un solo archivo en `dist\NetworkGUI.exe` mediante `flet pack` (`--uac-admin`, sin consola y con el cliente de escritorio de Flet empaquetado para funcionar **100 % sin conexión**).

## Estructura del proyecto

```text
networkgui/
├── assets/
│   ├── icon.svg
│   └── icon.ico
├── src/networkgui/
│   ├── __init__.py
│   ├── __main__.py
│   ├── app.py          # Interfaz Material Design 3 con Flet
│   ├── netinfo.py      # Lectura de adaptadores mediante PowerShell + psutil
│   ├── netconfig.py    # Validación IPv4 y aplicación con netsh/ipconfig
│   ├── profiles.py     # Perfiles IP guardados en %APPDATA%\NetworkGUI\profiles.json
│   ├── routes.py       # Tabla de rutas IPv4 (Get-NetRoute / netsh)
│   ├── ports.py        # Puertos en escucha, conexiones TCP activas y cierre de procesos
│   ├── diag.py         # Diagnóstico ping por interfaz (-S) y tracert en streaming
│   └── wifi.py         # Lectura y gestión de perfiles Wi-Fi con netsh wlan
├── run.py              # Punto de entrada
├── requirements.txt
├── build.ps1           # Script de compilación a .exe con flet pack
└── README.md
```
