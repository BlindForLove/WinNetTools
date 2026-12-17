<div align="center">

<img src="assets/icon.png" width="96" height="96" alt="Icono de NetworkGUI">

# NetworkGUI

**Panel moderno de control y diagnóstico de red para Windows 10/11 construido con Material Design 3.**

[![Windows 10/11](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D6?style=flat-square&logo=windows&logoColor=white)](#descargar-y-usar-sin-instalar-ni-compilar)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)](#ejecutar-desde-el-código)
[![Flet](https://img.shields.io/badge/UI-Flet%20Material%203-1A73E8?style=flat-square&logo=flutter&logoColor=white)](https://flet.dev)
[![Licencia MIT](https://img.shields.io/badge/Licencia-MIT-2EA44F?style=flat-square)](LICENSE)

<br>

<a href="https://github.com/BlindForLove/NetworkGUI/releases/latest/download/NetworkGUI.exe"><img src="https://img.shields.io/badge/Descargar-NetworkGUI.exe-1A73E8?style=for-the-badge&logo=windows&logoColor=white" alt="Descargar NetworkGUI.exe"></a>

<sub>Portable · sin instalación · Windows 10/11</sub>

<br><br>

<img src="docs/screenshots/interfaces.png" alt="Panel principal de NetworkGUI — Interfaces de red" width="100%">

</div>

---

## Descargar y usar (sin instalar ni compilar)

NetworkGUI es **portable**: un único `.exe` que funciona sin instalar nada (ni Python ni dependencias).

1. Descarga **[NetworkGUI.exe](https://github.com/BlindForLove/NetworkGUI/releases/latest/download/NetworkGUI.exe)** (o desde la página de [Releases](https://github.com/BlindForLove/NetworkGUI/releases/latest)).
2. Haz doble clic. Si aparece *"Windows protegió su PC"* (SmartScreen, porque el ejecutable no está firmado digitalmente), pulsa **Más información → Ejecutar de todas formas**.
3. Acepta el aviso de **permisos de administrador**: Windows los exige para cambiar IP/DNS, renovar o liberar DHCP, añadir o borrar rutas, ver contraseñas Wi-Fi guardadas y terminar procesos.

Puedes guardarlo donde quieras (escritorio, USB…) y usarlo en cualquier PC con Windows 10/11.

> Las secciones siguientes (*Ejecutar desde el código*, *Compilar el `.exe`*) son solo para quien quiera modificar el proyecto.

---

## Características

### Interfaces de red y configuración IPv4 (tema claro y oscuro)

- Vista maestro-detalle para adaptadores **Ethernet**, **Wi-Fi** y adaptadores virtuales/VPN (con interruptor **Mostrar virtuales**).
- Consulta en vivo de IPv4, máscara/prefijo CIDR, puerta de enlace, DNS, MAC, velocidad de enlace, SSID conectado y tráfico enviado/recibido, con copia rápida al portapapeles.
- Cambio inmediato entre **DHCP** y **Manual (IP estática)** con validación en tiempo real (`255.255.255.0` o `/24`), más botones **Renovar IP** (`ipconfig /renew`) y **Liberar IP** (`ipconfig /release`).
- Soporte automático para **tema claro y oscuro** del sistema con conmutador manual.
- Interruptor **Auto**: refresca los datos automáticamente cada 5 segundos (IPs, estado, rutas, puertos…), útil para ver en directo cómo cambia la red tras conectar un cable o aplicar una configuración.

<table>
  <tr>
    <td align="center" width="50%">
      <img src="docs/screenshots/interfaces.png" alt="Interfaces de red en tema claro" width="100%"><br>
      <sub><b>Tema claro</b> — Vista principal e IPv4</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/screenshots/interfaces-dark.png" alt="Interfaces de red en tema oscuro" width="100%"><br>
      <sub><b>Tema oscuro</b> — Material Design 3</sub>
    </td>
  </tr>
</table>

### Redes Wi-Fi guardadas y Perfiles IP reutilizables

- **Wi-Fi** *(visible automáticamente si el equipo dispone de adaptador inalámbrico)*: buscador en tiempo real, indicador de red **Conectada**, tipo de autenticación/cifrado, visualización bajo demanda y copia de la contraseña guardada, conexión rápida y eliminación con confirmación.
- **Perfiles IP**: guarda, carga en el formulario o aplica con un clic configuraciones IPv4 frecuentes almacenadas en `%APPDATA%\NetworkGUI\profiles.json`.

<table>
  <tr>
    <td align="center" width="50%">
      <img src="docs/screenshots/wifi.png" alt="Gestión de redes Wi-Fi guardadas" width="100%"><br>
      <sub><b>Wi-Fi</b> — Perfiles guardados y consulta de clave</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/screenshots/perfiles.png" alt="Perfiles IP guardados" width="100%"><br>
      <sub><b>Perfiles IP</b> — Configuraciones reutilizables</sub>
    </td>
  </tr>
</table>

### Tabla de rutas IPv4 y Puertos abiertos

- **Rutas IPv4**: lista rutas activas y persistentes (`Get-NetRoute`), resalta la ruta por defecto (`0.0.0.0/0`), filtra por interfaz u oculta multicast/broadcast, y permite añadir o eliminar rutas con validación CIDR y avisos de seguridad.
- **Puertos abiertos y conexiones activas**: cruza `Get-NetTCPConnection`/`Get-NetUDPEndpoint` con procesos de Windows (con respaldo en `psutil`), distingue puertos de **Desarrollo** (`3000`, `5173`, `5432`, `6379`, `8000`, `8080`, `27017`...), señala exposición en **Todas las interfaces (`0.0.0.0`)** y ofrece accesos rápidos para abrir en navegador, copiar URL o terminar el proceso.

<table>
  <tr>
    <td align="center" width="50%">
      <img src="docs/screenshots/rutas.png" alt="Tabla de rutas IPv4" width="100%"><br>
      <sub><b>Rutas</b> — Gestión de rutas activas y persistentes</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/screenshots/puertos.png" alt="Puertos abiertos y conexiones activas" width="100%"><br>
      <sub><b>Puertos</b> — Escucha local, filtros Dev y procesos</sub>
    </td>
  </tr>
</table>

### Diagnóstico de red por interfaz (`ping` / `tracert`)

- Ejecuta **`ping -S <ip_origen>`** desde un adaptador concreto con accesos rápidos a la puerta de enlace, `8.8.8.8` y `1.1.1.1`, modo continuo (`-t`), tamaño de paquete y tiempo de espera configurables.
- Muestra salida monospace en streaming, estadísticas en tiempo real (enviados, recibidos, perdidos %, mín/media/máx ms), gráfica de latencia de los últimos 50 paquetes y herramienta secundaria **`tracert -d`**.

<div align="center">
  <img src="docs/screenshots/diagnostico.png" alt="Diagnóstico de red con ping y gráfica de latencia" width="88%">
</div>

---

## Ejecutar desde el código

Requisitos: **Windows 10/11** y **Python 3.10+**.

```powershell
# 1. Clonar el repositorio
git clone https://github.com/BlindForLove/NetworkGUI.git
cd NetworkGUI

# 2. Crear entorno virtual e instalar dependencias
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt

# 3. Iniciar la aplicación
.\.venv\Scripts\python.exe run.py
```

También puede lanzarse como módulo indicando `src` en `PYTHONPATH`:

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m networkgui
```

---

## Compilar el `.exe`

El repositorio incluye un script de PowerShell que prepara `.venv`, instala las dependencias y genera un ejecutable de un solo archivo (`dist\NetworkGUI.exe`) con `flet pack` (`--uac-admin`, sin ventana de consola y con el cliente de escritorio incluido para funcionar **100 % sin conexión**):

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

Para regenerar `assets\icon.png` y `assets\icon.ico` a partir de `assets\icon.svg`:

```powershell
.\.venv\Scripts\pip.exe install -r requirements-dev.txt
.\.venv\Scripts\python.exe tools\make_icon.py
```

---

## Modo demo

Puedes probar toda la interfaz sin tocar la configuración de red del equipo ni exponer datos reales activando la variable de entorno `NETWORKGUI_DEMO=1`:

```powershell
$env:NETWORKGUI_DEMO = "1"
.\.venv\Scripts\python.exe run.py
```

En modo demo se cargan adaptadores ficticios (Ethernet estática, Wi-Fi DHCP y adaptador virtual WSL), perfiles Wi-Fi con claves de prueba, tabla de rutas, puertos de desarrollo y simulación de `ping`/`tracert`. Todas las acciones de escritura se simulan de forma segura sin aplicar cambios en Windows.

---

## Estructura del proyecto

```text
networkgui/
├── assets/
│   ├── icon.svg             # Diseño vectorial del icono de la aplicación
│   ├── icon.png             # Icono rasterizado (512×512)
│   └── icon.ico             # Icono Windows multitamaño (16..256 px)
├── docs/
│   └── screenshots/         # Capturas de la aplicación (modo demo)
├── src/networkgui/
│   ├── __init__.py
│   ├── __main__.py
│   ├── app.py               # Interfaz Material Design 3 con Flet
│   ├── demo.py              # Proveedor de datos ficticios para NETWORKGUI_DEMO=1
│   ├── netinfo.py           # Lectura de adaptadores mediante PowerShell + psutil
│   ├── netconfig.py         # Validación IPv4 y aplicación con netsh/ipconfig
│   ├── profiles.py          # Perfiles IP guardados en %APPDATA%\NetworkGUI\profiles.json
│   ├── routes.py            # Tabla de rutas IPv4 (Get-NetRoute / netsh)
│   ├── ports.py             # Puertos en escucha, conexiones TCP activas y cierre de procesos
│   ├── diag.py              # Diagnóstico ping por interfaz (-S) y tracert en streaming
│   └── wifi.py              # Lectura y gestión de perfiles Wi-Fi con netsh wlan
├── tools/
│   └── make_icon.py         # Generador reproducible de icon.png e icon.ico
├── run.py                   # Punto de entrada
├── build.ps1                # Script de compilación a dist\NetworkGUI.exe
├── requirements.txt         # Dependencias de ejecución y empaquetado
├── requirements-dev.txt     # Dependencias de desarrollo (regeneración de iconos)
├── LICENSE                  # Licencia MIT
└── README.md
```

---

## Seguridad y privacidad

- **100 % local y sin telemetría**: NetworkGUI se ejecuta íntegramente en tu equipo y no realiza ninguna conexión externa salvo las pruebas de diagnóstico (`ping` / `tracert`) o aperturas en el navegador que tú inicies explícitamente.
- **Claves Wi-Fi bajo demanda**: las contraseñas Wi-Fi nunca se almacenan ni se envían fuera de la aplicación; solo se consultan al sistema Windows (`netsh wlan show profile ... key=clear`) cuando accedes a la sección Wi-Fi con permisos de administrador, y permanecen ocultas hasta que decides revelarlas o copiarlas.
- **Sin inyección de shell**: todos los comandos de sistema (`powershell.exe`, `netsh`, `ipconfig`, `ping`, `tracert`) se ejecutan con listas de argumentos (`shell=False`) y validación previa de entradas.
- **Protección contra errores**: las operaciones destructivas (liberar IP, eliminar rutas, olvidar redes Wi-Fi o finalizar procesos) solicitan confirmación previa y protegen procesos críticos del sistema así como la propia aplicación.

---

## Licencia

Distribuido bajo la licencia **MIT**. Consulta el archivo [LICENSE](LICENSE) para más información.
