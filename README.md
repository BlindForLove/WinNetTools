<div align="center">

<img src="assets/icon.png" width="96" height="96" alt="Icono de WinNetTools">

# WinNetTools

**Panel moderno de control y diagnóstico de red para Windows 10/11 construido con Material Design 3.**

<sub>Antes se llamaba <b>NetworkGUI</b>.</sub>

[![Windows 10/11](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D6?style=flat-square&logo=windows&logoColor=white)](#descargar-y-usar-sin-instalar-ni-compilar)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)](#ejecutar-desde-el-código)
[![Flet](https://img.shields.io/badge/UI-Flet%20Material%203-1A73E8?style=flat-square&logo=flutter&logoColor=white)](https://flet.dev)
[![Licencia MIT](https://img.shields.io/badge/Licencia-MIT-2EA44F?style=flat-square)](LICENSE)

<br>

<a href="https://github.com/BlindForLove/WinNetTools/releases/latest/download/WinNetTools.exe"><img src="https://img.shields.io/badge/Descargar-WinNetTools.exe-1A73E8?style=for-the-badge&logo=windows&logoColor=white" alt="Descargar WinNetTools.exe"></a>

<sub>Portable · sin instalación · Windows 10/11 · <a href="#aviso-windows">¿Aviso de Windows al abrirlo?</a></sub>

<br><br>

<img src="docs/screenshots/interfaces.png" alt="Panel principal de WinNetTools — Interfaces de red" width="100%">

</div>

---

## Descargar y usar (sin instalar ni compilar)

WinNetTools es **portable**: un único `.exe` que funciona sin instalar nada (ni Python ni dependencias).

1. Descarga **[WinNetTools.exe](https://github.com/BlindForLove/WinNetTools/releases/latest/download/WinNetTools.exe)** (o desde la página de [Releases](https://github.com/BlindForLove/WinNetTools/releases/latest)).
2. Haz doble clic. Si aparece *"Windows protegió su PC"*, pulsa **Más información → Ejecutar de todas formas** ([¿por qué?](#aviso-windows)).
3. Acepta el aviso de **permisos de administrador**: Windows los exige para cambiar IP/DNS, renovar o liberar DHCP, añadir o borrar rutas, ver contraseñas Wi-Fi guardadas, terminar procesos y aplicar los arreglos del asistente. Sin ellos la app funciona en modo solo lectura.

Puedes guardarlo donde quieras (escritorio, USB…) y usarlo en cualquier PC con Windows 10/11.

<a id="aviso-windows"></a>

### ⚠️ "Windows protegió su PC": es normal y esperado

WinNetTools **no está firmado digitalmente**. Un certificado de firma de código cuesta cientos de euros al año y, aun así, Windows no lo da por bueno hasta que muchas personas han descargado el programa. Por eso, la **primera vez** que lo abras verás dos avisos:

| Aviso | Qué significa | Qué hacer |
|---|---|---|
| **"Windows protegió su PC"** (SmartScreen, pantalla azul) | Windows no conoce todavía este archivo porque es nuevo y sin firma. **No significa que tenga virus.** | Pulsa **Más información** → **Ejecutar de todas formas**. |
| **"¿Quieres permitir que esta aplicación de un editor desconocido haga cambios?"** (UAC, amarillo) | La app pide permisos de administrador, necesarios para cambiar la configuración de red. "Editor desconocido" aparece porque no está firmada. | Pulsa **Sí**. |

Las **actualizaciones automáticas** que hace la propia app no vuelven a mostrar el aviso de SmartScreen, porque no se descargan con el navegador.

#### ¿Cómo sé que el archivo es el original?

- Todo el código es **abierto** y está en este repositorio: puedes revisarlo o compilarlo tú mismo (ver *Compilar el `.exe`*).
- Cada release incluye `WinNetTools.exe.sha256` con la huella del ejecutable. Compruébala en PowerShell desde la carpeta donde lo descargaste:

  ```powershell
  (Get-FileHash .\WinNetTools.exe -Algorithm SHA256).Hash
  ```

  El resultado debe coincidir (sin importar mayúsculas) con el contenido de `WinNetTools.exe.sha256` de la misma release.
- Si tu antivirus lo marca como sospechoso, suele ser un **falso positivo** habitual en programas de Python empaquetados con PyInstaller. Puedes analizarlo en [VirusTotal](https://www.virustotal.com/) o [enviarlo a Microsoft](https://www.microsoft.com/wdsi/filesubmission) como falso positivo.

> Las secciones siguientes (*Ejecutar desde el código*, *Compilar el `.exe`*) son solo para quien quiera modificar el proyecto.

---

## Características

### Interfaces de red y configuración IPv4 (tema claro y oscuro)

- Vista maestro-detalle para adaptadores **Ethernet**, **Wi-Fi** y adaptadores virtuales/VPN (con interruptor **Mostrar virtuales**).
- Consulta en vivo de IPv4, máscara/prefijo CIDR, puerta de enlace, DNS, MAC, velocidad de enlace, SSID conectado y tráfico enviado/recibido, con copia rápida al portapapeles.
- Cambio inmediato entre **DHCP** y **Manual (IP estática)** con validación en tiempo real (`255.255.255.0` o `/24`), visualización de IPs secundarias y botones **Renovar IP** y **Liberar IP** mediante PowerShell/CIM (`Win32_NetworkAdapterConfiguration`).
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

### Asistente «No tengo Internet»

Cuando algo falla, el asistente revisa la conexión paso a paso y te dice en palabras normales qué pasa:

1. **Adaptador**: si está conectado, si tiene IPv4 y si es una IP automática `169.254.x.x` (el router no ha dado IP). En Wi-Fi muestra la red conectada.
2. **Puerta de enlace**: ping al router desde la IP de esa interfaz.
3. **Internet por IP**: ping a `1.1.1.1` y `8.8.8.8`.
4. **Servidores DNS**: pregunta directamente a cada DNS de la interfaz (sin pasar por la caché de Windows) y mide cuánto tarda. Si fallan, prueba Cloudflare, Google y Quad9.
5. **Resolución de Windows** y **acceso web**, que también detecta portales cautivos de hoteles o cafeterías.

Al final propone arreglos concretos: cambiar el DNS de esa interfaz al proveedor que mejor responda (guardando el anterior para poder **deshacerlo**), renovar la IP, vaciar la caché DNS, reiniciar el adaptador, volver a DHCP o, como último recurso, restablecer la pila de red. Nada se aplica sin que lo confirmes, todos piden permisos de administrador y, tras aplicar uno, el diagnóstico se repite solo.

<div align="center">
  <img src="docs/screenshots/asistente.png" alt="Asistente de conexión con comprobaciones y arreglo sugerido" width="88%">
</div>

### Prueba de velocidad y Dispositivos en mi red

- **Velocidad**: mide bajada, subida, ping y jitter contra los servidores de Cloudflare desde la interfaz que elijas (o la ruta del sistema), para comparar por ejemplo el cable con la Wi-Fi. Muestra la velocidad en directo, descarta el arranque lento de TCP y guarda un historial en `%APPDATA%\WinNetTools\speedtest_history.json`. Cada prueba consume entre 100 y 300 MB aproximadamente, según tu conexión.
- **Dispositivos**: busca los equipos conectados a la red local de una interfaz (ping en paralelo más la tabla ARP, para encontrar también los que no responden al ping) y muestra IP, nombre, fabricante, MAC y latencia. Marca el router, tu propio PC y los móviles que usan **MAC aleatoria**. Desde cada fila puedes copiar la IP o la MAC, o lanzar un ping en Diagnóstico.

<table>
  <tr>
    <td align="center" width="50%">
      <img src="docs/screenshots/velocidad.png" alt="Prueba de velocidad con gráfica en vivo e historial" width="100%"><br>
      <sub><b>Velocidad</b> — Bajada, subida, ping y jitter por interfaz</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/screenshots/dispositivos.png" alt="Dispositivos encontrados en la red local" width="100%"><br>
      <sub><b>Dispositivos</b> — Equipos de tu red con fabricante y nombre</sub>
    </td>
  </tr>
</table>

### Redes Wi-Fi guardadas y Perfiles IP reutilizables

- **Wi-Fi** *(visible automáticamente si el equipo dispone de adaptador inalámbrico)*: gestionado mediante la **Native Wifi API (`wlanapi.dll`)**, con buscador en tiempo real, indicador de red **Conectada**, perfiles de **Directiva de Grupo** en modo solo lectura, tipo de autenticación/cifrado, visualización bajo demanda y copia de la contraseña guardada, conexión rápida y eliminación con confirmación.
- **Wi-Fi cercanas**: en la pestaña *Cercanas* de la misma página aparecen las redes que hay a tu alrededor (también las ocultas), con señal en dBm y %, canal, banda (2.4, 5 o 6 GHz), seguridad y BSSID. Una gráfica muestra cuántas redes hay en cada canal y te sugiere el canal menos saturado de 2.4 GHz (teniendo en cuenta que los canales vecinos se solapan). Con **Auto** activado, vuelve a escanear cada 10 segundos mientras la tienes abierta.
- **Perfiles IP**: guarda, carga en el formulario o aplica con un clic configuraciones IPv4 frecuentes almacenadas en `%APPDATA%\WinNetTools\profiles.json`.

<table>
  <tr>
    <td align="center" width="50%">
      <img src="docs/screenshots/wifi.png" alt="Gestión de redes Wi-Fi guardadas" width="100%"><br>
      <sub><b>Wi-Fi</b> — Perfiles guardados y consulta de clave</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/screenshots/wifi-cercanas.png" alt="Redes Wi-Fi cercanas y ocupación de canales" width="100%"><br>
      <sub><b>Wi-Fi cercanas</b> — Señal, canales y seguridad</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="docs/screenshots/perfiles.png" alt="Perfiles IP guardados" width="100%"><br>
      <sub><b>Perfiles IP</b> — Configuraciones reutilizables</sub>
    </td>
    <td width="50%"></td>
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

## Actualizaciones automáticas

Desde la **v1.0.1**, WinNetTools comprueba al iniciarse si hay una versión nueva en GitHub Releases. Si la hay, muestra un aviso con el botón **Actualizar ahora**, que:

1. Descarga el nuevo `WinNetTools.exe` (solo por HTTPS desde GitHub).
2. Verifica su huella **SHA-256** con el archivo `WinNetTools.exe.sha256` publicado en la misma release.
3. Sustituye el ejecutable y reinicia la aplicación. Si algo falla, se mantiene la versión actual.

La comprobación solo pide a GitHub el número de la última versión y no envía ningún dato de tu equipo. Puedes desactivarla en el botón **ⓘ** (*Acerca de*) → *Buscar actualizaciones al iniciar*, y buscar manualmente desde el mismo diálogo.

> Quien tenga la **v1.0.0** debe descargar la nueva versión manualmente una vez, porque esa versión no incluía el actualizador.
>
> **Cambio de nombre:** hasta la v1.0.1 el proyecto se llamaba *NetworkGUI*. Si tienes esa versión, la actualización automática funciona igual (cada release incluye también una copia llamada `NetworkGUI.exe`), y la primera vez que abras la nueva versión se copian tus perfiles, ajustes e historial de `%APPDATA%\NetworkGUI` a `%APPDATA%\WinNetTools`.

---

## Ejecutar desde el código

Requisitos: **Windows 10/11** y **Python 3.10+**.

```powershell
# 1. Clonar el repositorio
git clone https://github.com/BlindForLove/WinNetTools.git
cd WinNetTools

# 2. Crear entorno virtual e instalar dependencias
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt

# 3. Iniciar la aplicación
.\.venv\Scripts\python.exe run.py
```

También puede lanzarse como módulo indicando `src` en `PYTHONPATH`:

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m winnettools
```

---

## Compilar el `.exe`

El repositorio incluye un script de PowerShell que prepara `.venv`, instala las dependencias y genera un ejecutable de un solo archivo (`dist\WinNetTools.exe`) con `flet pack` (`--uac-admin`, sin ventana de consola y con el cliente de escritorio incluido para funcionar **100 % sin conexión**):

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

Puedes probar toda la interfaz sin tocar la configuración de red del equipo ni exponer datos reales activando la variable de entorno `WINNETTOOLS_DEMO=1`:

```powershell
$env:WINNETTOOLS_DEMO = "1"
.\.venv\Scripts\python.exe run.py
```

En modo demo se cargan adaptadores ficticios (Ethernet estática, Wi-Fi DHCP y adaptador virtual WSL), perfiles Wi-Fi con claves de prueba, redes Wi-Fi cercanas, tabla de rutas, puertos de desarrollo, una docena de dispositivos de red inventados y simulaciones de `ping`/`tracert`, de la prueba de velocidad y del asistente (en la Wi-Fi demo el DNS del router no responde, para ver el arreglo propuesto). Todas las acciones de escritura se simulan sin aplicar cambios en Windows y no se genera tráfico de red.

Para abrir directamente una página (útil para capturas) se puede añadir `WINNETTOOLS_DEMO_PAGE` con uno de estos valores: `interfaces`, `wifi`, `wifi-cercanas`, `perfiles`, `rutas`, `puertos`, `diagnostico`, `asistente`, `velocidad` o `dispositivos`. En las tres últimas la prueba, el diagnóstico o el escaneo arrancan solos.

---

## Estructura del proyecto

```text
winnettools/
├── assets/
│   ├── icon.svg             # Diseño vectorial del icono de la aplicación
│   ├── icon.png             # Icono rasterizado (512×512)
│   └── icon.ico             # Icono Windows multitamaño (16..256 px)
├── docs/
│   └── screenshots/         # Capturas de la aplicación (modo demo)
├── src/winnettools/
│   ├── __init__.py
│   ├── __main__.py
│   ├── app.py               # Interfaz Material Design 3 con Flet
│   ├── demo.py              # Proveedor de datos ficticios para WINNETTOOLS_DEMO=1
│   ├── syspaths.py          # Resolución absoluta de ejecutables del sistema bajo System32
│   ├── updater.py           # Búsqueda, descarga verificada (SHA-256) e instalación de actualizaciones
│   ├── netinfo.py           # Lectura de adaptadores mediante PowerShell + psutil
│   ├── netconfig.py         # Validación IPv4 y aplicación con netsh y PowerShell/CIM
│   ├── profiles.py          # Perfiles IP guardados atómicamente en %APPDATA%\WinNetTools\profiles.json
│   ├── routes.py            # Tabla de rutas IPv4 (Get-NetRoute / netsh)
│   ├── ports.py             # Puertos en escucha, conexiones TCP activas y cierre protegido de procesos
│   ├── diag.py              # Diagnóstico ping por interfaz (-S) y tracert en streaming
│   ├── wifi.py              # Perfiles Wi-Fi y escáner de redes cercanas (Native Wifi API, wlanapi.dll)
│   ├── speedtest.py         # Prueba de velocidad contra Cloudflare e historial
│   ├── troubleshoot.py      # Asistente «No tengo Internet»: comprobaciones, veredicto y arreglos
│   ├── lanscan.py           # Dispositivos de la red local (ICMP con iphlpapi.dll, tabla ARP, fabricante)
│   ├── ui_common.py         # Piezas de interfaz compartidas
│   ├── ui_assistant.py      # Página Asistente
│   ├── ui_speedtest.py      # Página Velocidad
│   ├── ui_lanscan.py        # Página Dispositivos
│   ├── ui_wifiscan.py       # Pestaña Wi-Fi «Cercanas»
│   └── data/
│       └── oui.tsv.gz       # Fabricantes por prefijo MAC (registro MA-L del IEEE, comprimido)
├── tests/                   # Pruebas unitarias (unittest)
├── tools/
│   ├── make_icon.py         # Generador reproducible de icon.png e icon.ico
│   └── update_oui.py        # Regenera data/oui.tsv.gz desde el CSV oficial del IEEE
├── run.py                   # Punto de entrada
├── build.ps1                # Script de compilación a dist\WinNetTools.exe
├── requirements.txt         # Dependencias de ejecución y empaquetado
├── requirements-dev.txt     # Dependencias de desarrollo (regeneración de iconos)
├── LICENSE                  # Licencia MIT
└── README.md
```

---

## Seguridad y privacidad

- **Local y sin telemetría**: WinNetTools se ejecuta íntegramente en tu equipo y no envía datos a ningún sitio. Las únicas conexiones externas son las que inicias tú y la **búsqueda de actualizaciones**, que solo consulta la última versión publicada en GitHub (se puede desactivar). Las que inicias tú son:
  - `ping`, `tracert` y abrir enlaces en el navegador.
  - La **prueba de velocidad**, que se conecta a `speed.cloudflare.com` y descarga y sube datos de relleno (unos 100–300 MB por prueba; tenlo en cuenta con tarifas de datos limitadas). Cloudflare ve tu IP pública como en cualquier web.
  - El **asistente**, que hace ping a tu router, a `1.1.1.1` y `8.8.8.8`, consultas DNS a tus servidores y a Cloudflare, Google y Quad9, y una petición a `www.msftconnecttest.com` (la misma prueba que usa Windows para saber si hay Internet).
- **Escaneo de red solo local**: *Dispositivos* solo explora la subred de la interfaz elegida (como mucho una /22, 1022 direcciones; si es mayor, propone la /24 de tu IP). Nunca sale de tu red local y no abre conexiones a los equipos que encuentra, solo hace ping, lee la tabla ARP de Windows y pide su nombre al DNS.
- **Arreglos con confirmación**: el asistente nunca cambia nada por su cuenta. Cada arreglo se aplica solo a la interfaz analizada (por su índice), pide confirmación y permisos de administrador, y el cambio de DNS guarda la configuración anterior en `%APPDATA%\WinNetTools\dns_backup.json` para poder deshacerlo.
- **Claves Wi-Fi bajo demanda**: las contraseñas Wi-Fi nunca se almacenan ni se envían fuera de la aplicación; la carga de metadatos de la lista nunca solicita claves, y la contraseña en texto claro solo se consulta al sistema Windows (`wlanapi.dll` con `WLAN_PROFILE_GET_PLAINTEXT_KEY`) cuando seleccionas un perfil concreto con permisos de administrador, permaneciendo oculta hasta que decides revelarla o copiarla.
- **Sin inyección de shell ni binary planting**: todos los comandos de sistema (`powershell.exe`, `netsh.exe`, `ping.exe`, `tracert.exe`) y las DLL (`wlanapi.dll`, `iphlpapi.dll`) se cargan con rutas absolutas bajo `%SystemRoot%\System32`, directorio de trabajo seguro (`System32`), listas de argumentos (`shell=False`) y validación previa de entradas.
- **Protección contra errores**: las operaciones destructivas (liberar IP, eliminar rutas críticas como la ruta por defecto, loopback o locales/en enlace, olvidar redes Wi-Fi o finalizar procesos) solicitan confirmación previa. El cierre de procesos bloquea en backend e interfaz PIDs ≤ 4, procesos críticos de Windows (`lsass.exe`, `services.exe`, `svchost.exe`, `csrss.exe`, `wininit.exe`, `winlogon.exe`, `smss.exe`, `dwm.exe`, etc.), cuentas `SYSTEM` / `LOCAL SERVICE` / `NETWORK SERVICE`, procesos protegidos al ejecutar elevado, la propia aplicación (y su proceso hijo/bootloader) y valida nombre y `create_time` justo antes de terminar frente a reutilización de PID.

---

## Licencia

Distribuido bajo la licencia **MIT**. Consulta el archivo [LICENSE](LICENSE) para más información.
