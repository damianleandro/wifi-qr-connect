# Conector Wi-Fi por QR (`wifi-qr-connect`)

Aplicación local en Python (**FastAPI** + interfaz web en español con cámara integrada + CLI) que permite escanear el código QR Wi-Fi de un celular usando la cámara integrada del equipo y conectarse automáticamente a internet previa confirmación explícita del usuario.

## Características principales

- **Escaneo en vivo con cámara integrada (`getUserMedia`)**: visor con marco guía, detección en tiempo real con polígono de 4 esquinas, selector de cámara, modo espejo solo visual (sin alterar la decodificación) y manejo claro de errores de cámara en español.
- **Alternativas de escaneo**: carga de imágenes (PNG, JPG, WebP) por arrastre, selector de archivo o pegado directo (`Ctrl+V`).
- **Decodificador QR multipaso**: `zxing-cpp` (soporta códigos invertidos en modo oscuro, rotados y reescalados) + recuperación con Pillow (anti-moiré, autocontraste, nitidez y binarización) + respaldo `pyzbar`.
- **Parser completo de `WIFI:` y `DPP:`**: soporta escapes `\\`, `\;`, `\,`, `\:`, `\"`, WPA/WPA2/WPA3-SAE, `R:` Transition Disable, `K:` SAE-PK, redes ocultas `H:true`, redes empresariales `WPA2/WPA3-EAP`, Wi-Fi Easy Connect (`DPP:`), alertas de seguridad (`OPEN`, `WEP`, spoofing BiDi/espacios) y clasificación segura de QR no Wi-Fi.
- **Conexión Wi-Fi multiplataforma segura**:
  - **Linux**: `nmcli` (`passwd-file` `0600` temporal sin contraseñas en `argv`), `iwctl` (entrada estándar) y `wpa_cli` (SSID hexadecimal y PSK PBKDF2 por `stdin`).
  - **Windows**: `netsh wlan` mediante perfil XML temporal `0600` sobreescrito con ceros y eliminado al finalizar.
  - **macOS**: `networksetup` con descubrimiento dinámico de la interfaz Wi-Fi.
  - **Modos explícitos para pruebas**: `--backend dry-run` (comandos planificados redactados) y `--backend simulated` (escenarios deterministas). Si no existe adaptador Wi-Fi en modo `auto`, informa `no_wifi_adapter` con claridad sin fingir éxito.
- **Verificación real de internet en 3 etapas**: comprobación de IP local (descartando APIPA `169.254.x.x`), resolución DNS y sonda HTTP `204` con detección de portales cautivos.
- **Seguridad y privacidad**: enlace estricto a `127.0.0.1`, validación de `Host`/`Origin`, protección CSRF con `X-Session-Token`, confirmación explícita obligatoria antes de conectar y cero contraseñas en historial, logs, `localStorage` o `sessionStorage`.

## Instalación

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Uso

### 1. Aplicación de escritorio (ventana propia)

Lanza la aplicación directamente en una ventana de escritorio independiente (sin barra de navegador; usa **Edge WebView2** vía `pywebview` en Windows y ventana `--app` de Chrome/Chromium/Edge o `pywebview` en Linux):

```bash
# Instalar soporte opcional de ventana nativa (recomendado en Windows/macOS)
pip install -e ".[desktop]"

# Abrir la app de escritorio
wifi-qr-connect desktop
# o directamente:
wifi-qr-connect-desktop

# Instalar acceso directo en el menú de aplicaciones (Linux)
wifi-qr-connect desktop --install-shortcut
```

#### Compilar instalable / ejecutable independiente

- **Linux** (genera binario portable, `AppDir`, `.tar.gz` y `.AppImage` si `appimagetool` está instalado):
  ```bash
  pip install -e ".[build]"
  bash packaging/build_linux.sh
  ```
  El ejecutable queda en `dist/ConectorWiFiQR/ConectorWiFiQR` y el paquete portable en `dist/ConectorWiFiQR-linux-x86_64.tar.gz`.

- **Windows (`.exe`)** (en PowerShell sobre Windows 10/11):
  ```powershell
  .\packaging\build_windows.ps1
  # O un único archivo .exe:
  .\packaging\build_windows.ps1 -OneFile
  ```
  Genera `dist\ConectorWiFiQR\ConectorWiFiQR.exe` (sin ventana de consola, con icono propio y Edge WebView2) y `dist\ConectorWiFiQR-windows-x64.zip`. También se incluye el workflow de GitHub Actions `.github/workflows/build-desktop.yml` para compilar automáticamente ambos sistemas.

### 2. Interfaz web local con cámara integrada

```bash
wifi-qr-connect serve --port 8765
```

Abre `http://127.0.0.1:8765/` en tu navegador (contexto seguro para acceso a la cámara).

Modos de prueba sin hardware Wi-Fi:

```bash
# Modo dry-run (muestra comandos planificados redactados)
wifi-qr-connect serve --backend dry-run --port 8765

# Modo simulado (escenarios: internet_ok, captive_portal, wifi_no_internet, auth_failed, network_not_found)
wifi-qr-connect serve --backend simulated --sim-scenario internet_ok --port 8765
```

### 3. Comandos CLI

```bash
# Escanear una imagen de código QR (contraseña redactada por defecto)
wifi-qr-connect scan ruta/al/qr.png
wifi-qr-connect scan ruta/al/qr.png --json

# Conectar a partir de una cadena WIFI: (requiere confirmación o --yes)
wifi-qr-connect connect "WIFI:T:WPA;S:MiCelular;P:Clave12345;;" --backend dry-run --yes

# Verificar conectividad real a internet
wifi-qr-connect check --json

# Generar un código QR Wi-Fi en PNG (opcionalmente en modo oscuro)
wifi-qr-connect generate --ssid "MiRed" --security WPA_PSK --password "MiClaveSegura" --output mi_red.png
wifi-qr-connect generate --ssid "MiRedOscura" --security WPA3_SAE --password "MiClaveSegura" --dark-mode --output mi_red_dark.png
```

## Pruebas

```bash
# Pruebas unitarias e integración
.venv/bin/pytest tests/unit tests/integration -v

# Suite E2E completa (Playwright + cámara virtual .y4m)
PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright .venv/bin/pytest tests/e2e -v
```
