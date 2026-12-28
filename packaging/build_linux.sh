#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN="${PYTHON_BIN:-${ROOT_DIR}/.venv/bin/python}"
DIST_DIR="${ROOT_DIR}/dist"
APP_NAME="ConectorWiFiQR"
APPDIR="${DIST_DIR}/${APP_NAME}.AppDir"

echo "==> Construyendo ${APP_NAME} para Linux..."
"${PYTHON_BIN}" -m PyInstaller --noconfirm --clean "${ROOT_DIR}/packaging/wifi-qr-connect.spec" \
  --distpath "${DIST_DIR}" \
  --workpath "${ROOT_DIR}/build/pyinstaller"

# Verify built binary via headless-check
echo "==> Verificando el binario empaquetado..."
"${DIST_DIR}/${APP_NAME}/${APP_NAME}" --backend simulated --window-mode headless-check

# Assemble portable AppDir (ready for AppImage or direct execution)
echo "==> Creando estructura AppDir y archivo .tar.gz portable..."
rm -rf "${APPDIR}"
mkdir -p "${APPDIR}/usr/bin" "${APPDIR}/usr/share/applications" "${APPDIR}/usr/share/icons/hicolor/256x256/apps"

cp -a "${DIST_DIR}/${APP_NAME}" "${APPDIR}/usr/bin/${APP_NAME}"
cp "${ROOT_DIR}/packaging/assets/icon.png" "${APPDIR}/wifi-qr-connect.png"
cp "${ROOT_DIR}/packaging/assets/icon.png" "${APPDIR}/usr/share/icons/hicolor/256x256/apps/wifi-qr-connect.png"

cat > "${APPDIR}/wifi-qr-connect.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Version=1.0
Name=Conector Wi-Fi por QR
GenericName=Escáner Wi-Fi por QR
Comment=Escanea el código QR Wi-Fi de un celular con la cámara integrada para conectarte a internet
Exec=ConectorWiFiQR
Icon=wifi-qr-connect
Terminal=false
Categories=Network;Utility;
StartupWMClass=ConectorWiFiQR
EOF

cp "${APPDIR}/wifi-qr-connect.desktop" "${APPDIR}/usr/share/applications/wifi-qr-connect.desktop"

cat > "${APPDIR}/AppRun" <<'EOF'
#!/usr/bin/env bash
HERE="$(dirname "$(readlink -f "${0}")")"
exec "${HERE}/usr/bin/ConectorWiFiQR/ConectorWiFiQR" "$@"
EOF
chmod +x "${APPDIR}/AppRun"

# Create portable .tar.gz archive
ARCH="$(uname -m)"
TAR_OUT="${DIST_DIR}/${APP_NAME}-linux-${ARCH}.tar.gz"
tar -czf "${TAR_OUT}" -C "${DIST_DIR}" "${APP_NAME}"
echo "==> Paquete Linux portable creado: ${TAR_OUT}"

# Build AppImage automatically if appimagetool is available
if command -v appimagetool >/dev/null 2>&1; then
  APPIMAGE_OUT="${DIST_DIR}/${APP_NAME}-linux-${ARCH}.AppImage"
  ARCH="${ARCH}" appimagetool "${APPDIR}" "${APPIMAGE_OUT}"
  echo "==> AppImage creado: ${APPIMAGE_OUT}"
else
  echo "==> AppDir listo en ${APPDIR} (instala appimagetool si deseas empaquetarlo como .AppImage único)."
fi
