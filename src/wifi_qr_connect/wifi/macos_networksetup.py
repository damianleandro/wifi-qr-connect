"""macOS `networksetup` Wi-Fi backend with dynamic Wi-Fi BSD device discovery."""

from __future__ import annotations

import shutil
import sys

from wifi_qr_connect.models import (
    ConnectResult,
    ConnectStatus,
    SecurityType,
    SystemStatus,
    WifiCredentials,
)
from wifi_qr_connect.wifi.base import (
    CommandRunner,
    SubprocessCommandRunner,
    validate_connect_creds,
)


def parse_macos_wifi_device(hardware_ports_output: str) -> str | None:
    """Parse `networksetup -listallhardwareports` output to locate the Wi-Fi BSD device."""
    lines = hardware_ports_output.splitlines()
    for idx, line in enumerate(lines):
        lower = line.strip().lower()
        if lower.startswith("hardware port:") and ("wi-fi" in lower or "airport" in lower):
            for follow in lines[idx + 1 : idx + 4]:
                f_strip = follow.strip()
                if f_strip.lower().startswith("device:"):
                    dev = f_strip.split(":", 1)[1].strip()
                    if dev:
                        return dev
    return None


class MacOsNetworkSetupBackend:
    """macOS `networksetup` backend discovering the Wi-Fi BSD interface dynamically."""

    name = "networksetup"

    def __init__(self, runner: CommandRunner | None = None, *, check_binary: bool = True) -> None:
        self._runner: CommandRunner = runner or SubprocessCommandRunner()
        self._check_binary = check_binary

    def _discover_device(self) -> tuple[str | None, str | None]:
        ports = self._runner.run(["networksetup", "-listallhardwareports"], timeout=5.0)
        if ports.not_found or ports.returncode != 0:
            return None, None
        dev = parse_macos_wifi_device(ports.stdout)
        if not dev:
            return None, None

        cur = self._runner.run(["networksetup", "-getairportnetwork", dev], timeout=5.0)
        current_ssid: str | None = None
        if cur.returncode == 0 and ":" in cur.stdout and "not associated" not in cur.stdout.lower():
            current_ssid = cur.stdout.split(":", 1)[1].strip() or None
        return dev, current_ssid

    def is_available(self) -> bool:
        if self._check_binary and shutil.which("networksetup") is None:
            return False
        dev, _ = self._discover_device()
        return dev is not None

    def get_status(self) -> SystemStatus:
        dev, current_ssid = self._discover_device()
        available = dev is not None
        msg = (
            f"macOS Wi-Fi (networksetup) listo en la interfaz {dev}."
            if available
            else "No se detectó ningún adaptador Wi-Fi activo en macOS (networksetup)."
        )
        return SystemStatus(
            os_platform=sys.platform,
            backend_name=self.name,
            backend_available=available,
            backend_mode="auto",
            wifi_interface=dev,
            current_ssid=current_ssid,
            message_es=msg,
        )

    def connect(self, creds: WifiCredentials) -> ConnectResult:
        validation_err = validate_connect_creds(creds, self.name)
        if validation_err is not None:
            return validation_err

        dev, _ = self._discover_device()
        if not dev:
            return ConnectResult(
                status=ConnectStatus.NO_WIFI_ADAPTER,
                backend=self.name,
                ssid=creds.ssid,
                message_es="No se encontró ningún adaptador Wi-Fi disponible en macOS.",
            )

        argv = ["networksetup", "-setairportnetwork", dev, creds.ssid]
        if creds.security != SecurityType.OPEN and creds.password is not None:
            argv.append(creds.password)

        out = self._runner.run(argv, timeout=25.0)
        combined = f"{out.stderr}\n{out.stdout}".lower()
        if out.returncode != 0 or "could not find" in combined or "failed to join" in combined:
            if out.timed_out:
                status = ConnectStatus.TIMEOUT
                msg = "Se agotó el tiempo de espera al conectar mediante networksetup."
            elif "could not find" in combined:
                status = ConnectStatus.NETWORK_NOT_FOUND
                msg = "No se encontró la red Wi-Fi solicitada en macOS."
            elif "permission" in combined or "not authorized" in combined:
                status = ConnectStatus.PERMISSION_DENIED
                msg = "Permisos insuficientes para configurar Wi-Fi en macOS."
            else:
                status = ConnectStatus.AUTH_FAILED
                msg = "No se pudo unir a la red Wi-Fi: verifica la contraseña."
            return ConnectResult(
                status=status,
                backend=self.name,
                ssid=creds.ssid,
                interface=dev,
                message_es=msg,
            )

        return ConnectResult(
            status=ConnectStatus.CONNECTED,
            backend=self.name,
            ssid=creds.ssid,
            interface=dev,
            message_es=f"Conectado correctamente a la red Wi-Fi '{creds.ssid}' en macOS.",
        )


__all__ = ["MacOsNetworkSetupBackend", "parse_macos_wifi_device"]
