"""Linux iwd (iwctl) Wi-Fi backend avoiding plaintext passphrases on argv."""

from __future__ import annotations

import re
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

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


def _classify_iwctl_error(stderr: str, stdout: str, timed_out: bool) -> tuple[ConnectStatus, str]:
    combined = _strip_ansi(f"{stderr}\n{stdout}").lower()
    if timed_out:
        return ConnectStatus.TIMEOUT, "Se agotó el tiempo de espera al conectar con iwctl."
    if any(tok in combined for tok in ("invalid passphrase", "failed", "authentication", "key")):
        return (
            ConnectStatus.AUTH_FAILED,
            "Error de autenticación en iwctl: verifica la contraseña de la red.",
        )
    if any(tok in combined for tok in ("not found", "no network")):
        return ConnectStatus.NETWORK_NOT_FOUND, "No se encontró la red Wi-Fi solicitada en iwctl."
    if any(tok in combined for tok in ("permission", "denied", "access")):
        return (
            ConnectStatus.PERMISSION_DENIED,
            "Permisos insuficientes para controlar iwd mediante iwctl.",
        )
    return ConnectStatus.ERROR, "No se pudo establecer la conexión Wi-Fi mediante iwctl."


class IwctlBackend:
    """Linux iwd backend (`iwctl`) passing passphrase via stdin/PTY (never `-P` on argv)."""

    name = "iwctl"

    def __init__(self, runner: CommandRunner | None = None, *, check_binary: bool = True) -> None:
        self._runner: CommandRunner = runner or SubprocessCommandRunner()
        self._check_binary = check_binary

    def _discover_station(self) -> tuple[str | None, str | None]:
        out = self._runner.run(["iwctl", "station", "list"], timeout=5.0)
        if out.not_found or out.returncode != 0:
            return None, None
        device: str | None = None
        for raw_line in _strip_ansi(out.stdout).splitlines():
            line = raw_line.strip()
            if not line or line.startswith("-") or line.lower().startswith("devices") or line.lower().startswith("name"):
                continue
            tokens = line.split()
            if tokens:
                device = tokens[0]
                break
        if not device:
            return None, None

        show = self._runner.run(["iwctl", "station", device, "show"], timeout=5.0)
        current_ssid: str | None = None
        if show.returncode == 0:
            for raw_line in _strip_ansi(show.stdout).splitlines():
                if "Connected network" in raw_line:
                    parts = raw_line.split("Connected network", 1)
                    if len(parts) == 2:
                        val = parts[1].strip()
                        if val:
                            current_ssid = val
                    break
        return device, current_ssid

    def is_available(self) -> bool:
        if self._check_binary and shutil.which("iwctl") is None:
            return False
        device, _ = self._discover_station()
        return device is not None

    def get_status(self) -> SystemStatus:
        device, current_ssid = self._discover_station()
        available = device is not None
        msg = (
            f"iwd (iwctl) disponible en {device}."
            if available
            else "No se detectó ninguna estación Wi-Fi activa en iwctl."
        )
        return SystemStatus(
            os_platform=sys.platform,
            backend_name=self.name,
            backend_available=available,
            backend_mode="auto",
            wifi_interface=device,
            current_ssid=current_ssid,
            message_es=msg,
        )

    def connect(self, creds: WifiCredentials) -> ConnectResult:
        validation_err = validate_connect_creds(creds, self.name)
        if validation_err is not None:
            return validation_err

        device, _ = self._discover_station()
        if not device:
            return ConnectResult(
                status=ConnectStatus.NO_WIFI_ADAPTER,
                backend=self.name,
                ssid=creds.ssid,
                message_es="No se detectó ningún adaptador Wi-Fi disponible en iwctl.",
            )

        action = "connect-hidden" if creds.hidden else "connect"
        # Passphrase passed exclusively through stdin (never --passphrase on argv)
        stdin_pw = (
            f"{creds.password}\n"
            if creds.security != SecurityType.OPEN and creds.password is not None
            else None
        )
        out = self._runner.run(
            ["iwctl", "station", device, action, "--", creds.ssid],
            stdin_text=stdin_pw,
            timeout=25.0,
        )
        if out.returncode != 0:
            status, msg = _classify_iwctl_error(out.stderr, out.stdout, out.timed_out)
            return ConnectResult(
                status=status,
                backend=self.name,
                ssid=creds.ssid,
                interface=device,
                message_es=msg,
            )

        return ConnectResult(
            status=ConnectStatus.CONNECTED,
            backend=self.name,
            ssid=creds.ssid,
            interface=device,
            message_es=f"Conectado correctamente a la red Wi-Fi '{creds.ssid}' mediante iwctl.",
        )


__all__ = ["IwctlBackend"]
