"""Explicit dry-run, simulated, and honest unavailable Wi-Fi backends."""

from __future__ import annotations

import sys

from wifi_qr_connect.models import (
    ConnectivityState,
    ConnectResult,
    ConnectStatus,
    SystemStatus,
    WifiCredentials,
)
from wifi_qr_connect.wifi.base import validate_connect_creds
from wifi_qr_connect.wifi.linux_nmcli import NmcliBackend

VALID_SIM_SCENARIOS: frozenset[str] = frozenset(
    {
        "internet_ok",
        "captive_portal",
        "wifi_no_internet",
        "auth_failed",
        "network_not_found",
        "permission_denied",
        "no_wifi_adapter",
        "timeout",
    }
)


class UnavailableWifiBackend:
    """Honest fallback when no physical Wi-Fi adapter or OS Wi-Fi tool exists."""

    name = "none"

    def is_available(self) -> bool:
        return False

    def get_status(self) -> SystemStatus:
        return SystemStatus(
            os_platform=sys.platform,
            backend_name=self.name,
            backend_available=False,
            backend_mode="auto",
            wifi_interface=None,
            current_ssid=None,
            message_es=(
                "No se detectó un adaptador Wi-Fi ni una herramienta de red inalámbrica "
                "(nmcli, iwctl, wpa_cli, netsh o networksetup) en este equipo. "
                "Usa --backend dry-run o --backend simulated para pruebas."
            ),
        )

    def connect(self, creds: WifiCredentials) -> ConnectResult:
        validation_err = validate_connect_creds(creds, self.name)
        if validation_err is not None:
            return validation_err
        return ConnectResult(
            status=ConnectStatus.NO_WIFI_ADAPTER,
            backend=self.name,
            ssid=creds.ssid,
            interface=None,
            message_es=(
                "No hay ningún adaptador Wi-Fi disponible en este equipo; "
                "no se realizó ninguna conexión."
            ),
        )


class DryRunBackend:
    """Non-destructive dry-run backend that returns redacted planned OS commands."""

    name = "dry-run"

    def __init__(self) -> None:
        self._planner = NmcliBackend(check_binary=False)

    def is_available(self) -> bool:
        return True

    def get_status(self) -> SystemStatus:
        return SystemStatus(
            os_platform=sys.platform,
            backend_name=self.name,
            backend_available=True,
            backend_mode="dry-run",
            wifi_interface="wlan0-dryrun",
            current_ssid=None,
            message_es=(
                "Modo simulación sin cambios (dry-run): mostrará los comandos planificados "
                "con contraseñas redactadas sin modificar la red del sistema."
            ),
        )

    def connect(self, creds: WifiCredentials) -> ConnectResult:
        validation_err = validate_connect_creds(creds, self.name)
        if validation_err is not None:
            return validation_err

        planned = self._planner.plan_commands(creds, interface="wlan0")
        return ConnectResult(
            status=ConnectStatus.DRY_RUN,
            backend=self.name,
            ssid=creds.ssid,
            interface="wlan0-dryrun",
            message_es=(
                f"Simulación (dry-run) completada para '{creds.ssid}'. "
                "No se aplicaron cambios reales al adaptador Wi-Fi."
            ),
            planned_commands=planned,
        )


class SimulatedBackend:
    """Explicit opt-in deterministic simulated Wi-Fi backend for development & E2E tests."""

    name = "simulated"

    def __init__(self, scenario: str = "internet_ok") -> None:
        if scenario not in VALID_SIM_SCENARIOS:
            allowed = ", ".join(sorted(VALID_SIM_SCENARIOS))
            raise ValueError(
                f"Escenario simulado inválido '{scenario}'. Opciones válidas: {allowed}."
            )
        self.scenario = scenario
        self._current_ssid: str | None = None

    def is_available(self) -> bool:
        return self.scenario != "no_wifi_adapter"

    def expected_connectivity_state(self) -> ConnectivityState:
        if self.scenario == "internet_ok":
            return ConnectivityState.INTERNET_OK
        if self.scenario == "captive_portal":
            return ConnectivityState.CAPTIVE_PORTAL
        if self.scenario == "wifi_no_internet":
            return ConnectivityState.WIFI_NO_INTERNET
        return ConnectivityState.DISCONNECTED

    def get_status(self) -> SystemStatus:
        if self.scenario == "no_wifi_adapter":
            return SystemStatus(
                os_platform=sys.platform,
                backend_name=self.name,
                backend_available=False,
                backend_mode="simulated",
                wifi_interface=None,
                current_ssid=None,
                message_es="Modo simulado (no_wifi_adapter): no hay adaptador Wi-Fi simulado.",
            )
        return SystemStatus(
            os_platform=sys.platform,
            backend_name=self.name,
            backend_available=True,
            backend_mode="simulated",
            wifi_interface="wlan0-sim",
            current_ssid=self._current_ssid,
            message_es=(
                f"Modo simulado activo (escenario: {self.scenario})"
                + (f" — conectado a '{self._current_ssid}'." if self._current_ssid else ".")
            ),
        )

    def connect(self, creds: WifiCredentials) -> ConnectResult:
        validation_err = validate_connect_creds(creds, self.name)
        if validation_err is not None:
            return validation_err

        if self.scenario == "auth_failed":
            return ConnectResult(
                status=ConnectStatus.AUTH_FAILED,
                backend=self.name,
                ssid=creds.ssid,
                interface="wlan0-sim",
                message_es=(
                    f"Autenticación rechazada al intentar conectar a '{creds.ssid}'. "
                    "Verifica la contraseña del código QR."
                ),
            )
        if self.scenario == "network_not_found":
            return ConnectResult(
                status=ConnectStatus.NETWORK_NOT_FOUND,
                backend=self.name,
                ssid=creds.ssid,
                interface="wlan0-sim",
                message_es=(
                    f"No se encontró la red Wi-Fi '{creds.ssid}' al alcance del adaptador."
                ),
            )
        if self.scenario == "permission_denied":
            return ConnectResult(
                status=ConnectStatus.PERMISSION_DENIED,
                backend=self.name,
                ssid=creds.ssid,
                interface="wlan0-sim",
                message_es="Permisos insuficientes del sistema para conectar a la red Wi-Fi.",
            )
        if self.scenario == "no_wifi_adapter":
            return ConnectResult(
                status=ConnectStatus.NO_WIFI_ADAPTER,
                backend=self.name,
                ssid=creds.ssid,
                interface=None,
                message_es="No se detectó ningún adaptador Wi-Fi disponible.",
            )
        if self.scenario == "timeout":
            return ConnectResult(
                status=ConnectStatus.TIMEOUT,
                backend=self.name,
                ssid=creds.ssid,
                interface="wlan0-sim",
                message_es=f"Tiempo de espera agotado al conectar con '{creds.ssid}'.",
            )

        self._current_ssid = creds.ssid
        return ConnectResult(
            status=ConnectStatus.CONNECTED,
            backend=self.name,
            ssid=creds.ssid,
            interface="wlan0-sim",
            message_es=f"Conectado correctamente a la red Wi-Fi '{creds.ssid}'.",
        )


__all__ = [
    "DryRunBackend",
    "SimulatedBackend",
    "UnavailableWifiBackend",
    "VALID_SIM_SCENARIOS",
]
