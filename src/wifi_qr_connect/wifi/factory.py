"""Wi-Fi backend factory supporting auto OS detection, dry-run, and simulated modes."""

from __future__ import annotations

import sys

from wifi_qr_connect.wifi.base import CommandRunner, WifiBackend
from wifi_qr_connect.wifi.linux_iwctl import IwctlBackend
from wifi_qr_connect.wifi.linux_nmcli import NmcliBackend
from wifi_qr_connect.wifi.linux_wpa_cli import WpaCliBackend
from wifi_qr_connect.wifi.macos_networksetup import MacOsNetworkSetupBackend
from wifi_qr_connect.wifi.simulated import (
    DryRunBackend,
    SimulatedBackend,
    UnavailableWifiBackend,
)
from wifi_qr_connect.wifi.windows_netsh import WindowsNetshBackend


def create_wifi_backend(
    mode: str = "auto",
    *,
    runner: CommandRunner | None = None,
    sim_scenario: str = "internet_ok",
    platform_override: str | None = None,
) -> WifiBackend:
    """Create the requested Wi-Fi backend (`auto`, `dry-run`, or `simulated`)."""
    normalized = mode.strip().lower()
    if normalized == "dry-run":
        return DryRunBackend()
    if normalized == "simulated":
        return SimulatedBackend(scenario=sim_scenario)
    if normalized != "auto":
        raise ValueError(
            f"Modo de backend Wi-Fi inválido '{mode}'. Usa 'auto', 'dry-run' o 'simulated'."
        )

    plat = (platform_override or sys.platform).lower()
    check_bin = runner is None
    candidates: list[WifiBackend] = []
    if plat.startswith("linux"):
        candidates = [
            NmcliBackend(runner=runner, check_binary=check_bin),
            IwctlBackend(runner=runner, check_binary=check_bin),
            WpaCliBackend(runner=runner, check_binary=check_bin),
        ]
    elif plat.startswith("win"):
        candidates = [WindowsNetshBackend(runner=runner, check_binary=check_bin)]
    elif plat == "darwin":
        candidates = [MacOsNetworkSetupBackend(runner=runner, check_binary=check_bin)]

    for backend in candidates:
        if backend.is_available():
            return backend

    return UnavailableWifiBackend()


__all__ = ["create_wifi_backend"]
