"""Linux wpa_supplicant (`wpa_cli`) Wi-Fi backend using interactive stdin and hex SSID / PBKDF2 PSK."""

from __future__ import annotations

import hashlib
import re
import shutil
import sys

from wifi_qr_connect.models import (
    ConnectResult,
    ConnectStatus,
    KeyFormat,
    SecurityType,
    SystemStatus,
    WifiCredentials,
)
from wifi_qr_connect.wifi.base import (
    CommandRunner,
    SubprocessCommandRunner,
    validate_connect_creds,
)

_NET_ID_RE = re.compile(r"^\s*(\d+)\s*$", re.MULTILINE)


def _derive_wpa_psk_hex(ssid: str, password: str, key_format: KeyFormat) -> str:
    if key_format == KeyFormat.HEX_KEY and len(password) == 64:
        return password.lower()
    dk = hashlib.pbkdf2_hmac("sha1", password.encode("utf-8"), ssid.encode("utf-8"), 4096, 32)
    return dk.hex()


class WpaCliBackend:
    """Linux `wpa_cli` backend using hex-encoded SSID and stdin commands (zero argv secrets)."""

    name = "wpa_cli"

    def __init__(self, runner: CommandRunner | None = None, *, check_binary: bool = True) -> None:
        self._runner: CommandRunner = runner or SubprocessCommandRunner()
        self._check_binary = check_binary

    def _discover_interface(self) -> tuple[str | None, str | None]:
        out = self._runner.run(["wpa_cli", "interface"], timeout=5.0)
        if out.not_found or out.returncode != 0:
            return None, None
        iface: str | None = None
        for line in out.stdout.splitlines():
            clean = line.strip()
            if not clean or clean.startswith("Available interfaces"):
                continue
            if not clean.startswith("p2p-"):
                iface = clean
                break
        if not iface:
            return None, None

        status_out = self._runner.run(["wpa_cli", "-i", iface, "status"], timeout=5.0)
        current_ssid: str | None = None
        if status_out.returncode == 0:
            for line in status_out.stdout.splitlines():
                if line.startswith("ssid="):
                    val = line.split("=", 1)[1].strip()
                    if val:
                        current_ssid = val
                    break
        return iface, current_ssid

    def is_available(self) -> bool:
        if self._check_binary and shutil.which("wpa_cli") is None:
            return False
        iface, _ = self._discover_interface()
        return iface is not None

    def get_status(self) -> SystemStatus:
        iface, current_ssid = self._discover_interface()
        available = iface is not None
        msg = (
            f"wpa_supplicant (wpa_cli) disponible en {iface}."
            if available
            else "No se detectó ninguna interfaz Wi-Fi activa en wpa_cli."
        )
        return SystemStatus(
            os_platform=sys.platform,
            backend_name=self.name,
            backend_available=available,
            backend_mode="auto",
            wifi_interface=iface,
            current_ssid=current_ssid,
            message_es=msg,
        )

    def connect(self, creds: WifiCredentials) -> ConnectResult:
        validation_err = validate_connect_creds(creds, self.name)
        if validation_err is not None:
            return validation_err

        iface, _ = self._discover_interface()
        if not iface:
            return ConnectResult(
                status=ConnectStatus.NO_WIFI_ADAPTER,
                backend=self.name,
                ssid=creds.ssid,
                message_es="No se detectó ningún adaptador Wi-Fi disponible en wpa_cli.",
            )

        add_out = self._runner.run(["wpa_cli", "-i", iface, "add_network"], timeout=5.0)
        match = _NET_ID_RE.search(add_out.stdout)
        if add_out.returncode != 0 or not match:
            return ConnectResult(
                status=ConnectStatus.PERMISSION_DENIED
                if "permission" in add_out.stderr.lower()
                else ConnectStatus.ERROR,
                backend=self.name,
                ssid=creds.ssid,
                interface=iface,
                message_es="No se pudo crear el perfil temporal en wpa_cli.",
            )

        net_id = match.group(1)
        ssid_hex = creds.ssid.encode("utf-8").hex()
        commands: list[str] = [f"set_network {net_id} ssid {ssid_hex}"]
        if creds.hidden:
            commands.append(f"set_network {net_id} scan_ssid 1")

        if creds.security == SecurityType.OPEN:
            commands.append(f"set_network {net_id} key_mgmt NONE")
        elif creds.security == SecurityType.WEP and creds.password is not None:
            commands.append(f"set_network {net_id} key_mgmt NONE")
            if creds.key_format == KeyFormat.HEX_KEY:
                commands.append(f"set_network {net_id} wep_key0 {creds.password}")
            else:
                wep_hex = creds.password.encode("utf-8").hex()
                commands.append(f"set_network {net_id} wep_key0 {wep_hex}")
            commands.append(f"set_network {net_id} wep_tx_keyidx 0")
        elif creds.security == SecurityType.WPA3_SAE or creds.wpa3_only:
            assert creds.password is not None
            commands.append(f"set_network {net_id} key_mgmt SAE")
            commands.append(f"set_network {net_id} ieee80211w 2")
            escaped_pw = creds.password.replace("\\", "\\\\").replace('"', '\\"')
            commands.append(f'set_network {net_id} sae_password "{escaped_pw}"')
        else:
            assert creds.password is not None
            psk_hex = _derive_wpa_psk_hex(creds.ssid, creds.password, creds.key_format)
            commands.append(f"set_network {net_id} key_mgmt WPA-PSK")
            commands.append(f"set_network {net_id} psk {psk_hex}")

        commands.extend(
            [
                f"enable_network {net_id}",
                f"select_network {net_id}",
                "save_config",
                "quit",
            ]
        )

        # Send all sensitive configuration via stdin pipe, never argv
        run_out = self._runner.run(
            ["wpa_cli", "-i", iface],
            stdin_text="\n".join(commands) + "\n",
            timeout=20.0,
        )
        if run_out.returncode != 0 or "FAIL" in run_out.stdout:
            return ConnectResult(
                status=ConnectStatus.TIMEOUT if run_out.timed_out else ConnectStatus.AUTH_FAILED,
                backend=self.name,
                ssid=creds.ssid,
                interface=iface,
                message_es="No se pudo configurar y activar la red Wi-Fi en wpa_cli.",
            )

        return ConnectResult(
            status=ConnectStatus.CONNECTED,
            backend=self.name,
            ssid=creds.ssid,
            interface=iface,
            message_es=f"Conectado correctamente a la red Wi-Fi '{creds.ssid}' mediante wpa_cli.",
        )


__all__ = ["WpaCliBackend"]
