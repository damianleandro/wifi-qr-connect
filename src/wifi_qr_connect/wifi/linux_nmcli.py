"""Linux NetworkManager (nmcli) Wi-Fi backend with zero-argv-secret passwd-file support."""

from __future__ import annotations

import shutil
import sys
import uuid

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
    redact_command,
    secure_delete_file,
    validate_connect_creds,
    write_secret_temp_file,
)


def _classify_nmcli_error(stderr: str, stdout: str, timed_out: bool) -> tuple[ConnectStatus, str]:
    combined = f"{stderr}\n{stdout}".lower()
    if timed_out:
        return (
            ConnectStatus.TIMEOUT,
            "Se agotó el tiempo de espera intentando conectar a la red Wi-Fi.",
        )
    if any(
        tok in combined
        for tok in (
            "secrets were required",
            "wrong password",
            "802-11-wireless-security",
            "authentication",
            "bad password",
            "psk",
        )
    ):
        return (
            ConnectStatus.AUTH_FAILED,
            "Error de autenticación: la contraseña o el tipo de seguridad de la red no coinciden.",
        )
    if any(tok in combined for tok in ("no network with ssid", "not found", "no suitable device")):
        return (
            ConnectStatus.NETWORK_NOT_FOUND,
            "No se encontró la red Wi-Fi al alcance del adaptador.",
        )
    if any(
        tok in combined
        for tok in ("not authorized", "permission denied", "insufficient privileges", "polkit")
    ):
        return (
            ConnectStatus.PERMISSION_DENIED,
            "Permisos insuficientes en NetworkManager para configurar la conexión Wi-Fi.",
        )
    return (
        ConnectStatus.ERROR,
        "No se pudo completar la conexión Wi-Fi con NetworkManager (nmcli).",
    )


class NmcliBackend:
    """Linux NetworkManager backend using `nmcli` and `0600` passwd-file."""

    name = "nmcli"

    def __init__(self, runner: CommandRunner | None = None, *, check_binary: bool = True) -> None:
        self._runner: CommandRunner = runner or SubprocessCommandRunner()
        self._check_binary = check_binary

    def _discover_wifi_device(self) -> tuple[str | None, str | None]:
        out = self._runner.run(
            ["nmcli", "-t", "-f", "DEVICE,TYPE,STATE,CONNECTION", "dev", "status"],
            timeout=5.0,
        )
        if out.not_found or out.returncode != 0:
            return None, None
        for line in out.stdout.splitlines():
            parts = line.split(":", 3)
            if len(parts) >= 2 and parts[1] == "wifi":
                iface = parts[0] or None
                conn = parts[3] if len(parts) >= 4 and parts[3] not in ("", "--") else None
                return iface, conn
        return None, None

    def is_available(self) -> bool:
        if self._check_binary and shutil.which("nmcli") is None:
            return False
        ver = self._runner.run(["nmcli", "--version"], timeout=4.0)
        if ver.not_found or ver.returncode != 0:
            return False
        iface, _ = self._discover_wifi_device()
        return iface is not None

    def get_status(self) -> SystemStatus:
        iface, current_ssid = self._discover_wifi_device()
        available = iface is not None
        if available:
            msg = (
                f"NetworkManager listo en la interfaz {iface}"
                + (f" (conectado a '{current_ssid}')." if current_ssid else ".")
            )
        else:
            msg = "NetworkManager (nmcli) no detectó un adaptador Wi-Fi activo."
        return SystemStatus(
            os_platform=sys.platform,
            backend_name=self.name,
            backend_available=available,
            backend_mode="auto",
            wifi_interface=iface,
            current_ssid=current_ssid,
            message_es=msg,
        )

    def plan_commands(self, creds: WifiCredentials, interface: str = "wlan0") -> list[str]:
        profile_name = f"wifi-qr-{creds.ssid[:16]}"
        cmds: list[list[str]] = []
        if creds.hidden:
            cmds.append(["nmcli", "dev", "wifi", "rescan", "ifname", interface, "ssid", "--", creds.ssid])
        add_cmd = [
            "nmcli",
            "connection",
            "add",
            "type",
            "wifi",
            "ifname",
            interface,
            "con-name",
            profile_name,
            "ssid",
            "--",
            creds.ssid,
        ]
        if creds.hidden:
            add_cmd.extend(["802-11-wireless.hidden", "yes"])
        if creds.security == SecurityType.WPA3_SAE or creds.wpa3_only:
            add_cmd.extend(["wifi-sec.key-mgmt", "sae"])
        elif creds.security == SecurityType.WPA_PSK:
            add_cmd.extend(["wifi-sec.key-mgmt", "wpa-psk"])
        elif creds.security == SecurityType.WEP:
            add_cmd.extend(["wifi-sec.key-mgmt", "none"])
        cmds.append(add_cmd)
        if creds.security == SecurityType.OPEN:
            cmds.append(["nmcli", "connection", "up", "id", "--", profile_name])
        else:
            cmds.append(
                [
                    "nmcli",
                    "connection",
                    "up",
                    "id",
                    "--",
                    profile_name,
                    "passwd-file",
                    "<0600_temp_passwd_file>",
                ]
            )
        return [redact_command(c, [creds.password]) for c in cmds]

    def connect(self, creds: WifiCredentials) -> ConnectResult:
        validation_err = validate_connect_creds(creds, self.name)
        if validation_err is not None:
            return validation_err

        iface, _ = self._discover_wifi_device()
        if not iface:
            return ConnectResult(
                status=ConnectStatus.NO_WIFI_ADAPTER,
                backend=self.name,
                ssid=creds.ssid,
                message_es="No se encontró ningún adaptador Wi-Fi disponible en NetworkManager.",
            )

        profile_name = f"wifi-qr-{uuid.uuid4().hex[:8]}"
        if creds.hidden:
            self._runner.run(
                ["nmcli", "dev", "wifi", "rescan", "ifname", iface, "ssid", "--", creds.ssid],
                timeout=10.0,
            )

        add_cmd = [
            "nmcli",
            "connection",
            "add",
            "type",
            "wifi",
            "ifname",
            iface,
            "con-name",
            profile_name,
            "ssid",
            "--",
            creds.ssid,
        ]
        if creds.hidden:
            add_cmd.extend(["802-11-wireless.hidden", "yes"])

        if creds.security == SecurityType.WPA3_SAE or creds.wpa3_only:
            add_cmd.extend(["wifi-sec.key-mgmt", "sae"])
        elif creds.security == SecurityType.WPA_PSK:
            add_cmd.extend(["wifi-sec.key-mgmt", "wpa-psk"])
        elif creds.security == SecurityType.WEP:
            add_cmd.extend(["wifi-sec.key-mgmt", "none"])

        add_out = self._runner.run(add_cmd, timeout=15.0)
        if add_out.returncode != 0:
            status, msg = _classify_nmcli_error(add_out.stderr, add_out.stdout, add_out.timed_out)
            return ConnectResult(
                status=status,
                backend=self.name,
                ssid=creds.ssid,
                interface=iface,
                message_es=msg,
            )

        passwd_path = None
        try:
            up_cmd = ["nmcli", "connection", "up", "id", "--", profile_name]
            if creds.security != SecurityType.OPEN and creds.password is not None:
                secret_key = (
                    "802-11-wireless-security.wep-key0"
                    if creds.security == SecurityType.WEP
                    else "802-11-wireless-security.psk"
                )
                passwd_path = write_secret_temp_file(f"{secret_key}:{creds.password}\n", suffix=".nm")
                up_cmd.extend(["passwd-file", str(passwd_path)])

            up_out = self._runner.run(up_cmd, timeout=25.0)
        finally:
            if passwd_path is not None:
                secure_delete_file(passwd_path)

        if up_out.returncode != 0:
            # Clean up failed ephemeral profile
            self._runner.run(["nmcli", "connection", "delete", "id", "--", profile_name], timeout=8.0)
            status, msg = _classify_nmcli_error(up_out.stderr, up_out.stdout, up_out.timed_out)
            return ConnectResult(
                status=status,
                backend=self.name,
                ssid=creds.ssid,
                interface=iface,
                message_es=msg,
            )

        return ConnectResult(
            status=ConnectStatus.CONNECTED,
            backend=self.name,
            ssid=creds.ssid,
            interface=iface,
            message_es=f"Conectado correctamente a la red Wi-Fi '{creds.ssid}' mediante NetworkManager.",
        )


__all__ = ["NmcliBackend"]
