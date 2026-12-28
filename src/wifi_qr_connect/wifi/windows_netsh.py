"""Windows `netsh wlan` Wi-Fi backend using XML-escaped ElementTree WLANProfile."""

from __future__ import annotations

import shutil
import sys
import xml.etree.ElementTree as ET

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
    secure_delete_file,
    validate_connect_creds,
    write_secret_temp_file,
)

_WLAN_NS = "http://www.microsoft.com/networking/WLAN/profile/v1"


def build_wlan_profile_xml(creds: WifiCredentials) -> str:
    """Build an XML-escaped Windows WLANProfile with hex UTF-8 SSID bytes."""
    root = ET.Element("WLANProfile", xmlns=_WLAN_NS)
    name_el = ET.SubElement(root, "name")
    name_el.text = creds.ssid

    ssid_cfg = ET.SubElement(root, "SSIDConfig")
    ssid_el = ET.SubElement(ssid_cfg, "SSID")
    hex_el = ET.SubElement(ssid_el, "hex")
    hex_el.text = creds.ssid.encode("utf-8").hex().upper()
    ssid_name_el = ET.SubElement(ssid_el, "name")
    ssid_name_el.text = creds.ssid
    if creds.hidden:
        non_broadcast = ET.SubElement(ssid_cfg, "nonBroadcast")
        non_broadcast.text = "true"

    conn_type = ET.SubElement(root, "connectionType")
    conn_type.text = "ESS"
    conn_mode = ET.SubElement(root, "connectionMode")
    conn_mode.text = "manual"

    msm = ET.SubElement(root, "MSM")
    security_el = ET.SubElement(msm, "security")
    auth_enc = ET.SubElement(security_el, "authEncryption")
    auth_el = ET.SubElement(auth_enc, "authentication")
    enc_el = ET.SubElement(auth_enc, "encryption")
    use_one_x = ET.SubElement(auth_enc, "useOneX")
    use_one_x.text = "false"

    if creds.security == SecurityType.OPEN:
        auth_el.text = "open"
        enc_el.text = "none"
    elif creds.security == SecurityType.WEP:
        auth_el.text = "open"
        enc_el.text = "WEP"
    elif creds.security == SecurityType.WPA3_SAE or creds.wpa3_only:
        auth_el.text = "WPA3SAE"
        enc_el.text = "AES"
    else:
        auth_el.text = "WPA2PSK"
        enc_el.text = "AES"

    if creds.security != SecurityType.OPEN and creds.password is not None:
        shared_key = ET.SubElement(security_el, "sharedKey")
        key_type = ET.SubElement(shared_key, "keyType")
        if creds.security == SecurityType.WEP or (
            creds.key_format == KeyFormat.HEX_KEY and len(creds.password) == 64
        ):
            key_type.text = "networkKey"
        else:
            key_type.text = "passPhrase"
        protected = ET.SubElement(shared_key, "protected")
        protected.text = "false"
        key_material = ET.SubElement(shared_key, "keyMaterial")
        key_material.text = creds.password

    xml_bytes: bytes = ET.tostring(root, encoding="utf-8", xml_declaration=True)
    return xml_bytes.decode("utf-8")


class WindowsNetshBackend:
    """Windows `netsh wlan` backend using ephemeral `0600` XML profiles."""

    name = "netsh"

    def __init__(self, runner: CommandRunner | None = None, *, check_binary: bool = True) -> None:
        self._runner: CommandRunner = runner or SubprocessCommandRunner()
        self._check_binary = check_binary

    def _discover_interface(self) -> tuple[str | None, str | None]:
        out = self._runner.run(["netsh", "wlan", "show", "interfaces"], timeout=5.0)
        if out.not_found or out.returncode != 0:
            return None, None
        iface: str | None = None
        current_ssid: str | None = None
        for line in out.stdout.splitlines():
            stripped = line.strip()
            if ":" not in stripped:
                continue
            key, val = stripped.split(":", 1)
            key_l = key.strip().lower()
            val_s = val.strip()
            if key_l in ("name", "nombre") and not iface and val_s:
                iface = val_s
            elif key_l == "ssid" and val_s:
                current_ssid = val_s
        return iface, current_ssid

    def is_available(self) -> bool:
        if self._check_binary and shutil.which("netsh") is None:
            return False
        iface, _ = self._discover_interface()
        return iface is not None

    def get_status(self) -> SystemStatus:
        iface, current_ssid = self._discover_interface()
        available = iface is not None
        msg = (
            f"Windows WLAN (netsh) listo en '{iface}'."
            if available
            else "No se detectó ningún adaptador Wi-Fi disponible en Windows (netsh)."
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
                message_es="No se detectó ningún adaptador Wi-Fi activo en Windows.",
            )

        xml_text = build_wlan_profile_xml(creds)
        xml_path = None
        try:
            xml_path = write_secret_temp_file(xml_text, suffix=".xml")
            add_out = self._runner.run(
                ["netsh", "wlan", "add", "profile", f"filename={xml_path}", "user=current"],
                timeout=15.0,
            )
        finally:
            if xml_path is not None:
                secure_delete_file(xml_path)

        if add_out.returncode != 0:
            lower = f"{add_out.stderr}\n{add_out.stdout}".lower()
            status = (
                ConnectStatus.PERMISSION_DENIED
                if "access" in lower or "denied" in lower
                else ConnectStatus.ERROR
            )
            return ConnectResult(
                status=status,
                backend=self.name,
                ssid=creds.ssid,
                interface=iface,
                message_es="No se pudo registrar el perfil Wi-Fi temporal en Windows (netsh).",
            )

        conn_out = self._runner.run(
            ["netsh", "wlan", "connect", f"name={creds.ssid}", f"ssid={creds.ssid}"],
            timeout=20.0,
        )
        if conn_out.returncode != 0:
            lower = f"{conn_out.stderr}\n{conn_out.stdout}".lower()
            if conn_out.timed_out:
                status = ConnectStatus.TIMEOUT
                msg = "Tiempo de espera agotado al conectar con netsh."
            elif "not found" in lower or "no se encontr" in lower:
                status = ConnectStatus.NETWORK_NOT_FOUND
                msg = "No se encontró la red Wi-Fi solicitada."
            else:
                status = ConnectStatus.AUTH_FAILED
                msg = "No se pudo conectar a la red Wi-Fi mediante netsh."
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
            message_es=f"Conectado correctamente a la red Wi-Fi '{creds.ssid}' mediante netsh.",
        )


__all__ = ["WindowsNetshBackend", "build_wlan_profile_xml"]
