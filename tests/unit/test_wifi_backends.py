"""Unit tests for OS Wi-Fi backends, injection safety, secret handling, and factory."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest

from wifi_qr_connect.models import ConnectStatus, KeyFormat, SecurityType, WifiCredentials
from wifi_qr_connect.wifi.base import CommandOutput, redact_command
from wifi_qr_connect.wifi.factory import create_wifi_backend
from wifi_qr_connect.wifi.linux_iwctl import IwctlBackend
from wifi_qr_connect.wifi.linux_nmcli import NmcliBackend
from wifi_qr_connect.wifi.linux_wpa_cli import WpaCliBackend
from wifi_qr_connect.wifi.macos_networksetup import (
    MacOsNetworkSetupBackend,
    parse_macos_wifi_device,
)
from wifi_qr_connect.wifi.simulated import DryRunBackend, SimulatedBackend, UnavailableWifiBackend
from wifi_qr_connect.wifi.windows_netsh import WindowsNetshBackend, build_wlan_profile_xml


class FakeRunner:
    def __init__(self, handler: Any) -> None:
        self._handler = handler
        self.calls: list[tuple[list[str], str | None]] = []

    def run(
        self,
        argv: list[str],
        *,
        stdin_text: str | None = None,
        timeout: float = 25.0,
    ) -> CommandOutput:
        self.calls.append((list(argv), stdin_text))
        return self._handler(argv, stdin_text)


@pytest.mark.unit
class TestNmcliBackend:
    def test_connect_uses_passwd_file_not_argv_and_cleans_up(self) -> None:
        secret = "SuperSecret!Pass;123"
        observed_passwd_file: dict[str, Any] = {}

        def handler(argv: list[str], stdin_text: str | None) -> CommandOutput:
            # Never allow plaintext password on argv!
            assert all(secret not in tok for tok in argv)
            if argv[:3] == ["nmcli", "-t", "-f"]:
                return CommandOutput(0, "wlan0:wifi:disconnected:--\n", "")
            if argv[:3] == ["nmcli", "connection", "up"]:
                idx = argv.index("passwd-file")
                p = Path(argv[idx + 1])
                observed_passwd_file["path"] = p
                observed_passwd_file["mode"] = os.stat(p).st_mode & 0o777
                observed_passwd_file["content"] = p.read_text(encoding="utf-8")
                return CommandOutput(0, "Connection successfully activated", "")
            return CommandOutput(0, "ok", "")

        runner = FakeRunner(handler)
        backend = NmcliBackend(runner=runner, check_binary=False)
        creds = WifiCredentials(
            ssid="-weird;ssid`$(whoami)`",
            security=SecurityType.WPA_PSK,
            password=secret,
            hidden=True,
        )
        res = backend.connect(creds)
        assert res.status == ConnectStatus.CONNECTED
        assert res.interface == "wlan0"
        # Temp passwd file was 0600, contained the secret, and is now deleted
        assert observed_passwd_file["mode"] == 0o600
        assert f"802-11-wireless-security.psk:{secret}" in observed_passwd_file["content"]
        assert not observed_passwd_file["path"].exists()
        # `--` separator used before untrusted SSID
        add_calls = [c[0] for c in runner.calls if c[0][:3] == ["nmcli", "connection", "add"]]
        assert len(add_calls) == 1
        assert "--" in add_calls[0]

    def test_connect_auth_failure_deletes_ephemeral_profile(self) -> None:
        def handler(argv: list[str], stdin_text: str | None) -> CommandOutput:
            if argv[:3] == ["nmcli", "-t", "-f"]:
                return CommandOutput(0, "wlan0:wifi:disconnected:--\n", "")
            if argv[:3] == ["nmcli", "connection", "up"]:
                return CommandOutput(4, "", "Error: Secrets were required, but not provided.")
            return CommandOutput(0, "ok", "")

        runner = FakeRunner(handler)
        backend = NmcliBackend(runner=runner, check_binary=False)
        res = backend.connect(
            WifiCredentials(ssid="MyNet", security=SecurityType.WPA_PSK, password="wrongpassword")
        )
        assert res.status == ConnectStatus.AUTH_FAILED
        assert any(c[0][:3] == ["nmcli", "connection", "delete"] for c in runner.calls)

    def test_rejects_enterprise_eap(self) -> None:
        backend = NmcliBackend(check_binary=False)
        res = backend.connect(WifiCredentials(ssid="Corp", security=SecurityType.WPA_EAP))
        assert res.status == ConnectStatus.ENTERPRISE_UNSUPPORTED


@pytest.mark.unit
class TestOtherOsBackends:
    def test_iwctl_passes_passphrase_on_stdin_not_argv(self) -> None:
        secret = "IwctlSecretPass!"

        def handler(argv: list[str], stdin_text: str | None) -> CommandOutput:
            assert all(secret not in tok for tok in argv)
            if argv == ["iwctl", "station", "list"]:
                return CommandOutput(0, "Devices in Station Mode\n---\n  wlan0  disconnected\n", "")
            if argv[:3] == ["iwctl", "station", "wlan0"]:
                if argv[3] == "show":
                    return CommandOutput(0, "Station: wlan0\n", "")
                assert stdin_text == f"{secret}\n"
                return CommandOutput(0, "", "")
            return CommandOutput(0, "", "")

        backend = IwctlBackend(runner=FakeRunner(handler), check_binary=False)
        res = backend.connect(
            WifiCredentials(ssid="Home5G", security=SecurityType.WPA3_SAE, password=secret, hidden=True)
        )
        assert res.status == ConnectStatus.CONNECTED

    def test_wpa_cli_uses_hex_ssid_and_pbkdf2_psk_on_stdin(self) -> None:
        secret = "MyWpaPassphrase123"
        ssid = "Café ’ Net"

        def handler(argv: list[str], stdin_text: str | None) -> CommandOutput:
            assert all(secret not in tok for tok in argv)
            if argv == ["wpa_cli", "interface"]:
                return CommandOutput(0, "Available interfaces:\nwlan0\n", "")
            if argv == ["wpa_cli", "-i", "wlan0", "status"]:
                return CommandOutput(0, "wpa_state=DISCONNECTED\n", "")
            if argv == ["wpa_cli", "-i", "wlan0", "add_network"]:
                return CommandOutput(0, "0\n", "")
            if argv == ["wpa_cli", "-i", "wlan0"]:
                assert stdin_text is not None
                assert ssid.encode("utf-8").hex() in stdin_text
                assert secret not in stdin_text  # PSK is PBKDF2-derived hex!
                return CommandOutput(0, "OK\nOK\nOK\n", "")
            return CommandOutput(0, "", "")

        backend = WpaCliBackend(runner=FakeRunner(handler), check_binary=False)
        res = backend.connect(
            WifiCredentials(ssid=ssid, security=SecurityType.WPA_PSK, password=secret, key_format=KeyFormat.PASSPHRASE)
        )
        assert res.status == ConnectStatus.CONNECTED

    def test_windows_netsh_xml_escaping_hex_and_cleanup(self) -> None:
        creds = WifiCredentials(
            ssid="Café <XML> & Co",
            security=SecurityType.WPA3_SAE,
            password='Pass&<"123">',
            hidden=True,
        )
        xml = build_wlan_profile_xml(creds)
        assert creds.ssid.encode("utf-8").hex().upper() in xml
        assert "<nonBroadcast>true</nonBroadcast>" in xml
        assert "WPA3SAE" in xml
        assert "&lt;XML&gt;" in xml

        seen_xml_path: list[Path] = []

        def handler(argv: list[str], stdin_text: str | None) -> CommandOutput:
            if argv[:4] == ["netsh", "wlan", "show", "interfaces"]:
                return CommandOutput(0, "    Name                   : Wi-Fi\n", "")
            if argv[:4] == ["netsh", "wlan", "add", "profile"]:
                fname = argv[4].split("=", 1)[1]
                p = Path(fname)
                seen_xml_path.append(p)
                assert p.exists()
                return CommandOutput(0, "Profile added", "")
            return CommandOutput(0, "Connection request was completed successfully.", "")

        backend = WindowsNetshBackend(runner=FakeRunner(handler), check_binary=False)
        res = backend.connect(creds)
        assert res.status == ConnectStatus.CONNECTED
        assert seen_xml_path and not seen_xml_path[0].exists()

    def test_macos_networksetup_device_discovery(self) -> None:
        sample = (
            "Hardware Port: Ethernet\nDevice: en0\n\n"
            "Hardware Port: Wi-Fi\nDevice: en1\nEthernet Address: aa:bb:cc:dd:ee:ff\n"
        )
        assert parse_macos_wifi_device(sample) == "en1"

        def handler(argv: list[str], stdin_text: str | None) -> CommandOutput:
            if argv == ["networksetup", "-listallhardwareports"]:
                return CommandOutput(0, sample, "")
            if argv == ["networksetup", "-getairportnetwork", "en1"]:
                return CommandOutput(0, "You are not associated with an AirPort network.", "")
            if argv[:3] == ["networksetup", "-setairportnetwork", "en1"]:
                return CommandOutput(0, "", "")
            return CommandOutput(0, "", "")

        backend = MacOsNetworkSetupBackend(runner=FakeRunner(handler), check_binary=False)
        res = backend.connect(
            WifiCredentials(ssid="AppleHotspot", security=SecurityType.WPA_PSK, password="password123")
        )
        assert res.status == ConnectStatus.CONNECTED
        assert res.interface == "en1"


@pytest.mark.unit
class TestFactoryAndSimulatedBackends:
    def test_dry_run_redacts_password_in_planned_commands(self) -> None:
        secret = "NeverLeakThisSecret!"
        backend = create_wifi_backend("dry-run")
        assert isinstance(backend, DryRunBackend)
        res = backend.connect(
            WifiCredentials(ssid="CafeNet", security=SecurityType.WPA_PSK, password=secret)
        )
        assert res.status == ConnectStatus.DRY_RUN
        assert len(res.planned_commands) >= 2
        assert all(secret not in cmd for cmd in res.planned_commands)
        assert "<REDACTED>" in redact_command(["cmd", secret], [secret])

    def test_simulated_scenarios(self) -> None:
        sim_ok = create_wifi_backend("simulated", sim_scenario="internet_ok")
        assert isinstance(sim_ok, SimulatedBackend)
        res_ok = sim_ok.connect(WifiCredentials(ssid="PhoneAP", security=SecurityType.WPA_PSK, password="Password1"))
        assert res_ok.status == ConnectStatus.CONNECTED
        assert sim_ok.get_status().current_ssid == "PhoneAP"

        sim_auth = create_wifi_backend("simulated", sim_scenario="auth_failed")
        res_auth = sim_auth.connect(WifiCredentials(ssid="PhoneAP", security=SecurityType.WPA_PSK, password="Password1"))
        assert res_auth.status == ConnectStatus.AUTH_FAILED

        sim_nf = create_wifi_backend("simulated", sim_scenario="network_not_found")
        res_nf = sim_nf.connect(WifiCredentials(ssid="PhoneAP", security=SecurityType.WPA_PSK, password="Password1"))
        assert res_nf.status == ConnectStatus.NETWORK_NOT_FOUND

    def test_auto_without_hardware_returns_honest_unavailable(self) -> None:
        def missing_handler(argv: list[str], stdin_text: str | None) -> CommandOutput:
            return CommandOutput(127, "", "not found", not_found=True)

        backend = create_wifi_backend("auto", runner=FakeRunner(missing_handler), platform_override="linux")
        assert isinstance(backend, UnavailableWifiBackend)
        assert backend.is_available() is False
        res = backend.connect(WifiCredentials(ssid="TestNet", security=SecurityType.OPEN))
        assert res.status == ConnectStatus.NO_WIFI_ADAPTER

    def test_invalid_mode_and_scenario_raise(self) -> None:
        with pytest.raises(ValueError):
            create_wifi_backend("unknown")
        with pytest.raises(ValueError):
            create_wifi_backend("simulated", sim_scenario="bogus")
