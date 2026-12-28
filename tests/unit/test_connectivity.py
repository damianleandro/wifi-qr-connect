"""Unit tests for 3-stage internet connectivity and captive portal verifier."""

from __future__ import annotations

import pytest

from wifi_qr_connect.connectivity import verifier
from wifi_qr_connect.models import ConnectivityState


@pytest.mark.unit
class TestConnectivityVerifier:
    def test_usable_ip_rejects_loopback_and_apipa(self) -> None:
        assert verifier._is_usable_ip("192.168.1.50") is True
        assert verifier._is_usable_ip("10.0.0.5") is True
        assert verifier._is_usable_ip("127.0.0.1") is False
        assert verifier._is_usable_ip("169.254.12.34") is False
        assert verifier._is_usable_ip("fe80::1") is False
        assert verifier._is_usable_ip("::1") is False
        assert verifier._is_usable_ip("0.0.0.0") is False

    def test_simulated_states(self) -> None:
        ok = verifier.verify_connectivity(ssid="PhoneAP", simulated_state=ConnectivityState.INTERNET_OK)
        assert ok.state == ConnectivityState.INTERNET_OK
        assert ok.dns_ok is True and ok.http_ok is True and ok.http_status == 204

        portal = verifier.verify_connectivity(
            ssid="HotelWiFi", simulated_state=ConnectivityState.CAPTIVE_PORTAL
        )
        assert portal.state == ConnectivityState.CAPTIVE_PORTAL
        assert portal.captive_portal_url is not None
        assert portal.captive_portal_url.startswith("http")

        no_net = verifier.verify_connectivity(
            ssid="LocalOnly", simulated_state=ConnectivityState.WIFI_NO_INTERNET
        )
        assert no_net.state == ConnectivityState.WIFI_NO_INTERNET
        assert no_net.ip_address is not None and no_net.http_ok is False

        disc = verifier.verify_connectivity(simulated_state=ConnectivityState.DISCONNECTED)
        assert disc.state == ConnectivityState.DISCONNECTED
        assert disc.ip_address is None

    def test_stage_transitions_with_mocked_probes(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # Disconnected when no usable IP
        monkeypatch.setattr(verifier, "_detect_local_ip", lambda iface: (iface, None))
        rep_disc = verifier.verify_connectivity(interface="wlan0")
        assert rep_disc.state == ConnectivityState.DISCONNECTED

        # Internet OK when IP + DNS + HTTP 204
        monkeypatch.setattr(verifier, "_detect_local_ip", lambda iface: ("wlan0", "192.168.1.42"))
        monkeypatch.setattr(verifier, "_check_dns", lambda timeout: (True, 11.5))
        monkeypatch.setattr(verifier, "_probe_http_204", lambda timeout: (True, 204, 28.0, None))
        rep_ok = verifier.verify_connectivity(interface="wlan0", ssid="Casa")
        assert rep_ok.state == ConnectivityState.INTERNET_OK
        assert rep_ok.ip_address == "192.168.1.42"
        assert rep_ok.http_status == 204

        # Captive portal when HTTP 302 with Location
        monkeypatch.setattr(
            verifier,
            "_probe_http_204",
            lambda timeout: (False, 302, 30.0, "https://captive.hotel.example/auth"),
        )
        rep_cp = verifier.verify_connectivity(interface="wlan0", ssid="Hotel")
        assert rep_cp.state == ConnectivityState.CAPTIVE_PORTAL
        assert rep_cp.captive_portal_url == "https://captive.hotel.example/auth"

        # Wi-Fi connected but no internet when HTTP fails
        monkeypatch.setattr(verifier, "_check_dns", lambda timeout: (False, None))
        monkeypatch.setattr(verifier, "_probe_http_204", lambda timeout: (False, None, None, None))
        rep_no = verifier.verify_connectivity(interface="wlan0", ssid="OfflineAP")
        assert rep_no.state == ConnectivityState.WIFI_NO_INTERNET
        assert rep_no.ip_address == "192.168.1.42"
