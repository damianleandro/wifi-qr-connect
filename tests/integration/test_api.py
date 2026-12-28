"""FastAPI REST API integration tests including security headers, CSRF, scan, connect, generate, and history."""

from __future__ import annotations

import base64
import re

import pytest
from fastapi.testclient import TestClient

from wifi_qr_connect.models import SecurityType
from wifi_qr_connect.qr.generator import generate_wifi_qr_png
from wifi_qr_connect.web.app import create_app


def _extract_token(html_text: str) -> str:
    m = re.search(r'<meta\s+name="session-token"\s+content="([^"]+)"', html_text)
    assert m is not None
    return m.group(1)


@pytest.mark.integration
class TestFastApiIntegration:
    def test_index_security_headers_and_csrf_guards(self) -> None:
        app = create_app(backend_mode="simulated", sim_scenario="internet_ok")
        client = TestClient(app)

        res = client.get("/")
        assert res.status_code == 200
        assert '<html lang="es">' in res.text
        assert res.headers["x-content-type-options"] == "nosniff"
        assert res.headers["x-frame-options"] == "DENY"
        assert "script-src 'self'" in res.headers["content-security-policy"]
        token = _extract_token(res.text)
        assert len(token) >= 20

        # Missing CSRF token -> 403
        r_no_tok = client.post("/api/connectivity/check")
        assert r_no_tok.status_code == 403

        # Wrong CSRF token -> 403
        r_bad_tok = client.post("/api/connectivity/check", headers={"X-Session-Token": "wrong"})
        assert r_bad_tok.status_code == 403

        # Foreign Origin -> 403
        r_bad_origin = client.post(
            "/api/connectivity/check",
            headers={"X-Session-Token": token, "Origin": "https://evil.example"},
        )
        assert r_bad_origin.status_code == 403

        # Foreign Host -> 403
        r_bad_host = client.get("/api/system/status", headers={"Host": "evil.example:8765"})
        assert r_bad_host.status_code == 403

        # Valid token & loopback origin -> 200
        r_ok = client.post(
            "/api/connectivity/check",
            headers={"X-Session-Token": token, "Origin": "http://127.0.0.1:8765"},
        )
        assert r_ok.status_code == 200
        assert r_ok.json()["state"] == "internet_ok"

    def test_scan_connect_history_and_generate_flow(self) -> None:
        secret = "MiClaveSecreta2026!"
        app = create_app(backend_mode="simulated", sim_scenario="captive_portal")
        client = TestClient(app)
        token = _extract_token(client.get("/").text)
        headers = {"X-Session-Token": token}

        # Generate QR via API
        gen = client.post(
            "/api/qr/generate",
            headers=headers,
            json={
                "ssid": "Hotel ’ WiFi",
                "security": "WPA_PSK",
                "password": secret,
                "hidden": False,
                "dark_mode": True,
            },
        )
        assert gen.status_code == 200
        gen_data = gen.json()
        png_bytes = base64.b64decode(gen_data["png_base64"])

        # Scan generated image
        scan = client.post(
            "/api/scan/image",
            headers=headers,
            files={"file": ("qr.png", png_bytes, "image/png")},
        )
        assert scan.status_code == 200
        scan_data = scan.json()
        assert scan_data["found"] is True
        assert scan_data["parse_result"]["credentials"]["ssid"] == "Hotel ’ WiFi"

        # History is empty before connect
        assert client.get("/api/history").json() == []

        # Connect
        conn = client.post(
            "/api/wifi/connect",
            headers=headers,
            json={
                "ssid": "Hotel ’ WiFi",
                "security": "WPA_PSK",
                "password": secret,
                "hidden": False,
            },
        )
        assert conn.status_code == 200
        conn_data = conn.json()
        assert conn_data["connect"]["status"] == "connected"
        assert conn_data["connectivity"]["state"] == "captive_portal"
        assert conn_data["connectivity"]["captive_portal_url"].startswith("http")

        # History recorded without password
        hist_resp = client.get("/api/history")
        assert hist_resp.status_code == 200
        assert secret not in hist_resp.text
        hist = hist_resp.json()
        assert len(hist) == 1
        assert hist[0]["ssid"] == "Hotel ’ WiFi"
        assert "password" not in hist[0]

        # Clear history
        clr = client.delete("/api/history", headers=headers)
        assert clr.status_code == 200
        assert clr.json() == {"cleared": True}
        assert client.get("/api/history").json() == []

    def test_scan_frame_and_dry_run_redaction(self) -> None:
        secret = "DryRunSecret999"
        app = create_app(backend_mode="dry-run")
        client = TestClient(app)
        token = _extract_token(client.get("/").text)
        headers = {"X-Session-Token": token}

        png, _ = generate_wifi_qr_png("CafeDry", SecurityType.WPA_PSK, secret)
        frame = client.post(
            "/api/scan/frame",
            headers=headers,
            files={"file": ("frame.png", png, "image/png")},
        )
        assert frame.status_code == 200
        assert frame.json()["found"] is True

        conn = client.post(
            "/api/wifi/connect",
            headers=headers,
            json={"ssid": "CafeDry", "security": "WPA_PSK", "password": secret},
        )
        assert conn.status_code == 200
        assert secret not in conn.text
        assert conn.json()["connect"]["status"] == "dry_run"
        assert len(conn.json()["connect"]["planned_commands"]) >= 2
