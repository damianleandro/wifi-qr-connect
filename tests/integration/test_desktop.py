"""Integration and unit tests for the native desktop app launcher."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from wifi_qr_connect.desktop import (
    EmbeddedServer,
    install_linux_desktop_entry,
    select_window_strategy,
)


@pytest.mark.integration
class TestDesktopLauncher:
    def test_window_strategy_selection_windows_and_linux(self) -> None:
        # Windows prefers pywebview (Edge WebView2) when available, else Chromium --app, else browser
        assert select_window_strategy(
            "auto",
            platform_name="win32",
            webview_available=True,
            app_browser_path="msedge.exe",
        ) == ("webview", None)
        assert select_window_strategy(
            "auto",
            platform_name="win32",
            webview_available=False,
            app_browser_path="msedge.exe",
        ) == ("app-browser", "msedge.exe")
        assert select_window_strategy(
            "auto",
            platform_name="win32",
            webview_available=False,
            app_browser_path="",
        ) == ("browser", None)

        # Linux prefers Chromium --app (V4L2/PipeWire camera) when present, else pywebview
        assert select_window_strategy(
            "auto",
            platform_name="linux",
            webview_available=True,
            app_browser_path="/usr/bin/google-chrome",
        ) == ("app-browser", "/usr/bin/google-chrome")
        assert select_window_strategy(
            "auto",
            platform_name="linux",
            webview_available=True,
            app_browser_path="",
        ) == ("webview", None)

        assert select_window_strategy("headless-check") == ("headless-check", None)

    def test_embedded_server_starts_serves_manifest_and_stops_cleanly(self) -> None:
        import urllib.request

        with EmbeddedServer(backend_mode="simulated", sim_scenario="internet_ok") as srv:
            assert srv.port > 0
            with urllib.request.urlopen(f"{srv.base_url}/static/manifest.webmanifest", timeout=3.0) as resp:
                assert resp.status == 200
                manifest = json.loads(resp.read().decode("utf-8"))
                assert manifest["name"] == "Conector Wi-Fi por QR"
                assert manifest["display"] == "standalone"

            with urllib.request.urlopen(f"{srv.base_url}/static/icon.svg", timeout=3.0) as icon_resp:
                assert icon_resp.status == 200

    def test_cli_desktop_headless_check_succeeds(self) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "wifi_qr_connect",
                "desktop",
                "--backend",
                "simulated",
                "--window-mode",
                "headless-check",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=20,
        )
        assert proc.returncode == 0, proc.stderr
        data = json.loads(proc.stdout)
        assert data["ok"] is True
        assert data["html_ok"] is True
        assert data["api_ok"] is True
        assert data["system_status"]["backend_mode"] == "simulated"

    def test_install_linux_desktop_entry(self, tmp_path: Path) -> None:
        apps_dir = tmp_path / "applications"
        icons_dir = tmp_path / "icons"
        desktop_file = install_linux_desktop_entry(
            exec_path="/opt/ConectorWiFiQR/ConectorWiFiQR",
            applications_dir=apps_dir,
            icons_dir=icons_dir,
        )
        assert desktop_file.is_file()
        content = desktop_file.read_text(encoding="utf-8")
        assert "Name=Conector Wi-Fi por QR" in content
        assert "Exec=/opt/ConectorWiFiQR/ConectorWiFiQR" in content
        assert "Terminal=false" in content
        assert (icons_dir / "wifi-qr-connect.png").is_file()
