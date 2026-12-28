"""CLI integration tests for `wifi-qr-connect` subcommands."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "wifi_qr_connect", *args],
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )


@pytest.mark.integration
class TestCliIntegration:
    def test_generate_and_scan_redacts_password_by_default(self, tmp_path: Path) -> None:
        secret = "CliSuperSecret!88"
        out_png = tmp_path / "net.png"

        gen = _run_cli(
            "generate",
            "--ssid",
            "MiRedCLI",
            "--security",
            "WPA_PSK",
            "--password",
            secret,
            "--dark-mode",
            "--output",
            str(out_png),
        )
        assert gen.returncode == 0
        assert out_png.is_file()
        assert secret not in gen.stdout
        assert secret not in gen.stderr

        # Default scan redacts password
        scan_default = _run_cli("scan", str(out_png), "--json")
        assert scan_default.returncode == 0
        assert secret not in scan_default.stdout
        data = json.loads(scan_default.stdout)
        assert data["found"] is True
        assert data["parse_result"]["credentials"]["ssid"] == "MiRedCLI"
        assert data["parse_result"]["credentials"]["password"] == "<REDACTED>"

        # Explicit --show-password reveals it
        scan_show = _run_cli("scan", str(out_png), "--json", "--show-password")
        assert scan_show.returncode == 0
        data_show = json.loads(scan_show.stdout)
        assert data_show["parse_result"]["credentials"]["password"] == secret

    def test_connect_requires_yes_non_interactively_and_supports_simulated_and_dry_run(self) -> None:
        secret = "ConnectSecret123"
        uri = f"WIFI:T:WPA;S:PhoneAP;P:{secret};;"

        # Without --yes on non-TTY -> refused
        refused = _run_cli("connect", uri, "--backend", "simulated", "--json")
        assert refused.returncode != 0
        assert secret not in refused.stdout
        assert secret not in refused.stderr

        # With --yes on dry-run -> succeeds and never leaks secret
        dry = _run_cli("connect", uri, "--backend", "dry-run", "--yes", "--json")
        assert dry.returncode == 0
        assert secret not in dry.stdout
        dry_data = json.loads(dry.stdout)
        assert dry_data["connect"]["status"] == "dry_run"

        # With --yes on simulated -> succeeds with internet_ok
        sim = _run_cli(
            "connect",
            uri,
            "--backend",
            "simulated",
            "--sim-scenario",
            "internet_ok",
            "--yes",
            "--json",
        )
        assert sim.returncode == 0
        assert secret not in sim.stdout
        sim_data = json.loads(sim.stdout)
        assert sim_data["connect"]["status"] == "connected"
        assert sim_data["connectivity"]["state"] == "internet_ok"

    def test_serve_refuses_non_loopback_host(self) -> None:
        proc = _run_cli("serve", "--host", "0.0.0.0", "--no-open")
        assert proc.returncode != 0
        assert "127.0.0.1" in proc.stderr

    def test_check_returns_valid_json(self) -> None:
        proc = _run_cli("check", "--json")
        assert proc.returncode == 0
        data = json.loads(proc.stdout)
        assert data["state"] in {"internet_ok", "captive_portal", "wifi_no_internet", "disconnected"}
