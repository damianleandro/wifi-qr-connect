"""Tier 3 — Pairwise Cross-Feature Combination Tests (20 distinct opaque-box tests, C01–C20).

Each test combines 2+ distinct subsystems across the REST API, CLI subprocesses,
Playwright Chromium Web UI, `.y4m` live camera streams, QR generator, multi-pass decoder,
OS Wi-Fi backends, 3-stage connectivity verifier, session history, and security guardrails.
"""

from __future__ import annotations

import base64
import io
import json
import re
from pathlib import Path
from typing import Any

from PIL import Image
from playwright.sync_api import expect

from .helpers import (
    E2EApiClient,
    RunningServer,
    assert_no_password_leaked,
    assert_password_masked_and_toggle,
    camera_error_card,
    click_connect_and_wait_result,
    collect_warnings,
    confirm_hidden_badge_locator,
    confirm_security_locator,
    confirm_warnings_locator,
    confirmation_card,
    dismiss_scan_error,
    gaussian_blur,
    image_to_png_bytes,
    mirror_toggle_locator,
    prefer_testid,
    rotate_image,
    run_cli,
    scan_error_card,
    small_in_frame,
    upload_qr_image,
    wait_for_camera_ready,
    wait_for_confirmation_card,
    wait_for_confirmation_card_visible,
)


def test_c01_api_generate_dark_escaped_scan_connect_check_history(
    sim_server: RunningServer,
    reset_history: Any,
    api_client: E2EApiClient,
) -> None:
    """C01: Generate dark-mode escaped QR -> decode -> connect -> verify -> password-free history."""
    reset_history(sim_server)
    ssid = "Red;Casa:5G"
    password = 'Sec\\ret"99'

    gen_resp = api_client.post_json(
        "/api/qr/generate",
        {
            "ssid": ssid,
            "security": "WPA_PSK",
            "password": password,
            "hidden": False,
            "dark_mode": True,
        },
    )
    assert gen_resp.status_code == 200
    png_bytes = base64.b64decode(gen_resp.json()["png_base64"])

    scan_resp = api_client.post_image("/api/scan/image", png_bytes)
    assert scan_resp.status_code == 200
    creds = scan_resp.json()["parse_result"]["credentials"]
    assert creds["ssid"] == ssid
    assert creds["password"] == password

    conn_resp = api_client.post_json(
        "/api/wifi/connect",
        {
            "ssid": creds["ssid"],
            "security": creds["security"],
            "password": creds["password"],
            "hidden": creds["hidden"],
            "transition_disable_mask": creds["transition_disable_mask"],
        },
    )
    assert conn_resp.status_code == 200
    assert conn_resp.json()["connect"]["status"] == "connected"
    assert conn_resp.json()["connectivity"]["state"] == "internet_ok"

    chk_resp = api_client.post_json("/api/connectivity/check", {})
    assert chk_resp.status_code == 200
    assert chk_resp.json()["state"] == "internet_ok"

    hist_resp = api_client.get("/api/history")
    assert hist_resp.status_code == 200
    assert password not in hist_resp.text
    entries = hist_resp.json()
    assert len(entries) == 1
    assert entries[0]["ssid"] == ssid
    stdout_log, stderr_log = sim_server.read_logs()
    assert password not in stdout_log and password not in stderr_log


def test_c02_cli_generate_to_ui_upload_confirm_connect_history(
    sim_server: RunningServer,
    reset_history: Any,
    api_client: E2EApiClient,
    tmp_path: Path,
    camera_page_factory: Any,
) -> None:
    """C02: CLI `generate` PNG -> UI upload -> masked password toggle -> connect -> history."""
    reset_history(sim_server)
    out_png = tmp_path / "c02_cli_gen.png"
    gen = run_cli(
        [
            "generate",
            "--ssid",
            "CliToUiNet",
            "--security",
            "WPA_PSK",
            "--password",
            "CliUiSecret9",
            "--output",
            str(out_png),
        ]
    )
    assert gen.returncode == 0
    assert out_png.exists()

    session = camera_page_factory(camera_mode="plain")
    session.page.goto(sim_server.base_url, wait_until="domcontentloaded")
    upload_qr_image(session.page, out_png)
    card = wait_for_confirmation_card(session.page, "CliToUiNet")
    assert_password_masked_and_toggle(card, "CliUiSecret9")
    click_connect_and_wait_result(
        session.page,
        expected_outcome="internet_ok",
        expected_text_rx=re.compile(r"conectado|internet|exitos", re.I),
    )

    hist = api_client.get("/api/history").json()
    assert len(hist) == 1 and hist[0]["ssid"] == "CliToUiNet"
    assert_no_password_leaked(session.page, sim_server.base_url, "CliUiSecret9", server=sim_server)
    assert session.page_errors == []


def test_c03_scan_non_wifi_url_dismiss_then_valid_wifi_connect(
    sim_server: RunningServer,
    reset_history: Any,
    api_client: E2EApiClient,
    qr_png_factory: Any,
    camera_page_factory: Any,
) -> None:
    """C03: Upload URL QR (no navigation, no connect) -> dismiss -> upload Wi-Fi QR -> connect."""
    reset_history(sim_server)
    url_png = qr_png_factory("https://evil.example/login", name="c03_url.png")
    wifi_png = qr_png_factory("WIFI:T:WPA;S:PostUrlNet;P:Recover2026;;", name="c03_wifi.png")

    session = camera_page_factory(camera_mode="plain")
    session.page.goto(sim_server.base_url, wait_until="domcontentloaded")

    upload_qr_image(session.page, url_png)
    err_card = scan_error_card(session.page).first
    expect(err_card).to_be_visible(timeout=10_000)
    assert session.page.url.startswith(sim_server.base_url)
    assert api_client.get("/api/history").json() == []

    dismiss_scan_error(err_card)

    upload_qr_image(session.page, wifi_png)
    wait_for_confirmation_card(session.page, "PostUrlNet")
    click_connect_and_wait_result(
        session.page,
        expected_outcome="internet_ok",
        expected_text_rx=re.compile(r"conectado|internet", re.I),
    )
    entries = api_client.get("/api/history").json()
    assert len(entries) == 1 and entries[0]["ssid"] == "PostUrlNet"
    assert_no_password_leaked(session.page, sim_server.base_url, "Recover2026", server=sim_server)
    assert session.page_errors == []


def test_c04_scan_dpp_qr_dismiss_then_valid_wifi_connect(
    sim_server: RunningServer,
    reset_history: Any,
    api_client: E2EApiClient,
    qr_png_factory: Any,
    camera_page_factory: Any,
) -> None:
    """C04: Upload `DPP:` Easy Connect QR -> Spanish notice -> dismiss -> valid Wi-Fi QR connects."""
    reset_history(sim_server)
    dpp_png = qr_png_factory(
        "DPP:C:81/1;V:2;K:MDkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDIgADAA==;;",
        name="c04_dpp.png",
    )
    wifi_png = qr_png_factory("WIFI:T:WPA;S:PostDppNet;P:RecoverDpp26;;", name="c04_wifi.png")

    session = camera_page_factory(camera_mode="plain")
    session.page.goto(sim_server.base_url, wait_until="domcontentloaded")

    upload_qr_image(session.page, dpp_png)
    err_card = scan_error_card(session.page).first
    expect(err_card).to_be_visible(timeout=10_000)
    expect(err_card).to_contain_text(re.compile(r"dpp|easy connect", re.I))
    assert api_client.get("/api/history").json() == []

    dismiss_scan_error(err_card)

    upload_qr_image(session.page, wifi_png)
    wait_for_confirmation_card(session.page, "PostDppNet")
    click_connect_and_wait_result(
        session.page,
        expected_outcome="internet_ok",
        expected_text_rx=re.compile(r"conectado|internet", re.I),
    )
    entries = api_client.get("/api/history").json()
    assert len(entries) == 1 and entries[0]["ssid"] == "PostDppNet"
    assert_no_password_leaked(session.page, sim_server.base_url, "RecoverDpp26", server=sim_server)
    assert session.page_errors == []


def test_c05_cancel_confirmation_leaves_history_empty_then_rescan_connect(
    sim_server: RunningServer,
    reset_history: Any,
    api_client: E2EApiClient,
    qr_png_factory: Any,
    camera_page_factory: Any,
) -> None:
    """C05: Upload QR -> Cancel (history stays empty) -> upload second QR -> confirm & connect."""
    reset_history(sim_server)
    first_png = qr_png_factory("WIFI:T:WPA;S:SkipThisNet;P:SkipPass26;;", name="c05_skip.png")
    second_png = qr_png_factory("WIFI:T:WPA;S:AcceptThisNet;P:AcceptPass26;;", name="c05_accept.png")

    session = camera_page_factory(camera_mode="plain")
    session.page.goto(sim_server.base_url, wait_until="domcontentloaded")

    upload_qr_image(session.page, first_png)
    card = wait_for_confirmation_card(session.page, "SkipThisNet")
    prefer_testid(
        card,
        "btn-cancel-confirm",
        card.get_by_role("button", name=re.compile(r"cancelar|escanear otro", re.I)),
    ).click()
    expect(card).to_be_hidden(timeout=5_000)
    assert api_client.get("/api/history").json() == []

    upload_qr_image(session.page, second_png)
    wait_for_confirmation_card(session.page, "AcceptThisNet")
    click_connect_and_wait_result(
        session.page,
        expected_outcome="internet_ok",
        expected_text_rx=re.compile(r"conectado|internet", re.I),
    )
    entries = api_client.get("/api/history").json()
    assert len(entries) == 1 and entries[0]["ssid"] == "AcceptThisNet"
    assert_no_password_leaked(session.page, sim_server.base_url, "SkipPass26", server=sim_server)
    assert_no_password_leaked(session.page, sim_server.base_url, "AcceptPass26", server=sim_server)
    assert session.page_errors == []


def test_c06_hidden_wpa3_r1_escaped_live_y4m_camera_connect(
    sim_server: RunningServer,
    reset_history: Any,
    qr_y4m_factory: Any,
    camera_page_factory: Any,
) -> None:
    """C06: Escaped + WPA3 `R:1` + Hidden `H:true` via live `.y4m` Chromium camera -> connect."""
    reset_history(sim_server)
    payload = r'WIFI:T:WPA;R:1;S:Red\;Secreta\:5G;P:p@ss\\word\"1;H:true;;'
    y4m = qr_y4m_factory(payload, name="c06_hidden_wpa3.y4m")

    session = camera_page_factory(camera_mode="y4m", y4m_path=y4m)
    session.page.goto(sim_server.base_url, wait_until="domcontentloaded")
    wait_for_camera_ready(session.page)

    card = wait_for_confirmation_card(session.page, "Red;Secreta:5G", timeout=15_000)
    expect(confirm_security_locator(card)).to_contain_text(re.compile(r"wpa3|sae", re.I))
    expect(confirm_hidden_badge_locator(card)).to_be_visible()
    assert_password_masked_and_toggle(card, 'p@ss\\word"1')

    click_connect_and_wait_result(
        session.page,
        expected_outcome="internet_ok",
        expected_text_rx=re.compile(r"conectado|internet", re.I),
    )
    assert_no_password_leaked(session.page, sim_server.base_url, 'p@ss\\word"1', server=sim_server)
    assert session.page_errors == []


def test_c07_cli_dry_run_injection_ssid_password_no_exec_redacted() -> None:
    """C07: Option-like SSID + shell metachar password via CLI dry-run executes nothing and redacts."""
    import tempfile

    with tempfile.TemporaryDirectory(prefix="wqr_") as short_dir:
        sentinel = Path(short_dir) / "c07_pwn"
        res = run_cli(
            [
                "connect",
                f"WIFI:T:WPA;S:--help;P:$(touch {sentinel});;",
                "--backend",
                "dry-run",
                "--yes",
                "--json",
            ]
        )
        assert res.returncode == 0
        body = json.loads(res.stdout)
        assert body["connect"]["status"] == "dry_run"
        assert body["connect"]["ssid"] == "--help"
        assert len(body["connect"]["planned_commands"]) >= 1
        assert sentinel.name not in res.stdout
        assert sentinel.name not in res.stderr
        assert not sentinel.exists()


def test_c08_xml_injection_chars_api_dry_run_and_ui_xss_safe(
    dry_run_server: RunningServer,
    reset_history: Any,
    make_api_client: Any,
    qr_png_factory: Any,
    camera_page_factory: Any,
) -> None:
    """C08: XML/HTML-injection SSID (<=32 bytes) & password stay safe across API dry-run & UI DOM."""
    reset_history(dry_run_server)
    ssid = "A&B<img src=x onerror=__xss=1>"
    assert len(ssid.encode("utf-8")) <= 32
    password = "pass</keyMaterial><evil/>"
    payload = f"WIFI:T:WPA;S:{ssid};P:{password};;"

    client = make_api_client(dry_run_server)
    scan_resp, scan_body = client.scan_payload(payload)
    assert scan_resp.status_code == 200
    creds = scan_body["parse_result"]["credentials"]
    assert creds["ssid"] == ssid
    assert creds["password"] == password

    conn_resp = client.post_json(
        "/api/wifi/connect",
        {
            "ssid": ssid,
            "security": "WPA_PSK",
            "password": password,
            "hidden": False,
            "transition_disable_mask": 0,
        },
    )
    assert conn_resp.status_code == 200
    assert conn_resp.json()["connect"]["status"] == "dry_run"
    assert "</keyMaterial>" not in conn_resp.text

    png_path = qr_png_factory(payload, name="c08_xss.png")
    session = camera_page_factory(camera_mode="plain")
    session.page.goto(dry_run_server.base_url, wait_until="domcontentloaded")
    upload_qr_image(session.page, png_path)
    card = wait_for_confirmation_card(session.page, ssid)
    assert card.locator("img").count() == 0, "HTML/XSS payload rendered an <img> inside confirmation-card!"
    assert session.page.evaluate("() => window.__xss === undefined") is True
    assert_no_password_leaked(session.page, dry_run_server.base_url, password, server=dry_run_server)
    assert session.page_errors == []


def test_c09_simulated_captive_portal_scan_connect_history(
    captive_portal_server: RunningServer,
    reset_history: Any,
    make_api_client: Any,
) -> None:
    """C09: Scan -> connect on captive_portal scenario -> history records `captive_portal`."""
    reset_history(captive_portal_server)
    client = make_api_client(captive_portal_server)
    _, scan = client.scan_payload("WIFI:T:nopass;S:HotelPortal;;")
    creds = scan["parse_result"]["credentials"]
    resp = client.post_json(
        "/api/wifi/connect",
        {"ssid": creds["ssid"], "security": creds["security"], "password": None, "hidden": False, "transition_disable_mask": 0},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["connect"]["status"] == "connected"
    assert body["connectivity"]["state"] == "captive_portal"
    assert body["connectivity"]["captive_portal_url"].startswith("http")

    hist = client.get("/api/history").json()
    assert len(hist) == 1
    assert hist[0]["ssid"] == "HotelPortal"
    assert hist[0]["connectivity_state"] == "captive_portal"


def test_c10_simulated_wifi_no_internet_scan_connect_history(
    wifi_no_internet_server: RunningServer,
    reset_history: Any,
    make_api_client: Any,
) -> None:
    """C10: Scan -> connect on wifi_no_internet scenario -> history records `wifi_no_internet`."""
    reset_history(wifi_no_internet_server)
    client = make_api_client(wifi_no_internet_server)
    _, scan = client.scan_payload("WIFI:T:WPA;S:NoWanAP;P:Clave1234;;")
    creds = scan["parse_result"]["credentials"]
    resp = client.post_json(
        "/api/wifi/connect",
        {"ssid": creds["ssid"], "security": creds["security"], "password": creds["password"], "hidden": False, "transition_disable_mask": 0},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["connect"]["status"] == "connected"
    assert body["connectivity"]["state"] == "wifi_no_internet"

    hist = client.get("/api/history").json()
    assert len(hist) == 1
    assert hist[0]["connectivity_state"] == "wifi_no_internet"


def test_c11_simulated_auth_failed_scan_connect_history(
    auth_failed_server: RunningServer,
    reset_history: Any,
    make_api_client: Any,
) -> None:
    """C11: Scan -> connect on auth_failed scenario -> history records `auth_failed` without password."""
    reset_history(auth_failed_server)
    client = make_api_client(auth_failed_server)
    secret = "WrongSecretC11"
    _, scan = client.scan_payload(f"WIFI:T:WPA;S:BadAuthAP;P:{secret};;")
    creds = scan["parse_result"]["credentials"]
    resp = client.post_json(
        "/api/wifi/connect",
        {"ssid": creds["ssid"], "security": creds["security"], "password": creds["password"], "hidden": False, "transition_disable_mask": 0},
    )
    assert resp.status_code == 200
    assert resp.json()["connect"]["status"] == "auth_failed"

    hist_resp = client.get("/api/history")
    assert secret not in hist_resp.text
    hist = hist_resp.json()
    assert len(hist) == 1
    assert hist[0]["connect_status"] == "auth_failed"
    stdout_log, stderr_log = auth_failed_server.read_logs()
    assert secret not in stdout_log and secret not in stderr_log


def test_c12_simulated_network_not_found_scan_connect_history(
    network_not_found_server: RunningServer,
    reset_history: Any,
    make_api_client: Any,
) -> None:
    """C12: Scan -> connect on network_not_found scenario -> history records `network_not_found`."""
    reset_history(network_not_found_server)
    client = make_api_client(network_not_found_server)
    _, scan = client.scan_payload("WIFI:T:WPA;S:MissingAP;P:Clave1234;;")
    creds = scan["parse_result"]["credentials"]
    resp = client.post_json(
        "/api/wifi/connect",
        {"ssid": creds["ssid"], "security": creds["security"], "password": creds["password"], "hidden": False, "transition_disable_mask": 0},
    )
    assert resp.status_code == 200
    assert resp.json()["connect"]["status"] == "network_not_found"

    hist = client.get("/api/history").json()
    assert len(hist) == 1
    assert hist[0]["connect_status"] == "network_not_found"


def test_c13_multi_network_history_and_csrf_protected_delete(
    sim_server: RunningServer,
    reset_history: Any,
    api_client: E2EApiClient,
) -> None:
    """C13: Connect 3 security types -> history has 3 entries -> unauthenticated DELETE blocked -> valid DELETE clears."""
    reset_history(sim_server)
    networks = [
        {"ssid": "MultiWPA", "security": "WPA_PSK", "password": "PwMultiOne1", "hidden": False, "transition_disable_mask": 0},
        {"ssid": "MultiOpen", "security": "OPEN", "password": None, "hidden": False, "transition_disable_mask": 0},
        {"ssid": "MultiWPA3", "security": "WPA3_SAE", "password": "PwMulti3!", "hidden": True, "transition_disable_mask": 1},
    ]
    for net in networks:
        r = api_client.post_json("/api/wifi/connect", net)
        assert r.status_code == 200

    hist_resp = api_client.get("/api/history")
    assert "PwMultiOne1" not in hist_resp.text and "PwMulti3!" not in hist_resp.text
    assert len(hist_resp.json()) == 3

    bad_del = api_client.delete("/api/history", token=None)
    assert bad_del.status_code in (401, 403)
    assert len(api_client.get("/api/history").json()) == 3

    ok_del = api_client.delete("/api/history")
    assert ok_del.status_code == 200
    assert ok_del.json() == {"cleared": True}
    assert api_client.get("/api/history").json() == []


def test_c14_ios_curly_apostrophe_spaces_bidi_api_and_ui(
    sim_server: RunningServer,
    api_client: E2EApiClient,
    qr_png_factory: Any,
    camera_page_factory: Any,
) -> None:
    """C14: Combined iOS U+2019 + outer spaces + BiDi U+202E verified in API and UI warnings."""
    ssid = " Juan\u2019s \u202eiPhone "
    payload = f"WIFI:T:WPA;S:{ssid};P:ApplePass26;;"
    resp, body = api_client.scan_payload(payload)
    assert resp.status_code == 200
    pr = body["parse_result"]
    assert pr["ok"] is True
    creds = pr["credentials"]
    assert "\u2019" in creds["ssid"]
    assert creds["has_leading_or_trailing_spaces"] is True
    assert creds["has_bidi_or_invisible_chars"] is True
    assert "\u202e" not in creds["display_ssid"]
    assert len(collect_warnings(pr)) >= 2

    png_path = qr_png_factory(payload, name="c14_spoof.png")
    session = camera_page_factory(camera_mode="plain")
    session.page.goto(sim_server.base_url, wait_until="domcontentloaded")
    upload_qr_image(session.page, png_path)
    card = wait_for_confirmation_card_visible(session.page, timeout=10_000)
    assert "\u202e" not in (card.inner_text() or ""), "Raw BiDi override U+202E leaked into confirmation UI"
    warnings_el = confirm_warnings_locator(card)
    expect(warnings_el).to_be_visible(timeout=5_000)
    expect(warnings_el).to_contain_text(
        re.compile(r"espacio|invisible|bidi|direcci[oó]n|suplant|oculto|caracter", re.I)
    )
    assert session.page_errors == []


def test_c15_dark_rotated_blurred_small_frame_multipass_to_connect(
    sim_server: RunningServer,
    reset_history: Any,
    api_client: E2EApiClient,
) -> None:
    """C15: Dark-mode generated PNG -> rotate 15 deg + blur + small-in-frame -> multi-pass decode -> connect."""
    reset_history(sim_server)
    gen_resp = api_client.post_json(
        "/api/qr/generate",
        {
            "ssid": "StressMultiPass",
            "security": "WPA_PSK",
            "password": "StressPass26",
            "hidden": False,
            "dark_mode": True,
        },
    )
    assert gen_resp.status_code == 200
    raw_png = base64.b64decode(gen_resp.json()["png_base64"])
    img = Image.open(io.BytesIO(raw_png)).convert("RGB")
    bg_color = img.getpixel((2, 2))
    distorted = small_in_frame(
        gaussian_blur(rotate_image(img, 15.0, fill=bg_color), radius=1.2),
        canvas_size=(1280, 720),
        qr_fraction=0.35,
        bg=bg_color,
    )

    scan_resp = api_client.post_image("/api/scan/image", image_to_png_bytes(distorted))
    assert scan_resp.status_code == 200
    scan_body = scan_resp.json()
    assert scan_body["found"] is True
    creds = scan_body["parse_result"]["credentials"]
    assert creds["ssid"] == "StressMultiPass"
    assert creds["password"] == "StressPass26"

    conn_resp = api_client.post_json(
        "/api/wifi/connect",
        {"ssid": creds["ssid"], "security": creds["security"], "password": creds["password"], "hidden": False, "transition_disable_mask": 0},
    )
    assert conn_resp.status_code == 200
    assert conn_resp.json()["connect"]["status"] == "connected"


def test_c16_wep_10hex_cli_scan_api_scan_and_ui_warning(
    sim_server: RunningServer,
    api_client: E2EApiClient,
    qr_png_factory: Any,
    camera_page_factory: Any,
) -> None:
    """C16: WEP 10-hex QR consistent across CLI `scan --json`, REST API, and UI deprecation warning."""
    payload = "WIFI:T:WEP;S:RouterAntiguoHex;P:0123456789;;"
    png_path = qr_png_factory(payload, name="c16_wep.png")

    cli = run_cli(["scan", str(png_path), "--json"])
    assert cli.returncode == 0
    assert "0123456789" not in cli.stdout, "Default CLI scan --json MUST redact password!"
    assert "0123456789" not in cli.stderr, "Default CLI scan --json MUST NOT leak password to stderr!"
    cli_data = json.loads(cli.stdout)
    cli_creds = (cli_data.get("parse_result") or cli_data)["credentials"]
    assert cli_creds["security"] == "WEP"
    assert cli_creds["key_format"] == "hex_key"

    resp, body = api_client.scan_payload(payload)
    assert resp.status_code == 200
    assert len(collect_warnings(body["parse_result"])) >= 1

    session = camera_page_factory(camera_mode="plain")
    session.page.goto(sim_server.base_url, wait_until="domcontentloaded")
    upload_qr_image(session.page, png_path)
    card = wait_for_confirmation_card(session.page, "RouterAntiguoHex")
    warnings_el = confirm_warnings_locator(card)
    expect(warnings_el).to_be_visible(timeout=5_000)
    expect(warnings_el).to_contain_text(re.compile(r"wep|insegur|obsolet|d[eé]bil", re.I))
    assert session.page_errors == []


def test_c17_wpa2_eap_legacy_h_api_and_ui_manual_guidance(
    sim_server: RunningServer,
    reset_history: Any,
    api_client: E2EApiClient,
    qr_png_factory: Any,
    camera_page_factory: Any,
) -> None:
    """C17: `WPA2-EAP` with legacy `H:MSCHAPV2` returns structured EAP in API and manual guidance in UI."""
    reset_history(sim_server)
    payload = "WIFI:T:WPA2-EAP;S:Corp;E:PEAP;I:alice;P:secret123;H:MSCHAPV2;;"
    resp, body = api_client.scan_payload(payload)
    assert resp.status_code == 200
    pr = body["parse_result"]
    assert pr["error_code"] == "ERR_ENTERPRISE_UNSUPPORTED"
    assert pr["credentials"]["eap"]["phase2_method"] == "MSCHAPV2"

    png_path = qr_png_factory(payload, name="c17_eap.png")
    session = camera_page_factory(camera_mode="plain")
    session.page.goto(sim_server.base_url, wait_until="domcontentloaded")
    upload_qr_image(session.page, png_path)
    err_card = scan_error_card(session.page).first
    expect(err_card).to_be_visible(timeout=10_000)
    expect(err_card).to_contain_text(re.compile(r"enterprise|eap|empresarial|manual", re.I))
    assert api_client.get("/api/history").json() == []
    assert session.page_errors == []


def test_c18_camera_denied_fallback_to_cli_generated_png_connect(
    sim_server: RunningServer,
    reset_history: Any,
    tmp_path: Path,
    camera_page_factory: Any,
) -> None:
    """C18: Authentic Chromium `NotAllowedError` -> upload CLI-generated PNG -> confirm -> `internet_ok`."""
    reset_history(sim_server)
    cli_png = tmp_path / "c18_cli.png"
    gen = run_cli(
        [
            "generate",
            "--ssid",
            "DeniedFallbackNet",
            "--security",
            "WPA_PSK",
            "--password",
            "BackupKey26",
            "--output",
            str(cli_png),
        ]
    )
    assert gen.returncode == 0

    session = camera_page_factory(camera_mode="denied")
    session.page.goto(sim_server.base_url, wait_until="domcontentloaded")
    err = camera_error_card(session.page).first
    try:
        expect(err).to_be_visible(timeout=2_500)
    except Exception:
        toggle = prefer_testid(
            session.page,
            "btn-camera-toggle",
            session.page.get_by_role("button", name=re.compile(r"(iniciar|activar).*c[aá]mara", re.I)),
        )
        if toggle.count() > 0 and toggle.is_visible():
            toggle.click()
        expect(err).to_be_visible(timeout=8_000)

    upload_qr_image(session.page, cli_png)
    wait_for_confirmation_card(session.page, "DeniedFallbackNet")
    click_connect_and_wait_result(
        session.page,
        expected_outcome="internet_ok",
        expected_text_rx=re.compile(r"conectado|internet", re.I),
    )
    assert_no_password_leaked(session.page, sim_server.base_url, "BackupKey26", server=sim_server)
    assert session.page_errors == []


def test_c19_live_y4m_camera_mirrored_with_64hex_pmk_connect(
    sim_server: RunningServer,
    reset_history: Any,
    qr_y4m_factory: Any,
    camera_page_factory: Any,
) -> None:
    """C19: Mirror display toggle enabled during live `.y4m` 64-hex PMK QR still decodes unmirrored stream."""
    reset_history(sim_server)
    pmk = "0123456789abcdef" * 4
    y4m = qr_y4m_factory(f"WIFI:T:WPA;S:MirroredPmkNet;P:{pmk};;", name="c19_pmk.y4m")

    session = camera_page_factory(camera_mode="y4m", y4m_path=y4m)
    session.page.goto(sim_server.base_url, wait_until="domcontentloaded")
    wait_for_camera_ready(session.page)

    mirror_btn = mirror_toggle_locator(session.page)
    expect(mirror_btn).to_be_visible(timeout=5_000)

    mirror_btn.click()
    is_active = mirror_btn.evaluate(
        """el => {
            if (el.getAttribute('aria-pressed') === 'true') return true;
            if ('checked' in el && el.checked) return true;
            const v = document.querySelector('[data-testid="camera-video"]') || document.querySelector('video');
            const tf = v ? getComputedStyle(v).transform : '';
            return Boolean(tf && tf !== 'none');
        }"""
    )
    assert is_active is True, "Mirror toggle did not enter active state after click"

    # If an unmirrored frame already opened confirmation-card before mirror was active,
    # cancel it so a fresh frame MUST be decoded while mirrored!
    existing_card = confirmation_card(session.page).first
    if existing_card.is_visible():
        cancel_btn = prefer_testid(
            existing_card,
            "btn-cancel-confirm",
            existing_card.get_by_role("button", name=re.compile(r"cancelar|escanear otro", re.I)),
        )
        cancel_btn.click()
        expect(existing_card).to_be_hidden(timeout=5_000)

    wait_for_confirmation_card(session.page, "MirroredPmkNet", timeout=15_000)
    click_connect_and_wait_result(
        session.page,
        expected_outcome="internet_ok",
        expected_text_rx=re.compile(r"conectado|internet", re.I),
    )
    assert_no_password_leaked(session.page, sim_server.base_url, pmk, server=sim_server)
    assert session.page_errors == []


def test_c20_cli_full_pipeline_generate_scan_connect_open_hidden(tmp_path: Path) -> None:
    """C20: Full CLI pipeline `generate --security OPEN --hidden` -> `scan --json` -> `connect --yes --json`."""
    out_png = tmp_path / "c20_open_hidden.png"
    gen = run_cli(
        [
            "generate",
            "--ssid",
            "CliOpenHid",
            "--security",
            "OPEN",
            "--hidden",
            "--output",
            str(out_png),
        ]
    )
    assert gen.returncode == 0
    assert out_png.exists()

    scan = run_cli(["scan", str(out_png), "--json"])
    assert scan.returncode == 0
    scan_data = json.loads(scan.stdout)
    creds = (scan_data.get("parse_result") or scan_data)["credentials"]
    assert creds["ssid"] == "CliOpenHid"
    assert creds["security"] == "OPEN"
    assert creds["hidden"] is True

    conn = run_cli(
        [
            "connect",
            "WIFI:T:nopass;S:CliOpenHid;H:true;;",
            "--backend",
            "simulated",
            "--sim-scenario",
            "internet_ok",
            "--yes",
            "--json",
        ]
    )
    assert conn.returncode == 0
    conn_data = json.loads(conn.stdout)
    assert conn_data["connect"]["status"] == "connected"
    assert conn_data["connectivity"]["state"] == "internet_ok"
