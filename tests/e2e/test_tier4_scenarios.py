"""Tier 4 — 10 Realistic Spanish End-to-End Playwright Chromium User Workflows.

Every scenario drives the full product as a real Spanish-speaking user in headless Chromium:
live `.y4m` integrated camera streams, image uploads, built-in QR generation, error recovery,
cancel guardrail, captive portal detection, no-internet diagnostics, auth failure, and strict
zero-password-leak / zero-`pageerror` verification.
"""

from __future__ import annotations

import base64
import io
import re
from pathlib import Path
from typing import Any

from PIL import Image
from playwright.sync_api import expect

from .helpers import (
    RunningServer,
    assert_generated_wifi_uri,
    assert_no_password_leaked,
    assert_password_masked_and_toggle,
    assert_result_diagnostics,
    camera_error_card,
    click_connect_and_wait_result,
    confirm_hidden_badge_locator,
    confirm_security_locator,
    confirm_warnings_locator,
    confirmation_card,
    dismiss_scan_error,
    generate_form,
    generate_panel,
    history_panel,
    prefer_testid,
    resolve_preferred,
    scan_error_card,
    switch_to_tab,
    upload_qr_image,
    wait_for_camera_ready,
    wait_for_confirmation_card,
)


def test_t4_01_android_wpa2_accents_special_chars_camera(
    sim_server: RunningServer,
    reset_history: Any,
    qr_y4m_factory: Any,
    camera_page_factory: Any,
) -> None:
    """Scenario 1: Android hotspot WPA2 with Spanish accents & escaped chars via live `.y4m` camera."""
    reset_history(sim_server)
    payload = r"WIFI:S:MiCelular_Ñandú\:5G;T:WPA;P:Clave\;Segura\\2026;H:false;;"
    expected_ssid = "MiCelular_Ñandú:5G"
    expected_pw = r"Clave;Segura\2026"
    y4m = qr_y4m_factory(payload, name="t4_01_android.y4m")

    session = camera_page_factory(camera_mode="y4m", y4m_path=y4m)
    session.page.goto(sim_server.base_url, wait_until="domcontentloaded")
    metrics = wait_for_camera_ready(session.page)
    assert metrics["videoWidth"] == 640 and metrics["videoHeight"] == 480

    card = wait_for_confirmation_card(session.page, expected_ssid, timeout=15_000)
    expect(confirm_security_locator(card)).to_contain_text(re.compile(r"wpa", re.I))
    assert_password_masked_and_toggle(card, expected_pw)

    banner = click_connect_and_wait_result(
        session.page,
        expected_outcome="internet_ok",
        expected_text_rx=re.compile(r"conectado a internet|conexi[oó]n.*exitosa|internet", re.I),
    )
    stepper = prefer_testid(
        session.page,
        "connection-stepper",
        session.page.locator("ol[aria-label], .stepper, [role='list'].stepper, ol"),
    )
    expect(stepper).to_be_visible(timeout=5_000)
    assert_result_diagnostics(session.page, banner, re.compile(r"\d+\.\d+\.\d+\.\d+"))
    assert_result_diagnostics(session.page, banner, re.compile(r"ms", re.I))

    hist = history_panel(session.page).first
    expect(hist).to_contain_text(expected_ssid, timeout=5_000)
    assert_no_password_leaked(session.page, sim_server.base_url, expected_pw, server=sim_server)
    assert session.page_errors == []


def test_t4_02_iphone_hotspot_curly_apostrophe_camera(
    sim_server: RunningServer,
    reset_history: Any,
    qr_y4m_factory: Any,
    camera_page_factory: Any,
) -> None:
    """Scenario 2: iPhone Personal Hotspot preserving U+2019 curly apostrophe verbatim via live camera."""
    reset_history(sim_server)
    ssid = "Juan\u2019s iPhone"
    password = "AppleHotspot2026"
    y4m = qr_y4m_factory(f"WIFI:T:WPA;S:{ssid};P:{password};;", name="t4_02_iphone.y4m")

    session = camera_page_factory(camera_mode="y4m", y4m_path=y4m)
    session.page.goto(sim_server.base_url, wait_until="domcontentloaded")
    wait_for_camera_ready(session.page)

    card = wait_for_confirmation_card(session.page, ssid, timeout=15_000)
    ssid_el = prefer_testid(
        card,
        "confirm-ssid",
        card.locator("h2, h3, [data-field='ssid'], .ssid, dd, strong").filter(has_text=ssid),
    )
    ssid_text = ssid_el.inner_text() if ssid_el.count() > 0 else card.inner_text()
    assert "\u2019" in ssid_text, f"U+2019 curly apostrophe was lost: {ssid_text!r}"
    assert "Juan's" not in ssid_text, f"U+2019 was ASCII-folded: {ssid_text!r}"

    click_connect_and_wait_result(
        session.page,
        expected_outcome="internet_ok",
        expected_text_rx=re.compile(r"conectado|internet", re.I),
    )

    expect(history_panel(session.page).first).to_contain_text(ssid, timeout=5_000)
    hist_resp = session.page.request.get(f"{sim_server.base_url}/api/history")
    assert hist_resp.status == 200
    assert any(item["ssid"] == ssid for item in hist_resp.json())
    assert_no_password_leaked(session.page, sim_server.base_url, password, server=sim_server)
    assert session.page_errors == []


def test_t4_03_hidden_wpa3_sae_short_pw_camera(
    sim_server: RunningServer,
    reset_history: Any,
    qr_y4m_factory: Any,
    camera_page_factory: Any,
) -> None:
    """Scenario 3: Hidden WPA3-SAE (`R:1`, `H:true`, 7-char SAE password) via live `.y4m` camera."""
    reset_history(sim_server)
    y4m = qr_y4m_factory(
        "WIFI:T:WPA;R:1;S:OficinaPrivada_5G;P:Sae7Ch!;H:true;;",
        name="t4_03_hidden_wpa3.y4m",
    )

    session = camera_page_factory(camera_mode="y4m", y4m_path=y4m)
    session.page.goto(sim_server.base_url, wait_until="domcontentloaded")
    wait_for_camera_ready(session.page)

    card = wait_for_confirmation_card(session.page, "OficinaPrivada_5G", timeout=15_000)
    expect(confirm_security_locator(card)).to_contain_text(re.compile(r"wpa3|sae", re.I))
    expect(confirm_hidden_badge_locator(card)).to_be_visible()
    warnings_el = confirm_warnings_locator(card)
    expect(warnings_el).to_be_visible(timeout=5_000)
    expect(warnings_el).to_contain_text(
        re.compile(r"oculta|privacidad|rastreo|sonda|probe", re.I)
    )

    click_connect_and_wait_result(
        session.page,
        expected_outcome="internet_ok",
        expected_text_rx=re.compile(r"conectado|internet", re.I),
    )
    assert_no_password_leaked(session.page, sim_server.base_url, "Sae7Ch!", server=sim_server)
    assert session.page_errors == []


def test_t4_04_cafe_open_network_captive_portal_camera(
    captive_portal_server: RunningServer,
    reset_history: Any,
    qr_y4m_factory: Any,
    camera_page_factory: Any,
) -> None:
    """Scenario 4: Cafe open network (`T:nopass`) with captive portal redirect via live camera."""
    reset_history(captive_portal_server)
    y4m = qr_y4m_factory("WIFI:T:nopass;S:Cafe_Central_Gratis;;", name="t4_04_cafe_open.y4m")

    session = camera_page_factory(camera_mode="y4m", y4m_path=y4m)
    session.page.goto(captive_portal_server.base_url, wait_until="domcontentloaded")
    wait_for_camera_ready(session.page)

    card = wait_for_confirmation_card(session.page, "Cafe_Central_Gratis", timeout=15_000)
    expect(confirm_security_locator(card)).to_contain_text(
        re.compile(r"abierta|open|sin contrase[ñn]a", re.I)
    )
    warnings_el = confirm_warnings_locator(card)
    expect(warnings_el).to_be_visible(timeout=5_000)
    expect(warnings_el).to_contain_text(
        re.compile(r"sin cifrado|abierta|insegur|p[uú]blic", re.I)
    )
    toggle_pw = card.get_by_test_id("btn-toggle-password")
    if toggle_pw.count() > 0:
        expect(toggle_pw.first).to_be_hidden()

    banner = click_connect_and_wait_result(
        session.page,
        expected_outcome="captive_portal",
        expected_text_rx=re.compile(r"portal cautivo|inicio de sesi[oó]n", re.I),
    )
    portal_link = prefer_testid(
        session.page,
        "captive-portal-link",
        banner.locator("a[href^='http']"),
        session.page.locator("a[href^='http']"),
    )
    expect(portal_link).to_be_visible(timeout=5_000)
    href = portal_link.get_attribute("href") or ""
    assert href.startswith("http://") or href.startswith("https://")
    assert session.page_errors == []


def test_t4_05_wrong_password_auth_failed_retry_camera(
    auth_failed_server: RunningServer,
    reset_history: Any,
    qr_y4m_factory: Any,
    camera_page_factory: Any,
) -> None:
    """Scenario 5: Wrong password (`auth_failed`) shows Spanish error, no leak, and clean retry."""
    reset_history(auth_failed_server)
    secret = "ClaveIncorrecta99"
    y4m = qr_y4m_factory(f"WIFI:T:WPA;S:RedOficina_5G;P:{secret};;", name="t4_05_auth_fail.y4m")

    session = camera_page_factory(camera_mode="y4m", y4m_path=y4m)
    session.page.goto(auth_failed_server.base_url, wait_until="domcontentloaded")
    wait_for_camera_ready(session.page)
    wait_for_confirmation_card(session.page, "RedOficina_5G", timeout=15_000)

    banner = click_connect_and_wait_result(
        session.page,
        expected_outcome="auth_failed",
        expected_text_rx=re.compile(r"contrase[ñn]a|autenticaci[oó]n|credenciales|error|fall[oó]", re.I),
    )
    expect(banner).not_to_contain_text(re.compile(r"¡?conectado a internet", re.I))
    assert secret not in (banner.inner_text() or "")
    assert_no_password_leaked(session.page, auth_failed_server.base_url, secret, server=auth_failed_server)

    retry_btn = prefer_testid(
        session.page,
        "btn-retry-scan",
        banner.get_by_role("button", name=re.compile(r"reintentar|escanear otr|nuevo escaneo", re.I)),
        session.page.get_by_role("button", name=re.compile(r"reintentar|escanear otr|nuevo escaneo", re.I)),
    )
    expect(retry_btn).to_be_visible(timeout=5_000)
    retry_btn.click()
    expect(banner).to_be_hidden(timeout=5_000)
    assert session.page_errors == []


def test_t4_06_camera_permission_denied_fallback_upload(
    sim_server: RunningServer,
    reset_history: Any,
    qr_png_factory: Any,
    camera_page_factory: Any,
) -> None:
    """Scenario 6: Authentic `NotAllowedError` -> graceful upload fallback -> `internet_ok` + `NotFoundError` check."""
    reset_history(sim_server)
    backup_png = qr_png_factory("WIFI:T:WPA;S:MiHotspot_Backup;P:Respaldo2026!;;", name="t4_06_backup.png")

    session = camera_page_factory(camera_mode="denied")
    session.page.goto(sim_server.base_url, wait_until="domcontentloaded")
    err_card = camera_error_card(session.page).first
    try:
        expect(err_card).to_be_visible(timeout=2_500)
    except Exception:
        toggle = prefer_testid(
            session.page,
            "btn-camera-toggle",
            session.page.get_by_role("button", name=re.compile(r"(iniciar|activar).*c[aá]mara", re.I)),
        )
        if toggle.count() > 0 and toggle.is_visible():
            toggle.click()
        expect(err_card).to_be_visible(timeout=8_000)

    expect(err_card).to_contain_text(re.compile(r"permiso|denegado|habilit|bloquead", re.I))
    fallback_btn = prefer_testid(
        err_card,
        "btn-fallback-upload",
        err_card.get_by_role("button", name=re.compile(r"subir|imagen|en su lugar", re.I)),
    )
    expect(fallback_btn).to_be_visible(timeout=5_000)
    fallback_btn.click()

    upload_qr_image(session.page, backup_png)
    wait_for_confirmation_card(session.page, "MiHotspot_Backup")
    click_connect_and_wait_result(
        session.page,
        expected_outcome="internet_ok",
        expected_text_rx=re.compile(r"conectado|internet", re.I),
    )
    assert_no_password_leaked(session.page, sim_server.base_url, "Respaldo2026!", server=sim_server)
    assert session.page_errors == []

    # Sub-check: authentic NotFoundError (no camera device)
    session2 = camera_page_factory(camera_mode="no_device")
    session2.page.goto(sim_server.base_url, wait_until="domcontentloaded")
    err2 = camera_error_card(session2.page).first
    try:
        expect(err2).to_be_visible(timeout=2_500)
    except Exception:
        toggle2 = prefer_testid(
            session2.page,
            "btn-camera-toggle",
            session2.page.get_by_role("button", name=re.compile(r"(iniciar|activar).*c[aá]mara", re.I)),
        )
        if toggle2.count() > 0 and toggle2.is_visible():
            toggle2.click()
        expect(err2).to_be_visible(timeout=8_000)
    expect(err2).to_contain_text(re.compile(r"no se detect[oó]|ninguna c[aá]mara|sin c[aá]mara|no.*encontr", re.I))
    assert session2.page_errors == []


def test_t4_07_wifi_no_internet_diagnostics_recheck_upload(
    wifi_no_internet_server: RunningServer,
    reset_history: Any,
    qr_png_factory: Any,
    camera_page_factory: Any,
) -> None:
    """Scenario 7: Wi-Fi connected without internet (`wifi_no_internet`) + DNS/HTTP diagnostics + recheck CTA."""
    reset_history(wifi_no_internet_server)
    png_path = qr_png_factory("WIFI:T:WPA;S:RouterSinWAN;P:SinInternet2026;;", name="t4_07_nowan.png")

    session = camera_page_factory(camera_mode="plain")
    session.page.goto(wifi_no_internet_server.base_url, wait_until="domcontentloaded")
    upload_qr_image(session.page, png_path)
    wait_for_confirmation_card(session.page, "RouterSinWAN")

    banner = click_connect_and_wait_result(
        session.page,
        expected_outcome="wifi_no_internet",
        expected_text_rx=re.compile(r"sin acceso a internet|sin internet", re.I),
    )
    assert_result_diagnostics(session.page, banner, re.compile(r"dns|http", re.I))

    recheck_btn = prefer_testid(
        session.page,
        "btn-recheck-connectivity",
        session.page.get_by_role(
            "button",
            name=re.compile(r"volver a probar|reintentar verificaci[oó]n|verificar|comprobar", re.I),
        ),
    )
    expect(recheck_btn).to_be_visible(timeout=5_000)

    with session.page.expect_response(
        lambda r: r.url.endswith("/api/connectivity/check") and r.request.method == "POST",
        timeout=10_000,
    ) as resp_info:
        recheck_btn.click()

    resp = resp_info.value
    assert resp.status == 200
    assert bool(resp.request.headers.get("x-session-token"))
    assert resp.json()["state"] == "wifi_no_internet"
    assert_no_password_leaked(
        session.page,
        wifi_no_internet_server.base_url,
        "SinInternet2026",
        server=wifi_no_internet_server,
    )
    assert session.page_errors == []


def test_t4_08_generate_dark_qr_scan_connect_full_loop(
    sim_server: RunningServer,
    reset_history: Any,
    tmp_path: Path,
    camera_page_factory: Any,
) -> None:
    """Scenario 8: Generate dark-mode QR in Web UI -> extract PNG -> upload in scanner -> connect -> no leaks."""
    reset_history(sim_server)
    ssid = "RedGenerada_E2E"
    password = "GenLoop;2026!"

    session = camera_page_factory(camera_mode="plain")
    session.page.goto(sim_server.base_url, wait_until="domcontentloaded")
    switch_to_tab(session.page, "generate")
    panel = generate_panel(session.page)
    form = generate_form(session.page)

    prefer_testid(form, "gen-ssid", form.get_by_label(re.compile(r"ssid|nombre", re.I))).fill(ssid)
    prefer_testid(form, "gen-security", form.get_by_label(re.compile(r"seguridad", re.I))).select_option("WPA_PSK")
    prefer_testid(form, "gen-password", form.get_by_label(re.compile(r"contrase[ñn]a", re.I))).fill(password)
    prefer_testid(form, "gen-dark-mode", form.get_by_label(re.compile(r"oscuro", re.I))).check()
    prefer_testid(
        form,
        "btn-generate-qr",
        form.locator("button[type='submit']"),
        form.get_by_role("button", name=re.compile(r"generar", re.I)),
    ).click()

    qr_img = resolve_preferred(panel, "generated-qr-img", panel.locator("img[src^='data:image/png']"), timeout=10_000)
    assert qr_img.evaluate("img => img.complete && img.naturalWidth >= 100") is True

    assert_generated_wifi_uri(panel, (f"S:{ssid}", r"P:GenLoop\;2026!"), timeout=5_000)

    src = qr_img.get_attribute("src") or ""
    assert src.startswith("data:image/png;base64,")
    png_bytes = base64.b64decode(src.split(",", 1)[1])
    assert png_bytes[:8] == b"\x89PNG\r\n\x1a\n"
    corner_luma = Image.open(io.BytesIO(png_bytes)).convert("L").getpixel((2, 2))
    assert corner_luma < 100, f"Expected dark-mode border luminance < 100, got {corner_luma}"

    generated_file = tmp_path / "ui_generated_dark.png"
    generated_file.write_bytes(png_bytes)

    upload_qr_image(session.page, generated_file)
    card = wait_for_confirmation_card(session.page, ssid)
    assert_password_masked_and_toggle(card, password)

    click_connect_and_wait_result(
        session.page,
        expected_outcome="internet_ok",
        expected_text_rx=re.compile(r"conectado|internet", re.I),
    )
    expect(history_panel(session.page).first).to_contain_text(ssid, timeout=5_000)
    assert_no_password_leaked(session.page, sim_server.base_url, password, server=sim_server)
    assert session.page_errors == []


def test_t4_09_non_wifi_url_and_dpp_safe_handling_recovery(
    sim_server: RunningServer,
    reset_history: Any,
    qr_png_factory: Any,
    camera_page_factory: Any,
) -> None:
    """Scenario 9: Phishing URL QR & `DPP:` QR safely rejected (zero navigation/connect), then Wi-Fi QR succeeds."""
    reset_history(sim_server)
    url_png = qr_png_factory("https://example.com/phishing", name="t4_09_url.png")
    dpp_png = qr_png_factory(
        "DPP:C:81/1,115/36;I:RouterEasyConnect;V:2;K:MDkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDIgADAA==;;",
        name="t4_09_dpp.png",
    )
    wifi_png = qr_png_factory("WIFI:T:WPA;S:RedValidaPostError;P:Recuperacion2026;;", name="t4_09_wifi.png")

    session = camera_page_factory(camera_mode="plain")
    connect_requests: list[str] = []
    popups: list[Any] = []
    session.page.on(
        "request",
        lambda req: connect_requests.append(req.url)
        if req.url.endswith("/api/wifi/connect") and req.method == "POST"
        else None,
    )
    session.page.on("popup", lambda popup: popups.append(popup))
    session.page.goto(sim_server.base_url, wait_until="domcontentloaded")

    # 1. URL QR: never navigates, never opens popup, never connects
    upload_qr_image(session.page, url_png)
    err_card = scan_error_card(session.page).first
    expect(err_card).to_be_visible(timeout=10_000)
    expect(err_card).to_contain_text(re.compile(r"no.*wi-?fi|url|enlace", re.I))
    preview = prefer_testid(
        err_card,
        "scan-error-preview",
        err_card.locator("code, pre, .preview, p").filter(has_text="example.com/phishing"),
        err_card.locator("code, pre, .preview"),
    )
    expect(preview).to_contain_text("example.com/phishing")
    assert session.page.url.startswith(sim_server.base_url)
    assert popups == []
    assert connect_requests == []
    expect(confirmation_card(session.page).first).to_be_hidden()

    dismiss_scan_error(err_card)

    # 2. DPP QR: explains Easy Connect, never connects
    upload_qr_image(session.page, dpp_png)
    expect(err_card).to_be_visible(timeout=10_000)
    expect(err_card).to_contain_text(re.compile(r"dpp|easy connect", re.I))
    assert connect_requests == []
    expect(confirmation_card(session.page).first).to_be_hidden()

    dismiss_scan_error(err_card)

    # 3. Valid Wi-Fi QR immediately succeeds
    upload_qr_image(session.page, wifi_png)
    wait_for_confirmation_card(session.page, "RedValidaPostError")
    click_connect_and_wait_result(
        session.page,
        expected_outcome="internet_ok",
        expected_text_rx=re.compile(r"conectado|internet", re.I),
    )
    assert len(connect_requests) == 1
    assert_no_password_leaked(session.page, sim_server.base_url, "Recuperacion2026", server=sim_server)
    assert session.page_errors == []


def test_t4_10_cancel_before_connect_security_guardrail(
    sim_server: RunningServer,
    reset_history: Any,
    qr_y4m_factory: Any,
    qr_png_factory: Any,
    camera_page_factory: Any,
) -> None:
    """Scenario 10: Live camera scan never auto-connects; Cancel keeps history empty; upload + confirm connects once."""
    reset_history(sim_server)
    suspicious_pw = "NoUsarEstaClave1"
    trusted_pw = "ClaveConfiable26"
    y4m = qr_y4m_factory(
        f"WIFI:T:WPA;S:RedSospechosa_NoConectar;P:{suspicious_pw};;",
        name="t4_10_suspicious.y4m",
    )
    trusted_png = qr_png_factory(
        f"WIFI:T:WPA;S:RedConfiable_OK;P:{trusted_pw};;",
        name="t4_10_trusted.png",
    )

    session = camera_page_factory(camera_mode="y4m", y4m_path=y4m)
    connect_requests: list[str] = []
    session.page.on(
        "request",
        lambda req: connect_requests.append(req.url)
        if req.url.endswith("/api/wifi/connect") and req.method == "POST"
        else None,
    )

    session.page.goto(sim_server.base_url, wait_until="domcontentloaded")
    wait_for_camera_ready(session.page)
    card = wait_for_confirmation_card(session.page, "RedSospechosa_NoConectar", timeout=15_000)
    assert len(connect_requests) == 0, "Scanning QR MUST NEVER auto-connect!"

    cancel_btn = prefer_testid(
        card,
        "btn-cancel-confirm",
        card.get_by_role("button", name=re.compile(r"cancelar|escanear otro", re.I)),
    )
    cancel_btn.click()
    switch_to_tab(session.page, "upload")
    assert len(connect_requests) == 0

    hist_before = session.page.request.get(f"{sim_server.base_url}/api/history")
    assert hist_before.status == 200
    assert hist_before.json() == []

    upload_qr_image(session.page, trusted_png)
    wait_for_confirmation_card(session.page, "RedConfiable_OK")
    click_connect_and_wait_result(
        session.page,
        expected_outcome="internet_ok",
        expected_text_rx=re.compile(r"conectado|internet", re.I),
    )

    assert len(connect_requests) == 1
    hist_after = session.page.request.get(f"{sim_server.base_url}/api/history")
    assert hist_after.status == 200
    entries = hist_after.json()
    assert len(entries) == 1 and entries[0]["ssid"] == "RedConfiable_OK"
    assert_no_password_leaked(session.page, sim_server.base_url, suspicious_pw, server=sim_server)
    assert_no_password_leaked(session.page, sim_server.base_url, trusted_pw, server=sim_server)
    assert session.page_errors == []
