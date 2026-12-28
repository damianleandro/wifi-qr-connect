"""Tier 1 — Happy-Path Feature Coverage across F1–F15 (97 distinct opaque-box tests).

Every feature in `PROJECT.md` (F1–F15) has at least 5 genuine end-to-end tests interacting
exclusively with the real HTTP REST API, Playwright Chromium Web UI, and CLI subprocess.
"""

from __future__ import annotations

import base64
import io
import json
import re
from pathlib import Path
from typing import Any

import pytest
from PIL import Image
from playwright.sync_api import expect

from .helpers import (
    E2EApiClient,
    RunningServer,
    assert_generated_wifi_uri,
    assert_no_password_leaked,
    assert_password_masked_and_toggle,
    click_connect_and_wait_result,
    collect_warnings,
    confirm_warnings_locator,
    confirmation_card,
    generate_form,
    generate_panel,
    make_qr_png,
    mirror_toggle_locator,
    prefer_testid,
    resolve_preferred,
    run_cli,
    switch_to_tab,
    upload_panel,
    upload_qr_image,
    wait_for_camera_ready,
    wait_for_confirmation_card,
)


def _assert_valid_wifi_scan(resp: Any, body: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    assert resp.status_code == 200, f"Expected HTTP 200, got {resp.status_code}: {resp.text}"
    assert body["found"] is True, f"Expected QR found=True: {body}"
    assert body["payload_type"] == "wifi", f"Expected payload_type='wifi': {body}"
    pr = body["parse_result"]
    assert isinstance(pr, dict), f"Missing parse_result: {body}"
    assert pr["ok"] is True, f"Expected parse_result.ok=True: {pr}"
    assert pr["payload_type"] == "wifi"
    creds = pr["credentials"]
    assert isinstance(creds, dict), f"Missing credentials: {pr}"
    return pr, creds


# ===========================================================================
# F1 — QR Scheme & Type Classification (11 tests)
# ===========================================================================


@pytest.mark.parametrize(
    ("payload", "expected_type"),
    [
        pytest.param("https://example.com/portal?a=1", "url", id="url_https"),
        pytest.param("http://example.org/info", "url", id="url_http"),
        pytest.param("BEGIN:VCARD\nVERSION:3.0\nFN:Ana Perez\nEND:VCARD", "vcard", id="vcard"),
        pytest.param("MECARD:N:Perez,Ana;TEL:+34600111222;;", "mecard", id="mecard"),
        pytest.param(
            "BEGIN:VEVENT\nSUMMARY:Reunion\nDTSTART:20261224T100000Z\nEND:VEVENT",
            "vevent",
            id="vevent",
        ),
        pytest.param("mailto:soporte@ejemplo.es", "mailto", id="mailto"),
        pytest.param("tel:+34911222333", "tel", id="tel"),
        pytest.param("smsto:+34600111222:Hola", "sms", id="sms"),
        pytest.param("geo:40.4168,-3.7038", "geo", id="geo"),
        pytest.param(
            "otpauth://totp/Example:ana@ejemplo.es?secret=JBSWY3DPEHPK3PXP",
            "otpauth",
            id="otpauth",
        ),
        pytest.param("Hola mundo desde un codigo QR", "plain_text", id="plain_text"),
    ],
)
def test_f1_classify_non_wifi(
    api_client: E2EApiClient,
    payload: str,
    expected_type: str,
) -> None:
    resp, body = api_client.scan_payload(payload)
    assert resp.status_code == 200
    assert body["found"] is True
    assert body["payload_type"] == expected_type
    pr = body["parse_result"]
    assert pr is not None
    assert pr["ok"] is False
    assert pr["payload_type"] == expected_type
    assert pr["error_code"] == "ERR_NOT_WIFI_QR"
    assert pr["credentials"] is None
    assert isinstance(pr["safe_preview"], str) and len(pr["safe_preview"].strip()) > 0
    assert isinstance(pr["message_es"], str) and len(pr["message_es"].strip()) > 0


# ===========================================================================
# F2 — Single-Pass WIFI: Lexer & Unescaper (7 tests)
# ===========================================================================


def test_f2_canonical_t_s_p_order(api_client: E2EApiClient) -> None:
    resp, body = api_client.scan_payload("WIFI:T:WPA;S:MiCasa5G;P:ClaveSegura1;;")
    _, creds = _assert_valid_wifi_scan(resp, body)
    assert creds["ssid"] == "MiCasa5G"
    assert creds["security"] == "WPA_PSK"
    assert creds["password"] == "ClaveSegura1"
    assert creds["hidden"] is False


def test_f2_android_s_t_p_h_order(api_client: E2EApiClient) -> None:
    resp, body = api_client.scan_payload("WIFI:S:AndroidHotspot;T:WPA;P:MiClave2026;H:false;;")
    _, creds = _assert_valid_wifi_scan(resp, body)
    assert creds["ssid"] == "AndroidHotspot"
    assert creds["security"] == "WPA_PSK"
    assert creds["password"] == "MiClave2026"
    assert creds["hidden"] is False


def test_f2_arbitrary_field_order(api_client: E2EApiClient) -> None:
    resp, body = api_client.scan_payload("WIFI:H:true;P:pass1234;S:Office;T:WPA;;")
    _, creds = _assert_valid_wifi_scan(resp, body)
    assert creds["ssid"] == "Office"
    assert creds["password"] == "pass1234"
    assert creds["security"] == "WPA_PSK"
    assert creds["hidden"] is True


def test_f2_all_five_backslash_escapes(api_client: E2EApiClient) -> None:
    resp, body = api_client.scan_payload(r'WIFI:S:Red\;Casa\:5G;T:WPA;P:p@ss\,\"\\12;;')
    _, creds = _assert_valid_wifi_scan(resp, body)
    assert creds["ssid"] == "Red;Casa:5G"
    assert creds["password"] == 'p@ss,"\\12'


def test_f2_escaped_backslash_before_delimiter(api_client: E2EApiClient) -> None:
    resp, body = api_client.scan_payload(r"WIFI:S:MyNet\\;T:WPA;P:pass1234;;")
    _, creds = _assert_valid_wifi_scan(resp, body)
    assert creds["ssid"] == "MyNet\\"
    assert creds["security"] == "WPA_PSK"
    assert creds["password"] == "pass1234"


def test_f2_bom_and_crlf_trimming(api_client: E2EApiClient) -> None:
    resp, body = api_client.scan_payload("\ufeffWIFI:T:WPA;S:TrimNet;P:12345678;;\r\n")
    _, creds = _assert_valid_wifi_scan(resp, body)
    assert creds["ssid"] == "TrimNet"
    assert creds["password"] == "12345678"


def test_f2_unescaped_colon_and_overescape(api_client: E2EApiClient) -> None:
    resp, body = api_client.scan_payload(r"WIFI:S:Home:5G;T:WPA;P:ab:cd\'ef:12;;")
    _, creds = _assert_valid_wifi_scan(resp, body)
    assert creds["ssid"] == "Home:5G"
    assert creds["password"] == "ab:cd'ef:12"


# ===========================================================================
# F3 — Security Normalization, R: & K: (11 tests)
# ===========================================================================


@pytest.mark.parametrize(
    ("sec_tag", "ssid"),
    [
        pytest.param("WPA", "Net1", id="WPA"),
        pytest.param("WPA2", "Net2", id="WPA2"),
        pytest.param("WPA2/WPA3", "Net3", id="WPA2_WPA3"),
        pytest.param("WPA/WPA2", "Net4", id="WPA_WPA2"),
        pytest.param("SAE-MIXED", "Net5", id="SAE_MIXED"),
    ],
)
def test_f3_security_wpa_psk(api_client: E2EApiClient, sec_tag: str, ssid: str) -> None:
    resp, body = api_client.scan_payload(f"WIFI:T:{sec_tag};S:{ssid};P:12345678;;")
    _, creds = _assert_valid_wifi_scan(resp, body)
    assert creds["ssid"] == ssid
    assert creds["security"] == "WPA_PSK"
    assert creds["key_format"] == "passphrase"
    assert creds["wpa3_only"] is False


@pytest.mark.parametrize(
    ("sec_tag", "ssid"),
    [
        pytest.param("SAE", "NetSAE", id="SAE"),
        pytest.param("WPA3", "NetW3", id="WPA3"),
    ],
)
def test_f3_security_wpa3_sae(api_client: E2EApiClient, sec_tag: str, ssid: str) -> None:
    resp, body = api_client.scan_payload(f"WIFI:T:{sec_tag};S:{ssid};P:secret2026;;")
    _, creds = _assert_valid_wifi_scan(resp, body)
    assert creds["ssid"] == ssid
    assert creds["security"] == "WPA3_SAE"
    assert creds["wpa3_only"] is True


def test_f3_transition_disable_r1(api_client: E2EApiClient) -> None:
    resp, body = api_client.scan_payload("WIFI:T:WPA;R:1;S:NetR1;P:MyPassword;;")
    _, creds = _assert_valid_wifi_scan(resp, body)
    assert creds["security"] == "WPA3_SAE"
    assert creds["transition_disable_mask"] == 1
    assert creds["wpa3_only"] is True


def test_f3_sae_pk_r3_and_k(api_client: E2EApiClient) -> None:
    pub_key = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAA=="
    resp, body = api_client.scan_payload(f"WIFI:T:WPA;R:3;S:NetPK;P:a2bc-de3f-ghi4;K:{pub_key};;")
    _, creds = _assert_valid_wifi_scan(resp, body)
    assert creds["security"] == "WPA3_SAE"
    assert creds["transition_disable_mask"] == 3
    assert creds["wpa3_only"] is True
    assert creds["sae_pk_public_key"] == pub_key


def test_f3_wep_valid_with_warning(api_client: E2EApiClient) -> None:
    resp, body = api_client.scan_payload("WIFI:T:WEP;S:LegacyAP;P:12345;;")
    pr, creds = _assert_valid_wifi_scan(resp, body)
    assert creds["security"] == "WEP"
    assert creds["key_format"] == "passphrase"
    assert len(collect_warnings(pr)) >= 1


def test_f3_open_nopass_with_warning(api_client: E2EApiClient) -> None:
    resp, body = api_client.scan_payload("WIFI:T:nopass;S:CafeLibre;;")
    pr, creds = _assert_valid_wifi_scan(resp, body)
    assert creds["security"] == "OPEN"
    assert creds["password"] is None
    assert creds["key_format"] == "none"
    assert len(collect_warnings(pr)) >= 1


# ===========================================================================
# F4 — Hidden (H:) & Enterprise (WPA2-EAP) Fields (6 tests)
# ===========================================================================


def test_f4_hidden_true_and_warning(api_client: E2EApiClient) -> None:
    resp, body = api_client.scan_payload("WIFI:T:WPA;S:HiddenLab;P:12345678;H:true;;")
    pr, creds = _assert_valid_wifi_scan(resp, body)
    assert creds["hidden"] is True
    assert len(collect_warnings(pr)) >= 1


def test_f4_hidden_case_insensitive_true(api_client: E2EApiClient) -> None:
    resp, body = api_client.scan_payload("WIFI:T:WPA;S:HiddenUpper;P:12345678;H:TRUE;;")
    _, creds = _assert_valid_wifi_scan(resp, body)
    assert creds["hidden"] is True


def test_f4_hidden_false_and_empty(api_client: E2EApiClient) -> None:
    resp, body = api_client.scan_payload("WIFI:T:WPA;S:VisibleNet;P:12345678;H:;;")
    _, creds = _assert_valid_wifi_scan(resp, body)
    assert creds["hidden"] is False


def test_f4_wpa2_eap_full_fields(api_client: E2EApiClient) -> None:
    resp, body = api_client.scan_payload(
        "WIFI:T:WPA2-EAP;S:CorpWiFi;E:PEAP;A:anon@corp.es;I:alice@corp.es;PH2:MSCHAPV2;P:secret123;;"
    )
    assert resp.status_code == 200
    assert body["found"] is True
    pr = body["parse_result"]
    assert pr["ok"] is False
    assert pr["error_code"] == "ERR_ENTERPRISE_UNSUPPORTED"
    creds = pr["credentials"]
    assert creds is not None
    assert creds["security"] == "WPA_EAP"
    eap = creds["eap"]
    assert eap is not None
    assert eap["method"] == "PEAP"
    assert eap["anonymous_identity"] == "anon@corp.es"
    assert eap["identity"] == "alice@corp.es"
    assert eap["phase2_method"] == "MSCHAPV2"


def test_f4_legacy_h_phase2_on_eap(api_client: E2EApiClient) -> None:
    resp, body = api_client.scan_payload(
        "WIFI:T:WPA2-EAP;S:CorpLegacy;E:TTLS;I:bob;P:secret123;H:MSCHAPV2;;"
    )
    assert resp.status_code == 200
    pr = body["parse_result"]
    assert pr["ok"] is False
    assert pr["error_code"] == "ERR_ENTERPRISE_UNSUPPORTED"
    creds = pr["credentials"]
    assert creds is not None
    assert creds["hidden"] is False
    assert creds["eap"]["phase2_method"] == "MSCHAPV2"


def test_f4_dual_i_sae_password_id(api_client: E2EApiClient) -> None:
    resp, body = api_client.scan_payload("WIFI:T:WPA;R:1;S:HomeSAE;P:pass1234;I:guest-id;;")
    _, creds = _assert_valid_wifi_scan(resp, body)
    assert creds["security"] == "WPA3_SAE"
    assert creds["sae_password_id"] == "guest-id"
    assert creds["eap"] is None


# ===========================================================================
# F5 — Wi-Fi Easy Connect (DPP:) Detector & Parser (5 tests)
# ===========================================================================


def test_f5_dpp_minimal_k_only(api_client: E2EApiClient) -> None:
    key = "MDkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDIgADAA=="
    resp, body = api_client.scan_payload(f"DPP:K:{key};;")
    assert resp.status_code == 200
    assert body["found"] is True
    assert body["payload_type"] == "dpp_easy_connect"
    pr = body["parse_result"]
    assert pr["ok"] is False
    assert pr["error_code"] == "ERR_DPP_NOT_DIRECT_WIFI"
    assert pr["dpp"]["public_key"] == key
    assert len(pr["message_es"].strip()) > 0


def test_f5_dpp_v2_full_fields(api_client: E2EApiClient) -> None:
    key = "MDkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDIgADAA=="
    resp, body = api_client.scan_payload(
        f"DPP:C:81/1,115/36;M:010203040506;I:SN=4774LH2b;V:2;K:{key};;"
    )
    assert resp.status_code == 200
    pr = body["parse_result"]
    assert pr["error_code"] == "ERR_DPP_NOT_DIRECT_WIFI"
    dpp = pr["dpp"]
    assert dpp["channels"] == "81/1,115/36"
    assert dpp["mac"] == "010203040506"
    assert dpp["information"] == "SN=4774LH2b"
    assert dpp["version"] == "2"
    assert dpp["public_key"] == key


def test_f5_dpp_v3_host_field(api_client: E2EApiClient) -> None:
    key = "MDkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDIgADAA=="
    resp, body = api_client.scan_payload(f"DPP:V:3;H:1234abcd;K:{key};;")
    assert resp.status_code == 200
    pr = body["parse_result"]
    assert pr["error_code"] == "ERR_DPP_NOT_DIRECT_WIFI"
    assert pr["dpp"]["version"] == "3"
    assert pr["dpp"]["host"] == "1234abcd"


def test_f5_dpp_arbitrary_field_order(api_client: E2EApiClient) -> None:
    key = "MDkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDIgADAA=="
    resp, body = api_client.scan_payload(f"DPP:I:Device1;K:{key};M:aabbccddeeff;C:81/6;;")
    assert resp.status_code == 200
    pr = body["parse_result"]
    assert pr["error_code"] == "ERR_DPP_NOT_DIRECT_WIFI"
    dpp = pr["dpp"]
    assert dpp["mac"] == "aabbccddeeff"
    assert dpp["channels"] == "81/6"
    assert dpp["information"] == "Device1"


def test_f5_dpp_via_cli_scan_json(qr_png_factory: Any) -> None:
    png_path = qr_png_factory(
        "DPP:C:81/1;V:2;K:MDkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDIgADAA==;;",
        name="dpp_cli.png",
    )
    res = run_cli(["scan", str(png_path), "--json"])
    assert res.returncode != 0
    data = json.loads(res.stdout)
    pr = data.get("parse_result") or data
    assert data.get("payload_type") == "dpp_easy_connect" or pr.get("payload_type") == "dpp_easy_connect"
    assert pr.get("error_code") == "ERR_DPP_NOT_DIRECT_WIFI"


# ===========================================================================
# F6 — SSID/Password Validation, UTF-8 Fidelity, Spoofing & Redaction (7 tests)
# ===========================================================================


def test_f6_ios_curly_apostrophe_ssid(api_client: E2EApiClient) -> None:
    ssid = "Juan\u2019s iPhone"
    resp, body = api_client.scan_payload(f"WIFI:T:WPA;S:{ssid};P:hotspot123;;")
    _, creds = _assert_valid_wifi_scan(resp, body)
    assert creds["ssid"] == ssid
    assert "\u2019" in creds["ssid"]
    assert "'" not in creds["ssid"]
    assert creds["ssid_byte_length"] == len(ssid.encode("utf-8"))


def test_f6_spanish_accents_and_emoji_ssid(api_client: E2EApiClient) -> None:
    ssid = "Caf\u00e9 \U0001f3e0 WiFi"
    resp, body = api_client.scan_payload(f"WIFI:T:WPA;S:{ssid};P:clave2026;;")
    _, creds = _assert_valid_wifi_scan(resp, body)
    assert creds["ssid"] == ssid
    assert creds["ssid_byte_length"] == len(ssid.encode("utf-8"))


def test_f6_exact_32_byte_utf8_ssid(api_client: E2EApiClient) -> None:
    ssid = "a" * 32
    resp, body = api_client.scan_payload(f"WIFI:T:WPA;S:{ssid};P:12345678;;")
    _, creds = _assert_valid_wifi_scan(resp, body)
    assert creds["ssid"] == ssid
    assert creds["ssid_byte_length"] == 32


def test_f6_wpa2_64_hex_pmk(api_client: E2EApiClient) -> None:
    pmk = "0123456789abcdef" * 4
    resp, body = api_client.scan_payload(f"WIFI:T:WPA;S:PmkNet;P:{pmk};;")
    _, creds = _assert_valid_wifi_scan(resp, body)
    assert creds["security"] == "WPA_PSK"
    assert creds["key_format"] == "hex_key"
    assert creds["password"] == pmk


def test_f6_wpa3_sae_short_and_utf8_password(api_client: E2EApiClient) -> None:
    resp, body = api_client.scan_payload("WIFI:T:SAE;S:SaeNet;P:cl\u00e1ve;;")
    _, creds = _assert_valid_wifi_scan(resp, body)
    assert creds["security"] == "WPA3_SAE"
    assert creds["password"] == "cl\u00e1ve"


def test_f6_leading_trailing_spaces_preserved_and_flagged(api_client: E2EApiClient) -> None:
    resp, body = api_client.scan_payload("WIFI:T:WPA;S: CafeGuest ;P:12345678;;")
    pr, creds = _assert_valid_wifi_scan(resp, body)
    assert creds["ssid"] == " CafeGuest "
    assert creds["has_leading_or_trailing_spaces"] is True
    assert len(collect_warnings(pr)) >= 1


def test_f6_safe_preview_redacts_password(api_client: E2EApiClient) -> None:
    resp, body = api_client.scan_payload("WIFI:T:WPA;S:RedPrivada;P:UltraSecret99;;")
    pr, _ = _assert_valid_wifi_scan(resp, body)
    assert "UltraSecret99" not in pr["safe_preview"]
    assert "RedPrivada" in pr["safe_preview"]


# ===========================================================================
# F7 — Multi-Pass QR Image Decoder (6 tests)
# ===========================================================================


def test_f7_decode_png_with_geometry_metadata(api_client: E2EApiClient) -> None:
    resp, body = api_client.scan_payload("WIFI:T:WPA;S:PngGeom;P:Clave1234;;", fmt="PNG")
    _assert_valid_wifi_scan(resp, body)
    assert len(body["corners"]) == 4
    assert body["image_width"] > 0
    assert body["image_height"] > 0
    assert isinstance(body["decoder_used"], str) and len(body["decoder_used"]) > 0


def test_f7_decode_jpeg_fast_frame_endpoint(api_client: E2EApiClient) -> None:
    resp, body = api_client.scan_payload(
        "WIFI:T:WPA;S:FrameJpeg;P:Clave1234;;",
        endpoint="/api/scan/frame",
        fmt="JPEG",
    )
    _, creds = _assert_valid_wifi_scan(resp, body)
    assert creds["ssid"] == "FrameJpeg"
    assert len(body["corners"]) == 4


def test_f7_decode_webp_image(api_client: E2EApiClient) -> None:
    resp, body = api_client.scan_payload("WIFI:T:WPA;S:WebpNet;P:Clave1234;;", fmt="WEBP")
    _, creds = _assert_valid_wifi_scan(resp, body)
    assert creds["ssid"] == "WebpNet"


def test_f7_decode_dark_mode_inverted_qr(api_client: E2EApiClient) -> None:
    resp, body = api_client.scan_payload(
        "WIFI:T:WPA;S:DarkNet;P:Clave1234;;",
        fill_color="white",
        back_color="#121212",
    )
    _, creds = _assert_valid_wifi_scan(resp, body)
    assert creds["ssid"] == "DarkNet"


def test_f7_decode_rotated_90_deg_qr(api_client: E2EApiClient) -> None:
    resp, body = api_client.scan_payload(
        "WIFI:T:WPA;S:Rot90Net;P:Clave1234;;",
        error_correction="H",
        rotate_deg=90.0,
    )
    _, creds = _assert_valid_wifi_scan(resp, body)
    assert creds["ssid"] == "Rot90Net"


def test_f7_decode_blurred_low_contrast_qr(api_client: E2EApiClient) -> None:
    resp, body = api_client.scan_payload(
        "WIFI:T:WPA;S:BlurNet;P:Clave1234;;",
        error_correction="H",
        blur_radius=1.2,
        low_contrast_factor=0.5,
    )
    _, creds = _assert_valid_wifi_scan(resp, body)
    assert creds["ssid"] == "BlurNet"


# ===========================================================================
# F8 — Built-In Wi-Fi QR Code Generator (API & CLI) (6 tests)
# ===========================================================================


def test_f8_api_generate_wpa_psk_roundtrip(api_client: E2EApiClient) -> None:
    gen_resp = api_client.post_json(
        "/api/qr/generate",
        {
            "ssid": "CasaGen",
            "security": "WPA_PSK",
            "password": "Clave1234",
            "hidden": False,
            "dark_mode": False,
        },
    )
    assert gen_resp.status_code == 200
    gen = gen_resp.json()
    png_bytes = base64.b64decode(gen["png_base64"])
    assert png_bytes[:8] == b"\x89PNG\r\n\x1a\n"
    assert gen["wifi_uri"].startswith("WIFI:") and gen["wifi_uri"].endswith(";;")
    assert gen["ssid"] == "CasaGen"

    scan_resp = api_client.post_image("/api/scan/image", png_bytes)
    _, creds = _assert_valid_wifi_scan(scan_resp, scan_resp.json())
    assert creds["ssid"] == "CasaGen"
    assert creds["security"] == "WPA_PSK"
    assert creds["password"] == "Clave1234"
    assert creds["hidden"] is False


def test_f8_api_generate_wpa3_sae_roundtrip(api_client: E2EApiClient) -> None:
    gen_resp = api_client.post_json(
        "/api/qr/generate",
        {
            "ssid": "GenSAE",
            "security": "WPA3_SAE",
            "password": "SaePass1!",
            "hidden": False,
            "dark_mode": False,
        },
    )
    assert gen_resp.status_code == 200
    png_bytes = base64.b64decode(gen_resp.json()["png_base64"])
    scan_resp = api_client.post_image("/api/scan/image", png_bytes)
    _, creds = _assert_valid_wifi_scan(scan_resp, scan_resp.json())
    assert creds["ssid"] == "GenSAE"
    assert creds["security"] == "WPA3_SAE"
    assert creds["password"] == "SaePass1!"


def test_f8_api_generate_open_network(api_client: E2EApiClient) -> None:
    gen_resp = api_client.post_json(
        "/api/qr/generate",
        {
            "ssid": "LibreGen",
            "security": "OPEN",
            "password": None,
            "hidden": False,
            "dark_mode": False,
        },
    )
    assert gen_resp.status_code == 200
    png_bytes = base64.b64decode(gen_resp.json()["png_base64"])
    scan_resp = api_client.post_image("/api/scan/image", png_bytes)
    _, creds = _assert_valid_wifi_scan(scan_resp, scan_resp.json())
    assert creds["ssid"] == "LibreGen"
    assert creds["security"] == "OPEN"
    assert creds["password"] is None


def test_f8_api_generate_hidden_and_special_chars(api_client: E2EApiClient) -> None:
    ssid = "Red;Casa:5G"
    password = 'a\\b"c,d99'
    gen_resp = api_client.post_json(
        "/api/qr/generate",
        {
            "ssid": ssid,
            "security": "WPA_PSK",
            "password": password,
            "hidden": True,
            "dark_mode": False,
        },
    )
    assert gen_resp.status_code == 200
    gen = gen_resp.json()
    assert r"Red\;Casa\:5G" in gen["wifi_uri"]
    png_bytes = base64.b64decode(gen["png_base64"])
    scan_resp = api_client.post_image("/api/scan/image", png_bytes)
    _, creds = _assert_valid_wifi_scan(scan_resp, scan_resp.json())
    assert creds["ssid"] == ssid
    assert creds["password"] == password
    assert creds["hidden"] is True


def test_f8_api_generate_dark_mode_png(api_client: E2EApiClient) -> None:
    gen_resp = api_client.post_json(
        "/api/qr/generate",
        {
            "ssid": "DarkGenNet",
            "security": "WPA_PSK",
            "password": "DarkPass2026",
            "hidden": False,
            "dark_mode": True,
        },
    )
    assert gen_resp.status_code == 200
    png_bytes = base64.b64decode(gen_resp.json()["png_base64"])
    img = Image.open(io.BytesIO(png_bytes)).convert("L")
    assert img.getpixel((2, 2)) < 128, "Expected dark background corner pixel for dark_mode=True"

    scan_resp = api_client.post_image("/api/scan/image", png_bytes)
    _, creds = _assert_valid_wifi_scan(scan_resp, scan_resp.json())
    assert creds["ssid"] == "DarkGenNet"
    assert creds["password"] == "DarkPass2026"


def test_f8_cli_generate_and_scan_roundtrip(tmp_path: Path) -> None:
    out_png = tmp_path / "cli_gen.png"
    gen = run_cli(
        [
            "generate",
            "--ssid",
            "CliGen",
            "--security",
            "WPA_PSK",
            "--password",
            "CliPass123",
            "--output",
            str(out_png),
        ]
    )
    assert gen.returncode == 0, f"CLI generate failed: {gen.stdout}\n{gen.stderr}"
    assert out_png.exists()
    assert out_png.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"

    scan = run_cli(["scan", str(out_png), "--json"])
    assert scan.returncode == 0, f"CLI scan failed: {scan.stdout}\n{scan.stderr}"
    data = json.loads(scan.stdout)
    pr = data.get("parse_result") or data
    assert pr["ok"] is True
    assert pr["credentials"]["ssid"] == "CliGen"


# ===========================================================================
# F9 — Cross-Platform Wi-Fi Backends (simulated & dry-run via API & CLI) (6 tests)
# ===========================================================================


def test_f9_api_connect_simulated_wpa_psk(api_client: E2EApiClient) -> None:
    resp = api_client.post_json(
        "/api/wifi/connect",
        {
            "ssid": "SimCasa",
            "security": "WPA_PSK",
            "password": "Clave1234",
            "hidden": False,
            "transition_disable_mask": 0,
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["connect"]["status"] == "connected"
    assert body["connect"]["ssid"] == "SimCasa"
    assert len(body["connect"]["message_es"].strip()) > 0


def test_f9_api_connect_simulated_open(api_client: E2EApiClient) -> None:
    resp = api_client.post_json(
        "/api/wifi/connect",
        {
            "ssid": "SimOpen",
            "security": "OPEN",
            "password": None,
            "hidden": False,
            "transition_disable_mask": 0,
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["connect"]["status"] == "connected"
    assert body["connect"]["ssid"] == "SimOpen"


def test_f9_api_connect_simulated_hidden_wpa3(api_client: E2EApiClient) -> None:
    resp = api_client.post_json(
        "/api/wifi/connect",
        {
            "ssid": "SimHid",
            "security": "WPA3_SAE",
            "password": "Sae12345",
            "hidden": True,
            "transition_disable_mask": 1,
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["connect"]["status"] == "connected"
    assert body["connect"]["ssid"] == "SimHid"


def test_f9_api_connect_dry_run_redacted(
    dry_run_server: RunningServer,
    make_api_client: Any,
) -> None:
    client = make_api_client(dry_run_server)
    resp = client.post_json(
        "/api/wifi/connect",
        {
            "ssid": "DryNet",
            "security": "WPA_PSK",
            "password": "TopSecret99",
            "hidden": False,
            "transition_disable_mask": 0,
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["connect"]["status"] == "dry_run"
    assert len(body["connect"]["planned_commands"]) >= 1
    assert "TopSecret99" not in json.dumps(body)


def test_f9_cli_connect_simulated_json() -> None:
    res = run_cli(
        [
            "connect",
            "WIFI:T:WPA;S:CliSim;P:12345678;;",
            "--backend",
            "simulated",
            "--sim-scenario",
            "internet_ok",
            "--yes",
            "--json",
        ]
    )
    assert res.returncode == 0, f"CLI connect failed: {res.stdout}\n{res.stderr}"
    body = json.loads(res.stdout)
    assert body["connect"]["status"] == "connected"
    assert body["connectivity"]["state"] == "internet_ok"


def test_f9_cli_connect_dry_run_json() -> None:
    res = run_cli(
        [
            "connect",
            "WIFI:T:WPA;S:CliDry;P:SecretDry99;;",
            "--backend",
            "dry-run",
            "--yes",
            "--json",
        ]
    )
    assert res.returncode == 0, f"CLI dry-run failed: {res.stdout}\n{res.stderr}"
    body = json.loads(res.stdout)
    assert body["connect"]["status"] == "dry_run"
    assert "SecretDry99" not in res.stdout
    assert "SecretDry99" not in res.stderr


# ===========================================================================
# F10 — 3-Stage Internet & Captive Portal Verifier (5 tests)
# ===========================================================================


def test_f10_api_check_internet_ok(api_client: E2EApiClient) -> None:
    resp = api_client.post_json("/api/connectivity/check", {})
    assert resp.status_code == 200
    rep = resp.json()
    assert rep["state"] == "internet_ok"
    assert rep["dns_ok"] is True
    assert rep["http_ok"] is True
    assert rep["http_status"] == 204
    assert not (rep.get("ip_address") or "").startswith("169.254.")
    assert len(rep["message_es"].strip()) > 0


def test_f10_api_check_captive_portal(
    captive_portal_server: RunningServer,
    make_api_client: Any,
) -> None:
    client = make_api_client(captive_portal_server)
    resp = client.post_json("/api/connectivity/check", {})
    assert resp.status_code == 200
    rep = resp.json()
    assert rep["state"] == "captive_portal"
    assert isinstance(rep["captive_portal_url"], str)
    assert rep["captive_portal_url"].startswith("http")
    assert rep["http_ok"] is False


def test_f10_api_check_wifi_no_internet(
    wifi_no_internet_server: RunningServer,
    make_api_client: Any,
) -> None:
    client = make_api_client(wifi_no_internet_server)
    resp = client.post_json("/api/connectivity/check", {})
    assert resp.status_code == 200
    rep = resp.json()
    assert rep["state"] == "wifi_no_internet"
    assert rep["http_ok"] is False
    assert len(rep["message_es"].strip()) > 0


def test_f10_api_connect_includes_connectivity_report(api_client: E2EApiClient) -> None:
    resp = api_client.post_json(
        "/api/wifi/connect",
        {
            "ssid": "ConnVerifyNet",
            "security": "WPA_PSK",
            "password": "VerifyPass1",
            "hidden": False,
            "transition_disable_mask": 0,
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["connectivity"] is not None
    assert body["connectivity"]["state"] == "internet_ok"
    assert body["connectivity"]["dns_ok"] is True


def test_f10_cli_check_json_schema() -> None:
    res = run_cli(["check", "--json"])
    assert res.stdout.strip() != "", f"Expected JSON on stdout, stderr={res.stderr}"
    rep = json.loads(res.stdout)
    assert rep["state"] in {"internet_ok", "captive_portal", "wifi_no_internet", "disconnected"}
    assert isinstance(rep["dns_ok"], bool)
    assert isinstance(rep["http_ok"], bool)
    assert isinstance(rep["message_es"], str) and len(rep["message_es"].strip()) > 0


# ===========================================================================
# F11 — Secure Localhost FastAPI Server, Status, History & CSRF (6 tests)
# ===========================================================================


def test_f11_root_html_spanish_and_csrf_meta(api_client: E2EApiClient) -> None:
    resp = api_client.get("/")
    assert resp.status_code == 200
    assert "text/html" in resp.headers.get("content-type", "")
    assert 'name="session-token"' in resp.text or "name='session-token'" in resp.text
    assert len(api_client.session_token) >= 16
    assert re.search(r"conector wi-?fi|escanear|c[aá]mara", resp.text, re.I)


def test_f11_system_status_simulated(api_client: E2EApiClient) -> None:
    resp = api_client.get("/api/system/status")
    assert resp.status_code == 200
    st = resp.json()
    assert st["backend_mode"] == "simulated"
    assert st["backend_available"] is True
    assert len(st["os_platform"].strip()) > 0
    assert len(st["message_es"].strip()) > 0


def test_f11_system_status_dry_run(
    dry_run_server: RunningServer,
    make_api_client: Any,
) -> None:
    client = make_api_client(dry_run_server)
    resp = client.get("/api/system/status")
    assert resp.status_code == 200
    st = resp.json()
    assert st["backend_mode"] == "dry-run"
    assert st["backend_available"] is True


def test_f11_system_status_auto_honest_no_fake(
    auto_server: RunningServer,
    make_api_client: Any,
) -> None:
    client = make_api_client(auto_server)
    resp = client.get("/api/system/status")
    assert resp.status_code == 200
    st = resp.json()
    assert st["backend_mode"] == "auto"
    assert st["backend_available"] is False
    assert len(st["message_es"].strip()) > 0


def test_f11_history_records_without_password(api_client: E2EApiClient) -> None:
    api_client.reset_history()
    conn_resp = api_client.post_json(
        "/api/wifi/connect",
        {
            "ssid": "HistNet",
            "security": "WPA_PSK",
            "password": "HistSecret99",
            "hidden": False,
            "transition_disable_mask": 0,
        },
    )
    assert conn_resp.status_code == 200

    hist_resp = api_client.get("/api/history")
    assert hist_resp.status_code == 200
    assert "HistSecret99" not in hist_resp.text
    entries = hist_resp.json()
    assert len(entries) >= 1
    entry = entries[-1]
    assert entry["ssid"] == "HistNet"
    assert entry["security"] == "WPA_PSK"
    assert entry["connect_status"] == "connected"
    assert "password" not in entry


def test_f11_history_delete_clears_session(api_client: E2EApiClient) -> None:
    api_client.post_json(
        "/api/wifi/connect",
        {
            "ssid": "ClearMeNet",
            "security": "OPEN",
            "password": None,
            "hidden": False,
            "transition_disable_mask": 0,
        },
    )
    del_resp = api_client.delete("/api/history")
    assert del_resp.status_code == 200
    assert del_resp.json() == {"cleared": True}
    assert api_client.get("/api/history").json() == []


# ===========================================================================
# F12 — Spanish Live Integrated Camera Web UI (5 tests)
# ===========================================================================


def test_f12_ui_loads_spanish_without_errors(
    sim_server: RunningServer,
    qr_y4m_factory: Any,
    camera_page_factory: Any,
) -> None:
    y4m = qr_y4m_factory("WIFI:T:WPA;S:LoadCheck;P:Clave1234;;")
    session = camera_page_factory(camera_mode="y4m", y4m_path=y4m)
    session.page.goto(sim_server.base_url, wait_until="domcontentloaded")
    assert session.page.locator("html").get_attribute("lang") == "es"
    title = prefer_testid(session.page, "app-title", session.page.locator("h1"))
    expect(title).to_be_visible(timeout=5_000)
    expect(title).to_contain_text(re.compile(r"wi-?fi|qr", re.I))
    assert session.page_errors == []


def test_f12_live_camera_video_and_canvas_active(
    sim_server: RunningServer,
    qr_y4m_factory: Any,
    camera_page_factory: Any,
) -> None:
    y4m = qr_y4m_factory("WIFI:T:WPA;S:VideoCanvasNet;P:Clave1234;;")
    session = camera_page_factory(camera_mode="y4m", y4m_path=y4m)
    session.page.goto(sim_server.base_url, wait_until="domcontentloaded")
    metrics = wait_for_camera_ready(session.page)
    assert metrics["videoWidth"] == 640
    assert metrics["videoHeight"] == 480
    assert metrics["hasCanvas"] is True
    assert session.page_errors == []


def test_f12_camera_dropdown_lists_devices(
    sim_server: RunningServer,
    qr_y4m_factory: Any,
    camera_page_factory: Any,
) -> None:
    y4m = qr_y4m_factory("WIFI:T:WPA;S:DropDownNet;P:Clave1234;;")
    session = camera_page_factory(camera_mode="y4m", y4m_path=y4m)
    session.page.goto(sim_server.base_url, wait_until="domcontentloaded")
    wait_for_camera_ready(session.page)
    select = prefer_testid(
        session.page,
        "camera-select",
        session.page.locator("select"),
    )
    expect(select).to_be_attached(timeout=5_000)
    session.page.wait_for_function(
        """() => {
            const s = document.querySelector('[data-testid="camera-select"]') || document.querySelector('select');
            return Boolean(s && s.options && s.options.length >= 1);
        }""",
        timeout=5_000,
    )
    assert session.page_errors == []


def test_f12_mirror_toggle_flips_display_only(
    sim_server: RunningServer,
    qr_y4m_factory: Any,
    camera_page_factory: Any,
) -> None:
    y4m = qr_y4m_factory("WIFI:T:WPA;S:MirrorOnlyNet;P:Clave1234;;")
    session = camera_page_factory(camera_mode="y4m", y4m_path=y4m)
    session.page.goto(sim_server.base_url, wait_until="domcontentloaded")
    wait_for_camera_ready(session.page)

    mirror_btn = mirror_toggle_locator(session.page)
    expect(mirror_btn).to_be_visible(timeout=5_000)

    def _read_state() -> dict[str, Any]:
        video_state: dict[str, Any] = session.page.evaluate(
            """() => {
                const v = document.querySelector('[data-testid="camera-video"]') || document.querySelector('video');
                return {
                    transform: v ? getComputedStyle(v).transform : '',
                    vClass: v ? v.className : '',
                };
            }"""
        )
        ctrl_state: dict[str, Any] = mirror_btn.evaluate(
            """el => ({
                pressed: el.getAttribute('aria-pressed'),
                checked: 'checked' in el ? Boolean(el.checked) : null,
                cls: el.className || '',
            })"""
        )
        return {**video_state, **ctrl_state}

    before = _read_state()
    mirror_btn.click()
    after = _read_state()
    assert after != before, f"Mirror toggle did not change UI state: before={before}, after={after}"
    mirror_btn.click()
    restored = _read_state()
    assert restored == before, f"Mirror toggle did not restore state: before={before}, restored={restored}"
    assert session.page_errors == []


def test_f12_live_y4m_qr_triggers_confirm_card_debounced(
    sim_server: RunningServer,
    reset_history: Any,
    api_client: E2EApiClient,
    qr_y4m_factory: Any,
    camera_page_factory: Any,
) -> None:
    reset_history(sim_server)
    y4m = qr_y4m_factory("WIFI:T:WPA;S:LiveCamNet;P:CamPass123;;")
    session = camera_page_factory(camera_mode="y4m", y4m_path=y4m)

    confirm_open = False
    frames_after_confirm: list[str] = []

    def _track_frame(req: Any) -> None:
        if confirm_open and req.url.endswith("/api/scan/frame") and req.method == "POST":
            frames_after_confirm.append(req.url)

    session.page.on("request", _track_frame)
    session.page.goto(sim_server.base_url, wait_until="domcontentloaded")
    wait_for_camera_ready(session.page)
    wait_for_confirmation_card(session.page, "LiveCamNet", timeout=15_000)

    # Wait 2 seconds to verify live frame submission pauses and zero silent auto-connect occurs
    confirm_open = True
    session.page.wait_for_timeout(2_000)
    assert len(frames_after_confirm) <= 1, (
        f"Expected live frame submission to pause while confirmation-card is open, "
        f"saw {len(frames_after_confirm)} POST /api/scan/frame requests during 2s cooldown"
    )
    assert confirmation_card(session.page).count() == 1
    assert api_client.get("/api/history").json() == []
    assert session.page_errors == []


# ===========================================================================
# F13 — Image Fallback Scanner & QR Generator UI (5 tests)
# ===========================================================================


def test_f13_ui_file_upload_scans_wifi_qr(
    sim_server: RunningServer,
    qr_png_factory: Any,
    camera_page_factory: Any,
) -> None:
    png_path = qr_png_factory("WIFI:T:WPA;S:UploadNet;P:UploadPass1;;")
    session = camera_page_factory(camera_mode="plain")
    session.page.goto(sim_server.base_url, wait_until="domcontentloaded")
    upload_qr_image(session.page, png_path)
    wait_for_confirmation_card(session.page, "UploadNet")
    assert session.page_errors == []


def test_f13_ui_generator_tab_renders_form(
    sim_server: RunningServer,
    camera_page_factory: Any,
) -> None:
    session = camera_page_factory(camera_mode="plain")
    session.page.goto(sim_server.base_url, wait_until="domcontentloaded")
    switch_to_tab(session.page, "generate")
    form = generate_form(session.page)
    expect(prefer_testid(form, "gen-ssid", form.get_by_label(re.compile(r"ssid|nombre", re.I)))).to_be_visible()
    expect(prefer_testid(form, "gen-security", form.get_by_label(re.compile(r"seguridad", re.I)))).to_be_visible()
    expect(
        prefer_testid(
            form,
            "btn-generate-qr",
            form.locator("button[type='submit']"),
            form.get_by_role("button", name=re.compile(r"generar", re.I)),
        )
    ).to_be_visible()
    assert session.page_errors == []


def test_f13_ui_generate_wpa_qr_displays_image_and_uri(
    sim_server: RunningServer,
    camera_page_factory: Any,
) -> None:
    session = camera_page_factory(camera_mode="plain")
    session.page.goto(sim_server.base_url, wait_until="domcontentloaded")
    switch_to_tab(session.page, "generate")
    panel = generate_panel(session.page)
    form = generate_form(session.page)

    prefer_testid(form, "gen-ssid", form.get_by_label(re.compile(r"ssid|nombre", re.I))).fill("GenUiNet")
    prefer_testid(form, "gen-security", form.get_by_label(re.compile(r"seguridad", re.I))).select_option("WPA_PSK")
    prefer_testid(form, "gen-password", form.get_by_label(re.compile(r"contrase[ñn]a", re.I))).fill("GenUiPass1")
    prefer_testid(
        form,
        "btn-generate-qr",
        form.locator("button[type='submit']"),
        form.get_by_role("button", name=re.compile(r"generar", re.I)),
    ).click()

    qr_img = resolve_preferred(panel, "generated-qr-img", panel.locator("img[src^='data:image/png']"), timeout=10_000)
    assert qr_img.evaluate("img => img.complete && img.naturalWidth > 0") is True

    assert_generated_wifi_uri(panel, ("WIFI:", "GenUiNet"), timeout=5_000)
    assert session.page_errors == []


def test_f13_ui_generate_open_dark_mode_qr(
    sim_server: RunningServer,
    camera_page_factory: Any,
) -> None:
    session = camera_page_factory(camera_mode="plain")
    session.page.goto(sim_server.base_url, wait_until="domcontentloaded")
    switch_to_tab(session.page, "generate")
    panel = generate_panel(session.page)
    form = generate_form(session.page)

    prefer_testid(form, "gen-ssid", form.get_by_label(re.compile(r"ssid|nombre", re.I))).fill("OpenDarkUI")
    prefer_testid(form, "gen-security", form.get_by_label(re.compile(r"seguridad", re.I))).select_option("OPEN")
    dark_cb = prefer_testid(form, "gen-dark-mode", form.get_by_label(re.compile(r"oscuro", re.I)))
    dark_cb.check()
    prefer_testid(
        form,
        "btn-generate-qr",
        form.locator("button[type='submit']"),
        form.get_by_role("button", name=re.compile(r"generar", re.I)),
    ).click()

    qr_img = resolve_preferred(panel, "generated-qr-img", panel.locator("img[src^='data:image/png']"), timeout=10_000)
    assert qr_img.evaluate("img => img.complete && img.naturalWidth > 0") is True
    assert_generated_wifi_uri(panel, ("WIFI:",), timeout=5_000)
    assert session.page_errors == []


def test_f13_ui_drop_event_scans_qr(
    sim_server: RunningServer,
    camera_page_factory: Any,
) -> None:
    png_bytes = make_qr_png("WIFI:T:WPA;S:DroppedNet;P:DropPass26;;")
    session = camera_page_factory(camera_mode="plain")
    session.page.goto(sim_server.base_url, wait_until="domcontentloaded")
    switch_to_tab(session.page, "upload")

    panel = upload_panel(session.page)
    dropzone = prefer_testid(
        panel,
        "upload-dropzone",
        panel.locator(".dropzone, [class*='drop'], label[for]"),
    )
    expect(dropzone).to_be_visible(timeout=5_000)
    dropzone.evaluate(
        """(el, byteArr) => {
            const file = new File([new Uint8Array(byteArr)], 'dropped_qr.png', { type: 'image/png' });
            const dt = new DataTransfer();
            dt.items.add(file);
            el.dispatchEvent(new DragEvent('drop', { bubbles: true, cancelable: true, dataTransfer: dt }));
        }""",
        list(png_bytes),
    )
    wait_for_confirmation_card(session.page, "DroppedNet", timeout=10_000)
    assert session.page_errors == []


# ===========================================================================
# F14 — Pre-Connection Confirmation Card & Stepper UX (5 tests)
# ===========================================================================


def test_f14_confirm_card_masks_password_and_no_autoconnect(
    sim_server: RunningServer,
    reset_history: Any,
    api_client: E2EApiClient,
    qr_png_factory: Any,
    camera_page_factory: Any,
) -> None:
    reset_history(sim_server)
    png_path = qr_png_factory("WIFI:T:WPA;S:MaskNet;P:MaskSecret99;;")
    session = camera_page_factory(camera_mode="plain")
    session.page.goto(sim_server.base_url, wait_until="domcontentloaded")
    upload_qr_image(session.page, png_path)

    card = wait_for_confirmation_card(session.page, "MaskNet")
    assert "MaskSecret99" not in (card.inner_text() or "")
    pw_el = prefer_testid(
        card,
        "confirm-password",
        card.locator("input[type='password'], input[readonly], [data-password], input[type='text']"),
    )
    if pw_el.count() > 0:
        tag = pw_el.evaluate("el => el.tagName.toUpperCase()")
        if tag == "INPUT":
            assert pw_el.get_attribute("type") == "password", (
                "Pattern B password <input> MUST default to type='password'"
            )
        else:
            nested_inputs = pw_el.locator("input")
            for idx in range(nested_inputs.count()):
                assert nested_inputs.nth(idx).get_attribute("type") == "password", (
                    "Nested password <input> inside confirm-password MUST default to type='password'"
                )
    assert api_client.get("/api/history").json() == []
    assert session.page_errors == []


def test_f14_password_reveal_toggle_show_and_hide(
    sim_server: RunningServer,
    qr_png_factory: Any,
    camera_page_factory: Any,
) -> None:
    png_path = qr_png_factory("WIFI:T:WPA;S:ToggleNet;P:ToggleSecret99;;")
    session = camera_page_factory(camera_mode="plain")
    session.page.goto(sim_server.base_url, wait_until="domcontentloaded")
    upload_qr_image(session.page, png_path)

    card = wait_for_confirmation_card(session.page, "ToggleNet")
    assert_password_masked_and_toggle(card, "ToggleSecret99")
    assert session.page_errors == []


def test_f14_warnings_rendered_for_open_wep_hidden(
    sim_server: RunningServer,
    qr_png_factory: Any,
    camera_page_factory: Any,
) -> None:
    session = camera_page_factory(camera_mode="plain")
    session.page.goto(sim_server.base_url, wait_until="domcontentloaded")

    cases = [
        (
            "WIFI:T:nopass;S:CafeAb1;;",
            "CafeAb1",
            re.compile(r"sin cifrado|abierta|insegur|p[uú]blic|sin contrase[ñn]a", re.I),
        ),
        (
            "WIFI:T:WEP;S:RouterLeg2;P:12345;;",
            "RouterLeg2",
            re.compile(r"wep|insegur|obsolet|d[eé]bil", re.I),
        ),
        (
            "WIFI:T:WPA;S:OficinaPriv3;P:12345678;H:true;;",
            "OficinaPriv3",
            re.compile(r"oculta|privacidad|sonda|probe|rastreo", re.I),
        ),
    ]
    for payload, ssid, expected_warn_rx in cases:
        png_path = qr_png_factory(payload, name=f"{ssid}.png")
        upload_qr_image(session.page, png_path)
        card = wait_for_confirmation_card(session.page, ssid)
        warnings_el = confirm_warnings_locator(card)
        expect(warnings_el).to_be_visible(timeout=5_000)
        expect(warnings_el).to_contain_text(expected_warn_rx, timeout=5_000)

        cancel_btn = prefer_testid(
            card,
            "btn-cancel-confirm",
            card.get_by_role("button", name=re.compile(r"cancelar|escanear otro", re.I)),
        )
        if cancel_btn.count() > 0 and cancel_btn.is_visible():
            cancel_btn.click()
            expect(card).to_be_hidden(timeout=5_000)
    assert session.page_errors == []


def test_f14_confirm_click_advances_stepper_to_internet_ok(
    sim_server: RunningServer,
    reset_history: Any,
    api_client: E2EApiClient,
    qr_png_factory: Any,
    camera_page_factory: Any,
) -> None:
    reset_history(sim_server)
    png_path = qr_png_factory("WIFI:T:WPA;S:StepperNet;P:StepPass26;;")
    session = camera_page_factory(camera_mode="plain")
    session.page.goto(sim_server.base_url, wait_until="domcontentloaded")
    upload_qr_image(session.page, png_path)
    wait_for_confirmation_card(session.page, "StepperNet")

    click_connect_and_wait_result(
        session.page,
        expected_outcome="internet_ok",
        expected_text_rx=re.compile(r"conectado|internet|exitos", re.I),
    )
    entries = api_client.get("/api/history").json()
    assert any(e["ssid"] == "StepperNet" for e in entries)
    assert_no_password_leaked(session.page, sim_server.base_url, "StepPass26", server=sim_server)
    assert session.page_errors == []


def test_f14_cancel_click_dismisses_without_connecting(
    sim_server: RunningServer,
    reset_history: Any,
    api_client: E2EApiClient,
    qr_png_factory: Any,
    camera_page_factory: Any,
) -> None:
    reset_history(sim_server)
    png_path = qr_png_factory("WIFI:T:WPA;S:CancelNet;P:CancelPass26;;")
    session = camera_page_factory(camera_mode="plain")
    session.page.goto(sim_server.base_url, wait_until="domcontentloaded")
    upload_qr_image(session.page, png_path)
    card = wait_for_confirmation_card(session.page, "CancelNet")

    cancel_btn = prefer_testid(
        card,
        "btn-cancel-confirm",
        card.get_by_role("button", name=re.compile(r"cancelar|escanear otro", re.I)),
    )
    cancel_btn.click()
    expect(card).to_be_hidden(timeout=5_000)
    assert api_client.get("/api/history").json() == []
    assert session.page_errors == []


# ===========================================================================
# F15 — CLI (`wifi-qr-connect` & `python -m wifi_qr_connect`) (6 tests)
# ===========================================================================


def test_f15_cli_help_and_module_entrypoint() -> None:
    mod_res = run_cli(["--help"], use_console_script=False)
    bin_res = run_cli(["--help"], use_console_script=True)
    for res in (mod_res, bin_res):
        assert res.returncode == 0, f"CLI --help failed ({res.cmd}): {res.stderr}"
        combined = res.stdout + res.stderr
        for subcmd in ("serve", "scan", "connect", "check", "generate"):
            assert subcmd in combined, f"Missing subcommand {subcmd!r} in --help output"


def test_f15_cli_scan_text_redacts_password(qr_png_factory: Any) -> None:
    png_path = qr_png_factory("WIFI:T:WPA;S:CliRedactNet;P:SuperHiddenPw9;;")
    res = run_cli(["scan", str(png_path)])
    assert res.returncode == 0, f"CLI scan failed: {res.stderr}"
    assert "CliRedactNet" in res.stdout
    assert "SuperHiddenPw9" not in res.stdout
    assert "SuperHiddenPw9" not in res.stderr


def test_f15_cli_scan_show_password_flag(qr_png_factory: Any) -> None:
    png_path = qr_png_factory("WIFI:T:WPA;S:CliShowNet;P:RevealMePw9;;")
    res = run_cli(["scan", str(png_path), "--show-password"])
    assert res.returncode == 0, f"CLI scan --show-password failed: {res.stderr}"
    assert "CliShowNet" in res.stdout
    assert "RevealMePw9" in res.stdout


def test_f15_cli_scan_json_output(qr_png_factory: Any) -> None:
    png_path = qr_png_factory("WIFI:T:WPA;S:CliJsonNet;P:JsonPass26;;")
    res = run_cli(["scan", str(png_path), "--json"])
    assert res.returncode == 0, f"CLI scan --json failed: {res.stderr}"
    data = json.loads(res.stdout)
    assert data["found"] is True
    assert data["parse_result"]["ok"] is True
    assert data["parse_result"]["credentials"]["ssid"] == "CliJsonNet"


def test_f15_cli_generate_writes_png(tmp_path: Path) -> None:
    out_png = tmp_path / "cli_out.png"
    res = run_cli(
        [
            "generate",
            "--ssid",
            "CliOut",
            "--security",
            "WPA_PSK",
            "--password",
            "Pass12345",
            "--output",
            str(out_png),
        ],
        use_console_script=True,
    )
    assert res.returncode == 0, f"CLI generate failed: {res.stderr}"
    assert out_png.exists()
    assert out_png.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"


def test_f15_cli_connect_text_simulated() -> None:
    res = run_cli(
        [
            "connect",
            "WIFI:T:WPA;S:CliTxt;P:12345678;;",
            "--backend",
            "simulated",
            "--sim-scenario",
            "internet_ok",
            "--yes",
        ]
    )
    assert res.returncode == 0, f"CLI connect failed: {res.stderr}"
    assert "CliTxt" in res.stdout
    assert "12345678" not in res.stdout
    assert "12345678" not in res.stderr
