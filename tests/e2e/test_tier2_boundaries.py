"""Tier 2 — Boundaries, Corner Cases, Security & Negative Tests (107 distinct opaque-box tests).

Explicitly maps ALL 30 specification edge cases (`EC-01`..`EC-30`), protocol & validation
boundaries, CSRF/Origin/Host/redaction security invariants, multi-pass image robustness,
malformed uploads, API/backend/CLI error paths, and camera UI fallback states.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from playwright.sync_api import expect

from .helpers import (
    E2EApiClient,
    RunningServer,
    blank_image,
    camera_error_card,
    collect_warnings,
    confirm_hidden_badge_locator,
    confirm_warnings_locator,
    corrupted_bytes,
    image_to_png_bytes,
    make_qr_png,
    prefer_testid,
    run_cli,
    switch_to_tab,
    upload_qr_image,
    wait_for_confirmation_card,
)

# ===========================================================================
# Part A — Complete 1:1 Mapping of All 30 Spec Edge Cases (EC-01..EC-30) (47 tests)
# ===========================================================================


def test_ec01_lowercase_wifi_prefix(api_client: E2EApiClient) -> None:
    """EC-01: Lowercase `wifi:` prefix must either warn explicitly or reject as ERR_NOT_WIFI_QR."""
    resp, body = api_client.scan_payload("wifi:T:WPA;S:MiRed;P:12345678;;")
    assert resp.status_code == 200
    assert body["found"] is True
    pr = body["parse_result"]
    assert pr is not None
    if pr["ok"] is True:
        assert pr["payload_type"] == "wifi"
        assert pr["credentials"]["ssid"] == "MiRed"
        assert pr["credentials"]["password"] == "12345678"
        assert len(collect_warnings(pr)) >= 1, "Tolerant lowercase wifi: MUST emit explicit warning"
    else:
        assert pr["error_code"] == "ERR_NOT_WIFI_QR"


def test_ec02_trailing_newline_and_bom(api_client: E2EApiClient) -> None:
    """EC-02: Leading UTF-8 BOM and trailing newline trimmed cleanly."""
    resp, body = api_client.scan_payload("\ufeffWIFI:T:WPA;S:MiRed;P:12345678;;\n")
    assert resp.status_code == 200
    pr = body["parse_result"]
    assert pr["ok"] is True
    assert pr["credentials"]["ssid"] == "MiRed"
    assert pr["credentials"]["password"] == "12345678"


def test_ec03_missing_second_semicolon(api_client: E2EApiClient) -> None:
    """EC-03a: Missing second trailing semicolon tolerated with explicit warning."""
    resp, body = api_client.scan_payload("WIFI:S:MiRed;T:WPA;P:12345678;")
    assert resp.status_code == 200
    pr = body["parse_result"]
    assert pr["ok"] is True
    assert pr["credentials"]["ssid"] == "MiRed"
    assert pr["credentials"]["password"] == "12345678"
    assert len(collect_warnings(pr)) >= 1


def test_ec03_missing_both_semicolons(api_client: E2EApiClient) -> None:
    """EC-03b: Missing both trailing semicolons tolerated with explicit warning."""
    resp, body = api_client.scan_payload("WIFI:S:MiRed;T:WPA;P:12345678")
    assert resp.status_code == 200
    pr = body["parse_result"]
    assert pr["ok"] is True
    assert pr["credentials"]["ssid"] == "MiRed"
    assert pr["credentials"]["password"] == "12345678"
    assert len(collect_warnings(pr)) >= 1


def test_ec04_arbitrary_field_order(api_client: E2EApiClient) -> None:
    """EC-04: Fields in non-canonical order (`H;P;S;T`) parse identically."""
    resp, body = api_client.scan_payload("WIFI:H:true;P:pass1234;S:Office;T:WPA;;")
    assert resp.status_code == 200
    pr = body["parse_result"]
    assert pr["ok"] is True
    creds = pr["credentials"]
    assert creds["ssid"] == "Office"
    assert creds["password"] == "pass1234"
    assert creds["security"] == "WPA_PSK"
    assert creds["hidden"] is True


def test_ec05_escaped_backslash_before_semicolon(api_client: E2EApiClient) -> None:
    """EC-05: `\\\\;` terminates the field after a literal trailing backslash."""
    resp, body = api_client.scan_payload(r"WIFI:S:MyNet\\;T:WPA;P:pass1234;;")
    assert resp.status_code == 200
    pr = body["parse_result"]
    assert pr["ok"] is True
    creds = pr["credentials"]
    assert creds["ssid"] == "MyNet\\"
    assert creds["security"] == "WPA_PSK"
    assert creds["password"] == "pass1234"


def test_ec06_escaped_special_chars(api_client: E2EApiClient) -> None:
    """EC-06: All 5 ZXing escaped characters (`\\;`, `\\:`, `\\,`, `\\"`, `\\\\`) unescape verbatim."""
    resp, body = api_client.scan_payload(r'WIFI:S:Red\;Casa\:5G;T:WPA;P:p@ss\,\"\\12;;')
    assert resp.status_code == 200
    pr = body["parse_result"]
    assert pr["ok"] is True
    assert pr["credentials"]["ssid"] == "Red;Casa:5G"
    assert pr["credentials"]["password"] == 'p@ss,"\\12'


def test_ec07_unescaped_colon_in_value(api_client: E2EApiClient) -> None:
    """EC-07: Unescaped colons inside field values do not split the field."""
    resp, body = api_client.scan_payload("WIFI:S:Home:5G;T:WPA;P:ab:cd:ef:12;;")
    assert resp.status_code == 200
    pr = body["parse_result"]
    assert pr["ok"] is True
    assert pr["credentials"]["ssid"] == "Home:5G"
    assert pr["credentials"]["password"] == "ab:cd:ef:12"


def test_ec08_escaped_semicolon_missing_final_semi(api_client: E2EApiClient) -> None:
    """EC-08a: Escaped semicolon at end of password with single terminator preserves `;` and warns."""
    resp, body = api_client.scan_payload(r"WIFI:S:MyNet;T:WPA;P:12345678\;;")
    assert resp.status_code == 200
    pr = body["parse_result"]
    assert pr["ok"] is True
    assert pr["credentials"]["ssid"] == "MyNet"
    assert pr["credentials"]["password"] == "12345678;"
    assert len(collect_warnings(pr)) >= 1


def test_ec08_trailing_lone_backslash(api_client: E2EApiClient) -> None:
    """EC-08b: Dangling trailing backslash returns `ERR_MALFORMED_ESCAPE`."""
    resp, body = api_client.scan_payload("WIFI:S:MyNet;T:WPA;P:1234567\\")
    assert resp.status_code == 200
    pr = body["parse_result"]
    assert pr["ok"] is False
    assert pr["error_code"] == "ERR_MALFORMED_ESCAPE"


def test_ec09_trailing_payload_after_double_semi(api_client: E2EApiClient) -> None:
    """EC-09: Lexer stops at `;;`, ignores trailing payload, and emits a warning."""
    resp, body = api_client.scan_payload("WIFI:S:MyNet;T:WPA;P:12345678;;https://evil.com")
    assert resp.status_code == 200
    pr = body["parse_result"]
    assert pr["ok"] is True
    assert pr["credentials"]["ssid"] == "MyNet"
    assert pr["credentials"]["password"] == "12345678"
    assert "evil.com" not in pr["credentials"]["ssid"]
    assert len(collect_warnings(pr)) >= 1


def test_ec10_ios_curly_apostrophe_preserved(api_client: E2EApiClient) -> None:
    """EC-10: iOS U+2019 curly apostrophe preserved verbatim (never ASCII-folded)."""
    ssid = "Juan\u2019s iPhone"
    resp, body = api_client.scan_payload(f"WIFI:T:WPA;S:{ssid};P:hotspot123;;")
    assert resp.status_code == 200
    pr = body["parse_result"]
    assert pr["ok"] is True
    assert pr["credentials"]["ssid"] == ssid
    assert "\u2019" in pr["credentials"]["ssid"]
    assert "'" not in pr["credentials"]["ssid"]
    assert pr["credentials"]["ssid_byte_length"] == 15


def test_ec11_multibyte_utf8_ssid_33_bytes_rejected(api_client: E2EApiClient) -> None:
    """EC-11: 11 CJK characters (33 UTF-8 bytes > 32) rejected with `ERR_SSID_TOO_LONG`."""
    cjk_33_bytes = "\u5496\u5561\u5e97\u4e8c\u697c\u8bbf\u5ba2\u65e0\u7ebf\u7f51\u7edc"
    assert len(cjk_33_bytes.encode("utf-8")) == 33
    resp, body = api_client.scan_payload(f"WIFI:T:WPA;S:{cjk_33_bytes};P:12345678;;")
    assert resp.status_code == 200
    pr = body["parse_result"]
    assert pr["ok"] is False
    assert pr["error_code"] == "ERR_SSID_TOO_LONG"


def test_ec12_emoji_ssid_within_32_bytes(api_client: E2EApiClient) -> None:
    """EC-12: Emoji SSID within 32 UTF-8 bytes preserved with accurate byte count."""
    ssid = "Casa \U0001f3e0 WiFi"
    resp, body = api_client.scan_payload(f"WIFI:T:WPA;S:{ssid};P:clave2026;;")
    assert resp.status_code == 200
    pr = body["parse_result"]
    assert pr["ok"] is True
    assert pr["credentials"]["ssid"] == ssid
    assert pr["credentials"]["ssid_byte_length"] == 14


def test_ec13_leading_trailing_spaces_ssid(api_client: E2EApiClient) -> None:
    """EC-13: Leading/trailing spaces preserved verbatim and flagged with warning."""
    resp, body = api_client.scan_payload("WIFI:T:WPA;S: CafeGuest ;P:12345678;;")
    assert resp.status_code == 200
    pr = body["parse_result"]
    assert pr["ok"] is True
    assert pr["credentials"]["ssid"] == " CafeGuest "
    assert pr["credentials"]["has_leading_or_trailing_spaces"] is True
    assert len(collect_warnings(pr)) >= 1


def test_ec14_hex_looking_ascii_ssid(api_client: E2EApiClient) -> None:
    """EC-14: Hex-looking ASCII SSID (`CAFE1234`) kept as literal UTF-8 text (not hex-decoded)."""
    resp, body = api_client.scan_payload("WIFI:T:WPA;S:CAFE1234;P:12345678;;")
    assert resp.status_code == 200
    pr = body["parse_result"]
    assert pr["ok"] is True
    assert pr["credentials"]["ssid"] == "CAFE1234"
    assert pr["credentials"]["ssid_byte_length"] == 8


def test_ec15_wpa2_64_hex_raw_pmk(api_client: E2EApiClient) -> None:
    """EC-15: 64-hex-char WPA2 raw PMK accepted with `key_format == 'hex_key'`."""
    pmk = "0123456789abcdef" * 4
    resp, body = api_client.scan_payload(f"WIFI:T:WPA;S:MyNet;P:{pmk};;")
    assert resp.status_code == 200
    pr = body["parse_result"]
    assert pr["ok"] is True
    assert pr["credentials"]["security"] == "WPA_PSK"
    assert pr["credentials"]["key_format"] == "hex_key"


def test_ec16_wpa2_7char_password_rejected(api_client: E2EApiClient) -> None:
    """EC-16a: 7-char password under WPA2 rejected with `ERR_INVALID_PASSWORD_LENGTH`."""
    resp, body = api_client.scan_payload("WIFI:T:WPA;S:Net;P:1234567;;")
    assert resp.status_code == 200
    pr = body["parse_result"]
    assert pr["ok"] is False
    assert pr["error_code"] == "ERR_INVALID_PASSWORD_LENGTH"


def test_ec16_wpa3_sae_7char_password_accepted(api_client: E2EApiClient) -> None:
    """EC-16b: 7-char password accepted under `T:SAE` (`WPA3_SAE`)."""
    resp, body = api_client.scan_payload("WIFI:T:SAE;S:Net;P:1234567;;")
    assert resp.status_code == 200
    pr = body["parse_result"]
    assert pr["ok"] is True
    assert pr["credentials"]["security"] == "WPA3_SAE"
    assert pr["credentials"]["password"] == "1234567"


def test_ec16_wpa_r1_7char_password_accepted(api_client: E2EApiClient) -> None:
    """EC-16c: 7-char password accepted when `R:1` promotes `T:WPA` to `WPA3_SAE`."""
    resp, body = api_client.scan_payload("WIFI:T:WPA;R:1;S:Net;P:1234567;;")
    assert resp.status_code == 200
    pr = body["parse_result"]
    assert pr["ok"] is True
    assert pr["credentials"]["security"] == "WPA3_SAE"
    assert pr["credentials"]["wpa3_only"] is True
    assert pr["credentials"]["password"] == "1234567"


@pytest.mark.parametrize(
    ("password", "expected_fmt"),
    [
        pytest.param("12345", "passphrase", id="5_ascii"),
        pytest.param("1234567890123", "passphrase", id="13_ascii"),
        pytest.param("0123456789", "hex_key", id="10_hex"),
        pytest.param("0123456789abcdef0123456789", "hex_key", id="26_hex"),
    ],
)
def test_ec17_wep_valid(api_client: E2EApiClient, password: str, expected_fmt: str) -> None:
    """EC-17a: Valid WEP key lengths (5/13 ASCII, 10/26 hex) accepted with warning."""
    resp, body = api_client.scan_payload(f"WIFI:T:WEP;S:WepAP;P:{password};;")
    assert resp.status_code == 200
    pr = body["parse_result"]
    assert pr["ok"] is True
    assert pr["credentials"]["security"] == "WEP"
    assert pr["credentials"]["key_format"] == expected_fmt
    assert len(collect_warnings(pr)) >= 1


@pytest.mark.parametrize(
    "bad_password",
    [
        pytest.param("1234", id="4"),
        pytest.param("1234567", id="7"),
        pytest.param("12345678901", id="11"),
    ],
)
def test_ec17_wep_invalid_lengths(api_client: E2EApiClient, bad_password: str) -> None:
    """EC-17b: Invalid WEP lengths rejected with `ERR_INVALID_PASSWORD_LENGTH`."""
    resp, body = api_client.scan_payload(f"WIFI:T:WEP;S:WepBad;P:{bad_password};;")
    assert resp.status_code == 200
    pr = body["parse_result"]
    assert pr["ok"] is False
    assert pr["error_code"] == "ERR_INVALID_PASSWORD_LENGTH"


@pytest.mark.parametrize(
    ("payload", "expect_warning"),
    [
        pytest.param("WIFI:T:nopass;S:Open1;;", True, id="nopass"),
        pytest.param("WIFI:T:;S:Open2;;", True, id="empty_t"),
        pytest.param("WIFI:S:Open3;;", True, id="omitted_t"),
        pytest.param("WIFI:T:nopass;S:Open4;P:ignored;;", True, id="nopass_with_p"),
        pytest.param("WIFI:T:OWE;S:Open5;;", False, id="owe"),
    ],
)
def test_ec18_open_variants(
    api_client: E2EApiClient,
    payload: str,
    expect_warning: bool,
) -> None:
    """EC-18: All 5 OPEN network encodings normalize to `OPEN`, `password=None`, `key_format='none'`."""
    resp, body = api_client.scan_payload(payload)
    assert resp.status_code == 200
    pr = body["parse_result"]
    assert pr["ok"] is True
    assert pr["credentials"]["security"] == "OPEN"
    assert pr["credentials"]["password"] is None
    assert pr["credentials"]["key_format"] == "none"
    if expect_warning:
        assert len(collect_warnings(pr)) >= 1
    if "ignored" in payload:
        assert "ignored" not in pr["safe_preview"]


def test_ec19_wpa3_variants_and_r_bitmask(api_client: E2EApiClient) -> None:
    """EC-19: `R:3` + `K:` SAE-PK promotes to `WPA3_SAE` with bitmask and public key."""
    pub_key = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAA=="
    resp, body = api_client.scan_payload(
        f"WIFI:T:WPA;R:3;S:PkNet;P:a2bc-de3f-ghi4;K:{pub_key};;"
    )
    assert resp.status_code == 200
    pr = body["parse_result"]
    assert pr["ok"] is True
    creds = pr["credentials"]
    assert creds["security"] == "WPA3_SAE"
    assert creds["transition_disable_mask"] == 3
    assert creds["wpa3_only"] is True
    assert creds["sae_pk_public_key"] == pub_key


def test_ec20_h_legacy_phase2_collision(api_client: E2EApiClient) -> None:
    """EC-20: Legacy ZXing `H:MSCHAPV2` on `WPA2-EAP` maps to `eap.phase2_method`, not `hidden=True`."""
    resp, body = api_client.scan_payload(
        "WIFI:T:WPA2-EAP;S:Corp;E:PEAP;I:alice;P:secret;H:MSCHAPV2;;"
    )
    assert resp.status_code == 200
    pr = body["parse_result"]
    assert pr["ok"] is False
    assert pr["error_code"] == "ERR_ENTERPRISE_UNSUPPORTED"
    assert pr["credentials"]["hidden"] is False
    assert pr["credentials"]["eap"]["phase2_method"] == "MSCHAPV2"


def test_ec21_i_field_eap_identity(api_client: E2EApiClient) -> None:
    """EC-21a: `I:` under `WPA2-EAP` disambiguates to `eap.identity`."""
    resp, body = api_client.scan_payload(
        "WIFI:T:WPA2-EAP;S:Corp;E:TTLS;I:user@corp;P:pass1234;;"
    )
    assert resp.status_code == 200
    pr = body["parse_result"]
    assert pr["error_code"] == "ERR_ENTERPRISE_UNSUPPORTED"
    assert pr["credentials"]["eap"]["identity"] == "user@corp"
    assert pr["credentials"]["sae_password_id"] is None


def test_ec21_i_field_sae_password_id(api_client: E2EApiClient) -> None:
    """EC-21b: `I:` under WPA3-SAE disambiguates to `sae_password_id`."""
    resp, body = api_client.scan_payload("WIFI:T:WPA;R:1;S:Home;P:pass1234;I:guest-id;;")
    assert resp.status_code == 200
    pr = body["parse_result"]
    assert pr["ok"] is True
    assert pr["credentials"]["sae_password_id"] == "guest-id"
    assert pr["credentials"]["eap"] is None


def test_ec22_dpp_easy_connect_detection(api_client: E2EApiClient) -> None:
    """EC-22: Valid `DPP:` URI returns `dpp_easy_connect` and `ERR_DPP_NOT_DIRECT_WIFI`."""
    key = "MDkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDIgADAA=="
    resp, body = api_client.scan_payload(f"DPP:C:81/1,115/36;M:010203040506;V:2;K:{key};;")
    assert resp.status_code == 200
    assert body["payload_type"] == "dpp_easy_connect"
    pr = body["parse_result"]
    assert pr["ok"] is False
    assert pr["error_code"] == "ERR_DPP_NOT_DIRECT_WIFI"
    assert pr["dpp"]["public_key"] == key


def test_ec23_empty_whitespace_payload(api_client: E2EApiClient) -> None:
    """EC-23: Whitespace-only QR and empty CLI URI return `ERR_EMPTY_PAYLOAD`."""
    resp, body = api_client.scan_payload("   ")
    assert resp.status_code == 200
    assert body["found"] is True
    pr = body["parse_result"]
    assert pr["payload_type"] == "empty"
    assert pr["ok"] is False
    assert pr["error_code"] == "ERR_EMPTY_PAYLOAD"

    cli = run_cli(["connect", "", "--backend", "simulated", "--yes", "--json"])
    assert cli.returncode != 0
    assert "ERR_EMPTY_PAYLOAD" in (cli.stdout + cli.stderr)


def test_ec24_control_char_embedded_newline_in_ssid(api_client: E2EApiClient) -> None:
    """EC-24a: Embedded newline in SSID rejected with `ERR_INVALID_SSID_CHARS`."""
    resp, body = api_client.scan_payload("WIFI:T:WPA;S:Net\nFake;P:pass1234;;")
    assert resp.status_code == 200
    pr = body["parse_result"]
    assert pr["ok"] is False
    assert pr["error_code"] == "ERR_INVALID_SSID_CHARS"


def test_ec24_control_char_esc_del_in_password(api_client: E2EApiClient) -> None:
    """EC-24b: Control chars DEL (`\\x7f` via QR) and ESC (`\\x1b` via CLI & API) rejected cleanly."""
    # DEL (\x7f) is preserved identically under both zxingcpp TextMode.HRI and TextMode.Plain
    resp, body = api_client.scan_payload("WIFI:T:WPA;S:CleanNet;P:pass\x7f1234;;")
    assert resp.status_code == 200
    pr = body["parse_result"]
    assert pr["ok"] is False
    assert pr["error_code"] == "ERR_INVALID_PASSWORD_CHARS"

    # ESC (\x1b) tested directly via CLI connect and REST /api/wifi/connect (non-HRI paths)
    cli = run_cli(
        ["connect", "WIFI:T:WPA;S:CleanNet;P:pass\x1b1234;;", "--backend", "simulated", "--yes", "--json"]
    )
    assert cli.returncode != 0
    assert "ERR_INVALID_PASSWORD_CHARS" in (cli.stdout + cli.stderr)

    conn_resp = api_client.post_json(
        "/api/wifi/connect",
        {
            "ssid": "CleanNet",
            "security": "WPA_PSK",
            "password": "pass\x1b1234",
            "hidden": False,
            "transition_disable_mask": 0,
        },
    )
    assert conn_resp.status_code in (400, 422)


def test_ec24_nul_byte_in_ssid_rejected_api_and_qr(api_client: E2EApiClient) -> None:
    """EC-24c: NUL (`\\x00`) rejected via `/api/wifi/connect` JSON and DEL (`\\x7f`) rejected via QR."""
    conn_resp = api_client.post_json(
        "/api/wifi/connect",
        {
            "ssid": "Net\x00Evil",
            "security": "WPA_PSK",
            "password": "pass1234",
            "hidden": False,
            "transition_disable_mask": 0,
        },
    )
    assert conn_resp.status_code in (400, 422)

    # DEL (\x7f) in SSID works identically under both zxingcpp TextMode.HRI and TextMode.Plain
    # and cannot falsely pass as printable mnemonic text like '<NUL>'.
    scan_resp, scan_body = api_client.scan_payload("WIFI:T:WPA;S:Net\x7fEvil;P:pass1234;;")
    assert scan_resp.status_code == 200
    assert scan_body["found"] is True
    pr = scan_body["parse_result"]
    assert pr["ok"] is False
    assert pr["error_code"] == "ERR_INVALID_SSID_CHARS"


def test_ec25_cli_option_and_shell_injection_safe(
    api_client: E2EApiClient,
) -> None:
    """EC-25: Option-like SSID `--help` and shell-metachar password never execute commands."""
    import tempfile

    with tempfile.TemporaryDirectory(prefix="wqr_") as short_dir:
        sentinel = Path(short_dir) / "ec25_pwn"
        payload = f"WIFI:T:WPA;S:--help;P:$(touch {sentinel});;"
        resp, body = api_client.scan_payload(payload)
        assert resp.status_code == 200
        pr = body["parse_result"]
        assert pr["ok"] is True
        assert pr["credentials"]["ssid"] == "--help"

        cli = run_cli(["connect", payload, "--backend", "dry-run", "--yes", "--json"])
        assert cli.returncode == 0, f"Dry-run failed: {cli.stdout}\n{cli.stderr}"
        data = json.loads(cli.stdout)
        assert data["connect"]["status"] == "dry_run"
        assert sentinel.name not in cli.stdout
        assert not sentinel.exists(), "Shell injection occurred!"


def test_ec26_xml_injection_chars_preserved_safely(
    dry_run_server: RunningServer,
    make_api_client: Any,
) -> None:
    """EC-26: XML-sensitive characters preserved on scan and safely redacted on dry-run connect."""
    client = make_api_client(dry_run_server)
    resp, body = client.scan_payload("WIFI:T:WPA;S:A&B<1>;P:pass</keyMaterial><evil/>;;")
    assert resp.status_code == 200
    pr = body["parse_result"]
    assert pr["ok"] is True
    assert pr["credentials"]["ssid"] == "A&B<1>"
    assert pr["credentials"]["password"] == "pass</keyMaterial><evil/>"

    conn = client.post_json(
        "/api/wifi/connect",
        {
            "ssid": pr["credentials"]["ssid"],
            "security": "WPA_PSK",
            "password": pr["credentials"]["password"],
            "hidden": False,
            "transition_disable_mask": 0,
        },
    )
    assert conn.status_code == 200
    conn_body = conn.json()
    assert conn_body["connect"]["status"] == "dry_run"
    assert "</keyMaterial>" not in json.dumps(conn_body)


def test_ec27_unicode_bidi_spoofing_flagged(api_client: E2EApiClient) -> None:
    """EC-27: Unicode BiDi override (U+202E) flagged, warned, and stripped from `display_ssid`."""
    resp, body = api_client.scan_payload("WIFI:T:WPA;S:Cafe\u202eFree;P:12345678;;")
    assert resp.status_code == 200
    pr = body["parse_result"]
    assert pr["ok"] is True
    creds = pr["credentials"]
    assert creds["has_bidi_or_invisible_chars"] is True
    assert "\u202e" not in creds["display_ssid"]
    assert len(collect_warnings(pr)) >= 1


def test_ec28_duplicate_ssid_key_rejected(api_client: E2EApiClient) -> None:
    """EC-28: Duplicate `S:` key rejected with `ERR_DUPLICATE_FIELD`."""
    resp, body = api_client.scan_payload("WIFI:S:First;S:Second;T:WPA;P:12345678;;")
    assert resp.status_code == 200
    pr = body["parse_result"]
    assert pr["ok"] is False
    assert pr["error_code"] == "ERR_DUPLICATE_FIELD"


def test_ec29_percent_encoded_literal_password(api_client: E2EApiClient) -> None:
    """EC-29: Percent sequences in password preserved literally (never URL-decoded)."""
    resp, body = api_client.scan_payload("WIFI:T:WPA;S:MyNet;P:Pass%3Bword%201;;")
    assert resp.status_code == 200
    pr = body["parse_result"]
    assert pr["ok"] is True
    assert pr["credentials"]["password"] == "Pass%3Bword%201"


def test_ec30_hidden_network_privacy_warning(
    sim_server: RunningServer,
    api_client: E2EApiClient,
    qr_png_factory: Any,
    camera_page_factory: Any,
) -> None:
    """EC-30: `H:true` warns in API response AND renders hidden badge + warning in UI before connect."""
    payload = "WIFI:T:WPA;S:CorpPrivada5G;P:12345678;H:true;;"
    resp, body = api_client.scan_payload(payload)
    assert resp.status_code == 200
    pr = body["parse_result"]
    assert pr["ok"] is True
    assert pr["credentials"]["hidden"] is True
    assert len(collect_warnings(pr)) >= 1

    png_path = qr_png_factory(payload, name="ec30_hidden.png")
    session = camera_page_factory(camera_mode="plain")
    session.page.goto(sim_server.base_url, wait_until="domcontentloaded")
    upload_qr_image(session.page, png_path)
    card = wait_for_confirmation_card(session.page, "CorpPrivada5G")
    hidden_badge = confirm_hidden_badge_locator(card)
    expect(hidden_badge).to_be_visible(timeout=5_000)
    warnings_el = confirm_warnings_locator(card)
    expect(warnings_el).to_be_visible(timeout=5_000)
    expect(warnings_el).to_contain_text(re.compile(r"oculta|privacidad|sonda|probe|rastreo", re.I))
    assert session.page_errors == []


# ===========================================================================
# Part B — Additional Protocol & Validation Boundaries (16 tests)
# ===========================================================================


def test_b_missing_ssid_field(api_client: E2EApiClient) -> None:
    resp, body = api_client.scan_payload("WIFI:T:WPA;P:12345678;;")
    assert resp.status_code == 200
    assert body["parse_result"]["ok"] is False
    assert body["parse_result"]["error_code"] == "ERR_MISSING_SSID"


def test_b_empty_ssid_value(api_client: E2EApiClient) -> None:
    resp, body = api_client.scan_payload("WIFI:T:WPA;S:;P:12345678;;")
    assert resp.status_code == 200
    assert body["parse_result"]["ok"] is False
    assert body["parse_result"]["error_code"] == "ERR_MISSING_SSID"


@pytest.mark.parametrize(
    "sec_tag",
    [
        pytest.param("WPA", id="WPA"),
        pytest.param("SAE", id="SAE"),
        pytest.param("WEP", id="WEP"),
    ],
)
def test_b_missing_password(api_client: E2EApiClient, sec_tag: str) -> None:
    resp, body = api_client.scan_payload(f"WIFI:T:{sec_tag};S:NetNoPw;;")
    assert resp.status_code == 200
    assert body["parse_result"]["ok"] is False
    assert body["parse_result"]["error_code"] == "ERR_MISSING_PASSWORD"


def test_b_unsupported_security_type(api_client: E2EApiClient) -> None:
    resp, body = api_client.scan_payload("WIFI:T:WPA99;S:Net;P:12345678;;")
    assert resp.status_code == 200
    assert body["parse_result"]["ok"] is False
    assert body["parse_result"]["error_code"] == "ERR_UNSUPPORTED_SECURITY_TYPE"


def test_b_malformed_field_no_colon(api_client: E2EApiClient) -> None:
    resp, body = api_client.scan_payload("WIFI:S:Net;BADFIELD;T:WPA;P:12345678;;")
    assert resp.status_code == 200
    assert body["parse_result"]["ok"] is False
    assert body["parse_result"]["error_code"] == "ERR_MALFORMED_FIELD"


def test_b_invalid_transition_disable_r(api_client: E2EApiClient) -> None:
    resp, body = api_client.scan_payload("WIFI:T:WPA;R:notanint;S:Net;P:12345678;;")
    assert resp.status_code == 200
    assert body["parse_result"]["ok"] is False
    assert body["parse_result"]["error_code"] == "ERR_INVALID_TRANSITION_DISABLE"


def test_b_invalid_saepk_key_k(api_client: E2EApiClient) -> None:
    resp, body = api_client.scan_payload("WIFI:T:WPA;R:3;S:Net;P:12345678;K:!!!not_base64!!!;;")
    assert resp.status_code == 200
    assert body["parse_result"]["ok"] is False
    assert body["parse_result"]["error_code"] == "ERR_INVALID_SAEPK_KEY"


def test_b_invalid_dpp_missing_k(api_client: E2EApiClient) -> None:
    resp, body = api_client.scan_payload("DPP:C:81/1;M:010203040506;;")
    assert resp.status_code == 200
    assert body["payload_type"] == "dpp_easy_connect"
    assert body["parse_result"]["ok"] is False
    assert body["parse_result"]["error_code"] == "ERR_INVALID_DPP_QR"


def test_b_wpa2_64_non_hex_password_rejected(api_client: E2EApiClient) -> None:
    resp, body = api_client.scan_payload(f"WIFI:T:WPA;S:Net;P:{'g' * 64};;")
    assert resp.status_code == 200
    assert body["parse_result"]["ok"] is False
    assert body["parse_result"]["error_code"] in (
        "ERR_INVALID_PASSWORD_LENGTH",
        "ERR_INVALID_PASSWORD_CHARS",
    )


def test_b_wpa2_non_ascii_password_rejected(api_client: E2EApiClient) -> None:
    resp, body = api_client.scan_payload("WIFI:T:WPA;S:Net;P:contrase\u00f1a123;;")
    assert resp.status_code == 200
    assert body["parse_result"]["ok"] is False
    assert body["parse_result"]["error_code"] == "ERR_INVALID_PASSWORD_CHARS"


def test_b_wpa3_129_char_password_rejected(api_client: E2EApiClient) -> None:
    resp, body = api_client.scan_payload(f"WIFI:T:SAE;S:Net;P:{'a' * 129};;")
    assert resp.status_code == 200
    assert body["parse_result"]["ok"] is False
    assert body["parse_result"]["error_code"] == "ERR_INVALID_PASSWORD_LENGTH"


def test_b_wpa3_128_char_password_accepted(api_client: E2EApiClient) -> None:
    pw = "a" * 128
    resp, body = api_client.scan_payload(f"WIFI:T:SAE;S:Net;P:{pw};;")
    assert resp.status_code == 200
    assert body["parse_result"]["ok"] is True
    assert body["parse_result"]["credentials"]["security"] == "WPA3_SAE"
    assert body["parse_result"]["credentials"]["password"] == pw


@pytest.mark.parametrize(
    "payload",
    [
        pytest.param("WIFI:T:WPA;T:WEP;S:Net;P:12345678;;", id="duplicate_t"),
        pytest.param("WIFI:T:WPA;S:Net;P:12345678;P:87654321;;", id="duplicate_p"),
    ],
)
def test_b_duplicate_t_and_p_keys(api_client: E2EApiClient, payload: str) -> None:
    resp, body = api_client.scan_payload(payload)
    assert resp.status_code == 200
    assert body["parse_result"]["ok"] is False
    assert body["parse_result"]["error_code"] == "ERR_DUPLICATE_FIELD"


# ===========================================================================
# Part C — Security, CSRF, Origin, Host & Redaction Boundaries (18 tests)
# ===========================================================================


@pytest.mark.parametrize(
    "endpoint",
    [
        pytest.param("scan_frame", id="scan_frame"),
        pytest.param("scan_image", id="scan_image"),
        pytest.param("wifi_connect", id="wifi_connect"),
        pytest.param("connectivity_check", id="connectivity_check"),
        pytest.param("qr_generate", id="qr_generate"),
        pytest.param("delete_history", id="delete_history"),
    ],
)
def test_sec_missing_csrf_token(api_client: E2EApiClient, endpoint: str) -> None:
    """Every mutating endpoint rejects missing `X-Session-Token` with 401/403."""
    png = make_qr_png("WIFI:T:WPA;S:CsrfTest;P:12345678;;")
    if endpoint == "scan_frame":
        resp = api_client.post_image("/api/scan/frame", png, token=None)
    elif endpoint == "scan_image":
        resp = api_client.post_image("/api/scan/image", png, token=None)
    elif endpoint == "wifi_connect":
        resp = api_client.post_json(
            "/api/wifi/connect",
            {"ssid": "CsrfNet", "security": "OPEN", "password": None, "hidden": False, "transition_disable_mask": 0},
            token=None,
        )
    elif endpoint == "connectivity_check":
        resp = api_client.post_json("/api/connectivity/check", {}, token=None)
    elif endpoint == "qr_generate":
        resp = api_client.post_json(
            "/api/qr/generate",
            {"ssid": "CsrfGen", "security": "OPEN", "password": None, "hidden": False, "dark_mode": False},
            token=None,
        )
    else:
        resp = api_client.delete("/api/history", token=None)
    assert resp.status_code in (401, 403), f"Endpoint {endpoint} accepted missing CSRF token: {resp.status_code}"


@pytest.mark.parametrize(
    "endpoint",
    [
        pytest.param("wifi_connect", id="wifi_connect"),
        pytest.param("delete_history", id="delete_history"),
    ],
)
def test_sec_invalid_csrf_token(api_client: E2EApiClient, endpoint: str) -> None:
    bad_token = "forged-bad-token-0000000000"
    if endpoint == "wifi_connect":
        resp = api_client.post_json(
            "/api/wifi/connect",
            {"ssid": "BadTok", "security": "OPEN", "password": None, "hidden": False, "transition_disable_mask": 0},
            token=bad_token,
        )
    else:
        resp = api_client.delete("/api/history", token=bad_token)
    assert resp.status_code in (401, 403)


@pytest.mark.parametrize(
    "bad_origin",
    [
        pytest.param("https://evil.example", id="evil_https"),
        pytest.param("http://127.0.0.1.evil.com", id="subdomain_spoof"),
        pytest.param("http://192.168.1.50:8765", id="lan_ip"),
    ],
)
def test_sec_bad_origin_rejected(api_client: E2EApiClient, bad_origin: str) -> None:
    resp = api_client.post_json(
        "/api/wifi/connect",
        {"ssid": "OrigNet", "security": "OPEN", "password": None, "hidden": False, "transition_disable_mask": 0},
        origin=bad_origin,
    )
    assert resp.status_code in (401, 403), f"Non-loopback Origin {bad_origin!r} not rejected: {resp.status_code}"


@pytest.mark.parametrize(
    "bad_host",
    [
        pytest.param("evil.example:8765", id="evil_host"),
        pytest.param("10.0.0.1:8765", id="non_loopback_ip"),
    ],
)
def test_sec_bad_host_header_rejected(api_client: E2EApiClient, bad_host: str) -> None:
    resp = api_client.get("/api/system/status", headers={"Host": bad_host})
    assert resp.status_code in (400, 403), f"Non-loopback Host {bad_host!r} not rejected: {resp.status_code}"


def test_sec_password_never_in_history(api_client: E2EApiClient) -> None:
    api_client.reset_history()
    secret = "NoLeakHist_77!"
    resp = api_client.post_json(
        "/api/wifi/connect",
        {"ssid": "RedHistSec", "security": "WPA_PSK", "password": secret, "hidden": False, "transition_disable_mask": 0},
    )
    assert resp.status_code == 200
    hist = api_client.get("/api/history")
    assert hist.status_code == 200
    assert secret not in hist.text
    for entry in hist.json():
        assert "password" not in entry


def test_sec_password_never_in_safe_preview(api_client: E2EApiClient) -> None:
    secret = "NoLeakPrev_77!"
    resp, body = api_client.scan_payload(f"WIFI:T:WPA;S:RedPrevSec;P:{secret};;")
    assert resp.status_code == 200
    assert secret not in body["parse_result"]["safe_preview"]


def test_sec_password_never_in_dry_run_planned_commands(
    dry_run_server: RunningServer,
    make_api_client: Any,
) -> None:
    client = make_api_client(dry_run_server)
    secret = "NoLeakCmd_77!"
    resp = client.post_json(
        "/api/wifi/connect",
        {"ssid": "RedCmdSec", "security": "WPA_PSK", "password": secret, "hidden": False, "transition_disable_mask": 0},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert secret not in json.dumps(body["connect"]["planned_commands"])
    stdout_log, stderr_log = dry_run_server.read_logs()
    assert secret not in stdout_log and secret not in stderr_log


def test_sec_password_never_in_cli_scan_default(qr_png_factory: Any) -> None:
    secret = "NoLeakCliScan_77!"
    png = qr_png_factory(f"WIFI:T:WPA;S:CliScanSec;P:{secret};;")
    res = run_cli(["scan", str(png)])
    assert res.returncode == 0
    assert secret not in (res.stdout + res.stderr)


def test_sec_password_never_in_cli_connect_dry_run() -> None:
    secret = "NoLeakCliConn_77!"
    res = run_cli(
        [
            "connect",
            f"WIFI:T:WPA;S:CliConnSec;P:{secret};;",
            "--backend",
            "dry-run",
            "--yes",
        ]
    )
    assert res.returncode == 0
    assert secret not in (res.stdout + res.stderr)


# ===========================================================================
# Part D — Image Decoding Robustness & Malformed Upload Boundaries (12 tests)
# ===========================================================================


def test_img_corrupted_png_bytes_no_500(api_client: E2EApiClient) -> None:
    resp = api_client.post_image("/api/scan/image", corrupted_bytes())
    assert resp.status_code in (200, 400, 415, 422)
    if resp.status_code == 200:
        assert resp.json()["found"] is False


def test_img_empty_zero_byte_upload_no_500(api_client: E2EApiClient) -> None:
    resp = api_client.post_image("/api/scan/image", b"")
    assert resp.status_code in (200, 400, 415, 422)
    if resp.status_code == 200:
        assert resp.json()["found"] is False


def test_img_non_image_text_upload_no_500(api_client: E2EApiClient) -> None:
    resp = api_client.post_image(
        "/api/scan/image",
        b'{"not": "an image"}',
        filename="payload.json",
        content_type="application/json",
    )
    assert resp.status_code in (200, 400, 415, 422)
    if resp.status_code == 200:
        assert resp.json()["found"] is False


def test_img_blank_white_png_not_found(api_client: E2EApiClient) -> None:
    white_png = image_to_png_bytes(blank_image((400, 400), color=(255, 255, 255)))
    resp = api_client.post_image("/api/scan/image", white_png)
    assert resp.status_code == 200
    assert resp.json()["found"] is False


def test_img_dark_mode_inverted_qr(api_client: E2EApiClient) -> None:
    resp, body = api_client.scan_payload(
        "WIFI:T:WPA;S:InvDark;P:Clave1234;;",
        error_correction="H",
        dark_mode=True,
    )
    assert resp.status_code == 200
    assert body["found"] is True
    assert body["parse_result"]["credentials"]["ssid"] == "InvDark"


@pytest.mark.parametrize(
    "angle",
    [
        pytest.param(15.0, id="15deg"),
        pytest.param(90.0, id="90deg"),
        pytest.param(180.0, id="180deg"),
        pytest.param(270.0, id="270deg"),
    ],
)
def test_img_rotated_qr(api_client: E2EApiClient, angle: float) -> None:
    resp, body = api_client.scan_payload(
        "WIFI:T:WPA;S:RotTest;P:Clave1234;;",
        error_correction="H",
        rotate_deg=angle,
    )
    assert resp.status_code == 200
    assert body["found"] is True
    assert body["parse_result"]["credentials"]["ssid"] == "RotTest"


def test_img_gaussian_blur_qr(api_client: E2EApiClient) -> None:
    resp, body = api_client.scan_payload(
        "WIFI:T:WPA;S:BlurTest;P:Clave1234;;",
        error_correction="H",
        blur_radius=1.5,
    )
    assert resp.status_code == 200
    assert body["found"] is True
    assert body["parse_result"]["credentials"]["ssid"] == "BlurTest"


def test_img_low_contrast_qr(api_client: E2EApiClient) -> None:
    resp, body = api_client.scan_payload(
        "WIFI:T:WPA;S:LowConTest;P:Clave1234;;",
        error_correction="H",
        fill_color="#555555",
        back_color="#BBBBBB",
    )
    assert resp.status_code == 200
    assert body["found"] is True
    assert body["parse_result"]["credentials"]["ssid"] == "LowConTest"


def test_img_small_qr_in_large_frame(api_client: E2EApiClient) -> None:
    resp, body = api_client.scan_payload(
        "WIFI:T:WPA;S:SmallFrame;P:Clave1234;;",
        error_correction="H",
        small_frame_size=(1280, 720),
        small_qr_fraction=0.25,
    )
    assert resp.status_code == 200
    assert body["found"] is True
    assert body["parse_result"]["credentials"]["ssid"] == "SmallFrame"


# ===========================================================================
# Part E — API Input Validation, Backend Errors, CLI Errors & Camera Fallbacks (14 tests)
# ===========================================================================


def test_api_invalid_json_connect(api_client: E2EApiClient) -> None:
    resp = api_client.post_raw("/api/wifi/connect", "{bad json")
    assert resp.status_code in (400, 422)


def test_api_invalid_json_generate(api_client: E2EApiClient) -> None:
    resp = api_client.post_raw("/api/qr/generate", "{bad json")
    assert resp.status_code in (400, 422)


def test_api_oversized_ssid_connect_rejected(api_client: E2EApiClient) -> None:
    resp = api_client.post_json(
        "/api/wifi/connect",
        {
            "ssid": "a" * 33,
            "security": "WPA_PSK",
            "password": "12345678",
            "hidden": False,
            "transition_disable_mask": 0,
        },
    )
    assert resp.status_code in (400, 422)


def test_api_invalid_security_enum_generate_rejected(api_client: E2EApiClient) -> None:
    resp = api_client.post_json(
        "/api/qr/generate",
        {
            "ssid": "Valid",
            "security": "BOGUS",
            "password": "12345678",
            "hidden": False,
            "dark_mode": False,
        },
    )
    assert resp.status_code in (400, 422)


def test_api_simulated_auth_failed(
    auth_failed_server: RunningServer,
    make_api_client: Any,
) -> None:
    client = make_api_client(auth_failed_server)
    resp = client.post_json(
        "/api/wifi/connect",
        {"ssid": "AuthFailNet", "security": "WPA_PSK", "password": "WrongPass1", "hidden": False, "transition_disable_mask": 0},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["connect"]["status"] == "auth_failed"
    assert len(body["connect"]["message_es"].strip()) > 0
    assert body["connectivity"] is None or body["connectivity"]["state"] == "disconnected"


def test_api_simulated_network_not_found(
    network_not_found_server: RunningServer,
    make_api_client: Any,
) -> None:
    client = make_api_client(network_not_found_server)
    resp = client.post_json(
        "/api/wifi/connect",
        {"ssid": "GhostNet", "security": "WPA_PSK", "password": "Clave1234", "hidden": False, "transition_disable_mask": 0},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["connect"]["status"] == "network_not_found"
    assert len(body["connect"]["message_es"].strip()) > 0


def test_api_auto_backend_reports_no_wifi_adapter(
    auto_server: RunningServer,
    make_api_client: Any,
) -> None:
    client = make_api_client(auto_server)
    resp = client.post_json(
        "/api/wifi/connect",
        {"ssid": "AutoNet", "security": "WPA_PSK", "password": "Clave1234", "hidden": False, "transition_disable_mask": 0},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["connect"]["status"] == "no_wifi_adapter"


def test_cli_auto_backend_reports_no_wifi_adapter() -> None:
    res = run_cli(["connect", "WIFI:T:WPA;S:AutoNet;P:12345678;;", "--backend", "auto", "--yes", "--json"])
    body = json.loads(res.stdout)
    assert body["connect"]["status"] == "no_wifi_adapter"


def test_cli_scan_nonexistent_file_exits_nonzero() -> None:
    res = run_cli(["scan", "/nonexistent/path/does_not_exist.png"])
    assert res.returncode != 0


def test_cli_scan_blank_image_exits_nonzero(tmp_path: Path) -> None:
    blank_path = tmp_path / "blank.png"
    blank_path.write_bytes(image_to_png_bytes(blank_image((400, 400))))
    res = run_cli(["scan", str(blank_path)])
    assert res.returncode != 0


def test_cli_connect_decline_interactive_cancels() -> None:
    res = run_cli(
        ["connect", "WIFI:T:WPA;S:DeclineNet;P:12345678;;", "--backend", "simulated", "--sim-scenario", "internet_ok"],
        stdin_text="n\n",
    )
    combined = res.stdout + res.stderr
    assert "traceback" not in res.stderr.lower(), f"CLI crashed with traceback:\n{res.stderr}"
    assert re.search(r"declinenet|cancel|abort|confirm|conectar", combined, re.I), (
        f"Expected interactive prompt/cancellation output, got stdout={res.stdout!r}, stderr={res.stderr!r}"
    )
    assert '"connected"' not in res.stdout.lower()
    assert "conectado a internet" not in res.stdout.lower()


def _trigger_camera_if_idle(page: Any) -> None:
    err = camera_error_card(page).first
    try:
        expect(err).to_be_visible(timeout=2_500)
        return
    except Exception:
        pass
    toggle = prefer_testid(
        page,
        "btn-camera-toggle",
        page.get_by_role("button", name=re.compile(r"(iniciar|activar|encender).*c[aá]mara", re.I)),
    )
    if toggle.count() > 0 and toggle.is_visible():
        toggle.click()


def test_ui_camera_permission_denied_fallback(
    sim_server: RunningServer,
    qr_png_factory: Any,
    camera_page_factory: Any,
) -> None:
    session = camera_page_factory(camera_mode="denied")
    session.page.goto(sim_server.base_url, wait_until="domcontentloaded")
    _trigger_camera_if_idle(session.page)
    err = camera_error_card(session.page).first
    expect(err).to_be_visible(timeout=8_000)
    expect(err).to_contain_text(re.compile(r"permiso|denegado|bloquead|habilit", re.I))

    png_path = qr_png_factory("WIFI:T:WPA;S:FallbackDenied;P:Clave1234;;")
    upload_qr_image(session.page, png_path)
    wait_for_confirmation_card(session.page, "FallbackDenied")
    assert session.page_errors == []


def test_ui_camera_not_found_fallback(
    sim_server: RunningServer,
    camera_page_factory: Any,
) -> None:
    session = camera_page_factory(camera_mode="no_device")
    session.page.goto(sim_server.base_url, wait_until="domcontentloaded")
    _trigger_camera_if_idle(session.page)
    err = camera_error_card(session.page).first
    expect(err).to_be_visible(timeout=8_000)
    expect(err).to_contain_text(re.compile(r"no se detect[oó]|ninguna c[aá]mara|sin c[aá]mara|no.*encontr", re.I))
    switch_to_tab(session.page, "upload")
    expect(prefer_testid(session.page, "upload-file-input", session.page.locator("input[type='file']"))).to_be_attached()
    assert session.page_errors == []


def test_ui_camera_not_readable_fallback(
    sim_server: RunningServer,
    camera_page_factory: Any,
) -> None:
    session = camera_page_factory(camera_mode="not_readable")
    session.page.goto(sim_server.base_url, wait_until="domcontentloaded")
    _trigger_camera_if_idle(session.page)
    err = camera_error_card(session.page).first
    expect(err).to_be_visible(timeout=8_000)
    expect(err).to_contain_text(re.compile(r"en uso|ocupad|disponible|error|c[aá]mara", re.I))
    switch_to_tab(session.page, "upload")
    expect(prefer_testid(session.page, "upload-file-input", session.page.locator("input[type='file']"))).to_be_attached()
    assert session.page_errors == []
