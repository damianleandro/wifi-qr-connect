"""Comprehensive unit tests for M1 shared models, security redaction, and Wi-Fi/DPP QR parser."""

from __future__ import annotations

import base64
import pprint
import time
from typing import Any

import pytest

import wifi_qr_connect
from wifi_qr_connect import models
from wifi_qr_connect.models import (
    ConnectivityReport,
    ConnectivityState,
    ConnectResult,
    ConnectStatus,
    DppPayload,
    EapConfig,
    HistoryEntry,
    KeyFormat,
    ParseErrorCode,
    ParseResult,
    Point,
    QrDecodeResult,
    QrPayloadType,
    SecurityType,
    SystemStatus,
    WifiCredentials,
)
from wifi_qr_connect.qr import (
    classify_qr_payload,
    parse_qr_payload,
    redact_wifi_payload,
    serialize_wifi_uri,
)

VALID_B64_KEY = base64.b64encode(b"valid-dpp-and-saepk-public-key-bytes").decode("ascii")


# ---------------------------------------------------------------------------
# 1. Package Exports & Shared Model Contracts
# ---------------------------------------------------------------------------


def test_package_exports() -> None:
    assert wifi_qr_connect.__version__ == "0.1.0"
    assert callable(classify_qr_payload)
    assert callable(parse_qr_payload)
    assert callable(serialize_wifi_uri)
    assert callable(redact_wifi_payload)


def test_all_enum_contracts_and_values() -> None:
    assert [e.value for e in QrPayloadType] == [
        "wifi",
        "dpp_easy_connect",
        "url",
        "vcard",
        "mecard",
        "vevent",
        "mailto",
        "tel",
        "sms",
        "geo",
        "otpauth",
        "plain_text",
        "empty",
    ]
    assert [e.value for e in SecurityType] == [
        "OPEN",
        "WEP",
        "WPA_PSK",
        "WPA3_SAE",
        "WPA_EAP",
    ]
    assert [e.value for e in KeyFormat] == ["none", "passphrase", "hex_key"]
    assert len(ParseErrorCode) == 17
    for member in ParseErrorCode:
        assert member.value == member.name
    assert [e.value for e in ConnectStatus] == [
        "connected",
        "dry_run",
        "auth_failed",
        "network_not_found",
        "permission_denied",
        "no_wifi_adapter",
        "enterprise_unsupported",
        "timeout",
        "error",
    ]
    assert [e.value for e in ConnectivityState] == [
        "internet_ok",
        "captive_portal",
        "wifi_no_internet",
        "disconnected",
    ]
    assert len(models.__all__) == 16


def test_model_defaults_and_json_round_trip() -> None:
    pt = Point(x=12.5, y=34.0)
    assert Point.model_validate_json(pt.model_dump_json()) == pt

    eap = EapConfig()
    assert eap.method is None
    assert eap.anonymous_identity is None
    assert eap.identity is None
    assert eap.phase2_method is None

    dpp = DppPayload(public_key=VALID_B64_KEY)
    assert dpp.channels is None
    assert DppPayload.model_validate_json(dpp.model_dump_json()) == dpp

    creds = WifiCredentials(ssid="TestNet", security=SecurityType.OPEN)
    assert creds.password is None
    assert creds.key_format == KeyFormat.NONE
    assert creds.hidden is False
    assert creds.raw_security_tag == ""
    assert creds.transition_disable_mask == 0
    assert creds.wpa3_only is False
    assert creds.sae_pk_public_key is None
    assert creds.sae_password_id is None
    assert creds.eap is None
    assert creds.ssid_byte_length == 0
    assert creds.has_leading_or_trailing_spaces is False
    assert creds.has_bidi_or_invisible_chars is False
    assert creds.display_ssid == ""
    assert creds.warnings == []
    assert WifiCredentials.model_validate_json(creds.model_dump_json()) == creds

    pr = ParseResult(ok=True, payload_type=QrPayloadType.WIFI, credentials=creds)
    assert ParseResult.model_validate_json(pr.model_dump_json()) == pr

    qr = QrDecodeResult(found=True, payload_type=QrPayloadType.WIFI, parse_result=pr, corners=[pt])
    assert QrDecodeResult.model_validate_json(qr.model_dump_json()) == qr

    cr = ConnectResult(
        status=ConnectStatus.DRY_RUN,
        backend="dry-run",
        ssid="TestNet",
        message_es="Simulado",
    )
    assert cr.interface is None
    assert cr.planned_commands == []
    assert ConnectResult.model_validate_json(cr.model_dump_json()) == cr

    rep = ConnectivityReport(state=ConnectivityState.INTERNET_OK, message_es="OK")
    assert rep.dns_ok is False
    assert rep.http_ok is False
    assert ConnectivityReport.model_validate_json(rep.model_dump_json()) == rep

    status = SystemStatus(
        os_platform="linux",
        backend_name="nmcli",
        backend_available=False,
        backend_mode="auto",
        message_es="Sin adaptador",
    )
    assert SystemStatus.model_validate_json(status.model_dump_json()) == status

    hist = HistoryEntry(
        timestamp="2026-12-24T22:00:00Z",
        ssid="TestNet",
        security=SecurityType.WPA_PSK,
        hidden=False,
    )
    assert HistoryEntry.model_validate_json(hist.model_dump_json()) == hist


def test_model_password_redaction_and_history_entry_drops_password() -> None:
    secret = "SuperSecretClave!2026"
    creds = WifiCredentials(
        ssid="MiCasa",
        security=SecurityType.WPA_PSK,
        password=secret,
        key_format=KeyFormat.PASSPHRASE,
    )
    pr = ParseResult(ok=True, payload_type=QrPayloadType.WIFI, credentials=creds)
    qr = QrDecodeResult(found=True, payload_type=QrPayloadType.WIFI, parse_result=pr)

    # repr(), str(), pprint, __repr_args__, and __rich_repr__ MUST redact across all nesting levels
    any_creds: Any = creds
    for rendered in (
        repr(creds),
        str(creds),
        repr(pr),
        str(pr),
        repr(qr),
        str(qr),
        pprint.pformat([creds, pr, qr]),
        repr(list(creds.__repr_args__())),
        repr(list(any_creds.__rich_repr__())),
    ):
        assert secret not in rendered
        assert "<REDACTED>" in rendered

    # Edge cases: empty string and single space are non-None -> still redacted
    for non_none_pw in ("", " ", 'quote"\\;\n'):
        c = WifiCredentials(ssid="S", security=SecurityType.WPA3_SAE, password=non_none_pw)
        assert "password='<REDACTED>'" in repr(c)
        assert "password='<REDACTED>'" in str(c)

    # password=None renders as None
    open_creds = WifiCredentials(ssid="Open", security=SecurityType.OPEN, password=None)
    assert "password=None" in repr(open_creds)
    assert "password=None" in str(open_creds)
    assert "<REDACTED>" not in repr(open_creds)

    # Explicit serialization MUST preserve password for loopback confirmation UI & OS backends
    assert creds.model_dump()["password"] == secret
    assert secret in creds.model_dump_json()
    assert secret in qr.model_dump_json()

    # HistoryEntry has no password field and ignores extra password silently
    assert "password" not in HistoryEntry.model_fields
    entry = HistoryEntry.model_validate(
        {
            "timestamp": "2026-12-24T22:00:00Z",
            "ssid": "MiCasa",
            "security": "WPA_PSK",
            "hidden": False,
            "password": secret,
        }
    )
    assert not hasattr(entry, "password")
    assert secret not in entry.model_dump_json()
    assert secret not in repr(entry)


# ---------------------------------------------------------------------------
# 2. F1 — QR Scheme Classification & Non-Wi-Fi Payloads
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw_text", "expected"),
    [
        ("WIFI:T:WPA;S:MiRed;P:12345678;;", QrPayloadType.WIFI),
        ("wifi:T:WPA;S:MiRed;P:12345678;;", QrPayloadType.WIFI),
        ("\ufeffWIFI:T:WPA;S:MiRed;P:12345678;;\r\n", QrPayloadType.WIFI),
        (f"DPP:C:81/1;K:{VALID_B64_KEY};;", QrPayloadType.DPP_EASY_CONNECT),
        ("http://example.com", QrPayloadType.URL),
        ("https://example.com/path?q=1", QrPayloadType.URL),
        ("ftp://files.example.com", QrPayloadType.URL),
        ("www.example.com", QrPayloadType.URL),
        ("BEGIN:VCARD\nVERSION:3.0\nFN:Ana\nEND:VCARD", QrPayloadType.VCARD),
        ("MECARD:N:Ana;TEL:5551234;;", QrPayloadType.MECARD),
        ("BEGIN:VEVENT\nSUMMARY:Reunion\nEND:VEVENT", QrPayloadType.VEVENT),
        ("BEGIN:VCALENDAR\nVERSION:2.0\nEND:VCALENDAR", QrPayloadType.VEVENT),
        ("mailto:soporte@example.com", QrPayloadType.MAILTO),
        ("MATMSG:TO:soporte@example.com;SUB:Hola;BODY:Test;;", QrPayloadType.MAILTO),
        ("tel:+34123456789", QrPayloadType.TEL),
        ("sms:+34123456789", QrPayloadType.SMS),
        ("SMSTO:+34123456789:Hola", QrPayloadType.SMS),
        ("geo:40.4168,-3.7038", QrPayloadType.GEO),
        ("otpauth://totp/App:user?secret=JBSWY3DPEHPK3PXP&issuer=App", QrPayloadType.OTPAUTH),
        ("otpauth-migration://offline?data=ABCDEF123456", QrPayloadType.OTPAUTH),
        ("Hola mundo", QrPayloadType.PLAIN_TEXT),
        ("dpp:C:81/1;K:abc;;", QrPayloadType.PLAIN_TEXT),  # DPP: is case-sensitive
        ("  WIFI:T:WPA;S:LeadingSpace;P:12345678;;", QrPayloadType.PLAIN_TEXT),
        ("", QrPayloadType.EMPTY),
        ("   \r\n\t  ", QrPayloadType.EMPTY),
        ("\ufeff", QrPayloadType.EMPTY),
    ],
)
def test_classify_all_qr_payload_types(raw_text: str, expected: QrPayloadType) -> None:
    assert classify_qr_payload(raw_text) == expected


def test_parse_non_wifi_and_empty_payloads() -> None:
    # Empty
    empty_res = parse_qr_payload("  \r\n\t ")
    assert empty_res.ok is False
    assert empty_res.payload_type == QrPayloadType.EMPTY
    assert empty_res.error_code == ParseErrorCode.ERR_EMPTY_PAYLOAD
    assert empty_res.safe_preview == ""
    assert empty_res.credentials is None
    assert "vacío" in empty_res.message_es.lower()

    # All 10 non-Wi-Fi types
    non_wifi_samples: list[tuple[str, QrPayloadType]] = [
        ("https://ejemplo.org/login", QrPayloadType.URL),
        ("BEGIN:VCARD\nFN:Juan\nEND:VCARD", QrPayloadType.VCARD),
        ("MECARD:N:Juan;;", QrPayloadType.MECARD),
        ("BEGIN:VEVENT\nSUMMARY:Cita\nEND:VEVENT", QrPayloadType.VEVENT),
        ("mailto:hola@ejemplo.org", QrPayloadType.MAILTO),
        ("tel:+525512345678", QrPayloadType.TEL),
        ("sms:+525512345678", QrPayloadType.SMS),
        ("geo:19.4326,-99.1332", QrPayloadType.GEO),
        (
            "otpauth://totp/MiApp:user?secret=TOPSECRETOTP999&issuer=MiApp",
            QrPayloadType.OTPAUTH,
        ),
        ("Texto simple sin esquema", QrPayloadType.PLAIN_TEXT),
    ]
    for raw, expected_type in non_wifi_samples:
        res = parse_qr_payload(raw)
        assert res.ok is False
        assert res.payload_type == expected_type
        assert res.error_code == ParseErrorCode.ERR_NOT_WIFI_QR
        assert res.credentials is None
        assert res.dpp is None
        assert "no es una red wi-fi" in res.message_es.lower()
        assert len(res.safe_preview) <= 120

    # OTPAUTH secret= & data= redaction
    otp1 = parse_qr_payload("otpauth://totp/Bank:me?secret=MYSECRET2FA&issuer=Bank")
    assert "MYSECRET2FA" not in otp1.safe_preview
    assert "secret=<REDACTED>" in otp1.safe_preview

    otp2 = parse_qr_payload("otpauth-migration://offline?data=MIGRATIONSECRET99&v=1")
    assert "MIGRATIONSECRET99" not in otp2.safe_preview
    assert "data=<REDACTED>" in otp2.safe_preview

    # Long plain text truncated cleanly to <= 120 chars & control/BiDi stripped
    long_text = "A" * 150 + "\x00\u202e\nTAIL"
    long_res = parse_qr_payload(long_text)
    assert len(long_res.safe_preview) == 120
    assert long_res.safe_preview.endswith("…")
    assert "\x00" not in long_res.safe_preview
    assert "\u202e" not in long_res.safe_preview

    # Leading-space WIFI: classified as PLAIN_TEXT still never leaks password in safe_preview
    ws_wifi = parse_qr_payload("  WIFI:T:WPA;S:MiRed;P:NoLeakPass99;;")
    assert ws_wifi.payload_type == QrPayloadType.PLAIN_TEXT
    assert ws_wifi.error_code == ParseErrorCode.ERR_NOT_WIFI_QR
    assert "NoLeakPass99" not in ws_wifi.safe_preview


# ---------------------------------------------------------------------------
# 3. F2 — Single-Pass Finite-State WIFI: Lexer & Unescaper (EC-01 .. EC-09)
# ---------------------------------------------------------------------------


def test_ec01_lowercase_wifi_prefix_tolerated_with_warning() -> None:
    res = parse_qr_payload("wifi:T:WPA;S:MiRed;P:12345678;;")
    assert res.ok is True
    assert res.credentials is not None
    assert res.credentials.ssid == "MiRed"
    assert res.credentials.password == "12345678"
    assert any("WIFI:" in w for w in res.warnings)


def test_ec02_outer_bom_and_crlf_trimmed() -> None:
    for payload in (
        "WIFI:T:WPA;S:MiRed;P:12345678;;\n",
        "\ufeffWIFI:T:WPA;S:MiRed;P:12345678;;\r\n",
        "\r\n\ufeffWIFI:T:WPA;S:MiRed;P:12345678;;\r\n",
    ):
        res = parse_qr_payload(payload)
        assert res.ok is True
        assert res.credentials is not None
        assert res.credentials.ssid == "MiRed"
        assert res.credentials.password == "12345678"
        assert res.warnings == []


def test_ec03_missing_trailing_double_semicolon() -> None:
    for payload in (
        "WIFI:T:WPA;S:MiRed;P:12345678;",
        "WIFI:T:WPA;S:MiRed;P:12345678",
    ):
        res = parse_qr_payload(payload)
        assert res.ok is True
        assert res.credentials is not None
        assert res.credentials.ssid == "MiRed"
        assert res.credentials.password == "12345678"
        assert any(";;" in w for w in res.warnings)


def test_ec04_arbitrary_field_order() -> None:
    res = parse_qr_payload("WIFI:H:true;P:pass1234;S:Office;T:WPA;;")
    assert res.ok is True
    assert res.credentials is not None
    assert res.credentials.ssid == "Office"
    assert res.credentials.password == "pass1234"
    assert res.credentials.security == SecurityType.WPA_PSK
    assert res.credentials.hidden is True


def test_ec05_escaped_backslash_before_delimiter() -> None:
    res = parse_qr_payload(r"WIFI:S:MyNet\\;T:WPA;P:pass1234;;")
    assert res.ok is True
    assert res.credentials is not None
    assert res.credentials.ssid == "MyNet\\"
    assert res.credentials.password == "pass1234"
    assert res.warnings == []


def test_ec06_escaped_special_chars_and_tolerant_escape() -> None:
    res = parse_qr_payload(r'WIFI:S:Red\;Casa\:5G;T:WPA;P:p@ss\,\"\\12;;')
    assert res.ok is True
    assert res.credentials is not None
    assert res.credentials.ssid == "Red;Casa:5G"
    assert res.credentials.password == 'p@ss,"\\12'

    # Tolerant unknown escape \' -> '
    res_tol = parse_qr_payload(r"WIFI:S:Ana\'s Net;T:WPA;P:pass\'1234;;")
    assert res_tol.ok is True
    assert res_tol.credentials is not None
    assert res_tol.credentials.ssid == "Ana's Net"
    assert res_tol.credentials.password == "pass'1234"


def test_ec07_unescaped_colon_inside_values() -> None:
    res = parse_qr_payload("WIFI:S:Home:5G;T:WPA;P:ab:cd:ef:12;;")
    assert res.ok is True
    assert res.credentials is not None
    assert res.credentials.ssid == "Home:5G"
    assert res.credentials.password == "ab:cd:ef:12"


def test_ec08_trailing_lone_backslash_vs_escaped_semicolon() -> None:
    # Escaped semicolon followed by single delimiter -> password ends with ';', missing ';;' warning
    res_semi = parse_qr_payload(r"WIFI:S:MyNet;T:WPA;P:12345678\;;")
    assert res_semi.ok is True
    assert res_semi.credentials is not None
    assert res_semi.credentials.password == "12345678;"
    assert any(";;" in w for w in res_semi.warnings)

    # Trailing lone backslash at EOF -> ERR_MALFORMED_ESCAPE & redacted safe_preview
    res_bad = parse_qr_payload("WIFI:S:MyNet;T:WPA;P:SecretPass9\\")
    assert res_bad.ok is False
    assert res_bad.error_code == ParseErrorCode.ERR_MALFORMED_ESCAPE
    assert "SecretPass9" not in res_bad.safe_preview
    assert "P:<REDACTED>" in res_bad.safe_preview

    # Trailing lone backslash before any colon in last segment
    res_bad2 = parse_qr_payload("WIFI:S:MyNet;\\")
    assert res_bad2.ok is False
    assert res_bad2.error_code == ParseErrorCode.ERR_MALFORMED_ESCAPE


def test_ec09_trailing_payload_after_double_semicolon() -> None:
    res = parse_qr_payload("WIFI:S:MyNet;T:WPA;P:12345678;;https://evil.com")
    assert res.ok is True
    assert res.credentials is not None
    assert res.credentials.ssid == "MyNet"
    assert res.credentials.password == "12345678"
    assert any(";;" in w for w in res.warnings)


def test_malformed_field_errors_and_unknown_extension_key() -> None:
    for payload in (
        "WIFI:S:Net;BADTOKEN;T:WPA;;",
        "WIFI:S:Net;BADTOKEN",
        "WIFI::val;S:Net;;",
        "WIFI:123:val;S:Net;;",
        r"WIFI:S\X:Net;T:nopass;;",
    ):
        res = parse_qr_payload(payload)
        assert res.ok is False
        assert res.error_code == ParseErrorCode.ERR_MALFORMED_FIELD

    # Unknown valid key is ignored with non-fatal warning
    res_ext = parse_qr_payload("WIFI:T:WPA;S:MiRed;P:12345678;Z:extra;;")
    assert res_ext.ok is True
    assert any("Z:" in w for w in res_ext.warnings)


# ---------------------------------------------------------------------------
# 4. F6 SSID Rules (EC-10 .. EC-14, EC-24 .. EC-27)
# ---------------------------------------------------------------------------


def test_ec10_ios_curly_apostrophe_preserved() -> None:
    res = parse_qr_payload("WIFI:T:WPA;S:Juan\u2019s iPhone;P:hotspot123;;")
    assert res.ok is True
    assert res.credentials is not None
    assert res.credentials.ssid == "Juan\u2019s iPhone"
    assert res.credentials.ssid_byte_length == 15


def test_ec11_ssid_utf8_byte_length_boundaries() -> None:
    # 11 CJK chars = 33 UTF-8 bytes -> ERR_SSID_TOO_LONG
    cjk_11 = "中" * 11
    res_33 = parse_qr_payload(f"WIFI:T:WPA;S:{cjk_11};P:12345678;;")
    assert res_33.ok is False
    assert res_33.error_code == ParseErrorCode.ERR_SSID_TOO_LONG
    assert "33" in res_33.message_es

    # 10 CJK chars = 30 UTF-8 bytes -> valid
    cjk_10 = "中" * 10
    res_30 = parse_qr_payload(f"WIFI:T:WPA;S:{cjk_10};P:12345678;;")
    assert res_30.ok is True
    assert res_30.credentials is not None
    assert res_30.credentials.ssid_byte_length == 30

    # 32 ASCII bytes -> valid; 33 ASCII bytes -> ERR_SSID_TOO_LONG
    assert parse_qr_payload(f"WIFI:T:WPA;S:{'A' * 32};P:12345678;;").ok is True
    res_33_ascii = parse_qr_payload(f"WIFI:T:WPA;S:{'A' * 33};P:12345678;;")
    assert res_33_ascii.ok is False
    assert res_33_ascii.error_code == ParseErrorCode.ERR_SSID_TOO_LONG

    # 8x 4-byte emoji = 32 bytes -> valid; 9x emoji = 36 bytes -> ERR_SSID_TOO_LONG
    res_e8 = parse_qr_payload(f"WIFI:T:WPA;S:{'🏠' * 8};P:12345678;;")
    assert res_e8.ok is True
    assert res_e8.credentials is not None
    assert res_e8.credentials.ssid_byte_length == 32

    res_e9 = parse_qr_payload(f"WIFI:T:WPA;S:{'🏠' * 9};P:12345678;;")
    assert res_e9.ok is False
    assert res_e9.error_code == ParseErrorCode.ERR_SSID_TOO_LONG

    # Missing or empty SSID -> ERR_MISSING_SSID
    for payload in ("WIFI:T:WPA;P:12345678;;", "WIFI:T:WPA;S:;P:12345678;;", "WIFI:;;", "WIFI:"):
        res_miss = parse_qr_payload(payload)
        assert res_miss.ok is False
        assert res_miss.error_code == ParseErrorCode.ERR_MISSING_SSID


def test_ec12_emoji_ssid_valid() -> None:
    res = parse_qr_payload("WIFI:T:WPA;S:Casa 🏠 WiFi;P:clave2026;;")
    assert res.ok is True
    assert res.credentials is not None
    assert res.credentials.ssid == "Casa 🏠 WiFi"
    assert res.credentials.ssid_byte_length == 14


def test_ec13_leading_trailing_spaces_preserved_and_flagged() -> None:
    for payload in (
        "WIFI:T:WPA;S: CafeGuest ;P:12345678;;",
        "WIFI:T:WPA;P:12345678;S: CafeGuest ",
    ):
        res = parse_qr_payload(payload)
        assert res.ok is True
        assert res.credentials is not None
        assert res.credentials.ssid == " CafeGuest "
        assert res.credentials.has_leading_or_trailing_spaces is True
        assert any("espacios" in w.lower() for w in res.credentials.warnings)


def test_ec14_hex_looking_ascii_ssid_literal() -> None:
    res = parse_qr_payload("WIFI:T:WPA;S:CAFE1234;P:12345678;;")
    assert res.ok is True
    assert res.credentials is not None
    assert res.credentials.ssid == "CAFE1234"
    assert res.credentials.ssid_byte_length == 8


# ---------------------------------------------------------------------------
# 5. F3 & F6 Password / Security / R: / K: Rules (EC-15 .. EC-19)
# ---------------------------------------------------------------------------


def test_ec15_wpa2_64_hex_pmk_vs_invalid_64_char() -> None:
    hex_64 = "a1B2c3D4" * 8
    res_pmk = parse_qr_payload(f"WIFI:T:WPA;S:MiRed;P:{hex_64};;")
    assert res_pmk.ok is True
    assert res_pmk.credentials is not None
    assert res_pmk.credentials.key_format == KeyFormat.HEX_KEY
    assert res_pmk.credentials.password == hex_64

    # 64-char non-hex -> ERR_INVALID_PASSWORD_LENGTH
    non_hex_64 = "z" * 64
    res_bad_len = parse_qr_payload(f"WIFI:T:WPA;S:MiRed;P:{non_hex_64};;")
    assert res_bad_len.ok is False
    assert res_bad_len.error_code == ParseErrorCode.ERR_INVALID_PASSWORD_LENGTH

    # 63-char & 8-char printable ASCII -> valid PASSPHRASE
    res_63 = parse_qr_payload(f"WIFI:T:WPA;S:MiRed;P:{'p' * 63};;")
    assert res_63.ok is True
    assert res_63.credentials is not None
    assert res_63.credentials.key_format == KeyFormat.PASSPHRASE

    res_8 = parse_qr_payload("WIFI:T:WPA;S:MiRed;P:12345678;;")
    assert res_8.ok is True
    assert res_8.credentials is not None
    assert res_8.credentials.key_format == KeyFormat.PASSPHRASE

    # Non-ASCII 10-char WPA_PSK -> ERR_INVALID_PASSWORD_CHARS
    res_non_ascii = parse_qr_payload("WIFI:T:WPA;S:MiRed;P:contraseñ1;;")
    assert res_non_ascii.ok is False
    assert res_non_ascii.error_code == ParseErrorCode.ERR_INVALID_PASSWORD_CHARS


def test_ec16_wpa2_short_password_vs_wpa3_sae() -> None:
    # 7-char T:WPA -> ERR_INVALID_PASSWORD_LENGTH
    res_wpa_7 = parse_qr_payload("WIFI:T:WPA;S:MiRed;P:1234567;;")
    assert res_wpa_7.ok is False
    assert res_wpa_7.error_code == ParseErrorCode.ERR_INVALID_PASSWORD_LENGTH

    # 7-char T:SAE -> ok, WPA3_SAE
    res_sae_7 = parse_qr_payload("WIFI:T:SAE;S:MiRed;P:1234567;;")
    assert res_sae_7.ok is True
    assert res_sae_7.credentials is not None
    assert res_sae_7.credentials.security == SecurityType.WPA3_SAE
    assert res_sae_7.credentials.wpa3_only is True

    # 7-char T:WPA;R:1 -> upgraded to WPA3_SAE, ok
    res_r1_7 = parse_qr_payload("WIFI:T:WPA;R:1;S:MiRed;P:1234567;;")
    assert res_r1_7.ok is True
    assert res_r1_7.credentials is not None
    assert res_r1_7.credentials.security == SecurityType.WPA3_SAE
    assert res_r1_7.credentials.wpa3_only is True
    assert res_r1_7.credentials.transition_disable_mask == 1

    # 1-char & 128-char UTF-8 SAE -> ok; 129-char SAE -> ERR_INVALID_PASSWORD_LENGTH
    assert parse_qr_payload("WIFI:T:SAE;S:MiRed;P:ñ;;").ok is True
    assert parse_qr_payload(f"WIFI:T:SAE;S:MiRed;P:{'ñ' * 128};;").ok is True
    res_sae_129 = parse_qr_payload(f"WIFI:T:SAE;S:MiRed;P:{'ñ' * 129};;")
    assert res_sae_129.ok is False
    assert res_sae_129.error_code == ParseErrorCode.ERR_INVALID_PASSWORD_LENGTH

    # Missing/empty P: for WPA/SAE/WEP -> ERR_MISSING_PASSWORD
    for t_val in ("WPA", "SAE", "WEP"):
        for suffix in ("", "P:;"):
            res_mp = parse_qr_payload(f"WIFI:T:{t_val};S:MiRed;{suffix};")
            assert res_mp.ok is False
            assert res_mp.error_code == ParseErrorCode.ERR_MISSING_PASSWORD


def test_ec17_wep_key_lengths_and_deprecation_warning() -> None:
    for pw, expected_fmt in (
        ("12345", KeyFormat.PASSPHRASE),
        ("1234567890123", KeyFormat.PASSPHRASE),
        ("0123456789", KeyFormat.HEX_KEY),
        ("abcdef0123456789ABCDEF0123", KeyFormat.HEX_KEY),
    ):
        res = parse_qr_payload(f"WIFI:T:WEP;S:LegacyNet;P:{pw};;")
        assert res.ok is True
        assert res.credentials is not None
        assert res.credentials.security == SecurityType.WEP
        assert res.credentials.key_format == expected_fmt
        assert any("wep" in w.lower() for w in res.credentials.warnings)

    for bad_len in ("1234", "1234567", "12345678901"):
        res = parse_qr_payload(f"WIFI:T:WEP;S:LegacyNet;P:{bad_len};;")
        assert res.ok is False
        assert res.error_code == ParseErrorCode.ERR_INVALID_PASSWORD_LENGTH

    for bad_chars in ("123456789g", "abcdñ"):
        res = parse_qr_payload(f"WIFI:T:WEP;S:LegacyNet;P:{bad_chars};;")
        assert res.ok is False
        assert res.error_code == ParseErrorCode.ERR_INVALID_PASSWORD_CHARS


def test_ec18_open_network_variants() -> None:
    for payload in (
        "WIFI:T:nopass;S:FreeWifi;;",
        "WIFI:T:;S:FreeWifi;;",
        "WIFI:S:FreeWifi;;",
        "WIFI:T:NONE;S:FreeWifi;;",
        "WIFI:T:OPEN;S:FreeWifi;;",
        "WIFI:T:OWE;S:FreeWifi;;",
    ):
        res = parse_qr_payload(payload)
        assert res.ok is True
        assert res.credentials is not None
        assert res.credentials.security == SecurityType.OPEN
        assert res.credentials.password is None
        assert res.credentials.key_format == KeyFormat.NONE
        assert len(res.credentials.warnings) >= 1

    # Open network with extraneous P: -> ignored + warning + redacted in safe_preview
    res_ign = parse_qr_payload("WIFI:T:nopass;S:FreeWifi;P:ignoredSecret;;")
    assert res_ign.ok is True
    assert res_ign.credentials is not None
    assert res_ign.credentials.password is None
    assert any("ignorada" in w.lower() for w in res_ign.credentials.warnings)
    assert "ignoredSecret" not in res_ign.safe_preview
    assert "P:<REDACTED>" in res_ign.safe_preview


def test_ec19_wpa3_security_variants_r_and_k() -> None:
    for alias in ("WPA", "wpa", "WPA2", "WPA/WPA2", "WPA2/WPA3", "WPA-PSK", "WPA2-PSK", "SAE-MIXED"):
        res = parse_qr_payload(f"WIFI:T:{alias};S:Net;P:12345678;;")
        assert res.ok is True
        assert res.credentials is not None
        assert res.credentials.security == SecurityType.WPA_PSK
        assert res.credentials.wpa3_only is False

    for alias in ("WPA3", "wpa3", "SAE", "sae", "WPA3-SAE"):
        res = parse_qr_payload(f"WIFI:T:{alias};S:Net;P:12345678;;")
        assert res.ok is True
        assert res.credentials is not None
        assert res.credentials.security == SecurityType.WPA3_SAE
        assert res.credentials.wpa3_only is True

    # R:3 + valid Base64 K:
    res_saepk = parse_qr_payload(f"WIFI:T:WPA;R:3;K:{VALID_B64_KEY};S:Net;P:short;;")
    assert res_saepk.ok is True
    assert res_saepk.credentials is not None
    assert res_saepk.credentials.security == SecurityType.WPA3_SAE
    assert res_saepk.credentials.transition_disable_mask == 3
    assert res_saepk.credentials.wpa3_only is True
    assert res_saepk.credentials.sae_pk_public_key == VALID_B64_KEY
    assert any("SAE-PK" in w for w in res_saepk.warnings)

    # Hex R:0x3 supported
    res_hex_r = parse_qr_payload(f"WIFI:T:WPA;R:0x3;K:{VALID_B64_KEY};S:Net;P:short;;")
    assert res_hex_r.ok is True
    assert res_hex_r.credentials is not None
    assert res_hex_r.credentials.transition_disable_mask == 3

    # R:2 without K: warns
    res_r2 = parse_qr_payload("WIFI:T:WPA;R:2;S:Net;P:short;;")
    assert res_r2.ok is True
    assert res_r2.credentials is not None
    assert res_r2.credentials.security == SecurityType.WPA3_SAE
    assert any("K:" in w for w in res_r2.warnings)

    # Unsupported T:
    res_bad_t = parse_qr_payload("WIFI:T:TKIP_LEGACY;S:Net;P:12345678;;")
    assert res_bad_t.ok is False
    assert res_bad_t.error_code == ParseErrorCode.ERR_UNSUPPORTED_SECURITY_TYPE

    # Invalid R:
    for bad_r in ("", "-1", "abc", "1.5", " 1 "):
        res_bad_r = parse_qr_payload(f"WIFI:T:WPA;R:{bad_r};S:Net;P:12345678;;")
        assert res_bad_r.ok is False
        assert res_bad_r.error_code == ParseErrorCode.ERR_INVALID_TRANSITION_DISABLE

    # Invalid K:
    for bad_k in ("", "not!b64!", "====", "abc"):
        res_bad_k = parse_qr_payload(f"WIFI:T:SAE;K:{bad_k};S:Net;P:12345678;;")
        assert res_bad_k.ok is False
        assert res_bad_k.error_code == ParseErrorCode.ERR_INVALID_SAEPK_KEY


# ---------------------------------------------------------------------------
# 6. F4 — H: Collision, I: Disambiguation & Enterprise (EC-20, EC-21, EC-30)
# ---------------------------------------------------------------------------


def test_ec20_h_legacy_phase2_collision() -> None:
    res = parse_qr_payload(
        "WIFI:T:WPA2-EAP;S:CorpNet;E:PEAP;I:alice@corp;P:CorpPass123;H:MSCHAPV2;;"
    )
    assert res.ok is False
    assert res.error_code == ParseErrorCode.ERR_ENTERPRISE_UNSUPPORTED
    assert res.credentials is not None
    assert res.credentials.security == SecurityType.WPA_EAP
    assert res.credentials.hidden is False
    assert res.credentials.eap is not None
    assert res.credentials.eap.phase2_method == "MSCHAPV2"
    assert res.credentials.eap.method == "PEAP"
    assert res.credentials.eap.identity == "alice@corp"
    assert "CorpPass123" not in res.safe_preview

    # PH2: takes precedence over non-boolean H:
    res_ph2 = parse_qr_payload(
        "WIFI:T:WPA2-EAP;S:CorpNet;E:TTLS;PH2:PAP;H:MSCHAPV2;;"
    )
    assert res_ph2.error_code == ParseErrorCode.ERR_ENTERPRISE_UNSUPPORTED
    assert res_ph2.credentials is not None
    assert res_ph2.credentials.eap is not None
    assert res_ph2.credentials.eap.phase2_method == "PAP"
    assert any("PH2:" in w for w in res_ph2.warnings)

    # Non-boolean H: on WPA_PSK -> hidden=False + warning
    res_psk = parse_qr_payload("WIFI:T:WPA;S:Home;P:12345678;H:yes;;")
    assert res_psk.ok is True
    assert res_psk.credentials is not None
    assert res_psk.credentials.hidden is False
    assert any("H:" in w for w in res_psk.warnings)


def test_ec21_i_field_disambiguation_eap_vs_wpa3() -> None:
    res_eap = parse_qr_payload(
        "WIFI:T:WPA2-EAP;S:UniWiFi;E:TTLS;A:anon@uni.edu;I:user@uni.edu;P:secret123;;"
    )
    assert res_eap.ok is False
    assert res_eap.error_code == ParseErrorCode.ERR_ENTERPRISE_UNSUPPORTED
    assert res_eap.credentials is not None
    assert res_eap.credentials.eap is not None
    assert res_eap.credentials.eap.anonymous_identity == "anon@uni.edu"
    assert res_eap.credentials.eap.identity == "user@uni.edu"
    assert res_eap.credentials.sae_password_id is None

    # WPA3 SAE Password Identifier
    res_sae = parse_qr_payload("WIFI:T:WPA;R:1;S:Cafe5G;P:short;I:guest-id;;")
    assert res_sae.ok is True
    assert res_sae.credentials is not None
    assert res_sae.credentials.sae_password_id == "guest-id"
    assert res_sae.credentials.eap is None

    # OPEN ignores I: with warning; non-EAP ignores E/A/PH2 with warning
    res_open_i = parse_qr_payload("WIFI:T:nopass;S:OpenNet;I:ignored;E:PEAP;;")
    assert res_open_i.ok is True
    assert res_open_i.credentials is not None
    assert res_open_i.credentials.sae_password_id is None
    assert any("I:" in w for w in res_open_i.warnings)
    assert any("E/A/PH2" in w for w in res_open_i.warnings)

    # WPA_EAP missing SSID -> ERR_MISSING_SSID
    res_eap_no_ssid = parse_qr_payload("WIFI:T:WPA2-EAP;E:PEAP;I:user;;")
    assert res_eap_no_ssid.ok is False
    assert res_eap_no_ssid.error_code == ParseErrorCode.ERR_MISSING_SSID


def test_ec30_hidden_network_privacy_warning() -> None:
    for h_val in ("true", "TRUE", "True"):
        res = parse_qr_payload(f"WIFI:T:WPA;S:HiddenNet;P:12345678;H:{h_val};;")
        assert res.ok is True
        assert res.credentials is not None
        assert res.credentials.hidden is True
        assert any("oculta" in w.lower() for w in res.credentials.warnings)

    for h_val in ("false", "FALSE", ""):
        res = parse_qr_payload(f"WIFI:T:WPA;S:VisibleNet;P:12345678;H:{h_val};;")
        assert res.ok is True
        assert res.credentials is not None
        assert res.credentials.hidden is False
        assert not any("oculta" in w.lower() for w in res.credentials.warnings)


# ---------------------------------------------------------------------------
# 7. F5 — Wi-Fi Easy Connect (DPP:) (EC-22)
# ---------------------------------------------------------------------------


def test_ec22_dpp_easy_connect_valid_and_invalid() -> None:
    raw = (
        f"DPP:C:81/1,115/36;M:0123456789AB;I:RouterSalon;V:2;H:router.local;"
        f"K:{VALID_B64_KEY};;"
    )
    res = parse_qr_payload(raw)
    assert res.ok is False
    assert res.payload_type == QrPayloadType.DPP_EASY_CONNECT
    assert res.error_code == ParseErrorCode.ERR_DPP_NOT_DIRECT_WIFI
    assert res.credentials is None
    assert res.dpp is not None
    assert res.dpp.public_key == VALID_B64_KEY
    assert res.dpp.channels == "81/1,115/36"
    assert res.dpp.mac == "0123456789AB"
    assert res.dpp.information == "RouterSalon"
    assert res.dpp.version == "2"
    assert res.dpp.host == "router.local"
    assert res.warnings == []
    assert "easy connect" in res.message_es.lower()

    # Non-12-hex MAC warns but still parses DPP cleanly
    res_mac_warn = parse_qr_payload(f"DPP:M:01:23:45;K:{VALID_B64_KEY}")
    assert res_mac_warn.error_code == ParseErrorCode.ERR_DPP_NOT_DIRECT_WIFI
    assert res_mac_warn.dpp is not None
    assert any("MAC" in w for w in res_mac_warn.warnings)
    assert any(";;" in w for w in res_mac_warn.warnings)

    # Invalid DPP payloads -> ERR_INVALID_DPP_QR
    for bad_dpp in (
        "DPP:C:81/1;;",  # missing K:
        "DPP:K:;;",  # empty K:
        "DPP:K:not!valid!b64;;",  # invalid base64 K:
        f"DPP:K:{VALID_B64_KEY};BADTOKEN;;",  # malformed field
        f"DPP:K:{VALID_B64_KEY};K:{VALID_B64_KEY};;",  # duplicate key
        f"DPP:K:{VALID_B64_KEY}\\",  # trailing lone backslash
        f"DPP:I:bad\x00info;K:{VALID_B64_KEY};;",  # control char in value
    ):
        bad_res = parse_qr_payload(bad_dpp)
        assert bad_res.ok is False
        assert bad_res.payload_type == QrPayloadType.DPP_EASY_CONNECT
        assert bad_res.error_code == ParseErrorCode.ERR_INVALID_DPP_QR
        assert bad_res.dpp is None


# ---------------------------------------------------------------------------
# 8. Security Hygiene, Injection Safety, Spoofing & Duplicates (EC-24 .. EC-29)
# ---------------------------------------------------------------------------


def test_ec24_control_chars_and_nul_rejected() -> None:
    for ctrl in ("\x00", "\n", "\r", "\t", "\x7f"):
        res_ssid = parse_qr_payload(f"WIFI:T:WPA;S:Net{ctrl}1;P:12345678;;")
        assert res_ssid.ok is False
        assert res_ssid.error_code == ParseErrorCode.ERR_INVALID_SSID_CHARS

        for t_tag, pw in (
            ("WPA", f"pass{ctrl}1234"),
            ("SAE", f"s{ctrl}a"),
            ("WEP", f"12{ctrl}45"),
            ("WPA2-EAP", f"eap{ctrl}123"),
        ):
            res_pw = parse_qr_payload(f"WIFI:T:{t_tag};S:Net;P:{pw};;")
            assert res_pw.ok is False
            assert res_pw.error_code == ParseErrorCode.ERR_INVALID_PASSWORD_CHARS

        # Control chars in auxiliary fields -> ERR_MALFORMED_FIELD
        res_aux = parse_qr_payload(f"WIFI:T:WPA;S:Net;P:12345678;I:id{ctrl}1;;")
        assert res_aux.ok is False
        assert res_aux.error_code == ParseErrorCode.ERR_MALFORMED_FIELD


def test_ec25_cli_option_and_shell_injection_preserved_safely() -> None:
    res1 = parse_qr_payload("WIFI:T:WPA;S:--help;P:$(touch /tmp/pwn);;")
    assert res1.ok is True
    assert res1.credentials is not None
    assert res1.credentials.ssid == "--help"
    assert res1.credentials.password == "$(touch /tmp/pwn)"

    res2 = parse_qr_payload(r"""WIFI:T:WPA;S:-i;P:`id`\"'\; rm -rf /;;""")
    assert res2.ok is True
    assert res2.credentials is not None
    assert res2.credentials.ssid == "-i"
    assert res2.credentials.password == """`id`"'""" + "; rm -rf /"


def test_ec26_xml_injection_strings_preserved_safely() -> None:
    res = parse_qr_payload("WIFI:T:WPA;S:A&B<1>;P:pass</keyMaterial><evil/>;;")
    assert res.ok is True
    assert res.credentials is not None
    assert res.credentials.ssid == "A&B<1>"
    assert res.credentials.password == "pass</keyMaterial><evil/>"


def test_ec27_unicode_bidi_and_invisible_spoofing() -> None:
    for raw_ssid, marker, raw_ch in (
        ("Cafe\u202eFree", "[U+202E]", "\u202e"),
        ("Net\u2066Spoof", "[U+2066]", "\u2066"),
        ("Zero\u200bWidth", "[U+200B]", "\u200b"),
    ):
        res = parse_qr_payload(f"WIFI:T:WPA;S:{raw_ssid};P:12345678;;")
        assert res.ok is True
        assert res.credentials is not None
        assert res.credentials.ssid == raw_ssid
        assert res.credentials.has_bidi_or_invisible_chars is True
        assert marker in res.credentials.display_ssid
        assert raw_ch not in res.credentials.display_ssid
        assert raw_ch not in res.safe_preview
        assert any("bidireccionales" in w.lower() for w in res.credentials.warnings)


def test_ec28_duplicate_keys_rejected() -> None:
    for payload in (
        "WIFI:S:One;S:Two;T:nopass;;",
        "WIFI:s:One;S:Two;T:nopass;;",
        "WIFI:S:One;T:WPA;T:nopass;P:12345678;;",
        "WIFI:S:One;T:WPA;P:first123;P:second45;;",
        "WIFI:S:One;T:WPA;R:1;R:2;P:12345678;;",
        f"WIFI:S:One;T:SAE;K:{VALID_B64_KEY};K:{VALID_B64_KEY};P:12345678;;",
        "WIFI:S:One;T:nopass;H:true;H:false;;",
        "WIFI:S:One;T:WPA2-EAP;E:PEAP;E:TTLS;;",
        "WIFI:S:One;T:WPA2-EAP;A:a1;A:a2;;",
        "WIFI:S:One;T:WPA2-EAP;I:i1;I:i2;;",
        "WIFI:S:One;T:WPA2-EAP;PH2:PAP;PH2:MSCHAPV2;;",
    ):
        res = parse_qr_payload(payload)
        assert res.ok is False
        assert res.error_code == ParseErrorCode.ERR_DUPLICATE_FIELD

    # Duplicate P: must redact BOTH passwords in safe_preview
    dup_p = parse_qr_payload("WIFI:S:One;T:WPA;P:FirstSecret1;P:SecondSecret2;;")
    assert "FirstSecret1" not in dup_p.safe_preview
    assert "SecondSecret2" not in dup_p.safe_preview
    assert dup_p.safe_preview.count("P:<REDACTED>") == 2


def test_ec29_percent_encoded_literal_password() -> None:
    res = parse_qr_payload("WIFI:T:WPA;S:MyNet;P:Pass%3Bword%201;;")
    assert res.ok is True
    assert res.credentials is not None
    assert res.credentials.password == "Pass%3Bword%201"
    assert any("%XX" in w for w in res.credentials.warnings)


# ---------------------------------------------------------------------------
# 9. Surgical redact_wifi_payload (All 16 Vectors + NUL)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        # 1. Standard
        ("WIFI:T:WPA;S:MyNet;P:secret123;;", "WIFI:T:WPA;S:MyNet;P:<REDACTED>;;"),
        # 2. Escaped semicolon inside password
        (r"WIFI:T:WPA;S:MyNet;P:abc\;def;H:true;;", "WIFI:T:WPA;S:MyNet;P:<REDACTED>;H:true;;"),
        # 3. Escaped backslash right before delimiter
        (r"WIFI:T:WPA;S:MyNet;P:secret\\;H:true;;", "WIFI:T:WPA;S:MyNet;P:<REDACTED>;H:true;;"),
        # 4. Mixed \\\; and trailing \\ before ;
        (r"WIFI:T:WPA;S:MyNet;P:a\\\;b\\;H:true;;", "WIFI:T:WPA;S:MyNet;P:<REDACTED>;H:true;;"),
        # 5. Colons, quotes, commas inside password
        (r'WIFI:T:WPA;S:MyNet;P:ab:cd\:ef"g,h;;', "WIFI:T:WPA;S:MyNet;P:<REDACTED>;;"),
        # 6. Embedded newline / NUL inside password
        ("WIFI:T:WPA;S:MyNet;P:line1\nline2;H:false;;", "WIFI:T:WPA;S:MyNet;P:<REDACTED>;H:false;;"),
        ("WIFI:T:WPA;S:MyNet;P:nul\x00byte;H:false;;", "WIFI:T:WPA;S:MyNet;P:<REDACTED>;H:false;;"),
        # 7. Malformed trailing lone backslash at EOF
        ("WIFI:T:WPA;S:MyNet;P:secret\\", "WIFI:T:WPA;S:MyNet;P:<REDACTED>"),
        # 8. Missing trailing delimiters
        ("WIFI:T:WPA;S:MyNet;P:secret123", "WIFI:T:WPA;S:MyNet;P:<REDACTED>"),
        # 9. Duplicate P: keys
        (
            "WIFI:T:WPA;S:MyNet;P:first;P:second;;",
            "WIFI:T:WPA;S:MyNet;P:<REDACTED>;P:<REDACTED>;;",
        ),
        # 10. Mid-string ;; does not bypass redaction
        ("WIFI:T:WPA;;S:MyNet;P:secret123;;", "WIFI:T:WPA;;S:MyNet;P:<REDACTED>;;"),
        # 11. SSID containing P: is never falsely redacted
        ("WIFI:T:WPA;S:AP:Home;P:secret123;;", "WIFI:T:WPA;S:AP:Home;P:<REDACTED>;;"),
        # 12. Empty P: stays empty
        ("WIFI:T:nopass;S:FreeWifi;P:;;", "WIFI:T:nopass;S:FreeWifi;P:;;"),
        # 13. Single-space password is redacted
        ("WIFI:T:SAE;S:SpacePass;P: ;;", "WIFI:T:SAE;S:SpacePass;P:<REDACTED>;;"),
        # 14. Leading BOM, lowercase wifi:/p:, trailing CRLF preserved
        ("\ufeffwifi:S:MiRed;p:secret;;\r\n", "\ufeffwifi:S:MiRed;p:<REDACTED>;;\r\n"),
        # 15. Trailing data after ;; preserved while password redacted
        (
            "WIFI:T:WPA;S:MyNet;P:secret;;https://evil.com",
            "WIFI:T:WPA;S:MyNet;P:<REDACTED>;;https://evil.com",
        ),
        # 16. Non-WIFI payloads untouched
        ("https://example.com/?P=123", "https://example.com/?P=123"),
        ("DPP:C:81/1;K:abc;;", "DPP:C:81/1;K:abc;;"),
        ("", ""),
    ],
)
def test_redact_wifi_payload_all_vectors(raw: str, expected: str) -> None:
    assert redact_wifi_payload(raw) == expected


# ---------------------------------------------------------------------------
# 10. Canonical Serializer & Round-Trips
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("kwargs", "expected_uri", "expected_sec", "expected_pw"),
    [
        (
            {"ssid": "MiRed", "security": SecurityType.WPA_PSK, "password": "clave1234"},
            "WIFI:T:WPA;S:MiRed;P:clave1234;;",
            SecurityType.WPA_PSK,
            "clave1234",
        ),
        (
            {"ssid": "FreeWifi", "security": SecurityType.OPEN},
            "WIFI:T:nopass;S:FreeWifi;;",
            SecurityType.OPEN,
            None,
        ),
        (
            {"ssid": "FreeWifi", "security": SecurityType.OPEN, "password": "ignored"},
            "WIFI:T:nopass;S:FreeWifi;;",
            SecurityType.OPEN,
            None,
        ),
        (
            {
                "ssid": "Hidden",
                "security": SecurityType.WPA_PSK,
                "password": "12345678",
                "hidden": True,
            },
            "WIFI:T:WPA;S:Hidden;P:12345678;H:true;;",
            SecurityType.WPA_PSK,
            "12345678",
        ),
        (
            {
                "ssid": "Red;Casa:5G",
                "security": SecurityType.WPA_PSK,
                "password": 'a\\b"c,d12',
            },
            r'WIFI:T:WPA;S:Red\;Casa\:5G;P:a\\b\"c\,d12;;',
            SecurityType.WPA_PSK,
            'a\\b"c,d12',
        ),
        (
            {"ssid": "End\\", "security": SecurityType.WPA_PSK, "password": "12345678"},
            r"WIFI:T:WPA;S:End\\;P:12345678;;",
            SecurityType.WPA_PSK,
            "12345678",
        ),
        (
            {
                "ssid": "Juan\u2019s iPhone",
                "security": SecurityType.WPA_PSK,
                "password": "pass%3B12",
            },
            "WIFI:T:WPA;S:Juan\u2019s iPhone;P:pass%3B12;;",
            SecurityType.WPA_PSK,
            "pass%3B12",
        ),
        (
            {
                "ssid": "Net",
                "security": SecurityType.WPA3_SAE,
                "password": "short",
                "transition_disable_mask": 1,
            },
            "WIFI:T:SAE;R:1;S:Net;P:short;;",
            SecurityType.WPA3_SAE,
            "short",
        ),
        (
            {
                "ssid": "Net",
                "security": SecurityType.WPA_PSK,
                "password": "short",
                "transition_disable_mask": 1,
            },
            "WIFI:T:WPA;R:1;S:Net;P:short;;",
            SecurityType.WPA3_SAE,
            "short",
        ),
        (
            {
                "ssid": "Net",
                "security": SecurityType.WPA_PSK,
                "password": "12345678",
                "transition_disable_mask": 1,
            },
            "WIFI:T:WPA;R:1;S:Net;P:12345678;;",
            SecurityType.WPA3_SAE,
            "12345678",
        ),
        (
            {"ssid": " Cafe ", "security": SecurityType.WEP, "password": "12345"},
            "WIFI:T:WEP;S: Cafe ;P:12345;;",
            SecurityType.WEP,
            "12345",
        ),
        (
            {"ssid": "Casa 🏠 WiFi", "security": SecurityType.WPA3_SAE, "password": "ñ"},
            "WIFI:T:SAE;S:Casa 🏠 WiFi;P:ñ;;",
            SecurityType.WPA3_SAE,
            "ñ",
        ),
    ],
)
def test_serialize_wifi_uri_canonical_and_round_trip(
    kwargs: dict[str, Any],
    expected_uri: str,
    expected_sec: SecurityType,
    expected_pw: str | None,
) -> None:
    uri = serialize_wifi_uri(**kwargs)
    assert uri == expected_uri
    parsed = parse_qr_payload(uri)
    assert parsed.ok is True
    assert parsed.credentials is not None
    assert parsed.credentials.ssid == kwargs["ssid"]
    assert parsed.credentials.security == expected_sec
    assert parsed.credentials.password == expected_pw
    assert parsed.credentials.hidden is kwargs.get("hidden", False)
    assert parsed.credentials.transition_disable_mask == kwargs.get("transition_disable_mask", 0)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"ssid": "", "security": SecurityType.OPEN},
        {"ssid": "A" * 33, "security": SecurityType.OPEN},
        {"ssid": "中" * 11, "security": SecurityType.OPEN},
        {"ssid": "Bad\nSSID", "security": SecurityType.OPEN},
        {"ssid": "Bad\x00SSID", "security": SecurityType.OPEN},
        {"ssid": "Net", "security": SecurityType.OPEN, "password": "bad\x00pw"},
        {"ssid": "Net", "security": SecurityType.WPA_PSK, "password": None},
        {"ssid": "Net", "security": SecurityType.WPA_PSK, "password": ""},
        {"ssid": "Net", "security": SecurityType.WPA_PSK, "password": "short"},
        {"ssid": "Net", "security": SecurityType.WPA_PSK, "password": "contraseñ1"},
        {"ssid": "Net", "security": SecurityType.WPA_PSK, "password": "pass\n1234"},
        {"ssid": "Net", "security": SecurityType.WPA3_SAE, "password": None},
        {"ssid": "Net", "security": SecurityType.WPA3_SAE, "password": "x" * 129},
        {"ssid": "Net", "security": SecurityType.WEP, "password": "1234"},
        {"ssid": "Net", "security": SecurityType.WEP, "password": "123456789g"},
        {"ssid": "Net", "security": SecurityType.WPA_EAP, "password": "12345678"},
        {
            "ssid": "Net",
            "security": SecurityType.OPEN,
            "transition_disable_mask": -1,
        },
        {
            "ssid": "Net",
            "security": SecurityType.OPEN,
            "transition_disable_mask": True,
        },
    ],
)
def test_serialize_wifi_uri_validation_errors(kwargs: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        serialize_wifi_uri(**kwargs)


def test_all_17_parse_error_codes_reachable() -> None:
    error_samples: dict[ParseErrorCode, str] = {
        ParseErrorCode.ERR_EMPTY_PAYLOAD: "",
        ParseErrorCode.ERR_NOT_WIFI_QR: "https://example.com",
        ParseErrorCode.ERR_DPP_NOT_DIRECT_WIFI: f"DPP:K:{VALID_B64_KEY};;",
        ParseErrorCode.ERR_INVALID_DPP_QR: "DPP:C:81/1;;",
        ParseErrorCode.ERR_ENTERPRISE_UNSUPPORTED: "WIFI:T:WPA2-EAP;S:Corp;E:PEAP;;",
        ParseErrorCode.ERR_MALFORMED_ESCAPE: "WIFI:T:WPA;S:Net;P:secret12\\",
        ParseErrorCode.ERR_MALFORMED_FIELD: "WIFI:S:Net;NO_COLON;;",
        ParseErrorCode.ERR_DUPLICATE_FIELD: "WIFI:S:A;S:B;T:nopass;;",
        ParseErrorCode.ERR_MISSING_SSID: "WIFI:T:nopass;;",
        ParseErrorCode.ERR_SSID_TOO_LONG: f"WIFI:T:nopass;S:{'A' * 33};;",
        ParseErrorCode.ERR_INVALID_SSID_CHARS: "WIFI:T:nopass;S:Bad\x00Net;;",
        ParseErrorCode.ERR_UNSUPPORTED_SECURITY_TYPE: "WIFI:T:BOGUS;S:Net;P:12345678;;",
        ParseErrorCode.ERR_INVALID_TRANSITION_DISABLE: "WIFI:T:WPA;R:bad;S:Net;P:12345678;;",
        ParseErrorCode.ERR_INVALID_SAEPK_KEY: "WIFI:T:SAE;K:!!!;S:Net;P:12345678;;",
        ParseErrorCode.ERR_MISSING_PASSWORD: "WIFI:T:WPA;S:Net;;",
        ParseErrorCode.ERR_INVALID_PASSWORD_LENGTH: "WIFI:T:WPA;S:Net;P:1234567;;",
        ParseErrorCode.ERR_INVALID_PASSWORD_CHARS: "WIFI:T:WPA;S:Net;P:pass\x001234;;",
    }
    assert set(error_samples.keys()) == set(ParseErrorCode)
    for expected_code, payload in error_samples.items():
        res = parse_qr_payload(payload)
        assert res.ok is False
        assert res.error_code == expected_code
        assert res.message_es != ""


# ---------------------------------------------------------------------------
# 11. Iteration 2 Hardening & Security Regression Tests
# ---------------------------------------------------------------------------


def test_regression_huge_r_transition_disable_mask_bounded() -> None:
    # Challenger 1 Defect 1A: 4301-digit decimal R: must not raise ValueError
    huge_dec = parse_qr_payload("WIFI:T:WPA;R:" + "9" * 4301 + ";S:A;P:12345678;;")
    assert huge_dec.ok is False
    assert huge_dec.error_code == ParseErrorCode.ERR_INVALID_TRANSITION_DISABLE
    assert repr(huge_dec)
    assert str(huge_dec)
    assert huge_dec.model_dump_json()

    # Challenger 1 Defect 1B: huge hex R: must not succeed or crash repr()/str()/JSON
    huge_hex = parse_qr_payload("WIFI:T:WPA;R:0x" + "f" * 3572 + ";S:A;P:12345678;;")
    assert huge_hex.ok is False
    assert huge_hex.error_code == ParseErrorCode.ERR_INVALID_TRANSITION_DISABLE
    assert repr(huge_hex)
    assert str(huge_hex)
    assert huge_hex.model_dump_json()

    # Exact unsigned 32-bit boundaries
    for valid_r, expected_val in (
        ("0", 0),
        ("0" * 5000, 0),
        ("0x00000000", 0),
        ("4294967295", 0xFFFFFFFF),
        ("0xFFFFFFFF", 0xFFFFFFFF),
        ("0x00000000FFFFFFFF", 0xFFFFFFFF),
    ):
        ok_res = parse_qr_payload(f"WIFI:T:WPA;R:{valid_r};S:Net;P:12345678;;")
        assert ok_res.ok is True
        assert ok_res.credentials is not None
        assert ok_res.credentials.transition_disable_mask == expected_val

    for out_of_range_r in ("4294967296", "0x100000000", "9999999999"):
        bad_res = parse_qr_payload(f"WIFI:T:WPA;R:{out_of_range_r};S:Net;P:12345678;;")
        assert bad_res.ok is False
        assert bad_res.error_code == ParseErrorCode.ERR_INVALID_TRANSITION_DISABLE

    # serialize_wifi_uri bounds transition_disable_mask to uint32
    uri_max = serialize_wifi_uri(
        "Net", SecurityType.WPA_PSK, "12345678", transition_disable_mask=0xFFFFFFFF
    )
    assert "R:4294967295" in uri_max
    parsed_max = parse_qr_payload(uri_max)
    assert parsed_max.ok is True
    assert parsed_max.credentials is not None
    assert parsed_max.credentials.transition_disable_mask == 0xFFFFFFFF

    with pytest.raises(ValueError):
        serialize_wifi_uri(
            "Net", SecurityType.WPA_PSK, "12345678", transition_disable_mask=0x100000000
        )


def test_regression_lone_utf16_surrogates_rejected_and_json_serializable() -> None:
    # Challenger 1 Defect 2A: lone surrogate in SSID
    res_ssid = parse_qr_payload("WIFI:S:\ud800;T:nopass;;")
    assert res_ssid.ok is False
    assert res_ssid.error_code == ParseErrorCode.ERR_INVALID_SSID_CHARS
    assert res_ssid.model_dump_json()

    # Challenger 1 Defect 2B: lone surrogate in P: across ALL security types
    for payload in (
        "WIFI:S:Net;T:SAE;P:\ud800;;",
        "WIFI:S:Net;T:WPA;P:1234567\ud800;;",
        "WIFI:S:Net;T:WEP;P:1234\ud800;;",
        "WIFI:S:Net;T:nopass;P:\ud800;;",
        "WIFI:S:Net;P:\udfff;;",
        "WIFI:S:Net;T:WPA2-EAP;P:\ud800;;",
    ):
        res_pw = parse_qr_payload(payload)
        assert res_pw.ok is False
        assert res_pw.error_code == ParseErrorCode.ERR_INVALID_PASSWORD_CHARS
        assert res_pw.model_dump_json()

    # Lone surrogate in T:, R:, H:, E:, A:, I:, PH2:, unknown X:, and DPP:
    res_t = parse_qr_payload("WIFI:S:Net;T:\ud800;P:12345678;;")
    assert res_t.ok is False
    assert res_t.error_code == ParseErrorCode.ERR_UNSUPPORTED_SECURITY_TYPE
    assert res_t.model_dump_json()

    res_r = parse_qr_payload("WIFI:S:Net;T:WPA;R:\ud800;P:12345678;;")
    assert res_r.ok is False
    assert res_r.error_code == ParseErrorCode.ERR_INVALID_TRANSITION_DISABLE
    assert res_r.model_dump_json()

    for field_key in ("H", "E", "A", "I", "PH2", "X"):
        res_aux = parse_qr_payload(f"WIFI:S:Net;T:WPA;P:12345678;{field_key}:\ud800;;")
        assert res_aux.ok is False
        assert res_aux.error_code == ParseErrorCode.ERR_MALFORMED_FIELD
        assert res_aux.model_dump_json()

    for dpp_payload in (
        f"DPP:I:\ud800;K:{VALID_B64_KEY};;",
        f"DPP:C:\udfff;K:{VALID_B64_KEY};;",
        "DPP:K:\ud800;;",
    ):
        res_dpp = parse_qr_payload(dpp_payload)
        assert res_dpp.ok is False
        assert res_dpp.error_code == ParseErrorCode.ERR_INVALID_DPP_QR
        assert res_dpp.model_dump_json()

    # Non-Wi-Fi PLAIN_TEXT containing lone surrogates must still serialize to JSON
    res_plain = parse_qr_payload("Texto con sustituto \ud800 y \udfff")
    assert res_plain.ok is False
    assert res_plain.payload_type == QrPayloadType.PLAIN_TEXT
    assert "\ud800" not in res_plain.safe_preview
    assert "\udfff" not in res_plain.safe_preview
    assert res_plain.model_dump_json()

    # serialize_wifi_uri explicitly raises ValueError (not UnicodeEncodeError) on surrogates
    surrogate_cases: tuple[tuple[str, SecurityType, str | None], ...] = (
        ("Net\ud800", SecurityType.OPEN, None),
        ("Net", SecurityType.WPA3_SAE, "pw\ud800"),
        ("Net", SecurityType.OPEN, "pw\udfff"),
    )
    for bad_ssid, bad_sec, bad_pw in surrogate_cases:
        with pytest.raises(ValueError) as exc_info:
            serialize_wifi_uri(ssid=bad_ssid, security=bad_sec, password=bad_pw)
        assert not isinstance(exc_info.value, UnicodeEncodeError)


def test_regression_non_ascii_unicode_case_folding_bypasses() -> None:
    # Challenger 1 Defect 3: ligatures / dotless-i / eszett / long-s must not spoof ASCII tokens
    assert classify_qr_payload("wi\ufb01:") == QrPayloadType.PLAIN_TEXT
    assert classify_qr_payload("w\u0131f\u0131:S:Net;;") == QrPayloadType.PLAIN_TEXT

    res_dotless = parse_qr_payload("w\u0131f\u0131:S:Net;;")
    assert res_dotless.ok is False
    assert res_dotless.payload_type == QrPayloadType.PLAIN_TEXT
    assert res_dotless.error_code == ParseErrorCode.ERR_NOT_WIFI_QR

    res_eszett = parse_qr_payload("WIFI:S:Net;T:nopa\u00df;;")
    assert res_eszett.ok is False
    assert res_eszett.error_code == ParseErrorCode.ERR_UNSUPPORTED_SECURITY_TYPE

    res_long_s = parse_qr_payload("WIFI:S:Net;T:\u017fae;P:1;;")
    assert res_long_s.ok is False
    assert res_long_s.error_code == ParseErrorCode.ERR_UNSUPPORTED_SECURITY_TYPE

    # Non-ASCII H: should NOT be accepted as boolean "false"
    res_h_fold = parse_qr_payload("WIFI:S:Net;T:WPA;P:12345678;H:fal\u017fe;;")
    assert res_h_fold.ok is True
    assert any("H:" in w for w in res_h_fold.warnings)

    # Non-Wi-Fi scheme prefixes must require ASCII
    for spoofed in (
        "\ufb01tp://example.com",
        "\u017fms:+123456",
        "ma\u0131lto:user@example.com",
        "ot\u017fauth://totp/App:u?secret=ABC",
    ):
        assert classify_qr_payload(spoofed) == QrPayloadType.PLAIN_TEXT

    # Non-ASCII WIFI prefix is not treated as WIFI: by redact_wifi_payload
    non_ascii_wifi = "wi\ufb01:S:Net;P:secret;;"
    assert redact_wifi_payload(non_ascii_wifi) == non_ascii_wifi


def test_regression_serialize_wifi_uri_invalid_security_raises_value_error() -> None:
    # Challenger 1 Defect 4: invalid security raises ValueError, never KeyError
    bad_sec: Any
    for bad_sec in ("INVALID_SEC", None, 42, "WPA"):
        with pytest.raises(ValueError):
            serialize_wifi_uri("Net", bad_sec, "12345678")


def test_regression_interleaved_bom_crlf_envelope_consistency() -> None:
    # Challenger 1 Note 5: interleaved BOM + CRLF handled identically across all entrypoints
    payload = "\ufeff\r\n\ufeffWIFI:S:Net;T:WPA;P:12345678;;\r\n"
    assert classify_qr_payload(payload) == QrPayloadType.WIFI
    assert redact_wifi_payload(payload) == "\ufeff\r\n\ufeffWIFI:S:Net;T:WPA;P:<REDACTED>;;\r\n"

    res = parse_qr_payload(payload)
    assert res.ok is True
    assert res.credentials is not None
    assert res.credentials.ssid == "Net"
    assert res.credentials.password == "12345678"


def test_regression_control_chars_rejected_in_open_password_and_unknown_fields() -> None:
    # Challenger 2 Defect 1: all 33 C0/DEL control chars rejected in OPEN P: and unknown fields
    all_controls = [chr(c) for c in range(0x00, 0x20)] + ["\x7f"]

    for ctrl in all_controls:
        for open_prefix in ("T:nopass;", "T:OPEN;", "T:OWE;", "T:;", ""):
            res_open = parse_qr_payload(f"WIFI:{open_prefix}S:FreeNet;P:abc{ctrl}def;;")
            assert res_open.ok is False
            assert res_open.error_code == ParseErrorCode.ERR_INVALID_PASSWORD_CHARS

        res_unk = parse_qr_payload(f"WIFI:T:WPA;S:Net;P:12345678;X:bad{ctrl}val;;")
        assert res_unk.ok is False
        assert res_unk.error_code == ParseErrorCode.ERR_MALFORMED_FIELD


def test_regression_safe_preview_and_redactor_leading_noise_embedded_and_malformed_key() -> None:
    # Challenger 2 Defect 2: leading invisible/control/BiDi/NBSP must never bypass redaction
    wifi_bypass_cases = [
        ("\u200bWIFI:T:WPA;S:HomeNet;P:CANARY_ZWS;;", "CANARY_ZWS"),
        ("\x00WIFI:T:WPA;S:HomeNet;P:CANARY_NUL;;", "CANARY_NUL"),
        ("\x0bWIFI:T:WPA;S:HomeNet;P:CANARY_VT;;", "CANARY_VT"),
        ("\x0cWIFI:T:WPA;S:HomeNet;P:CANARY_FF;;", "CANARY_FF"),
        ("\u202eWIFI:T:WPA;S:HomeNet;P:CANARY_RLO;;", "CANARY_RLO"),
        ("\u00a0WIFI:T:WPA;S:HomeNet;P:CANARY_NBSP;;", "CANARY_NBSP"),
        ("\ud800WIFI:T:WPA;S:HomeNet;P:CANARY_SURR;;", "CANARY_SURR"),
        ("W\x00IFI:T:WPA;S:HomeNet;P:CANARY_SPLIT;;", "CANARY_SPLIT"),
    ]
    for raw, canary in wifi_bypass_cases:
        res = parse_qr_payload(raw)
        assert canary not in res.safe_preview
        assert canary not in repr(res)
        assert canary not in str(res)
        assert "<REDACTED>" in res.safe_preview
        assert res.model_dump_json()

    # Direct redact_wifi_payload also redacts with leading noise while preserving prefix
    assert (
        redact_wifi_payload("\u200bWIFI:T:WPA;S:HomeNet;P:CANARY_ZWS;;")
        == "\u200bWIFI:T:WPA;S:HomeNet;P:<REDACTED>;;"
    )
    assert (
        redact_wifi_payload("\x00WIFI:T:WPA;S:HomeNet;P:CANARY_NUL;;")
        == "\x00WIFI:T:WPA;S:HomeNet;P:<REDACTED>;;"
    )
    assert (
        redact_wifi_payload("\u00a0WIFI:T:WPA;S:HomeNet;P:CANARY_NBSP;;")
        == "\u00a0WIFI:T:WPA;S:HomeNet;P:<REDACTED>;;"
    )

    # Leading noise / split bypasses on otpauth:// and otpauth-migration://
    otp_bypass_cases = [
        ("\u200botpauth://totp/Issuer:user?secret=CANARY_OTP_ZWS&issuer=Issuer", "CANARY_OTP_ZWS"),
        ("\x00otpauth://totp/Issuer:user?secret=CANARY_OTP_NUL&issuer=Issuer", "CANARY_OTP_NUL"),
        ("\u202eotpauth://totp/Issuer:user?secret=CANARY_OTP_RLO&issuer=Issuer", "CANARY_OTP_RLO"),
        ("\u200botpauth-migration://offline?data=CANARY_MIG_ZWS", "CANARY_MIG_ZWS"),
        ("o\x00tpauth://totp/Issuer:user?secret=CANARY_OTP_SPLIT&issuer=Issuer", "CANARY_OTP_SPLIT"),
    ]
    for raw, canary in otp_bypass_cases:
        res = parse_qr_payload(raw)
        assert canary not in res.safe_preview
        assert canary not in repr(res)
        assert canary not in str(res)
        wrapped = QrDecodeResult(found=True, payload_type=res.payload_type, parse_result=res)
        assert canary not in repr(wrapped)
        assert canary not in str(wrapped)
        assert "<REDACTED>" in res.safe_preview

    # Embedded WIFI: inside non-Wi-Fi prose must be redacted in safe_preview
    res_prose = parse_qr_payload("Connect: WIFI:T:WPA;S:Net;P:CANARY_PROSE;;")
    assert res_prose.payload_type == QrPayloadType.PLAIN_TEXT
    assert "CANARY_PROSE" not in res_prose.safe_preview
    assert "P:<REDACTED>" in res_prose.safe_preview

    res_multi_prose = parse_qr_payload(
        "A: WIFI:T:WPA;S:Net1;P:CANARY_ONE;; B: WIFI:P:CANARY_TWO;S:Net2;;"
    )
    assert "CANARY_ONE" not in res_multi_prose.safe_preview
    assert "CANARY_TWO" not in res_multi_prose.safe_preview
    assert res_multi_prose.safe_preview.count("P:<REDACTED>") == 2

    # Leading WIFI: followed by ;; or ; and another WIFI:P:... must also redact both
    res_chained_double = parse_qr_payload(
        "WIFI:T:WPA;S:Net1;P:CANARY_FIRST;; WIFI:P:CANARY_SECOND;S:Net2;;"
    )
    assert "CANARY_FIRST" not in res_chained_double.safe_preview
    assert "CANARY_SECOND" not in res_chained_double.safe_preview
    assert res_chained_double.safe_preview.count("P:<REDACTED>") == 2

    res_chained_single = parse_qr_payload(
        "Note: WIFI:T:WPA;S:Net1;P:CANARY_A; WIFI:P:CANARY_B;;"
    )
    assert "CANARY_A" not in res_chained_single.safe_preview
    assert "CANARY_B" not in res_chained_single.safe_preview
    assert res_chained_single.safe_preview.count("P:<REDACTED>") == 2

    # Legitimate WIFI: SSID containing 'WIFI:P:notapw' stays intact while real P: is redacted
    res_ssid_wifi = parse_qr_payload("WIFI:T:WPA;S:MyWIFI:P:notapw;P:CANARY_REAL;;")
    assert res_ssid_wifi.ok is True
    assert "S:MyWIFI:P:notapw" in res_ssid_wifi.safe_preview
    assert "CANARY_REAL" not in res_ssid_wifi.safe_preview
    assert ";P:<REDACTED>;;" in res_ssid_wifi.safe_preview

    # Reviewer 2 defense-in-depth: backslash in malformed key before ';' must not swallow P:
    assert redact_wifi_payload(r"WIFI:BAD\;P:secret;;") == r"WIFI:BAD\;P:<REDACTED>;;"
    assert redact_wifi_payload(r"WIFI:S:Net;BAD\;P:secret;;") == r"WIFI:S:Net;BAD\;P:<REDACTED>;;"
    res_bad_key = parse_qr_payload(r"WIFI:BAD\;P:secret;;")
    assert res_bad_key.ok is False
    assert res_bad_key.error_code == ParseErrorCode.ERR_MALFORMED_FIELD
    assert "secret" not in res_bad_key.safe_preview
    assert "P:<REDACTED>" in res_bad_key.safe_preview


def test_regression_unsanitized_message_and_warnings_injection() -> None:
    # Challenger 2 Defect 3: ANSI escapes (C0/C1), NUL, newlines, and BiDi stripped
    r_ansi = parse_qr_payload("WIFI:T:WPA;R:1\x1b[31mRED;S:Net;P:12345678;;")
    assert r_ansi.ok is False
    assert r_ansi.error_code == ParseErrorCode.ERR_INVALID_TRANSITION_DISABLE
    assert "\x1b" not in r_ansi.message_es

    r_csi8 = parse_qr_payload("WIFI:T:WPA;R:1\x9b31mRED;S:Net;P:12345678;;")
    assert r_csi8.ok is False
    assert r_csi8.error_code == ParseErrorCode.ERR_INVALID_TRANSITION_DISABLE
    assert "\x9b" not in r_csi8.message_es
    assert "\x9b" not in r_csi8.safe_preview

    r_nul = parse_qr_payload("WIFI:T:WPA;R:1\x00bad;S:Net;P:12345678;;")
    assert r_nul.ok is False
    assert "\x00" not in r_nul.message_es

    r_nl = parse_qr_payload("WIFI:T:WPA;R:1\nbad\r\t;S:Net;P:12345678;;")
    assert r_nl.ok is False
    assert "\n" not in r_nl.message_es
    assert "\r" not in r_nl.message_es
    assert "\t" not in r_nl.message_es

    r_bidi_t = parse_qr_payload("WIFI:T:BAD\u202eTYPE;S:Net;P:12345678;;")
    assert r_bidi_t.ok is False
    assert r_bidi_t.error_code == ParseErrorCode.ERR_UNSUPPORTED_SECURITY_TYPE
    assert "\u202e" not in r_bidi_t.message_es

    r_bidi_h = parse_qr_payload("WIFI:T:WPA;S:Net;P:12345678;H:abc\u202edef;;")
    assert r_bidi_h.ok is True
    assert r_bidi_h.credentials is not None
    assert all("\u202e" not in w for w in r_bidi_h.warnings)
    assert all("\u202e" not in w for w in r_bidi_h.credentials.warnings)

    # Very long untrusted values in R:, T:, H: are length-bounded in messages/warnings
    r_long_t = parse_qr_payload(f"WIFI:T:{'X' * 200};S:Net;P:12345678;;")
    assert r_long_t.ok is False
    assert "…" in r_long_t.message_es
    assert len(r_long_t.message_es) < 120


# ---------------------------------------------------------------------------
# 12. Iteration 3 Hardening Regression Tests (DoS, C1/Line-Sep, Multi-WIFI)
# ---------------------------------------------------------------------------


def test_regression_repeated_wifi_no_recursion_error_and_linear_time() -> None:
    # Iterative _redact_wifi_body must handle thousands of nested WIFI: with O(1) stack & O(n) time
    stress_cases = [
        ("WIFI:" * 2000 + "P:CANARY_DEEP1;;", "CANARY_DEEP1"),
        ("Note: " + "WIFI:" * 2000 + "P:CANARY_DEEP2;;", "CANARY_DEEP2"),
        ("WIFI:S:A;T:WPA;P:12345678;;" + "WIFI:" * 2000 + "P:CANARY_DEEP3;;", "CANARY_DEEP3"),
        ("WIFI:" + " WIFI:" * 1500 + "P:CANARY_DEEP4;;", "CANARY_DEEP4"),
    ]
    for payload, canary in stress_cases:
        t0 = time.perf_counter()
        res = parse_qr_payload(payload)
        elapsed = time.perf_counter() - t0
        assert elapsed < 1.0
        assert canary not in res.safe_preview
        assert canary not in repr(res)
        assert canary not in str(res)
        assert len(res.safe_preview) <= 120
        assert res.model_dump_json()

    # Exact quadratic O(N^2) reproducer from Iteration 2: must finish well under 1.0s
    quad_payload = "WIFI:" * 447 + "A" * 30000 + ";;"
    t0 = time.perf_counter()
    res_quad = parse_qr_payload(quad_payload)
    elapsed_quad = time.perf_counter() - t0
    assert elapsed_quad < 1.0
    assert res_quad.ok is False
    assert len(res_quad.safe_preview) <= 120

    # Short repeated WIFI: verifies trailing P: is actually redacted (not just truncated)
    res_short_rep = parse_qr_payload("WIFI:" * 5 + "P:CANARY_SHORT;;")
    assert "CANARY_SHORT" not in res_short_rep.safe_preview
    assert "P:<REDACTED>" in res_short_rep.safe_preview


def test_regression_c1_and_unicode_line_separators_sanitized_everywhere() -> None:
    c1_and_line_seps = [chr(c) for c in range(0x80, 0xA0)] + ["\u2028", "\u2029"]

    for ch in c1_and_line_seps:
        marker = f"[U+{ord(ch):04X}]"

        # 1. SSID on OPEN, WPA_PSK, and WPA_EAP: raw ssid preserved, display_ssid & message_es safe
        for uri, expect_ok in (
            (f"WIFI:S:Cafe{ch}Net;T:nopass;;", True),
            (f"WIFI:T:WPA;S:Cafe{ch}Net;P:12345678;;", True),
            (f"WIFI:T:WPA2-EAP;S:Corp{ch}Net;E:PEAP;I:user;P:pass1234;;", False),
        ):
            res = parse_qr_payload(uri)
            assert res.ok is expect_ok
            assert res.credentials is not None
            assert ch in res.credentials.ssid
            assert res.credentials.has_bidi_or_invisible_chars is True
            assert marker in res.credentials.display_ssid
            assert ch not in res.credentials.display_ssid
            assert ch not in res.message_es
            assert ch not in res.safe_preview
            assert all(ch not in w for w in res.warnings)
            assert all(ch not in w for w in res.credentials.warnings)
            assert any("C1" in w or "separadores" in w for w in res.warnings)

        # 2. Untrusted R:, T:, and H: values never leak raw C1 or \u2028/\u2029
        res_r = parse_qr_payload(f"WIFI:T:WPA;R:1{ch}bad;S:Net;P:12345678;;")
        assert res_r.ok is False
        assert res_r.error_code == ParseErrorCode.ERR_INVALID_TRANSITION_DISABLE
        assert ch not in res_r.message_es
        assert ch not in res_r.safe_preview

        res_t = parse_qr_payload(f"WIFI:T:BAD{ch}SEC;S:Net;P:12345678;;")
        assert res_t.ok is False
        assert res_t.error_code == ParseErrorCode.ERR_UNSUPPORTED_SECURITY_TYPE
        assert ch not in res_t.message_es
        assert ch not in res_t.safe_preview

        res_h = parse_qr_payload(f"WIFI:T:WPA;S:Net;P:12345678;H:abc{ch}def;;")
        assert res_h.ok is True
        assert res_h.credentials is not None
        assert ch not in res_h.safe_preview
        assert all(ch not in w for w in res_h.warnings)
        assert all(ch not in w for w in res_h.credentials.warnings)


def test_regression_redact_wifi_payload_all_32_c1_prefixes() -> None:
    for code in range(0x80, 0xA0):
        prefix = chr(code)
        raw = f"{prefix}WIFI:T:WPA;S:HomeNet;P:CANARY_C1_{code:02X};;"
        expected = f"{prefix}WIFI:T:WPA;S:HomeNet;P:<REDACTED>;;"
        redacted = redact_wifi_payload(raw)
        assert redacted == expected
        assert f"CANARY_C1_{code:02X}" not in redacted

    # Non-WIFI string starting with C1 prefix remains untouched
    assert redact_wifi_payload("\x9bplain text") == "\x9bplain text"


def test_regression_multi_wifi_prose_url_malformed_redaction_and_legitimate_ssids() -> None:
    # Multi-WIFI prose, URL, and malformed segments without ';;' must redact ALL secrets
    multi_cases: list[tuple[str, tuple[str, ...]]] = [
        ("My WIFI: info WIFI:P:CANARY1;S:Net;;", ("CANARY1",)),
        (
            "Note1 WIFI:S:A;P:AlphaSecret1; Note2 WIFI:P:BetaSecret2;;",
            ("AlphaSecret1", "BetaSecret2"),
        ),
        (
            "WIFI:S:A;P:AlphaSecret1;junk WIFI:P:BetaSecret2;;",
            ("AlphaSecret1", "BetaSecret2"),
        ),
        ("WIFI:S:A;P:First1;;xWIFI:yWIFI:P:Third3;;", ("First1", "Third3")),
        (
            "WIFI:T:WPA;S:Net1;P:CANARY3A; Note: WIFI:P:CANARY3B;;",
            ("CANARY3A", "CANARY3B"),
        ),
        ("https://example.com/?a=WIFI:x&b=WIFI:P:CANARY6;;", ("CANARY6",)),
        ("https://example.com/?a=WIFI:S:1&b=WIFI:P:CANARY7;;", ("CANARY7",)),
        ("foo WIFI:bar WIFI:P:CANARY_EMBED_TWO", ("CANARY_EMBED_TWO",)),
    ]
    for raw, canaries in multi_cases:
        res = parse_qr_payload(raw)
        for canary in canaries:
            assert canary not in res.safe_preview
            assert canary not in repr(res)
            assert canary not in str(res)
        assert res.safe_preview.count("P:<REDACTED>") >= len(canaries)

    # Legitimate WIFI: SSIDs containing WIFI:P: / AP: / P: remain 100% intact
    legitimate_ssids = [
        "MyWIFI:P:notapw",
        "WIFI:P:notapw",
        "AP:Home",
        "P:Home",
    ]
    for ssid_val in legitimate_ssids:
        uri = f"WIFI:T:WPA;S:{ssid_val};P:CANARY_REAL_PW;;"
        res = parse_qr_payload(uri)
        assert res.ok is True
        assert res.credentials is not None
        assert res.credentials.ssid == ssid_val
        assert f"S:{ssid_val}" in res.safe_preview
        assert "CANARY_REAL_PW" not in res.safe_preview
        assert ";P:<REDACTED>;;" in res.safe_preview



