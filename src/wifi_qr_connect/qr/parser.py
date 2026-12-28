"""Parser, classifier, serializer, and password redactor for Wi-Fi and DPP QR payloads."""

import base64
import binascii
import re

from wifi_qr_connect.models import (
    DppPayload,
    EapConfig,
    KeyFormat,
    ParseErrorCode,
    ParseResult,
    QrPayloadType,
    SecurityType,
    WifiCredentials,
)

_VALID_KEY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]*$", re.ASCII)
_NONNEG_INT_RE = re.compile(r"^(?:[0-9]+|0[xX][0-9A-Fa-f]+)$", re.ASCII)
_HEX_RE = re.compile(r"^[0-9A-Fa-f]+$", re.ASCII)
_MAC_12HEX_RE = re.compile(r"^[0-9A-Fa-f]{12}$", re.ASCII)
_PERCENT_ENCODED_RE = re.compile(r"%[0-9A-Fa-f]{2}", re.ASCII)
_OTPAUTH_SECRET_RE = re.compile(r"(?i)([?&](?:secret|data)=)[^&#]*", re.ASCII)
_EMBEDDED_WIFI_RE = re.compile(r"wifi:", re.IGNORECASE | re.ASCII)
_EMBEDDED_OTPAUTH_RE = re.compile(r"otpauth(?:-migration)?://", re.IGNORECASE | re.ASCII)

_MAX_TRANSITION_DISABLE_MASK = 0xFFFFFFFF

_KNOWN_WIFI_KEYS: frozenset[str] = frozenset(
    {"S", "T", "P", "R", "K", "H", "E", "A", "I", "PH2"}
)

_SECURITY_MAP: dict[str, SecurityType] = {
    "": SecurityType.OPEN,
    "NOPASS": SecurityType.OPEN,
    "NONE": SecurityType.OPEN,
    "OPEN": SecurityType.OPEN,
    "OWE": SecurityType.OPEN,
    "WEP": SecurityType.WEP,
    "WPA": SecurityType.WPA_PSK,
    "WPA2": SecurityType.WPA_PSK,
    "WPA/WPA2": SecurityType.WPA_PSK,
    "WPA2/WPA3": SecurityType.WPA_PSK,
    "WPA-PSK": SecurityType.WPA_PSK,
    "WPA2-PSK": SecurityType.WPA_PSK,
    "SAE-MIXED": SecurityType.WPA_PSK,
    "WPA3": SecurityType.WPA3_SAE,
    "SAE": SecurityType.WPA3_SAE,
    "WPA3-SAE": SecurityType.WPA3_SAE,
    "WPA2-EAP": SecurityType.WPA_EAP,
    "WPA3-EAP": SecurityType.WPA_EAP,
    "WPA-EAP": SecurityType.WPA_EAP,
    "EAP": SecurityType.WPA_EAP,
}

_CANONICAL_T_TAG: dict[SecurityType, str] = {
    SecurityType.OPEN: "nopass",
    SecurityType.WEP: "WEP",
    SecurityType.WPA_PSK: "WPA",
    SecurityType.WPA3_SAE: "SAE",
}

_NON_WIFI_LABELS_ES: dict[QrPayloadType, str] = {
    QrPayloadType.URL: "enlace web (URL)",
    QrPayloadType.VCARD: "tarjeta de contacto (vCard)",
    QrPayloadType.MECARD: "tarjeta de contacto (MeCard)",
    QrPayloadType.VEVENT: "evento de calendario (iCalendar)",
    QrPayloadType.MAILTO: "correo electrónico",
    QrPayloadType.TEL: "número telefónico",
    QrPayloadType.SMS: "mensaje SMS",
    QrPayloadType.GEO: "ubicación geográfica",
    QrPayloadType.OTPAUTH: "clave de autenticación 2FA (OTP)",
    QrPayloadType.PLAIN_TEXT: "texto plano",
}

_BIDI_AND_INVISIBLE_CHARS: frozenset[str] = frozenset(
    {
        "\u00ad",  # SOFT HYPHEN
        "\u061c",  # ARABIC LETTER MARK
        "\u200b",  # ZERO WIDTH SPACE
        "\u200c",  # ZERO WIDTH NON-JOINER
        "\u200d",  # ZERO WIDTH JOINER
        "\u200e",  # LEFT-TO-RIGHT MARK
        "\u200f",  # RIGHT-TO-LEFT MARK
        "\u202a",  # LRE
        "\u202b",  # RLE
        "\u202c",  # PDF
        "\u202d",  # LRO
        "\u202e",  # RLO
        "\u2060",  # WORD JOINER
        "\u2066",  # LRI
        "\u2067",  # RLI
        "\u2068",  # FSI
        "\u2069",  # PDI
        "\ufeff",  # ZERO WIDTH NO-BREAK SPACE / BOM
    }
)

_WIFI_ESCAPE_TABLE: dict[int, str] = str.maketrans(
    {
        "\\": r"\\",
        ";": r"\;",
        ",": r"\,",
        ":": r"\:",
        '"': r"\"",
    }
)


def _trim_outer_envelope(raw_text: str) -> str:
    """Trim ONLY outer CR/LF and leading UTF-8 BOM, preserving semantic spaces."""
    return raw_text.lstrip("\ufeff\r\n").rstrip("\r\n")


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) <= 0x1F or ord(ch) == 0x7F for ch in value)


def _has_surrogates(value: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in value)


def _has_forbidden_chars(value: str) -> bool:
    return _has_control_chars(value) or _has_surrogates(value)


def _is_c1_or_line_sep(ch: str) -> bool:
    code = ord(ch)
    return 0x80 <= code <= 0x9F or ch in ("\u2028", "\u2029")


def _is_printable_ascii(value: str) -> bool:
    return all(0x20 <= ord(ch) <= 0x7E for ch in value)


def _startswith_ascii_ci(text: str, prefix: str) -> bool:
    """Return True iff text starts with ASCII prefix (case-insensitive, ASCII-only)."""
    n = len(prefix)
    if len(text) < n:
        return False
    head = text[:n]
    return head.isascii() and head.lower() == prefix.lower()


def _parse_transition_disable_mask(raw_r: str) -> int | None:
    """Parse an unsigned 32-bit transition disable bitmask without huge-int DoS."""
    if not raw_r or not _NONNEG_INT_RE.fullmatch(raw_r):
        return None
    try:
        if raw_r.startswith(("0x", "0X")):
            hex_digits = raw_r[2:].lstrip("0")
            if len(hex_digits) > 8:
                return None
            return int(hex_digits, 16) if hex_digits else 0
        dec_digits = raw_r.lstrip("0")
        if len(dec_digits) > 10:
            return None
        val = int(dec_digits, 10) if dec_digits else 0
    except ValueError:
        return None
    if val > _MAX_TRANSITION_DISABLE_MASK:
        return None
    return val


def _sanitize_for_message(value: str, max_len: int = 40) -> str:
    """Sanitize untrusted input before interpolating into Spanish messages or warnings."""
    cleaned: list[str] = []
    for ch in value:
        code = ord(ch)
        if ch in ("\r", "\n", "\t", "\u2028", "\u2029"):
            cleaned.append(" ")
        elif (
            code <= 0x1F
            or code == 0x7F
            or 0x80 <= code <= 0x9F
            or 0xD800 <= code <= 0xDFFF
            or ch in _BIDI_AND_INVISIBLE_CHARS
        ):
            continue
        else:
            cleaned.append(ch)
    result = "".join(cleaned)
    if len(result) > max_len:
        return result[: max_len - 1] + "…"
    return result


def _is_valid_base64(value: str) -> bool:
    if not value:
        return False
    try:
        raw_ascii = value.encode("ascii")
        decoded = base64.b64decode(raw_ascii, validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError):
        return False
    return len(decoded) > 0


def _escape_wifi_value(value: str) -> str:
    return value.translate(_WIFI_ESCAPE_TABLE)


def _is_skippable_redaction_prefix(ch: str) -> bool:
    code = ord(ch)
    return (
        ch.isspace()
        or ch in _BIDI_AND_INVISIBLE_CHARS
        or code <= 0x1F
        or code == 0x7F
        or 0x80 <= code <= 0x9F
        or 0xD800 <= code <= 0xDFFF
    )


def _find_leading_wifi_prefix_end_at(raw_text: str, start: int = 0) -> int:
    """Return index right after leading ASCII 'WIFI:' from `start` (skipping noise), or -1."""
    idx = start
    length = len(raw_text)
    while idx < length and _is_skippable_redaction_prefix(raw_text[idx]):
        idx += 1
    if idx + 5 <= length:
        head = raw_text[idx : idx + 5]
        if head.isascii() and head.lower() == "wifi:":
            return idx + 5
    return -1


def _find_leading_wifi_prefix_end(raw_text: str) -> int:
    """Return index right after leading ASCII 'WIFI:' (skipping prefix noise), or -1."""
    return _find_leading_wifi_prefix_end_at(raw_text, 0)


def _redact_segment(segment: str) -> str:
    """Redact the value of a single WIFI: segment if its ASCII key is P (case-insensitive)."""
    if not segment:
        return ""
    colon_pos = segment.find(":")
    if colon_pos == -1:
        return segment
    key = segment[:colon_pos]
    val = segment[colon_pos + 1 :]
    if key.isascii() and key.upper() == "P" and val != "":
        return f"{key}:<REDACTED>"
    return segment


def _redact_wifi_body(
    body: str,
    *,
    redact_nested: bool = False,
    scan_inside_known_keys: bool = False,
) -> str:
    """Redact all non-empty P: segments inside a WIFI: body in O(n) time and O(1) stack."""
    parts: list[str] = []
    escaped = False
    in_value = False
    saw_separator = False
    after_double_semi = False
    seg_start = 0

    def _emit_segment(seg: str) -> None:
        if not redact_nested:
            parts.append(_redact_segment(seg))
            return

        cursor = 0
        seg_len = len(seg)
        while cursor < seg_len:
            wifi_end = _find_leading_wifi_prefix_end_at(seg, cursor)
            if wifi_end != -1:
                parts.append(seg[cursor:wifi_end])
                cursor = wifi_end
                continue

            colon_pos = seg.find(":", cursor)
            if colon_pos != -1:
                key = seg[cursor:colon_pos]
                is_ascii_key = key.isascii()
                if is_ascii_key and key.upper() == "P":
                    if colon_pos + 1 < seg_len:
                        parts.append(f"{key}:<REDACTED>")
                    else:
                        parts.append(seg[cursor:])
                    return

                if (
                    not after_double_semi
                    and not scan_inside_known_keys
                    and is_ascii_key
                    and _VALID_KEY_RE.fullmatch(key) is not None
                    and key.upper() in _KNOWN_WIFI_KEYS
                ):
                    parts.append(seg[cursor:])
                    return

            nested_match = _EMBEDDED_WIFI_RE.search(seg, cursor)
            if nested_match is not None:
                parts.append(seg[cursor : nested_match.end()])
                cursor = nested_match.end()
                continue

            parts.append(seg[cursor:])
            return

    for i, ch in enumerate(body):
        if escaped:
            escaped = False
        elif ch == "\\" and in_value:
            escaped = True
        elif ch == ":" and not in_value:
            in_value = True
        elif ch == ";":
            seg = body[seg_start:i]
            if not seg and saw_separator:
                after_double_semi = True
            _emit_segment(seg)
            parts.append(";")
            seg_start = i + 1
            in_value = False
            saw_separator = True

    if seg_start < len(body):
        _emit_segment(body[seg_start:])

    return "".join(parts)


def redact_wifi_payload(raw_text: str) -> str:
    """Surgically redact all non-empty P: password segments in a WIFI: QR payload.

    Preserves outer BOM/whitespace/control/invisible prefix verbatim, scans all
    segments to EOF (never stopping early at `;;`), handles arbitrary backslash
    escape chains (only inside field values), embedded newlines/NULs, trailing
    lone backslashes, and duplicate P: keys. Returns non-WIFI payloads unchanged.
    """
    if not raw_text:
        return raw_text

    prefix_end = _find_leading_wifi_prefix_end(raw_text)
    if prefix_end == -1:
        return raw_text

    prefix = raw_text[:prefix_end]
    body = raw_text[prefix_end:]
    return prefix + _redact_wifi_body(body)


def _redact_preview_secrets(text: str, *, force_otpauth: bool = False) -> str:
    """Redact leading/embedded WIFI: passwords and otpauth secret/data parameters."""
    prefix_end = _find_leading_wifi_prefix_end(text)
    if prefix_end != -1:
        text = text[:prefix_end] + _redact_wifi_body(
            text[prefix_end:],
            redact_nested=True,
            scan_inside_known_keys=False,
        )
    else:
        match = _EMBEDDED_WIFI_RE.search(text)
        if match is not None:
            text = text[: match.end()] + _redact_wifi_body(
                text[match.end() :],
                redact_nested=True,
                scan_inside_known_keys=True,
            )

    if force_otpauth or _EMBEDDED_OTPAUTH_RE.search(text) is not None:
        text = _OTPAUTH_SECRET_RE.sub(r"\1<REDACTED>", text)

    return text


def _make_safe_preview(
    raw_text: str,
    payload_type: QrPayloadType,
    max_len: int = 120,
) -> str:
    """Build a redacted, control/BiDi/surrogate-sanitized, length-bounded preview string."""
    if payload_type == QrPayloadType.EMPTY:
        return ""

    force_otpauth = payload_type == QrPayloadType.OTPAUTH
    # Pass 1 (pre-sanitization): redact while embedded control/newline chars in P: are intact
    text = _redact_preview_secrets(_trim_outer_envelope(raw_text), force_otpauth=force_otpauth)

    # Sanitize: replace CR/LF/TAB and Unicode line/paragraph separators with space;
    # strip other C0/DEL/C1, lone surrogates, and BiDi/invisible characters.
    sanitized_chars: list[str] = []
    for ch in text:
        code = ord(ch)
        if ch in ("\r", "\n", "\t", "\u2028", "\u2029"):
            sanitized_chars.append(" ")
        elif (
            code <= 0x1F
            or code == 0x7F
            or 0x80 <= code <= 0x9F
            or 0xD800 <= code <= 0xDFFF
            or ch in _BIDI_AND_INVISIBLE_CHARS
        ):
            continue
        else:
            sanitized_chars.append(ch)

    # Pass 2 (post-sanitization defense-in-depth): catch obfuscated WIFI:/otpauth:// after stripping
    sanitized = _redact_preview_secrets("".join(sanitized_chars), force_otpauth=force_otpauth)
    if len(sanitized) > max_len:
        return sanitized[: max_len - 1] + "…"
    return sanitized


def classify_qr_payload(raw_text: str) -> QrPayloadType:
    """Classify decoded QR text into WIFI, DPP_EASY_CONNECT, or a specific non-Wi-Fi type."""
    trimmed = _trim_outer_envelope(raw_text)
    if not trimmed or trimmed.strip() == "":
        return QrPayloadType.EMPTY

    if _startswith_ascii_ci(trimmed, "WIFI:"):
        return QrPayloadType.WIFI

    if trimmed.startswith("DPP:"):
        return QrPayloadType.DPP_EASY_CONNECT

    cand = trimmed.lstrip()

    if any(_startswith_ascii_ci(cand, p) for p in ("otpauth://", "otpauth-migration://")):
        return QrPayloadType.OTPAUTH
    if any(_startswith_ascii_ci(cand, p) for p in ("http://", "https://", "ftp://", "www.")):
        return QrPayloadType.URL
    if _startswith_ascii_ci(cand, "BEGIN:VCARD"):
        return QrPayloadType.VCARD
    if _startswith_ascii_ci(cand, "MECARD:"):
        return QrPayloadType.MECARD
    if any(_startswith_ascii_ci(cand, p) for p in ("BEGIN:VEVENT", "BEGIN:VCALENDAR")):
        return QrPayloadType.VEVENT
    if _startswith_ascii_ci(cand, "mailto:") or _startswith_ascii_ci(cand, "MATMSG:"):
        return QrPayloadType.MAILTO
    if _startswith_ascii_ci(cand, "tel:"):
        return QrPayloadType.TEL
    if any(_startswith_ascii_ci(cand, p) for p in ("sms:", "smsto:")):
        return QrPayloadType.SMS
    if _startswith_ascii_ci(cand, "geo:"):
        return QrPayloadType.GEO

    return QrPayloadType.PLAIN_TEXT


def _lex_fields(
    body: str,
    *,
    scheme_label: str,
) -> tuple[list[tuple[str, str, bool]], list[str], str | None]:
    """Single-pass finite-state lexer for semicolon-delimited KEY:VALUE fields.

    Returns (fields, warnings, error_kind) where error_kind is None, "escape", or "field".
    Each field tuple is (normalized_upper_key, unescaped_value, had_escape).
    """
    raw_fields: list[tuple[str, str, bool]] = []
    warnings: list[str] = []

    key_chars: list[str] = []
    val_chars: list[str] = []
    seen_colon = False
    escaped = False
    field_had_escape = False
    saw_field_separator = False
    terminated_by_double_semi = False

    body_len = len(body)
    for i, ch in enumerate(body):
        if escaped:
            val_chars.append(ch)
            escaped = False
            field_had_escape = True
        elif ch == "\\":
            if seen_colon:
                escaped = True
            elif i == body_len - 1:
                return ([], warnings, "escape")
            else:
                return ([], warnings, "field")
        elif ch == ";":
            if not seen_colon and not key_chars:
                if saw_field_separator:
                    terminated_by_double_semi = True
                    trailing = body[i + 1 :]
                    if trailing.strip():
                        warnings.append(
                            "Se detectó contenido adicional después del terminador ';;' "
                            "y fue ignorado por seguridad."
                        )
                    break
                saw_field_separator = True
                continue
            if not seen_colon:
                return ([], warnings, "field")
            key = "".join(key_chars)
            if not _VALID_KEY_RE.fullmatch(key):
                return ([], warnings, "field")
            raw_fields.append((key.upper(), "".join(val_chars), field_had_escape))
            key_chars.clear()
            val_chars.clear()
            seen_colon = False
            field_had_escape = False
            saw_field_separator = True
        elif ch == ":" and not seen_colon:
            seen_colon = True
        elif seen_colon:
            val_chars.append(ch)
        else:
            key_chars.append(ch)

    if escaped:
        return ([], warnings, "escape")

    if not terminated_by_double_semi:
        if seen_colon or key_chars:
            if not seen_colon:
                return ([], warnings, "field")
            key = "".join(key_chars)
            if not _VALID_KEY_RE.fullmatch(key):
                return ([], warnings, "field")
            raw_fields.append((key.upper(), "".join(val_chars), field_had_escape))
        if raw_fields:
            warnings.append(
                f"Falta el terminador estándar ';;' al final del código QR {scheme_label}. "
                "Se procesó por compatibilidad."
            )

    return (raw_fields, warnings, None)


def _validate_password(
    password: str | None,
    security: SecurityType,
) -> tuple[KeyFormat | None, ParseErrorCode | None, str]:
    """Validate a password according to the effective SecurityType."""
    if security == SecurityType.OPEN:
        return (KeyFormat.NONE, None, "")

    if password is None or password == "":
        return (
            None,
            ParseErrorCode.ERR_MISSING_PASSWORD,
            f"La red de tipo {security.value} requiere una contraseña ('P:').",
        )

    if _has_forbidden_chars(password):
        return (
            None,
            ParseErrorCode.ERR_INVALID_PASSWORD_CHARS,
            "La contraseña contiene caracteres de control o sustitutos Unicode no permitidos.",
        )

    if security == SecurityType.WPA_PSK:
        if len(password) == 64 and _HEX_RE.fullmatch(password):
            return (KeyFormat.HEX_KEY, None, "")
        if 8 <= len(password) <= 63:
            if _is_printable_ascii(password):
                return (KeyFormat.PASSPHRASE, None, "")
            return (
                None,
                ParseErrorCode.ERR_INVALID_PASSWORD_CHARS,
                "La contraseña WPA/WPA2-PSK debe contener solo caracteres ASCII imprimibles "
                "(o una clave hexadecimal de 64 dígitos).",
            )
        return (
            None,
            ParseErrorCode.ERR_INVALID_PASSWORD_LENGTH,
            "La contraseña WPA/WPA2-PSK debe tener entre 8 y 63 caracteres ASCII "
            "(o exactamente 64 dígitos hexadecimales).",
        )

    if security == SecurityType.WPA3_SAE:
        if 1 <= len(password) <= 128:
            return (KeyFormat.PASSPHRASE, None, "")
        return (
            None,
            ParseErrorCode.ERR_INVALID_PASSWORD_LENGTH,
            "La contraseña WPA3-SAE debe tener entre 1 y 128 caracteres.",
        )

    if security == SecurityType.WEP:
        if len(password) in (10, 26):
            if _HEX_RE.fullmatch(password):
                return (KeyFormat.HEX_KEY, None, "")
            return (
                None,
                ParseErrorCode.ERR_INVALID_PASSWORD_CHARS,
                "Una clave WEP de 10 o 26 caracteres debe contener únicamente "
                "dígitos hexadecimales (0-9, A-F).",
            )
        if len(password) in (5, 13):
            if _is_printable_ascii(password):
                return (KeyFormat.PASSPHRASE, None, "")
            return (
                None,
                ParseErrorCode.ERR_INVALID_PASSWORD_CHARS,
                "Una clave WEP de 5 o 13 caracteres debe contener solo caracteres ASCII imprimibles.",
            )
        return (
            None,
            ParseErrorCode.ERR_INVALID_PASSWORD_LENGTH,
            "La clave WEP debe tener 5 o 13 caracteres ASCII, o 10 o 26 dígitos hexadecimales.",
        )

    return (KeyFormat.PASSPHRASE, None, "")


def _parse_dpp_payload(trimmed: str, raw_text: str) -> ParseResult:
    safe_preview = _make_safe_preview(raw_text, QrPayloadType.DPP_EASY_CONNECT)
    body = trimmed[4:]

    raw_fields, warnings, error_kind = _lex_fields(body, scheme_label="DPP")
    if error_kind is not None:
        return ParseResult(
            ok=False,
            payload_type=QrPayloadType.DPP_EASY_CONNECT,
            error_code=ParseErrorCode.ERR_INVALID_DPP_QR,
            message_es=(
                "El código QR Wi-Fi Easy Connect (DPP) tiene un formato inválido "
                "o una secuencia de escape incompleta."
            ),
            safe_preview=safe_preview,
        )

    field_map: dict[str, str] = {}
    for key, val, _had_esc in raw_fields:
        if key in field_map:
            safe_key = _sanitize_for_message(key)
            return ParseResult(
                ok=False,
                payload_type=QrPayloadType.DPP_EASY_CONNECT,
                error_code=ParseErrorCode.ERR_INVALID_DPP_QR,
                message_es=(
                    f"El código QR Wi-Fi Easy Connect (DPP) contiene el campo duplicado '{safe_key}:'."
                ),
                safe_preview=safe_preview,
            )
        if _has_forbidden_chars(val):
            return ParseResult(
                ok=False,
                payload_type=QrPayloadType.DPP_EASY_CONNECT,
                error_code=ParseErrorCode.ERR_INVALID_DPP_QR,
                message_es=(
                    "El código QR Wi-Fi Easy Connect (DPP) contiene caracteres de control "
                    "o sustitutos Unicode no permitidos."
                ),
                safe_preview=safe_preview,
            )
        field_map[key] = val

    raw_k = field_map.get("K", "")
    if not raw_k or not _is_valid_base64(raw_k):
        return ParseResult(
            ok=False,
            payload_type=QrPayloadType.DPP_EASY_CONNECT,
            error_code=ParseErrorCode.ERR_INVALID_DPP_QR,
            message_es=(
                "El código QR Wi-Fi Easy Connect (DPP) no incluye una clave pública ('K:') "
                "en formato Base64 válido."
            ),
            safe_preview=safe_preview,
        )

    channels = field_map.get("C") or None
    mac = field_map.get("M") or None
    information = field_map.get("I") or None
    version = field_map.get("V") or None
    host = field_map.get("H") or None

    if mac is not None and not _MAC_12HEX_RE.fullmatch(mac):
        warnings.append(
            "La dirección MAC ('M:') del código DPP no tiene exactamente 12 dígitos hexadecimales."
        )

    return ParseResult(
        ok=False,
        payload_type=QrPayloadType.DPP_EASY_CONNECT,
        credentials=None,
        dpp=DppPayload(
            public_key=raw_k,
            channels=channels,
            mac=mac,
            information=information,
            version=version,
            host=host,
        ),
        error_code=ParseErrorCode.ERR_DPP_NOT_DIRECT_WIFI,
        message_es=(
            "Este código QR es Wi-Fi Easy Connect (DPP) para aprovisionar dispositivos "
            "mediante clave pública y no incluye nombre de red (SSID) ni contraseña. "
            "En el celular, abre la opción estándar de compartir Wi-Fi o Zona Wi-Fi ('WIFI:')."
        ),
        safe_preview=safe_preview,
        warnings=warnings,
    )


def _parse_wifi_payload(trimmed: str, raw_text: str) -> ParseResult:
    safe_preview = _make_safe_preview(raw_text, QrPayloadType.WIFI)
    warnings: list[str] = []

    prefix = trimmed[:5]
    if prefix != "WIFI:":
        warnings.append(
            "El prefijo del código QR no está en mayúsculas canónicas ('WIFI:'). "
            "Se procesó por compatibilidad."
        )

    body = trimmed[5:]
    raw_fields, lex_warnings, error_kind = _lex_fields(body, scheme_label="Wi-Fi")
    warnings.extend(lex_warnings)

    if error_kind == "escape":
        return ParseResult(
            ok=False,
            payload_type=QrPayloadType.WIFI,
            error_code=ParseErrorCode.ERR_MALFORMED_ESCAPE,
            message_es=(
                "Secuencia de escape incompleta al final del código QR Wi-Fi "
                "(barra invertida '\\' sin carácter siguiente)."
            ),
            safe_preview=safe_preview,
        )

    if error_kind == "field":
        return ParseResult(
            ok=False,
            payload_type=QrPayloadType.WIFI,
            error_code=ParseErrorCode.ERR_MALFORMED_FIELD,
            message_es="Campo con formato inválido en el código QR Wi-Fi (se esperaba 'CLAVE:VALOR').",
            safe_preview=safe_preview,
        )

    field_map: dict[str, str] = {}
    escape_map: dict[str, bool] = {}
    for key, val, had_esc in raw_fields:
        if key in field_map:
            safe_key = _sanitize_for_message(key)
            return ParseResult(
                ok=False,
                payload_type=QrPayloadType.WIFI,
                error_code=ParseErrorCode.ERR_DUPLICATE_FIELD,
                message_es=(
                    f"Campo duplicado '{safe_key}:' en el código QR Wi-Fi; "
                    "rechazado para evitar ambigüedad."
                ),
                safe_preview=safe_preview,
            )
        field_map[key] = val
        escape_map[key] = had_esc
        if key not in _KNOWN_WIFI_KEYS:
            safe_key = _sanitize_for_message(key)
            warnings.append(
                f"Se ignoró el campo desconocido '{safe_key}:' en el código QR Wi-Fi."
            )

    # Step 4: SSID validation
    ssid = field_map.get("S", "")
    if not ssid:
        return ParseResult(
            ok=False,
            payload_type=QrPayloadType.WIFI,
            error_code=ParseErrorCode.ERR_MISSING_SSID,
            message_es="El código QR Wi-Fi no incluye el nombre de la red (campo 'S:').",
            safe_preview=safe_preview,
        )

    if _has_forbidden_chars(ssid):
        return ParseResult(
            ok=False,
            payload_type=QrPayloadType.WIFI,
            error_code=ParseErrorCode.ERR_INVALID_SSID_CHARS,
            message_es=(
                "El nombre de la red (SSID) contiene caracteres de control "
                "o sustitutos Unicode no permitidos."
            ),
            safe_preview=safe_preview,
        )

    ssid_byte_length = len(ssid.encode("utf-8"))
    if ssid_byte_length > 32:
        return ParseResult(
            ok=False,
            payload_type=QrPayloadType.WIFI,
            error_code=ParseErrorCode.ERR_SSID_TOO_LONG,
            message_es=(
                f"El nombre de la red (SSID) excede el límite IEEE 802.11 de 32 bytes UTF-8 "
                f"({ssid_byte_length}/32 bytes)."
            ),
            safe_preview=safe_preview,
        )

    has_leading_or_trailing_spaces = ssid[0].isspace() or ssid[-1].isspace()
    if has_leading_or_trailing_spaces:
        warnings.append(
            "El nombre de la red (SSID) tiene espacios al inicio o al final. "
            "Verifica que sea la red correcta."
        )

    has_bidi_chars = any(ch in _BIDI_AND_INVISIBLE_CHARS for ch in ssid)
    has_c1_or_line_sep_chars = any(_is_c1_or_line_sep(ch) for ch in ssid)
    has_bidi_or_invisible_chars = has_bidi_chars or has_c1_or_line_sep_chars
    display_ssid = "".join(
        f"[U+{ord(ch):04X}]"
        if (ch in _BIDI_AND_INVISIBLE_CHARS or _is_c1_or_line_sep(ch))
        else ch
        for ch in ssid
    )
    if has_bidi_chars:
        warnings.append(
            "El nombre de la red (SSID) contiene caracteres Unicode bidireccionales o invisibles "
            "que podrían usarse para suplantar otra red."
        )
    if has_c1_or_line_sep_chars:
        warnings.append(
            "El nombre de la red (SSID) contiene caracteres de control extendidos (C1) o "
            "separadores de línea Unicode que fueron escapados para visualización segura."
        )

    # Step 5: Security normalization (T:), transition disable (R:), SAE-PK (K:)
    raw_t = field_map.get("T", "")
    if _has_forbidden_chars(raw_t):
        return ParseResult(
            ok=False,
            payload_type=QrPayloadType.WIFI,
            error_code=ParseErrorCode.ERR_UNSUPPORTED_SECURITY_TYPE,
            message_es=(
                "El tipo de seguridad Wi-Fi ('T:') contiene caracteres de control "
                "o sustitutos Unicode no permitidos."
            ),
            safe_preview=safe_preview,
        )

    t_key = raw_t.upper() if raw_t.isascii() else ""
    if not raw_t.isascii() or t_key not in _SECURITY_MAP:
        safe_t = _sanitize_for_message(raw_t)
        return ParseResult(
            ok=False,
            payload_type=QrPayloadType.WIFI,
            error_code=ParseErrorCode.ERR_UNSUPPORTED_SECURITY_TYPE,
            message_es=f"Tipo de seguridad Wi-Fi no soportado: '{safe_t}'.",
            safe_preview=safe_preview,
        )

    security = _SECURITY_MAP[t_key]
    wpa3_only = security == SecurityType.WPA3_SAE

    transition_disable_mask = 0
    if "R" in field_map:
        raw_r = field_map["R"]
        parsed_mask = _parse_transition_disable_mask(raw_r)
        if parsed_mask is None:
            safe_r = _sanitize_for_message(raw_r)
            return ParseResult(
                ok=False,
                payload_type=QrPayloadType.WIFI,
                error_code=ParseErrorCode.ERR_INVALID_TRANSITION_DISABLE,
                message_es=(
                    f"Valor inválido en la máscara de transición WPA3 ('R:{safe_r}'). "
                    "Debe ser un entero sin signo de 32 bits (0 a 4294967295)."
                ),
                safe_preview=safe_preview,
            )
        transition_disable_mask = parsed_mask

        if transition_disable_mask & 1 and security in (
            SecurityType.WPA_PSK,
            SecurityType.WPA3_SAE,
        ):
            wpa3_only = True
            security = SecurityType.WPA3_SAE

        if transition_disable_mask & 2:
            if security in (SecurityType.WPA_PSK, SecurityType.WPA3_SAE):
                wpa3_only = True
                security = SecurityType.WPA3_SAE
            if "K" not in field_map:
                warnings.append(
                    "La máscara 'R:' exige WPA3 SAE-PK (bit 1), pero el código QR "
                    "no incluye la clave pública 'K:'."
                )

    sae_pk_public_key: str | None = None
    if "K" in field_map:
        raw_k = field_map["K"]
        if not _is_valid_base64(raw_k):
            return ParseResult(
                ok=False,
                payload_type=QrPayloadType.WIFI,
                error_code=ParseErrorCode.ERR_INVALID_SAEPK_KEY,
                message_es=(
                    "La clave pública WPA3 SAE-PK ('K:') no tiene un formato Base64 válido."
                ),
                safe_preview=safe_preview,
            )
        sae_pk_public_key = raw_k
        warnings.append(
            "El código QR incluye una clave pública WPA3 SAE-PK ('K:'). "
            "La fijación criptográfica SAE-PK depende del soporte del sistema operativo."
        )

    # Step 6: Auxiliary & unknown fields hygiene, H:, I:, and Enterprise (WPA_EAP)
    for aux_key, aux_val in field_map.items():
        if aux_key in ("S", "T", "P", "R", "K"):
            continue
        if _has_forbidden_chars(aux_val):
            safe_key = _sanitize_for_message(aux_key)
            return ParseResult(
                ok=False,
                payload_type=QrPayloadType.WIFI,
                error_code=ParseErrorCode.ERR_MALFORMED_FIELD,
                message_es=(
                    f"El campo '{safe_key}:' del código QR Wi-Fi contiene caracteres "
                    "de control o sustitutos Unicode no permitidos."
                ),
                safe_preview=safe_preview,
            )

    raw_h = field_map.get("H")
    raw_ph2 = field_map.get("PH2") or None
    eap_phase2: str | None = raw_ph2
    hidden = False

    if raw_h is None or raw_h == "":
        hidden = False
    elif raw_h.isascii() and raw_h.lower() == "true":
        hidden = True
        warnings.append(
            "Red oculta (H:true): guardar esta red hace que el dispositivo envíe solicitudes "
            "activas con el SSID, lo que puede permitir el rastreo de privacidad."
        )
    elif raw_h.isascii() and raw_h.lower() == "false":
        hidden = False
    else:
        hidden = False
        if security == SecurityType.WPA_EAP:
            if eap_phase2 is None:
                eap_phase2 = raw_h
                warnings.append(
                    "El campo no booleano 'H:' se interpretó como método EAP Fase 2 "
                    "por compatibilidad con ZXing."
                )
            else:
                warnings.append(
                    "Se ignoró el valor no booleano de 'H:' porque ya se especificó 'PH2:'."
                )
        else:
            safe_h = _sanitize_for_message(raw_h)
            warnings.append(
                f"Valor no booleano en 'H:' ('{safe_h}'); se asumió red visible (H:false)."
            )

    raw_i = field_map.get("I") or None
    eap_identity: str | None = None
    sae_password_id: str | None = None
    if security == SecurityType.WPA_EAP:
        eap_identity = raw_i
    elif security in (SecurityType.WPA_PSK, SecurityType.WPA3_SAE):
        sae_password_id = raw_i
    elif raw_i is not None:
        warnings.append("Se ignoró el campo 'I:' porque no aplica a redes abiertas o WEP.")

    if security == SecurityType.WPA_EAP:
        raw_p_eap = field_map.get("P", "")
        if raw_p_eap:
            if _has_forbidden_chars(raw_p_eap):
                return ParseResult(
                    ok=False,
                    payload_type=QrPayloadType.WIFI,
                    error_code=ParseErrorCode.ERR_INVALID_PASSWORD_CHARS,
                    message_es=(
                        "La contraseña contiene caracteres de control "
                        "o sustitutos Unicode no permitidos."
                    ),
                    safe_preview=safe_preview,
                )
            eap_password: str | None = raw_p_eap
            eap_key_format = KeyFormat.PASSPHRASE
        else:
            eap_password = None
            eap_key_format = KeyFormat.NONE

        if (
            not escape_map.get("S", False)
            and not escape_map.get("P", False)
            and (
                _PERCENT_ENCODED_RE.search(ssid) is not None
                or (eap_password is not None and _PERCENT_ENCODED_RE.search(eap_password) is not None)
            )
        ):
            warnings.append(
                "Se detectaron secuencias '%XX' en el SSID o contraseña; "
                "se conservaron literalmente según el estándar Android/iOS."
            )

        eap_cfg = EapConfig(
            method=field_map.get("E") or None,
            anonymous_identity=field_map.get("A") or None,
            identity=eap_identity,
            phase2_method=eap_phase2,
        )
        eap_creds = WifiCredentials(
            ssid=ssid,
            security=SecurityType.WPA_EAP,
            password=eap_password,
            key_format=eap_key_format,
            hidden=hidden,
            raw_security_tag=raw_t,
            transition_disable_mask=transition_disable_mask,
            wpa3_only=wpa3_only,
            sae_pk_public_key=sae_pk_public_key,
            sae_password_id=None,
            eap=eap_cfg,
            ssid_byte_length=ssid_byte_length,
            has_leading_or_trailing_spaces=has_leading_or_trailing_spaces,
            has_bidi_or_invisible_chars=has_bidi_or_invisible_chars,
            display_ssid=display_ssid,
            warnings=list(warnings),
        )
        return ParseResult(
            ok=False,
            payload_type=QrPayloadType.WIFI,
            credentials=eap_creds,
            dpp=None,
            error_code=ParseErrorCode.ERR_ENTERPRISE_UNSUPPORTED,
            message_es=(
                "Las redes Wi-Fi empresariales (WPA2/WPA3-Enterprise / 802.1X) no admiten "
                "conexión automática directa desde este lector. Usa los parámetros extraídos "
                "para configurarla manualmente en tu sistema."
            ),
            safe_preview=safe_preview,
            warnings=list(eap_creds.warnings),
        )

    if any(k in field_map for k in ("E", "A", "PH2")):
        warnings.append(
            "Se ignoraron los campos empresariales (E/A/PH2) en una red Wi-Fi no empresarial."
        )

    # Step 7: Password validation
    raw_p = field_map.get("P")
    if security == SecurityType.OPEN:
        if raw_p and _has_forbidden_chars(raw_p):
            return ParseResult(
                ok=False,
                payload_type=QrPayloadType.WIFI,
                error_code=ParseErrorCode.ERR_INVALID_PASSWORD_CHARS,
                message_es=(
                    "La contraseña contiene caracteres de control "
                    "o sustitutos Unicode no permitidos."
                ),
                safe_preview=safe_preview,
            )
        if t_key == "OWE":
            warnings.append(
                "Red abierta con cifrado oportunista (OWE): no requiere contraseña, "
                "pero verifica que sea la red legítima."
            )
        else:
            warnings.append(
                "Red Wi-Fi abierta sin cifrado: el tráfico no está protegido por contraseña."
            )
        if raw_p:
            warnings.append(
                "El código QR indica una red abierta, pero incluía un campo 'P:'; "
                "la contraseña fue ignorada."
            )
        password: str | None = None
        key_format = KeyFormat.NONE
    else:
        validated_key_format, pw_err_code, pw_err_msg = _validate_password(raw_p, security)
        if pw_err_code is not None or validated_key_format is None:
            return ParseResult(
                ok=False,
                payload_type=QrPayloadType.WIFI,
                error_code=pw_err_code,
                message_es=pw_err_msg,
                safe_preview=safe_preview,
            )
        password = raw_p
        key_format = validated_key_format
        if security == SecurityType.WEP:
            warnings.append(
                "Seguridad WEP obsoleta e insegura: se recomienda actualizar la red a WPA2 o WPA3."
            )

    if (
        not escape_map.get("S", False)
        and not escape_map.get("P", False)
        and (
            _PERCENT_ENCODED_RE.search(ssid) is not None
            or (password is not None and _PERCENT_ENCODED_RE.search(password) is not None)
        )
    ):
        warnings.append(
            "Se detectaron secuencias '%XX' en el SSID o contraseña; "
            "se conservaron literalmente según el estándar Android/iOS."
        )

    creds = WifiCredentials(
        ssid=ssid,
        security=security,
        password=password,
        key_format=key_format,
        hidden=hidden,
        raw_security_tag=raw_t,
        transition_disable_mask=transition_disable_mask,
        wpa3_only=wpa3_only,
        sae_pk_public_key=sae_pk_public_key,
        sae_password_id=sae_password_id,
        eap=None,
        ssid_byte_length=ssid_byte_length,
        has_leading_or_trailing_spaces=has_leading_or_trailing_spaces,
        has_bidi_or_invisible_chars=has_bidi_or_invisible_chars,
        display_ssid=display_ssid,
        warnings=list(warnings),
    )

    return ParseResult(
        ok=True,
        payload_type=QrPayloadType.WIFI,
        credentials=creds,
        dpp=None,
        error_code=None,
        message_es=f"Red Wi-Fi detectada: '{display_ssid}' ({security.value}).",
        safe_preview=safe_preview,
        warnings=list(warnings),
    )


def parse_qr_payload(raw_text: str) -> ParseResult:
    """Parse and validate a raw decoded QR string into a structured ParseResult."""
    payload_type = classify_qr_payload(raw_text)

    if payload_type == QrPayloadType.EMPTY:
        return ParseResult(
            ok=False,
            payload_type=QrPayloadType.EMPTY,
            error_code=ParseErrorCode.ERR_EMPTY_PAYLOAD,
            message_es="El código QR está vacío o solo contiene espacios en blanco.",
            safe_preview="",
        )

    trimmed = _trim_outer_envelope(raw_text)

    if payload_type == QrPayloadType.WIFI:
        return _parse_wifi_payload(trimmed, raw_text)

    if payload_type == QrPayloadType.DPP_EASY_CONNECT:
        return _parse_dpp_payload(trimmed, raw_text)

    label_es = _NON_WIFI_LABELS_ES.get(payload_type, "contenido no Wi-Fi")
    return ParseResult(
        ok=False,
        payload_type=payload_type,
        error_code=ParseErrorCode.ERR_NOT_WIFI_QR,
        message_es=(
            f"El código QR no es una red Wi-Fi (se detectó: {label_es}). "
            "No se realizó ninguna acción automática."
        ),
        safe_preview=_make_safe_preview(raw_text, payload_type),
    )


def serialize_wifi_uri(
    ssid: str,
    security: SecurityType,
    password: str | None = None,
    hidden: bool = False,
    transition_disable_mask: int = 0,
) -> str:
    """Serialize Wi-Fi parameters into a canonical ZXing/WFA WIFI: URI string.

    Raises ValueError on invalid SSID, control/surrogate characters, invalid or
    unsupported security (WPA_EAP), invalid transition_disable_mask, or invalid
    password for the effective security mode.
    """
    if not isinstance(security, SecurityType):
        raise ValueError("El tipo de seguridad debe ser un valor válido de SecurityType.")

    if not ssid:
        raise ValueError("El nombre de la red (SSID) no puede estar vacío.")
    if _has_forbidden_chars(ssid):
        raise ValueError(
            "El nombre de la red (SSID) contiene caracteres de control "
            "o sustitutos Unicode no permitidos."
        )
    if len(ssid.encode("utf-8")) > 32:
        raise ValueError(
            "El nombre de la red (SSID) excede el límite IEEE 802.11 de 32 bytes UTF-8."
        )

    if (
        isinstance(transition_disable_mask, bool)
        or not isinstance(transition_disable_mask, int)
        or transition_disable_mask < 0
        or transition_disable_mask > _MAX_TRANSITION_DISABLE_MASK
    ):
        raise ValueError(
            "La máscara de transición (transition_disable_mask) debe ser un entero sin signo "
            "de 32 bits (0 a 4294967295)."
        )

    if security == SecurityType.WPA_EAP:
        raise ValueError(
            "La serialización de códigos QR empresariales (WPA_EAP) no está soportada."
        )

    if password is not None and _has_forbidden_chars(password):
        raise ValueError(
            "La contraseña contiene caracteres de control o sustitutos Unicode no permitidos."
        )

    if security != SecurityType.OPEN:
        effective_security = (
            SecurityType.WPA3_SAE
            if security == SecurityType.WPA_PSK and (transition_disable_mask & 3) != 0
            else security
        )
        _key_fmt, pw_err_code, pw_err_msg = _validate_password(password, effective_security)
        if pw_err_code is not None:
            raise ValueError(pw_err_msg)

    t_tag = _CANONICAL_T_TAG.get(security)
    if t_tag is None:
        raise ValueError(f"Tipo de seguridad no soportado para serialización: {security!r}.")

    parts: list[str] = [f"T:{t_tag}"]
    if transition_disable_mask > 0:
        parts.append(f"R:{transition_disable_mask}")
    parts.append(f"S:{_escape_wifi_value(ssid)}")
    if security != SecurityType.OPEN and password is not None:
        parts.append(f"P:{_escape_wifi_value(password)}")
    if hidden:
        parts.append("H:true")

    return "WIFI:" + ";".join(parts) + ";;"


__all__ = [
    "classify_qr_payload",
    "parse_qr_payload",
    "redact_wifi_payload",
    "serialize_wifi_uri",
]
