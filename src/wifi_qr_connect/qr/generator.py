"""Canonical Wi-Fi QR code PNG generator."""

from __future__ import annotations

import io

import qrcode
from qrcode.constants import ERROR_CORRECT_M

from wifi_qr_connect.models import SecurityType
from wifi_qr_connect.qr.parser import serialize_wifi_uri


def generate_wifi_qr_png(
    ssid: str,
    security: SecurityType,
    password: str | None = None,
    hidden: bool = False,
    *,
    dark_mode: bool = False,
    box_size: int = 10,
    border: int = 4,
    transition_disable_mask: int = 0,
) -> tuple[bytes, str]:
    """Generate a genuine scannable PNG Wi-Fi QR code and its canonical WIFI: URI.

    Returns ``(png_bytes, wifi_uri)``.
    Raises ``ValueError`` if Wi-Fi parameters or rendering dimensions are invalid.
    """
    if isinstance(box_size, bool) or not isinstance(box_size, int) or not (1 <= box_size <= 40):
        raise ValueError("El tamaño de módulo (box_size) debe ser un entero entre 1 y 40.")
    if isinstance(border, bool) or not isinstance(border, int) or not (0 <= border <= 20):
        raise ValueError("El margen (border) debe ser un entero entre 0 y 20.")

    wifi_uri = serialize_wifi_uri(
        ssid=ssid,
        security=security,
        password=password,
        hidden=hidden,
        transition_disable_mask=transition_disable_mask,
    )

    qr = qrcode.QRCode(
        version=None,
        error_correction=ERROR_CORRECT_M,
        box_size=box_size,
        border=border,
    )
    # Explicit UTF-8 byte mode preserves curly apostrophes (U+2019), accents, emojis, and spaces
    qr.add_data(wifi_uri.encode("utf-8"), optimize=0)
    qr.make(fit=True)

    fill_color = "#FFFFFF" if dark_mode else "#000000"
    back_color = "#121212" if dark_mode else "#FFFFFF"
    img = qr.make_image(fill_color=fill_color, back_color=back_color).convert("RGB")

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue(), wifi_uri


__all__ = ["generate_wifi_qr_png"]
