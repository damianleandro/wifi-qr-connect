"""Unit tests for multi-pass QR decoder and canonical Wi-Fi QR generator."""

from __future__ import annotations

import io

import pytest
import qrcode
from PIL import Image, ImageEnhance, ImageFilter, ImageOps

from wifi_qr_connect.models import ParseErrorCode, QrPayloadType, SecurityType
from wifi_qr_connect.qr.decoder import decode_qr_image, decode_qr_pil
from wifi_qr_connect.qr.generator import generate_wifi_qr_png


def _make_qr_pil(payload: str, *, dark_mode: bool = False, box_size: int = 8) -> Image.Image:
    qr = qrcode.QRCode(version=None, box_size=box_size, border=4)
    qr.add_data(payload.encode("utf-8"), optimize=0)
    qr.make(fit=True)
    fill = "#FFFFFF" if dark_mode else "#000000"
    back = "#121212" if dark_mode else "#FFFFFF"
    return qr.make_image(fill_color=fill, back_color=back).convert("RGB")


def _pil_to_png(img: Image.Image) -> bytes:
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


@pytest.mark.unit
class TestQrGenerator:
    def test_generate_wpa_psk_roundtrip(self) -> None:
        png, uri = generate_wifi_qr_png(
            ssid="Café ’ iPhone ☕",
            security=SecurityType.WPA_PSK,
            password=r'Pass;with:special\chars,"ok"',
            hidden=True,
        )
        assert png.startswith(b"\x89PNG\r\n\x1a\n")
        assert uri.startswith("WIFI:")
        res = decode_qr_image(png)
        assert res.found is True
        assert res.payload_type == QrPayloadType.WIFI
        assert res.parse_result is not None
        assert res.parse_result.ok is True
        creds = res.parse_result.credentials
        assert creds is not None
        assert creds.ssid == "Café ’ iPhone ☕"
        assert creds.security == SecurityType.WPA_PSK
        assert creds.password == r'Pass;with:special\chars,"ok"'
        assert creds.hidden is True
        assert len(res.corners) == 4

    def test_generate_dark_mode_roundtrip(self) -> None:
        png, uri = generate_wifi_qr_png(
            ssid="DarkPhoneNet",
            security=SecurityType.WPA3_SAE,
            password="sae-password-123",
            dark_mode=True,
        )
        assert "T:SAE" in uri
        img = Image.open(io.BytesIO(png))
        # Corner pixel in quiet zone must be dark (#121212)
        assert img.getpixel((2, 2)) == (18, 18, 18)
        res = decode_qr_image(png)
        assert res.found is True
        assert res.parse_result is not None and res.parse_result.credentials is not None
        assert res.parse_result.credentials.ssid == "DarkPhoneNet"
        assert res.parse_result.credentials.security == SecurityType.WPA3_SAE

    def test_generate_open_network(self) -> None:
        png, uri = generate_wifi_qr_png(ssid="Invitados", security=SecurityType.OPEN)
        assert "T:nopass" in uri
        assert "P:" not in uri
        res = decode_qr_image(png)
        assert res.found is True
        assert res.parse_result is not None and res.parse_result.credentials is not None
        assert res.parse_result.credentials.security == SecurityType.OPEN
        assert res.parse_result.credentials.password is None

    def test_generate_rejects_invalid_params(self) -> None:
        with pytest.raises(ValueError):
            generate_wifi_qr_png(ssid="", security=SecurityType.OPEN)
        with pytest.raises(ValueError):
            generate_wifi_qr_png(ssid="Net", security=SecurityType.WPA_PSK, password="short")
        with pytest.raises(ValueError):
            generate_wifi_qr_png(ssid="Net", security=SecurityType.OPEN, box_size=0)
        with pytest.raises(ValueError):
            generate_wifi_qr_png(ssid="Net", security=SecurityType.OPEN, border=-1)


@pytest.mark.unit
class TestQrDecoder:
    def test_decode_rotated_blurry_low_contrast_small_and_inverted(self) -> None:
        payload = "WIFI:T:WPA;S:MiCelular5G;P:ClaveSegura2026;;"
        base = _make_qr_pil(payload, box_size=8)

        # Rotated 15 degrees on white background
        rotated = base.rotate(15, expand=True, fillcolor=(255, 255, 255))
        res_rot = decode_qr_pil(rotated)
        assert res_rot.found and res_rot.parse_result and res_rot.parse_result.ok
        assert res_rot.parse_result.credentials is not None
        assert res_rot.parse_result.credentials.ssid == "MiCelular5G"

        # Blurry
        blurred = base.filter(ImageFilter.GaussianBlur(radius=1.5))
        res_blur = decode_qr_pil(blurred)
        assert res_blur.found and res_blur.parse_result and res_blur.parse_result.ok

        # Low contrast
        low_c = ImageEnhance.Contrast(base).enhance(0.25)
        res_lc = decode_qr_pil(low_c)
        assert res_lc.found and res_lc.parse_result and res_lc.parse_result.ok

        # Dark-mode inverted
        inverted = ImageOps.invert(base)
        res_inv = decode_qr_pil(inverted)
        assert res_inv.found and res_inv.parse_result and res_inv.parse_result.ok

        # Small in frame (QR occupies small region of a larger 800x600 canvas)
        canvas = Image.new("RGB", (800, 600), (240, 240, 240))
        small_qr = base.resize((130, 130), Image.Resampling.NEAREST)
        canvas.paste(small_qr, (335, 235))
        res_small = decode_qr_pil(canvas)
        assert res_small.found and res_small.parse_result and res_small.parse_result.ok
        assert res_small.image_width == 800 and res_small.image_height == 600
        assert len(res_small.corners) == 4
        for pt in res_small.corners:
            assert 0 <= pt.x <= 800 and 0 <= pt.y <= 600

    def test_decode_transparent_rgba_qr(self) -> None:
        base = _make_qr_pil("WIFI:T:nopass;S:CafeAbierto;;").convert("RGBA")
        # Turn white pixels transparent
        px = base.load()
        assert px is not None
        for y in range(base.height):
            for x in range(base.width):
                r, g, b, _ = px[x, y]
                if r > 200 and g > 200 and b > 200:
                    px[x, y] = (255, 255, 255, 0)
        res = decode_qr_image(_pil_to_png(base))
        assert res.found and res.parse_result and res.parse_result.ok

    def test_decode_non_wifi_url_and_dpp(self) -> None:
        url_qr = _make_qr_pil("https://example.com/login")
        res_url = decode_qr_pil(url_qr)
        assert res_url.found is True
        assert res_url.payload_type == QrPayloadType.URL
        assert res_url.error_code == ParseErrorCode.ERR_NOT_WIFI_QR
        assert res_url.parse_result is not None and res_url.parse_result.ok is False

        dpp_qr = _make_qr_pil("DPP:C:81/1;M:001122334455;K:MDkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDIgAD;;")
        res_dpp = decode_qr_pil(dpp_qr)
        assert res_dpp.found is True
        assert res_dpp.payload_type == QrPayloadType.DPP_EASY_CONNECT
        assert res_dpp.error_code == ParseErrorCode.ERR_DPP_NOT_DIRECT_WIFI

    def test_decode_blank_empty_and_corrupted_images(self) -> None:
        blank = Image.new("RGB", (320, 240), (255, 255, 255))
        res_blank = decode_qr_image(_pil_to_png(blank))
        assert res_blank.found is False
        assert res_blank.image_width == 320 and res_blank.image_height == 240

        res_empty = decode_qr_image(b"")
        assert res_empty.found is False

        res_corrupt = decode_qr_image(b"\x89PNG\r\n\x1a\ncorrupted-bytes-here")
        assert res_corrupt.found is False
        assert "válido" in res_corrupt.message_es

    def test_decode_fast_mode(self) -> None:
        png, _ = generate_wifi_qr_png(
            ssid="FastCamNet",
            security=SecurityType.WPA_PSK,
            password="FastPassword1",
            dark_mode=True,
        )
        res = decode_qr_image(png, fast_mode=True)
        assert res.found is True
        assert res.parse_result is not None and res.parse_result.ok is True
        assert res.parse_result.credentials is not None
        assert res.parse_result.credentials.ssid == "FastCamNet"
