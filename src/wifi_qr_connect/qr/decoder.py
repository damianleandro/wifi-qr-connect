"""Multi-pass QR image decoder (zxing-cpp primary + Pillow recovery + pyzbar fallback)."""

from __future__ import annotations

import io
from dataclasses import dataclass
from typing import Any

import zxingcpp
from PIL import Image, ImageFilter, ImageOps, UnidentifiedImageError

from wifi_qr_connect.models import (
    Point,
    QrDecodeResult,
    QrPayloadType,
)
from wifi_qr_connect.qr.parser import parse_qr_payload

_pyzbar: Any = None
try:
    from pyzbar import pyzbar as _pyzbar_mod

    _pyzbar = _pyzbar_mod
except Exception:  # pragma: no cover - optional native fallback
    _pyzbar = None

MAX_IMAGE_BYTES = 15 * 1024 * 1024  # 15 MiB
MAX_IMAGE_PIXELS = 25_000_000  # 25 MP decompression-bomb guard


@dataclass(frozen=True)
class _RawDetection:
    text: str
    corners: list[Point]
    decoder_used: str


def _flatten_to_rgb(image: Image.Image) -> Image.Image:
    """Convert any PIL image to RGB, compositing transparency onto white."""
    if image.mode in ("RGBA", "LA") or (image.mode == "P" and "transparency" in image.info):
        rgba = image.convert("RGBA")
        background = Image.new("RGBA", rgba.size, (255, 255, 255, 255))
        composited = Image.alpha_composite(background, rgba)
        return composited.convert("RGB")
    if image.mode != "RGB":
        return image.convert("RGB")
    return image


def _extract_zxing_text(result: Any) -> str:
    raw_bytes = getattr(result, "bytes", b"")
    if raw_bytes:
        try:
            return bytes(raw_bytes).decode("utf-8")
        except UnicodeDecodeError:
            pass
    text = getattr(result, "text", "")
    return str(text)


def _clamp_corners(
    corners: list[Point],
    width: int,
    height: int,
    scale_x: float = 1.0,
    scale_y: float = 1.0,
) -> list[Point]:
    out: list[Point] = []
    max_x = float(max(width, 0))
    max_y = float(max(height, 0))
    for pt in corners:
        x = min(max(pt.x * scale_x, 0.0), max_x)
        y = min(max(pt.y * scale_y, 0.0), max_y)
        out.append(Point(x=round(x, 2), y=round(y, 2)))
    return out


def _extract_zxing_corners(
    result: Any,
    orig_w: int,
    orig_h: int,
    scale_x: float = 1.0,
    scale_y: float = 1.0,
) -> list[Point]:
    pos = getattr(result, "position", None)
    if pos is None:
        return []
    raw_pts = [
        Point(x=float(pos.top_left.x), y=float(pos.top_left.y)),
        Point(x=float(pos.top_right.x), y=float(pos.top_right.y)),
        Point(x=float(pos.bottom_right.x), y=float(pos.bottom_right.y)),
        Point(x=float(pos.bottom_left.x), y=float(pos.bottom_left.y)),
    ]
    return _clamp_corners(raw_pts, orig_w, orig_h, scale_x=scale_x, scale_y=scale_y)


def _decode_with_zxing(
    img: Image.Image,
    *,
    orig_w: int,
    orig_h: int,
    decoder_label: str,
    scale_x: float = 1.0,
    scale_y: float = 1.0,
) -> list[_RawDetection]:
    try:
        results = zxingcpp.read_barcodes(
            img,
            formats=zxingcpp.BarcodeFormats(zxingcpp.BarcodeFormat.QRCode),
            try_invert=True,
            try_rotate=True,
            try_downscale=True,
            text_mode=zxingcpp.TextMode.Plain,
        )
    except Exception:
        return []

    detections: list[_RawDetection] = []
    for res in results:
        if not getattr(res, "valid", True):
            continue
        text = _extract_zxing_text(res)
        corners = _extract_zxing_corners(
            res,
            orig_w,
            orig_h,
            scale_x=scale_x,
            scale_y=scale_y,
        )
        detections.append(_RawDetection(text=text, corners=corners, decoder_used=decoder_label))
    return detections


def _decode_with_pyzbar(
    img: Image.Image,
    *,
    orig_w: int,
    orig_h: int,
    decoder_label: str,
    scale_x: float = 1.0,
    scale_y: float = 1.0,
) -> list[_RawDetection]:
    if _pyzbar is None:
        return []
    try:
        symbols = [_pyzbar.ZBarSymbol.QRCODE]
        results = _pyzbar.decode(img, symbols=symbols)
    except Exception:
        return []

    detections: list[_RawDetection] = []
    for item in results:
        raw_data = getattr(item, "data", b"")
        try:
            text = raw_data.decode("utf-8")
        except UnicodeDecodeError:
            text = raw_data.decode("latin-1", errors="replace")

        polygon = getattr(item, "polygon", None) or []
        if len(polygon) >= 4:
            raw_pts = [Point(x=float(p.x), y=float(p.y)) for p in polygon[:4]]
        else:
            rect = getattr(item, "rect", None)
            if rect is not None:
                raw_pts = [
                    Point(x=float(rect.left), y=float(rect.top)),
                    Point(x=float(rect.left + rect.width), y=float(rect.top)),
                    Point(x=float(rect.left + rect.width), y=float(rect.top + rect.height)),
                    Point(x=float(rect.left), y=float(rect.top + rect.height)),
                ]
            else:
                raw_pts = []

        corners = _clamp_corners(raw_pts, orig_w, orig_h, scale_x=scale_x, scale_y=scale_y)
        detections.append(_RawDetection(text=text, corners=corners, decoder_used=decoder_label))
    return detections


def _pick_best_detection(
    detections: list[_RawDetection],
    orig_w: int,
    orig_h: int,
) -> QrDecodeResult:
    """Choose the highest-priority QR detection (WIFI > DPP > first decoded)."""
    parsed_pairs = [(det, parse_qr_payload(det.text)) for det in detections]

    chosen_det, chosen_parse = parsed_pairs[0]
    for det, parsed in parsed_pairs:
        if parsed.payload_type == QrPayloadType.WIFI and parsed.ok:
            chosen_det, chosen_parse = det, parsed
            break
    else:
        for det, parsed in parsed_pairs:
            if parsed.payload_type == QrPayloadType.WIFI:
                chosen_det, chosen_parse = det, parsed
                break
        else:
            for det, parsed in parsed_pairs:
                if parsed.payload_type == QrPayloadType.DPP_EASY_CONNECT:
                    chosen_det, chosen_parse = det, parsed
                    break

    return QrDecodeResult(
        found=True,
        payload_type=chosen_parse.payload_type,
        parse_result=chosen_parse,
        corners=chosen_det.corners,
        image_width=orig_w,
        image_height=orig_h,
        decoder_used=chosen_det.decoder_used,
        error_code=chosen_parse.error_code,
        message_es=chosen_parse.message_es,
    )


def _otsu_threshold(gray: Image.Image) -> int:
    """Compute Otsu binarization threshold for a grayscale Pillow image."""
    hist = gray.histogram()
    total = sum(hist)
    if total == 0:
        return 128

    sum_total = sum(i * h for i, h in enumerate(hist))
    sum_bg = 0.0
    weight_bg = 0
    max_var = -1.0
    best_thresh = 128

    for t in range(256):
        weight_bg += hist[t]
        if weight_bg == 0:
            continue
        weight_fg = total - weight_bg
        if weight_fg == 0:
            break
        sum_bg += t * hist[t]
        mean_bg = sum_bg / weight_bg
        mean_fg = (sum_total - sum_bg) / weight_fg
        var_between = float(weight_bg) * float(weight_fg) * (mean_bg - mean_fg) ** 2
        if var_between > max_var:
            max_var = var_between
            best_thresh = t
    return best_thresh


def decode_qr_pil(image: Image.Image, *, fast_mode: bool = False) -> QrDecodeResult:
    """Decode a QR code from a PIL Image using a multi-pass recovery pipeline."""
    orig_w, orig_h = image.size
    if orig_w <= 0 or orig_h <= 0:
        return QrDecodeResult(
            found=False,
            payload_type=QrPayloadType.EMPTY,
            image_width=0,
            image_height=0,
            message_es="La imagen no tiene dimensiones válidas.",
        )

    if orig_w * orig_h > MAX_IMAGE_PIXELS:
        return QrDecodeResult(
            found=False,
            payload_type=QrPayloadType.EMPTY,
            image_width=orig_w,
            image_height=orig_h,
            message_es="La imagen excede la resolución máxima permitida.",
        )

    rgb = _flatten_to_rgb(image)

    # Pass 1: Direct zxing-cpp (handles normal, inverted, rotated, downscaled)
    detections = _decode_with_zxing(
        rgb,
        orig_w=orig_w,
        orig_h=orig_h,
        decoder_label="zxing-cpp",
    )
    if detections:
        return _pick_best_detection(detections, orig_w, orig_h)

    gray = rgb.convert("L")
    auto_gray = ImageOps.autocontrast(gray, cutoff=1)

    # Lightweight contrast recovery even in fast_mode (rescues glare/low-contrast webcam frames)
    detections = _decode_with_zxing(
        auto_gray,
        orig_w=orig_w,
        orig_h=orig_h,
        decoder_label="zxing-cpp:autocontrast",
    )
    if detections:
        return _pick_best_detection(detections, orig_w, orig_h)

    if fast_mode:
        # Fast pyzbar fallback on autocontrasted grayscale & inverted grayscale
        for variant, label in (
            (auto_gray, "pyzbar"),
            (ImageOps.invert(auto_gray), "pyzbar:inverted"),
        ):
            detections = _decode_with_pyzbar(
                variant,
                orig_w=orig_w,
                orig_h=orig_h,
                decoder_label=label,
            )
            if detections:
                return _pick_best_detection(detections, orig_w, orig_h)

        return QrDecodeResult(
            found=False,
            payload_type=QrPayloadType.EMPTY,
            image_width=orig_w,
            image_height=orig_h,
            message_es="No se detectó ningún código QR en la imagen.",
        )

    # Pass 2: Full Pillow preprocessing recovery (anti-moiré, sharpen, binarization, scale)
    blurred_ac = ImageOps.autocontrast(gray.filter(ImageFilter.GaussianBlur(radius=1.0)), cutoff=1)
    sharpened_ac = ImageOps.autocontrast(
        gray.filter(ImageFilter.UnsharpMask(radius=2, percent=180, threshold=3)),
        cutoff=1,
    )
    threshold = _otsu_threshold(auto_gray)
    binary = auto_gray.point(lambda px: 255 if px > threshold else 0)

    pass2_variants: list[tuple[Image.Image, str]] = [
        (blurred_ac, "zxing-cpp:anti-moire"),
        (sharpened_ac, "zxing-cpp:unsharp"),
        (binary, "zxing-cpp:otsu"),
        (ImageOps.invert(auto_gray), "zxing-cpp:inverted"),
    ]
    for variant, label in pass2_variants:
        detections = _decode_with_zxing(
            variant,
            orig_w=orig_w,
            orig_h=orig_h,
            decoder_label=label,
        )
        if detections:
            return _pick_best_detection(detections, orig_w, orig_h)

    # Pass 2b: Upscaling for small-in-frame or blurred QRs
    max_dim = max(orig_w, orig_h)
    if max_dim <= 1400:
        scale = 2.0 if max_dim <= 1000 else 1.5
        up_w = int(round(orig_w * scale))
        up_h = int(round(orig_h * scale))
        upscaled = auto_gray.resize((up_w, up_h), Image.Resampling.BICUBIC)
        upscaled_sharp = ImageOps.autocontrast(
            upscaled.filter(ImageFilter.UnsharpMask(radius=2, percent=200, threshold=2)),
            cutoff=1,
        )
        sx = orig_w / float(up_w)
        sy = orig_h / float(up_h)
        for variant, label in (
            (upscaled, "zxing-cpp:upscaled"),
            (upscaled_sharp, "zxing-cpp:upscaled-unsharp"),
        ):
            detections = _decode_with_zxing(
                variant,
                orig_w=orig_w,
                orig_h=orig_h,
                decoder_label=label,
                scale_x=sx,
                scale_y=sy,
            )
            if detections:
                return _pick_best_detection(detections, orig_w, orig_h)

    # Pass 2c: Downscaling for very high-resolution screen photos with moiré
    if max_dim > 1600:
        ratio = 1000.0 / float(max_dim)
        dn_w = max(1, int(round(orig_w * ratio)))
        dn_h = max(1, int(round(orig_h * ratio)))
        downscaled = blurred_ac.resize((dn_w, dn_h), Image.Resampling.LANCZOS)
        sx = orig_w / float(dn_w)
        sy = orig_h / float(dn_h)
        detections = _decode_with_zxing(
            downscaled,
            orig_w=orig_w,
            orig_h=orig_h,
            decoder_label="zxing-cpp:downscaled",
            scale_x=sx,
            scale_y=sy,
        )
        if detections:
            return _pick_best_detection(detections, orig_w, orig_h)

    # Pass 3: pyzbar fallback (normal, inverted, preprocessed, upscaled)
    pyzbar_variants: list[tuple[Image.Image, str, float, float]] = [
        (gray, "pyzbar", 1.0, 1.0),
        (ImageOps.invert(gray), "pyzbar:inverted", 1.0, 1.0),
        (auto_gray, "pyzbar:autocontrast", 1.0, 1.0),
        (ImageOps.invert(auto_gray), "pyzbar:autocontrast-inverted", 1.0, 1.0),
        (sharpened_ac, "pyzbar:unsharp", 1.0, 1.0),
        (binary, "pyzbar:otsu", 1.0, 1.0),
    ]
    if max_dim <= 1200:
        up_w2 = orig_w * 2
        up_h2 = orig_h * 2
        up_gray = auto_gray.resize((up_w2, up_h2), Image.Resampling.BICUBIC)
        pyzbar_variants.append((up_gray, "pyzbar:upscaled", 0.5, 0.5))
        pyzbar_variants.append((ImageOps.invert(up_gray), "pyzbar:upscaled-inverted", 0.5, 0.5))

    for variant, label, sx, sy in pyzbar_variants:
        detections = _decode_with_pyzbar(
            variant,
            orig_w=orig_w,
            orig_h=orig_h,
            decoder_label=label,
            scale_x=sx,
            scale_y=sy,
        )
        if detections:
            return _pick_best_detection(detections, orig_w, orig_h)

    return QrDecodeResult(
        found=False,
        payload_type=QrPayloadType.EMPTY,
        image_width=orig_w,
        image_height=orig_h,
        message_es="No se detectó ningún código QR en la imagen.",
    )


def decode_qr_image(image_bytes: bytes, *, fast_mode: bool = False) -> QrDecodeResult:
    """Decode a QR code from raw encoded image bytes (PNG, JPEG, WebP, etc.)."""
    if not image_bytes:
        return QrDecodeResult(
            found=False,
            payload_type=QrPayloadType.EMPTY,
            message_es="No se recibieron datos de imagen.",
        )

    if len(image_bytes) > MAX_IMAGE_BYTES:
        return QrDecodeResult(
            found=False,
            payload_type=QrPayloadType.EMPTY,
            message_es="La imagen excede el tamaño máximo permitido (15 MB).",
        )

    prev_max_pixels = Image.MAX_IMAGE_PIXELS
    Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
    try:
        with Image.open(io.BytesIO(image_bytes)) as opened:
            opened.load()
            transposed = ImageOps.exif_transpose(opened)
            return decode_qr_pil(transposed, fast_mode=fast_mode)
    except Image.DecompressionBombError:
        return QrDecodeResult(
            found=False,
            payload_type=QrPayloadType.EMPTY,
            message_es="La imagen es demasiado grande y fue rechazada por seguridad.",
        )
    except (UnidentifiedImageError, OSError, ValueError, SyntaxError):
        return QrDecodeResult(
            found=False,
            payload_type=QrPayloadType.EMPTY,
            message_es=(
                "No se pudo leer la imagen. Verifica que sea un archivo PNG, JPG o WebP válido."
            ),
        )
    finally:
        Image.MAX_IMAGE_PIXELS = prev_max_pixels


__all__ = ["decode_qr_image", "decode_qr_pil"]
