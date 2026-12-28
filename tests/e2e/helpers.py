"""Opaque-box E2E test helpers for Conector Wi-Fi por QR (`wifi-qr-connect`).

STRICT OPAQUE-BOX RULE:
This module MUST NEVER import `wifi_qr_connect` or inspect `src/`.
It provides:
1. Pure-Python Pillow BT.601 YUV420p (`.y4m`) fake-webcam video generation & verification.
2. Real QR PNG/JPEG/WebP image generation (`qrcode` explicit Byte mode) & 7 deterministic transforms.
3. Independent QR decoding (`zxingcpp` -> `pyzbar` -> `ctypes` `libzbar.so.0` fallback with inverted retry).
4. Subprocess lifecycle management for `python -m wifi_qr_connect serve` (seekable log files, no pipe deadlocks).
5. `E2EApiClient` with automatic CSRF (`X-Session-Token`) & loopback `Origin` headers + negative-test overrides.
6. CLI subprocess runner (`run_cli`) supporting both `python -m wifi_qr_connect` and `wifi-qr-connect`.
7. Resilient Playwright UI locator & workflow library aligned with `TEST_INFRA.md`.
"""

from __future__ import annotations

import contextlib
import ctypes
import glob
import io
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, TYPE_CHECKING, Any

from PIL import Image, ImageEnhance, ImageFilter, ImageOps

if TYPE_CHECKING:
    from playwright.sync_api import BrowserContext, Locator, Page


# ---------------------------------------------------------------------------
# 1. Real QR Code Generation & Deterministic Image Transforms
# ---------------------------------------------------------------------------

_EC_LEVEL_NAMES = ("L", "M", "Q", "H")


def _resolve_qrcode_ec(error_correction: str | int) -> int:
    import qrcode.constants

    if isinstance(error_correction, int):
        return error_correction
    mapping = {
        "L": qrcode.constants.ERROR_CORRECT_L,
        "M": qrcode.constants.ERROR_CORRECT_M,
        "Q": qrcode.constants.ERROR_CORRECT_Q,
        "H": qrcode.constants.ERROR_CORRECT_H,
    }
    key = error_correction.upper()
    if key not in mapping:
        raise ValueError(f"Unsupported error_correction {error_correction!r}; expected one of {_EC_LEVEL_NAMES}")
    return mapping[key]


def make_qr_image(
    payload: str,
    *,
    box_size: int = 10,
    border: int = 4,
    error_correction: str | int = "M",
    fill_color: str = "black",
    back_color: str = "white",
) -> Image.Image:
    """Generate a genuine QR code PIL RGB image using explicit UTF-8 Byte mode (`optimize=0`).

    Using `payload.encode("utf-8")` with `optimize=0` guarantees verbatim preservation of
    UTF-8 BOM (`\\ufeff`), iOS curly apostrophes (U+2019), emojis, BiDi controls, spaces,
    and control characters.
    """
    import qrcode

    qr = qrcode.QRCode(
        version=None,
        error_correction=_resolve_qrcode_ec(error_correction),
        box_size=box_size,
        border=border,
    )
    qr.add_data(payload.encode("utf-8"), optimize=0)
    qr.make(fit=True)
    img = qr.make_image(fill_color=fill_color, back_color=back_color)
    return img.convert("RGB")


def image_to_png_bytes(img: Image.Image) -> bytes:
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def image_to_jpeg_bytes(img: Image.Image, quality: int = 85) -> bytes:
    buf = io.BytesIO()
    img.convert("RGB").save(buf, format="JPEG", quality=quality)
    return buf.getvalue()


def image_to_webp_bytes(img: Image.Image, quality: int = 90) -> bytes:
    buf = io.BytesIO()
    img.convert("RGB").save(buf, format="WEBP", quality=quality)
    return buf.getvalue()


def dark_mode_invert(img: Image.Image) -> Image.Image:
    """Invert RGB pixels (white QR modules on black background, simulating dark-mode phone screen)."""
    return ImageOps.invert(img.convert("RGB"))


def rotate_image(
    img: Image.Image,
    angle: float,
    *,
    fill: tuple[int, int, int] = (255, 255, 255),
) -> Image.Image:
    """Rotate image counter-clockwise by `angle` degrees, expanding canvas and preserving quiet zone."""
    return img.convert("RGB").rotate(
        angle,
        resample=Image.Resampling.BICUBIC,
        expand=True,
        fillcolor=fill,
    )


def gaussian_blur(img: Image.Image, radius: float = 1.5) -> Image.Image:
    """Apply Gaussian blur simulating slightly out-of-focus camera or OLED moire."""
    return img.convert("RGB").filter(ImageFilter.GaussianBlur(radius=radius))


def low_contrast(img: Image.Image, factor: float = 0.35) -> Image.Image:
    """Reduce contrast simulating glossy phone screen glare."""
    return ImageEnhance.Contrast(img.convert("RGB")).enhance(factor)


def small_in_frame(
    img: Image.Image,
    *,
    canvas_size: tuple[int, int] = (1280, 720),
    qr_fraction: float = 0.28,
    bg: tuple[int, int, int] = (210, 210, 210),
) -> Image.Image:
    """Place a NEAREST-resized QR centered inside a larger frame (simulating distant phone)."""
    cw, ch = canvas_size
    target = max(64, int(min(cw, ch) * qr_fraction))
    resized = img.convert("RGB").resize((target, target), Image.Resampling.NEAREST)
    canvas = Image.new("RGB", (cw, ch), bg)
    canvas.paste(resized, ((cw - target) // 2, (ch - target) // 2))
    return canvas


def blank_image(
    size: tuple[int, int] = (640, 480),
    color: tuple[int, int, int] = (235, 235, 235),
) -> Image.Image:
    """Create a valid RGB image containing no QR code."""
    return Image.new("RGB", size, color)


def corrupted_bytes() -> bytes:
    """Return deterministic truncated/corrupted PNG bytes for negative upload tests."""
    return b"\x89PNG\r\n\x1a\nCORRUPTED_TRUNCATED_IMAGE_BYTES"


def make_qr_png(
    payload: str,
    *,
    box_size: int = 10,
    border: int = 4,
    error_correction: str | int = "M",
    dark_mode: bool = False,
    rotate_deg: float = 0.0,
    blur_radius: float = 0.0,
    low_contrast_factor: float | None = None,
    small_frame_size: tuple[int, int] | None = None,
    small_qr_fraction: float = 0.28,
    fill_color: str = "black",
    back_color: str = "white",
    fmt: str = "PNG",
) -> bytes:
    """Generate encoded QR image bytes with optional deterministic distortions."""
    img = make_qr_image(
        payload,
        box_size=box_size,
        border=border,
        error_correction=error_correction,
        fill_color=fill_color,
        back_color=back_color,
    )
    if dark_mode:
        img = dark_mode_invert(img)
    if rotate_deg:
        fill_rgb = (0, 0, 0) if dark_mode else (255, 255, 255)
        img = rotate_image(img, rotate_deg, fill=fill_rgb)
    if blur_radius > 0:
        img = gaussian_blur(img, radius=blur_radius)
    if low_contrast_factor is not None:
        img = low_contrast(img, factor=low_contrast_factor)
    if small_frame_size is not None:
        bg = (24, 24, 24) if dark_mode else (210, 210, 210)
        img = small_in_frame(img, canvas_size=small_frame_size, qr_fraction=small_qr_fraction, bg=bg)

    upper = fmt.upper()
    if upper == "PNG":
        return image_to_png_bytes(img)
    if upper in ("JPG", "JPEG"):
        return image_to_jpeg_bytes(img)
    if upper == "WEBP":
        return image_to_webp_bytes(img)
    raise ValueError(f"Unsupported image format: {fmt!r}")


# ---------------------------------------------------------------------------
# 2. Pure-Python Pillow BT.601 YUV420p (.y4m) Generator & Validator
# ---------------------------------------------------------------------------


def pil_to_i420_bytes(img: Image.Image) -> bytes:
    """Convert a PIL Image to full-range BT.601 YUV420p planar bytes matching `C420jpeg`."""
    rgb = img.convert("RGB")
    w, h = rgb.size
    if w <= 0 or h <= 0 or w % 2 != 0 or h % 2 != 0:
        raise ValueError(f"Y4M dimensions must be positive even integers, got {w}x{h}")
    y_band, cb_band, cr_band = rgb.convert("YCbCr").split()
    y_bytes = y_band.tobytes()
    cb_bytes = cb_band.resize((w // 2, h // 2), Image.Resampling.BILINEAR).tobytes()
    cr_bytes = cr_band.resize((w // 2, h // 2), Image.Resampling.BILINEAR).tobytes()
    payload = y_bytes + cb_bytes + cr_bytes
    expected = (w * h * 3) // 2
    if len(payload) != expected:
        raise AssertionError(f"Unexpected I420 payload length {len(payload)} != {expected}")
    return payload


def frame_qr_on_canvas(
    qr_img: Image.Image,
    *,
    width: int = 640,
    height: int = 480,
    dark_mode: bool = False,
    qr_fraction: float = 0.75,
) -> Image.Image:
    """Center a crisp NEAREST-scaled QR image on a `width x height` RGB canvas."""
    if width <= 0 or height <= 0 or width % 2 != 0 or height % 2 != 0:
        raise ValueError(f"Canvas dimensions must be positive even integers, got {width}x{height}")
    bg = (18, 18, 18) if dark_mode else (255, 255, 255)
    target = int(min(width, height) * qr_fraction)
    resized = qr_img.convert("RGB").resize((target, target), Image.Resampling.NEAREST)
    canvas = Image.new("RGB", (width, height), bg)
    canvas.paste(resized, ((width - target) // 2, (height - target) // 2))
    return canvas


def write_y4m_from_images(
    images: Sequence[Image.Image],
    output_path: Path,
    *,
    fps: int = 10,
) -> Path:
    """Write a sequence of equally sized even-dimension RGB PIL Images to a `.y4m` file."""
    if not images:
        raise ValueError("write_y4m_from_images requires at least one image")
    if fps < 1:
        raise ValueError(f"fps must be >= 1, got {fps}")
    width, height = images[0].size
    if width <= 0 or height <= 0 or width % 2 != 0 or height % 2 != 0:
        raise ValueError(f"Y4M dimensions must be positive even integers, got {width}x{height}")
    header = f"YUV4MPEG2 W{width} H{height} F{fps}:1 Ip A1:1 C420jpeg\n".encode("ascii")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("wb") as fh:
        fh.write(header)
        for img in images:
            if img.size != (width, height):
                raise ValueError(f"All frames must match {width}x{height}, got {img.size}")
            fh.write(b"FRAME\n")
            fh.write(pil_to_i420_bytes(img))
    return output_path


def write_qr_y4m(
    payload: str,
    output_path: Path,
    *,
    dark_mode: bool = False,
    width: int = 640,
    height: int = 480,
    fps: int = 10,
    num_frames: int = 30,
    error_correction: str | int = "M",
) -> Path:
    """Generate a real QR code centered on a `640x480` YUV420p `.y4m` video file for Chromium."""
    if num_frames < 1:
        raise ValueError(f"num_frames must be >= 1, got {num_frames}")
    if fps < 1:
        raise ValueError(f"fps must be >= 1, got {fps}")
    qr_img = make_qr_image(payload, error_correction=error_correction)
    if dark_mode:
        qr_img = dark_mode_invert(qr_img)
    canvas = frame_qr_on_canvas(qr_img, width=width, height=height, dark_mode=dark_mode)
    frame_blob = b"FRAME\n" + pil_to_i420_bytes(canvas)
    header = f"YUV4MPEG2 W{width} H{height} F{fps}:1 Ip A1:1 C420jpeg\n".encode("ascii")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("wb") as fh:
        fh.write(header)
        for _ in range(num_frames):
            fh.write(frame_blob)
    return output_path


def png_to_y4m(
    qr_png_bytes: bytes,
    output_path: Path,
    *,
    width: int = 640,
    height: int = 480,
    fps: int = 10,
    num_frames: int = 30,
    background_rgb: tuple[int, int, int] = (255, 255, 255),
) -> Path:
    """Embed a PNG image centered into a YUV420p (`C420jpeg`) `.y4m` video file."""
    if num_frames < 1:
        raise ValueError(f"num_frames must be >= 1, got {num_frames}")
    if fps < 1:
        raise ValueError(f"fps must be >= 1, got {fps}")
    if width <= 0 or height <= 0 or width % 2 != 0 or height % 2 != 0:
        raise ValueError(f"Y4M dimensions must be positive even integers, got {width}x{height}")
    qr_img = Image.open(io.BytesIO(qr_png_bytes)).convert("RGB")
    target = int(min(width, height) * 0.75)
    qr_resized = qr_img.resize((target, target), Image.Resampling.NEAREST)
    canvas = Image.new("RGB", (width, height), background_rgb)
    canvas.paste(qr_resized, ((width - target) // 2, (height - target) // 2))
    frame_blob = b"FRAME\n" + pil_to_i420_bytes(canvas)
    header = f"YUV4MPEG2 W{width} H{height} F{fps}:1 Ip A1:1 C420jpeg\n".encode("ascii")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("wb") as fh:
        fh.write(header)
        for _ in range(num_frames):
            fh.write(frame_blob)
    return output_path


def parse_y4m_metadata(y4m_path: Path) -> dict[str, Any]:
    """Independently parse & validate a `.y4m` file's header, frame markers, and exact byte length."""
    data = y4m_path.read_bytes()
    nl_idx = data.find(b"\n")
    if nl_idx == -1:
        raise ValueError("Y4M file missing header newline")
    header_bytes = data[: nl_idx + 1]
    header_line = header_bytes[:-1].decode("ascii")
    tokens = header_line.split(" ")
    if not tokens or tokens[0] != "YUV4MPEG2":
        raise ValueError(f"Invalid Y4M magic header: {header_line!r}")

    tags: dict[str, str] = {}
    for tok in tokens[1:]:
        if tok:
            tags[tok[0]] = tok[1:]

    if "W" not in tags or "H" not in tags:
        raise ValueError(f"Y4M header missing required W or H tag: {header_line!r}")
    width = int(tags["W"])
    height = int(tags["H"])
    if width <= 0 or height <= 0 or width % 2 != 0 or height % 2 != 0:
        raise ValueError(f"Y4M dimensions must be positive even integers, got {width}x{height}")
    frame_payload_size = (width * height * 3) // 2

    pos = nl_idx + 1
    frame_count = 0
    while pos < len(data):
        if data[pos : pos + 6] != b"FRAME\n":
            raise ValueError(f"Expected b'FRAME\\n' at offset {pos}, got {data[pos : pos + 6]!r}")
        pos += 6
        end = pos + frame_payload_size
        if end > len(data):
            raise ValueError(f"Truncated frame {frame_count}: expected {frame_payload_size} bytes")
        pos = end
        frame_count += 1

    expected_size = len(header_bytes) + frame_count * (6 + frame_payload_size)
    if len(data) != expected_size:
        raise ValueError(f"Trailing bytes in Y4M: {len(data)} != {expected_size}")

    return {
        "header": header_bytes,
        "header_len": len(header_bytes),
        "width": width,
        "height": height,
        "fps": tags.get("F", ""),
        "interlace": tags.get("I", ""),
        "aspect": tags.get("A", ""),
        "colorspace": tags.get("C", ""),
        "frame_count": frame_count,
        "frame_payload_size": frame_payload_size,
        "file_size": len(data),
    }


def extract_y4m_frame_luma(y4m_path: Path, frame_index: int = 0) -> Image.Image:
    """Extract frame `frame_index`'s Y (luma) plane as a grayscale PIL Image (`'L'`)."""
    meta = parse_y4m_metadata(y4m_path)
    if frame_index < 0 or frame_index >= meta["frame_count"]:
        raise IndexError(f"frame_index {frame_index} out of range (frame_count={meta['frame_count']})")
    data = y4m_path.read_bytes()
    stride = 6 + meta["frame_payload_size"]
    frame_start = meta["header_len"] + frame_index * stride + 6
    y_len = meta["width"] * meta["height"]
    y_plane = data[frame_start : frame_start + y_len]
    return Image.frombytes("L", (meta["width"], meta["height"]), y_plane)


# ---------------------------------------------------------------------------
# 3. Independent QR Decoder (zxingcpp -> pyzbar -> ctypes libzbar.so.0)
# ---------------------------------------------------------------------------


def _decode_with_ctypes_libzbar(gray_img: Image.Image) -> str | None:
    lib = ctypes.CDLL("libzbar.so.0")

    lib.zbar_image_scanner_create.argtypes = []
    lib.zbar_image_scanner_create.restype = ctypes.c_void_p
    lib.zbar_image_scanner_destroy.argtypes = [ctypes.c_void_p]
    lib.zbar_image_scanner_destroy.restype = None
    lib.zbar_image_scanner_set_config.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
    ]
    lib.zbar_image_scanner_set_config.restype = ctypes.c_int

    lib.zbar_image_create.argtypes = []
    lib.zbar_image_create.restype = ctypes.c_void_p
    lib.zbar_image_destroy.argtypes = [ctypes.c_void_p]
    lib.zbar_image_destroy.restype = None
    lib.zbar_image_set_format.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
    lib.zbar_image_set_format.restype = None
    lib.zbar_image_set_size.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_uint]
    lib.zbar_image_set_size.restype = None
    lib.zbar_image_set_data.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_ulong,
        ctypes.c_void_p,
    ]
    lib.zbar_image_set_data.restype = None

    lib.zbar_scan_image.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    lib.zbar_scan_image.restype = ctypes.c_int
    lib.zbar_image_first_symbol.argtypes = [ctypes.c_void_p]
    lib.zbar_image_first_symbol.restype = ctypes.c_void_p
    lib.zbar_symbol_get_data.argtypes = [ctypes.c_void_p]
    lib.zbar_symbol_get_data.restype = ctypes.c_void_p
    lib.zbar_symbol_get_data_length.argtypes = [ctypes.c_void_p]
    lib.zbar_symbol_get_data_length.restype = ctypes.c_uint

    width, height = gray_img.size
    raw_bytes = gray_img.tobytes()
    raw_buf = ctypes.create_string_buffer(raw_bytes, len(raw_bytes))

    scanner = lib.zbar_image_scanner_create()
    zimg = lib.zbar_image_create()
    try:
        lib.zbar_image_scanner_set_config(scanner, 0, 0, 1)
        lib.zbar_image_set_format(zimg, 0x30303859)  # 'Y800'
        lib.zbar_image_set_size(zimg, width, height)
        lib.zbar_image_set_data(zimg, ctypes.addressof(raw_buf), len(raw_bytes), None)
        rc = lib.zbar_scan_image(scanner, zimg)
        if rc <= 0:
            return None
        sym = lib.zbar_image_first_symbol(zimg)
        if not sym:
            return None
        data_ptr = lib.zbar_symbol_get_data(sym)
        data_len = lib.zbar_symbol_get_data_length(sym)
        if not data_ptr:
            return None
        decoded_bytes = ctypes.string_at(data_ptr, data_len)
        return decoded_bytes.decode("utf-8")
    finally:
        if zimg:
            lib.zbar_image_destroy(zimg)
        if scanner:
            lib.zbar_image_scanner_destroy(scanner)


def independent_decode_qr(image_or_bytes: Image.Image | bytes) -> str | None:
    """Independently decode a QR code without importing `wifi_qr_connect`.

    Tries:
    1. `zxingcpp` (with `try_invert=True`, `try_rotate=True`, `text_mode=TextMode.Plain`)
    2. `pyzbar` (normal + inverted retry)
    3. `ctypes` `libzbar.so.0` (normal + inverted retry)
    """
    if isinstance(image_or_bytes, (bytes, bytearray)):
        img = Image.open(io.BytesIO(image_or_bytes))
    else:
        img = image_or_bytes

    # 1. zxingcpp (TextMode.Plain preserves control chars like \x00, \x1b, \x7f verbatim)
    try:
        import zxingcpp  # type: ignore[import-not-found]

        barcodes = zxingcpp.read_barcodes(
            img,
            formats=zxingcpp.BarcodeFormat.QRCode,
            try_invert=True,
            try_rotate=True,
            text_mode=zxingcpp.TextMode.Plain,
        )
        if barcodes:
            return str(barcodes[0].text)
    except ImportError:
        pass

    # 2. pyzbar
    try:
        from pyzbar import pyzbar  # type: ignore[import-not-found]

        for candidate in (img, ImageOps.invert(img.convert("RGB"))):
            results = pyzbar.decode(candidate)
            if results:
                return bytes(results[0].data).decode("utf-8")
    except ImportError:
        pass

    # 3. Direct ctypes libzbar.so.0 fallback
    gray = img.convert("L")
    for candidate in (gray, ImageOps.invert(gray)):
        decoded = _decode_with_ctypes_libzbar(candidate)
        if decoded is not None:
            return decoded

    return None


# ---------------------------------------------------------------------------
# 4. Server Subprocess Lifecycle Manager
# ---------------------------------------------------------------------------


def find_free_port(host: str = "127.0.0.1") -> int:
    """Bind an ephemeral TCP port on `host` and return it."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])


_META_TOKEN_PATTERNS = (
    re.compile(
        r"""<meta[^>]*\bname\s*=\s*["']session-token["'][^>]*\bcontent\s*=\s*["']([^"']+)["']""",
        re.IGNORECASE,
    ),
    re.compile(
        r"""<meta[^>]*\bcontent\s*=\s*["']([^"']+)["'][^>]*\bname\s*=\s*["']session-token["']""",
        re.IGNORECASE,
    ),
)


def extract_session_token(html: str) -> str:
    """Extract `<meta name="session-token" content="...">` from root HTML."""
    for pattern in _META_TOKEN_PATTERNS:
        match = pattern.search(html)
        if match and match.group(1).strip():
            return match.group(1).strip()
    raise RuntimeError("Missing or empty <meta name='session-token'> in GET / HTML response")


def _pread_all(fh: IO[str]) -> str:
    """Read entire seekable file via `os.pread` without mutating the shared kernel file offset."""
    fh.flush()
    fd = fh.fileno()
    chunks: list[bytes] = []
    offset = 0
    while True:
        chunk = os.pread(fd, 65536, offset)
        if not chunk:
            break
        chunks.append(chunk)
        offset += len(chunk)
    return b"".join(chunks).decode("utf-8", errors="replace")


@dataclass
class RunningServer:
    host: str
    port: int
    base_url: str
    session_token: str
    backend: str
    sim_scenario: str
    process: subprocess.Popen[str]
    cmd: list[str]
    _stdout_file: IO[str] = field(repr=False)
    _stderr_file: IO[str] = field(repr=False)

    def read_logs(self) -> tuple[str, str]:
        """Read full captured server stdout/stderr via `os.pread` without mutating child offsets."""
        return _pread_all(self._stdout_file), _pread_all(self._stderr_file)

    def close_log_files(self) -> None:
        for fh in (self._stdout_file, self._stderr_file):
            with contextlib.suppress(Exception):
                fh.close()


def start_server_subprocess(
    *,
    backend: str = "simulated",
    sim_scenario: str = "internet_ok",
    host: str = "127.0.0.1",
    startup_timeout: float = 15.0,
) -> RunningServer:
    """Launch `python -m wifi_qr_connect serve` on an ephemeral loopback port and wait until ready."""
    import httpx

    port = find_free_port(host)
    base_url = f"http://{host}:{port}"
    cmd = [
        sys.executable,
        "-m",
        "wifi_qr_connect",
        "serve",
        "--host",
        host,
        "--port",
        str(port),
        "--backend",
        backend,
        "--sim-scenario",
        sim_scenario,
        "--no-open",
    ]
    env = {**os.environ, "PYTHONUNBUFFERED": "1"}
    stdout_fh = tempfile.TemporaryFile(mode="w+", encoding="utf-8", errors="replace")  # noqa: SIM115
    stderr_fh = tempfile.TemporaryFile(mode="w+", encoding="utf-8", errors="replace")  # noqa: SIM115
    proc = subprocess.Popen(
        cmd,
        stdout=stdout_fh,
        stderr=stderr_fh,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
    )

    deadline = time.monotonic() + startup_timeout
    ready = False
    try:
        with httpx.Client(base_url=base_url, timeout=2.0) as client:
            while time.monotonic() < deadline:
                rc = proc.poll()
                if rc is not None:
                    raise RuntimeError(
                        f"Server exited early (rc={rc}) for cmd={cmd!r}\n"
                        f"STDOUT:\n{_pread_all(stdout_fh)}\nSTDERR:\n{_pread_all(stderr_fh)}"
                    )
                try:
                    resp = client.get("/api/system/status")
                    if resp.status_code == 200:
                        ready = True
                        break
                except (httpx.ConnectError, httpx.ReadTimeout, OSError):
                    pass
                time.sleep(0.1)

            if not ready:
                raise TimeoutError(
                    f"Server did not become ready at {base_url} within {startup_timeout}s.\n"
                    f"STDOUT:\n{_pread_all(stdout_fh)}\nSTDERR:\n{_pread_all(stderr_fh)}"
                )

            root_resp = client.get("/")
            if root_resp.status_code != 200:
                raise RuntimeError(f"GET / returned HTTP {root_resp.status_code}")
            session_token = extract_session_token(root_resp.text)
    except Exception:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3.0)
        stdout_fh.close()
        stderr_fh.close()
        raise

    return RunningServer(
        host=host,
        port=port,
        base_url=base_url,
        session_token=session_token,
        backend=backend,
        sim_scenario=sim_scenario,
        process=proc,
        cmd=cmd,
        _stdout_file=stdout_fh,
        _stderr_file=stderr_fh,
    )


def stop_server_subprocess(server: RunningServer) -> None:
    """Terminate the running server subprocess cleanly and close its log temp files."""
    proc = server.process
    try:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3.0)
    finally:
        server.close_log_files()


# ---------------------------------------------------------------------------
# 5. HTTP REST API Client & Response Helpers
# ---------------------------------------------------------------------------

_DEFAULT: Any = object()


def collect_warnings(parse_result: dict[str, Any]) -> list[str]:
    """Aggregate warnings from both `parse_result.warnings` and `parse_result.credentials.warnings`."""
    warnings: list[str] = list(parse_result.get("warnings") or [])
    creds = parse_result.get("credentials")
    if isinstance(creds, dict):
        warnings.extend(creds.get("warnings") or [])
    return warnings


class E2EApiClient:
    """Thin `httpx` client attaching `X-Session-Token` and loopback `Origin` by default.

    Pass `token=None` / `origin=None` (or custom strings) to test CSRF/Origin rejections.
    """

    def __init__(self, base_url: str, session_token: str, timeout: float = 15.0) -> None:
        import httpx

        self.base_url = base_url.rstrip("/")
        self.session_token = session_token
        self._client = httpx.Client(base_url=self.base_url, timeout=timeout)

    def _headers(
        self,
        *,
        token: Any = _DEFAULT,
        origin: Any = _DEFAULT,
        extra: dict[str, str] | None = None,
    ) -> dict[str, str]:
        headers: dict[str, str] = {}
        tok = self.session_token if token is _DEFAULT else token
        orig = self.base_url if origin is _DEFAULT else origin
        if tok is not None:
            headers["X-Session-Token"] = str(tok)
        if orig is not None:
            headers["Origin"] = str(orig)
        if extra:
            headers.update(extra)
        return headers

    def get(self, path: str, *, headers: dict[str, str] | None = None) -> Any:
        return self._client.get(path, headers=headers)

    def post_json(
        self,
        path: str,
        payload: dict[str, Any],
        *,
        token: Any = _DEFAULT,
        origin: Any = _DEFAULT,
        extra_headers: dict[str, str] | None = None,
    ) -> Any:
        return self._client.post(
            path,
            json=payload,
            headers=self._headers(token=token, origin=origin, extra=extra_headers),
        )

    def post_raw(
        self,
        path: str,
        content: bytes | str,
        *,
        content_type: str = "application/json",
        token: Any = _DEFAULT,
        origin: Any = _DEFAULT,
        extra_headers: dict[str, str] | None = None,
    ) -> Any:
        merged = {"Content-Type": content_type}
        if extra_headers:
            merged.update(extra_headers)
        return self._client.post(
            path,
            content=content,
            headers=self._headers(token=token, origin=origin, extra=merged),
        )

    def post_image(
        self,
        path: str,
        image_bytes: bytes,
        *,
        filename: str = "qr.png",
        content_type: str = "image/png",
        field_name: str = "file",
        token: Any = _DEFAULT,
        origin: Any = _DEFAULT,
        extra_headers: dict[str, str] | None = None,
    ) -> Any:
        return self._client.post(
            path,
            files={field_name: (filename, image_bytes, content_type)},
            headers=self._headers(token=token, origin=origin, extra=extra_headers),
        )

    def delete(
        self,
        path: str,
        *,
        token: Any = _DEFAULT,
        origin: Any = _DEFAULT,
        extra_headers: dict[str, str] | None = None,
    ) -> Any:
        return self._client.delete(
            path,
            headers=self._headers(token=token, origin=origin, extra=extra_headers),
        )

    def scan_payload(
        self,
        payload: str,
        *,
        endpoint: str = "/api/scan/image",
        **qr_kwargs: Any,
    ) -> tuple[Any, dict[str, Any]]:
        """Encode `payload` into a real QR image and POST it to `endpoint`."""
        fmt = str(qr_kwargs.get("fmt", "PNG")).upper()
        ext_map = {"PNG": ("qr.png", "image/png"), "JPEG": ("qr.jpg", "image/jpeg"), "JPG": ("qr.jpg", "image/jpeg"), "WEBP": ("qr.webp", "image/webp")}
        filename, content_type = ext_map.get(fmt, ("qr.png", "image/png"))
        img_bytes = make_qr_png(payload, **qr_kwargs)
        resp = self.post_image(endpoint, img_bytes, filename=filename, content_type=content_type)
        body = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {}
        return resp, body

    def reset_history(self) -> None:
        resp = self.delete("/api/history")
        assert resp.status_code == 200, f"Failed to reset history: {resp.status_code} {resp.text}"

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> E2EApiClient:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


# ---------------------------------------------------------------------------
# 6. CLI Subprocess Runner
# ---------------------------------------------------------------------------


@dataclass
class CliRunResult:
    returncode: int
    stdout: str
    stderr: str
    cmd: list[str]


def _resolve_cli_binary() -> str:
    candidate = Path(sys.executable).parent / "wifi-qr-connect"
    if candidate.exists() and os.access(candidate, os.X_OK):
        return str(candidate)
    found = shutil.which("wifi-qr-connect")
    if found:
        return found
    raise FileNotFoundError(f"wifi-qr-connect console script not found near {sys.executable}")


def run_cli(
    args: Sequence[str],
    *,
    use_console_script: bool = False,
    stdin_text: str | None = None,
    timeout: float = 20.0,
    cwd: Path | str | None = None,
    env: dict[str, str] | None = None,
) -> CliRunResult:
    """Invoke the product CLI via real subprocess (`python -m wifi_qr_connect` or `wifi-qr-connect`)."""
    if use_console_script:
        cmd = [_resolve_cli_binary(), *args]
    else:
        cmd = [sys.executable, "-m", "wifi_qr_connect", *args]
    run_env = {**os.environ, "PYTHONUNBUFFERED": "1", **(env or {})}
    proc = subprocess.run(
        cmd,
        input=stdin_text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        cwd=str(cwd) if cwd else None,
        env=run_env,
        check=False,
    )
    return CliRunResult(
        returncode=proc.returncode,
        stdout=proc.stdout,
        stderr=proc.stderr,
        cmd=cmd,
    )


# ---------------------------------------------------------------------------
# 7. Resilient Playwright UI Locators & Workflow Helpers (`TEST_INFRA.md` §4)
# ---------------------------------------------------------------------------


def resolve_chromium_executable(playwright_obj: Any) -> str | None:
    """Locate preinstalled Chromium if the venv's Playwright revision differs from `/opt/ms-playwright`."""
    default_path = Path(playwright_obj.chromium.executable_path)
    if default_path.exists():
        return None
    for pattern in (
        "/opt/ms-playwright/chromium-*/chrome-linux*/chrome",
        "/opt/ms-playwright/chromium_headless_shell-*/chrome-*/chrome-headless-shell",
    ):
        matches = sorted(glob.glob(pattern), reverse=True)
        if matches:
            return matches[0]
    if Path("/usr/bin/google-chrome").exists():
        return "/usr/bin/google-chrome"
    return None


def resilient(root: Page | Locator, testid: str, *fallbacks: Locator) -> Locator:
    """Return a Playwright `.or_()` union of `data-testid` and fallbacks.

    Note: Playwright `.or_().first` selects by DOM document order, NOT argument priority.
    Prefer `prefer_testid()` (for mounted elements) or `resolve_preferred()` (for async elements)
    whenever an ancestor or earlier sibling could otherwise shadow `data-testid`.
    """
    loc = root.get_by_test_id(testid)
    for fb in fallbacks:
        loc = loc.or_(fb)
    return loc


def prefer_testid(root: Page | Locator, testid: str, *fallbacks: Locator) -> Locator:
    """Strictly prefer `[data-testid="<testid>"]` if present in `root`, else fall back via `.or_()`.

    Eliminates Playwright `.or_().first` DOM-order hijacking (ancestors or earlier sibling `<button>` tabs)
    when `data-testid` is mounted, while retaining `data-testid` in the fallback union when `count() == 0`
    so Playwright auto-retries match elements that mount asynchronously.
    """
    primary = root.get_by_test_id(testid)
    if primary.count() > 0:
        return primary.first
    return resilient(root, testid, *fallbacks).first


def resolve_preferred(
    root: Page | Locator,
    testid: str,
    *fallbacks: Locator,
    timeout: float = 10_000,
) -> Locator:
    """Wait until either `data-testid` or a fallback is visible, strictly preferring `data-testid`."""
    from playwright.sync_api import expect

    primary = root.get_by_test_id(testid)
    if primary.count() > 0:
        expect(primary.first).to_be_visible(timeout=timeout)
        return primary.first
    combined = resilient(root, testid, *fallbacks)
    expect(combined.first).to_be_visible(timeout=timeout)
    if primary.count() > 0 and primary.first.is_visible():
        return primary.first
    return combined.first


def tab_locator(page: Page, kind: str) -> Locator:
    patterns = {
        "camera": ("tab-camera", re.compile(r"c[aá]mara", re.I)),
        "upload": ("tab-upload", re.compile(r"subir|imagen|archivo|captura", re.I)),
        "generate": ("tab-generate", re.compile(r"generar", re.I)),
    }
    testid, rx = patterns[kind]
    return prefer_testid(
        page,
        testid,
        page.get_by_role("tab", name=rx),
        page.locator("nav, header, [role='tablist']").get_by_role("button", name=rx),
        page.get_by_role("button", name=rx),
    )


def switch_to_tab(page: Page, kind: str, timeout: float = 5_000) -> None:
    patterns = {
        "camera": ("tab-camera", re.compile(r"c[aá]mara", re.I)),
        "upload": ("tab-upload", re.compile(r"subir|imagen|archivo|captura", re.I)),
        "generate": ("tab-generate", re.compile(r"generar", re.I)),
    }
    testid, rx = patterns[kind]
    btn = resolve_preferred(
        page,
        testid,
        page.get_by_role("tab", name=rx),
        page.locator("nav, header, [role='tablist']").get_by_role("button", name=rx),
        page.get_by_role("button", name=rx),
        timeout=timeout,
    )
    btn.click()


def upload_panel(page: Page) -> Locator:
    return prefer_testid(
        page,
        "panel-upload",
        page.locator("#panel-upload, [role='tabpanel']").filter(has=page.locator("input[type='file']")),
        page.locator("section, form").filter(has=page.locator("input[type='file']")),
    )


def generate_panel(page: Page) -> Locator:
    return prefer_testid(
        page,
        "panel-generate",
        page.locator("#panel-generate, [role='tabpanel']").filter(
            has=page.locator("form")
        ),
        page.locator("section").filter(has=page.locator("form")),
        page.locator("form"),
    )


def generate_form(page: Page) -> Locator:
    panel = generate_panel(page)
    return prefer_testid(
        panel,
        "generate-form",
        panel.locator("form"),
    )


def assert_generated_wifi_uri(
    panel: Locator,
    expected_substrings: Sequence[str],
    *,
    timeout: float = 5_000,
) -> Locator:
    """Resolve `generated-wifi-uri` strictly inside `panel` (never ancestor `generated-qr-result`) and assert text."""
    from playwright.sync_api import expect

    uri_el = resolve_preferred(
        panel,
        "generated-wifi-uri",
        panel.locator("code, pre, output").filter(has_text=re.compile(r"WIFI:")),
        panel.locator("input[readonly], textarea[readonly]"),
        timeout=timeout,
    )
    tag = uri_el.evaluate("el => el.tagName.toUpperCase()")
    for sub in expected_substrings:
        if tag in ("INPUT", "TEXTAREA"):
            expect(uri_el).to_have_value(re.compile(re.escape(sub)), timeout=timeout)
        else:
            expect(uri_el).to_contain_text(sub, timeout=timeout)
    return uri_el


def confirmation_card(page: Page) -> Locator:
    primary = page.get_by_test_id("confirmation-card")
    if primary.count() > 0:
        return primary
    return resilient(
        page,
        "confirmation-card",
        page.get_by_role("region", name=re.compile(r"confirmar|red detectada", re.I)),
        page.locator("[data-role='confirmation-card'], .confirmation-card"),
    )


def confirm_warnings_locator(card: Locator) -> Locator:
    """Resolve `confirm-warnings` strictly inside `card`, never falling back to ancestor `card`."""
    return prefer_testid(
        card,
        "confirm-warnings",
        card.locator("[role='alert'], [role='note'], .warnings, .warning, .alert"),
    )


def confirm_security_locator(card: Locator) -> Locator:
    """Resolve `confirm-security` strictly inside `card`, never falling back to ancestor `card`."""
    return prefer_testid(
        card,
        "confirm-security",
        card.locator(".security-badge, [data-field='security']"),
        card.locator(".badge, .tag, .chip, dd, span").filter(
            has_text=re.compile(r"wpa|sae|wep|abierta|open|sin contrase[ñn]a", re.I)
        ),
    )


def confirm_hidden_badge_locator(card: Locator) -> Locator:
    """Resolve `confirm-hidden-badge` strictly inside `card`, never matching `confirm-ssid`."""
    return prefer_testid(
        card,
        "confirm-hidden-badge",
        card.locator(".badge, .tag, .chip, span").filter(
            has_text=re.compile(r"red oculta|oculta", re.I)
        ),
    )


def mirror_toggle_locator(page: Page) -> Locator:
    """Resolve mirror toggle supporting both `<button aria-pressed>` and `<input type='checkbox'>`."""
    return prefer_testid(
        page,
        "btn-camera-mirror",
        page.get_by_role("button", name=re.compile(r"espej", re.I)),
        page.get_by_role("checkbox", name=re.compile(r"espej", re.I)),
        page.get_by_label(re.compile(r"espej", re.I)),
    )


_OUTCOME_TEXT_RX = re.compile(
    r"conectado|conexi[oó]n|internet|portal cautivo|inicio de sesi[oó]n|"
    r"sin acceso|sin internet|autenticaci[oó]n|credenciales|contrase[ñn]a|"
    r"no.*encontr|adaptador|prueba en seco|comandos planificados|fall[oó]",
    re.I,
)


_RESULT_BANNER_ARIA_SELECTOR = (
    "[role='status']"
    ":not(header):not(header *)"
    ":not([data-testid='system-status-bar']):not([data-testid='system-status-bar'] *)"
    ":not([data-testid='connection-badge']):not([data-testid='backend-badge'])"
    ":not([data-testid='camera-error']):not([data-testid='scan-error-card']), "
    "[aria-live='polite']"
    ":not(header):not(header *)"
    ":not([data-testid='system-status-bar']):not([data-testid='system-status-bar'] *)"
    ":not([data-testid='connection-badge']):not([data-testid='backend-badge'])"
    ":not([data-testid='camera-error']):not([data-testid='scan-error-card']), "
    "[aria-live='assertive']"
    ":not(header):not(header *)"
    ":not([data-testid='system-status-bar']):not([data-testid='system-status-bar'] *)"
    ":not([data-testid='connection-badge']):not([data-testid='backend-badge'])"
    ":not([data-testid='camera-error']):not([data-testid='scan-error-card'])"
)


def result_banner(page: Page) -> Locator:
    primary = page.get_by_test_id("result-banner")
    if primary.count() > 0:
        return primary
    aria_fallback = page.locator(_RESULT_BANNER_ARIA_SELECTOR).filter(has_text=_OUTCOME_TEXT_RX)
    return resilient(
        page,
        "result-banner",
        page.locator("[data-outcome]"),
        page.locator(".result-banner, .outcome-banner"),
        aria_fallback,
    )


def scan_error_card(page: Page) -> Locator:
    primary = page.get_by_test_id("scan-error-card")
    if primary.count() > 0:
        return primary
    return resilient(
        page,
        "scan-error-card",
        page.locator("[role='alert']:not([data-testid='camera-error']):not([id*='camera'])").filter(
            has_text=re.compile(
                r"no.*wi-?fi|easy connect|dpp|enterprise|empresarial|inv[aá]lid|qr",
                re.I,
            ),
            has_not_text=re.compile(r"c[aá]mara", re.I),
        ),
    )


def dismiss_scan_error(err_card: Locator, timeout: float = 5_000) -> None:
    """Click the dismiss CTA scoped inside `err_card` and verify `err_card` hides."""
    from playwright.sync_api import expect

    dismiss = prefer_testid(
        err_card,
        "btn-dismiss-scan-error",
        err_card.get_by_role(
            "button",
            name=re.compile(r"descartar|cerrar|escanear|entendido|aceptar", re.I),
        ),
        err_card.locator("button"),
    )
    expect(dismiss).to_be_visible(timeout=timeout)
    dismiss.click()
    expect(err_card).to_be_hidden(timeout=timeout)


def camera_error_card(page: Page) -> Locator:
    primary = page.get_by_test_id("camera-error")
    if primary.count() > 0:
        return primary
    return resilient(
        page,
        "camera-error",
        page.locator("[role='alert']:not([data-testid='scan-error-card'])").filter(
            has_text=re.compile(
                r"permiso|denegado|no se detect[oó].*c[aá]mara|c[aá]mara|ocupad|en uso|bloquead",
                re.I,
            )
        ),
    )


def history_panel(page: Page) -> Locator:
    primary = page.get_by_test_id("history-panel")
    if primary.count() > 0:
        return primary
    return resilient(
        page,
        "history-panel",
        page.get_by_role("region", name=re.compile(r"historial", re.I)),
        page.locator("#history-panel, .history-panel"),
    )


def wait_for_camera_ready(page: Page, timeout: float = 10_000) -> dict[str, Any]:
    """Ensure `<video>` is streaming real frames (auto-start or clicking start CTA) and overlay `<canvas>` exists."""
    from playwright.sync_api import expect

    video = prefer_testid(page, "camera-video", page.locator("video"))
    expect(video).to_be_attached(timeout=timeout)

    ready_js = """() => {
        const v = document.querySelector('[data-testid="camera-video"]') || document.querySelector('video');
        return Boolean(v && v.readyState >= 2 && v.videoWidth > 0 && v.videoHeight > 0);
    }"""
    try:
        page.wait_for_function(ready_js, timeout=2_500)
    except Exception:
        start_btn = prefer_testid(
            page,
            "btn-camera-toggle",
            page.get_by_role("button", name=re.compile(r"(iniciar|activar|encender).*c[aá]mara", re.I)),
        )
        if start_btn.count() > 0 and start_btn.is_visible():
            start_btn.click()
        page.wait_for_function(ready_js, timeout=timeout)

    overlay = prefer_testid(page, "camera-overlay", page.locator("canvas"))
    expect(overlay).to_be_attached(timeout=5_000)

    metrics: dict[str, Any] = page.evaluate(
        """() => {
            const v = document.querySelector('[data-testid="camera-video"]') || document.querySelector('video');
            const c = document.querySelector('[data-testid="camera-overlay"]') || document.querySelector('canvas');
            const track = v && v.srcObject && v.srcObject.getVideoTracks ? v.srcObject.getVideoTracks()[0] : null;
            return {
                readyState: v ? v.readyState : 0,
                videoWidth: v ? v.videoWidth : 0,
                videoHeight: v ? v.videoHeight : 0,
                trackLabel: track ? track.label : null,
                hasCanvas: Boolean(c),
            };
        }"""
    )
    assert metrics["readyState"] >= 2, f"Video not ready: {metrics}"
    assert metrics["videoWidth"] > 0 and metrics["videoHeight"] > 0, f"Zero video dimensions: {metrics}"
    assert metrics["hasCanvas"], "Camera overlay <canvas> missing"
    return metrics


def upload_qr_image(page: Page, image_path: Path) -> None:
    """Switch to the upload tab and upload a real QR image file via `<input type='file'>`."""
    from playwright.sync_api import expect

    switch_to_tab(page, "upload")
    file_input = prefer_testid(
        page,
        "upload-file-input",
        page.locator("input[type='file']"),
    )
    expect(file_input).to_be_attached(timeout=5_000)
    file_input.set_input_files(str(image_path))


def wait_for_confirmation_card_visible(page: Page, *, timeout: float = 10_000) -> Locator:
    """Wait for `confirmation-card` to become visible, strictly preferring `data-testid` even on async mount."""
    return resolve_preferred(
        page,
        "confirmation-card",
        page.get_by_role("region", name=re.compile(r"confirmar|red detectada", re.I)),
        page.locator("[data-role='confirmation-card'], .confirmation-card"),
        timeout=timeout,
    )


def wait_for_confirmation_card(page: Page, expected_ssid: str, timeout: float = 15_000) -> Locator:
    """Wait for `confirmation-card` to appear and assert verbatim `expected_ssid`."""
    from playwright.sync_api import expect

    card = wait_for_confirmation_card_visible(page, timeout=timeout)
    primary_ssid = card.get_by_test_id("confirm-ssid")
    if primary_ssid.count() > 0:
        expect(primary_ssid.first).to_contain_text(expected_ssid, timeout=5_000)
    else:
        expect(card).to_contain_text(expected_ssid, timeout=5_000)
    return card


def assert_password_masked_and_toggle(card: Locator, expected_password: str) -> None:
    """Assert password is masked initially, revealed on Mostrar, and re-masked on Ocultar.

    Supports both Pattern A (masked text node) and Pattern B (`<input type="password" readonly>`).
    """
    from playwright.sync_api import expect

    pw_el = prefer_testid(
        card,
        "confirm-password",
        card.locator("input[type='password'], input[readonly], [data-password]"),
    )

    toggle_btn = prefer_testid(
        card,
        "btn-toggle-password",
        card.get_by_role("button", name=re.compile(r"mostrar|ocultar|ver contrase[ñn]a", re.I)),
    )
    expect(toggle_btn).to_be_visible(timeout=5_000)

    tag = pw_el.evaluate("el => el.tagName.toUpperCase()") if pw_el.count() > 0 else "NONE"

    # 1. Masked initially
    if tag == "INPUT":
        assert pw_el.get_attribute("type") == "password", "Password input MUST default to type='password'"
        assert expected_password not in (card.inner_text() or ""), "Plaintext password leaked in visible text"
    else:
        assert expected_password not in (card.inner_text() or ""), "Plaintext password MUST be masked by default"

    # 2. Reveal
    toggle_btn.click()
    if tag == "INPUT":
        expect(pw_el).to_have_attribute("type", "text", timeout=3_000)
        assert pw_el.input_value() == expected_password
    else:
        expect(card).to_contain_text(expected_password, timeout=3_000)

    # 3. Re-mask
    toggle_btn.click()
    if tag == "INPUT":
        expect(pw_el).to_have_attribute("type", "password", timeout=3_000)
    else:
        expect(card).not_to_contain_text(expected_password, timeout=3_000)


def click_connect_and_wait_result(
    page: Page,
    *,
    expected_outcome: str,
    expected_text_rx: re.Pattern[str],
    timeout: float = 15_000,
) -> Locator:
    """Click `Conectar a esta red` and assert the resulting outcome banner and Spanish message."""
    from playwright.sync_api import expect

    card = wait_for_confirmation_card_visible(page, timeout=5_000)
    connect_btn = prefer_testid(
        card,
        "btn-connect",
        card.get_by_role("button", name=re.compile(r"conectar", re.I)),
    )
    expect(connect_btn).to_be_visible(timeout=5_000)
    connect_btn.click()

    primary_banner = page.get_by_test_id("result-banner")
    outcome_el = page.locator("[data-outcome]")
    aria_fallback = page.locator(_RESULT_BANNER_ARIA_SELECTOR).filter(has_text=expected_text_rx)
    class_fallback = page.locator(".result-banner, .outcome-banner").filter(has_text=expected_text_rx)
    target = primary_banner.or_(outcome_el).or_(class_fallback).or_(aria_fallback).first
    expect(target).to_be_visible(timeout=timeout)

    if primary_banner.count() > 0 and primary_banner.first.is_visible():
        banner = primary_banner.first
    elif outcome_el.count() > 0 and outcome_el.first.is_visible():
        banner = outcome_el.first
    else:
        banner = target

    if banner.get_attribute("data-outcome") is not None:
        expect(banner).to_have_attribute("data-outcome", expected_outcome, timeout=timeout)
    expect(banner).to_contain_text(expected_text_rx, timeout=timeout)
    return banner


def assert_result_diagnostics(
    page: Page,
    banner: Locator,
    expected_rx: re.Pattern[str],
    *,
    timeout: float = 10_000,
) -> Locator:
    """Assert visible diagnostics text in `[data-testid='result-diagnostics']` (including async sibling mount) or `banner`."""
    from playwright.sync_api import expect

    diag = (
        page.get_by_test_id("result-diagnostics")
        .filter(has_text=expected_rx)
        .or_(banner.filter(has_text=expected_rx))
        .first
    )
    expect(diag).to_be_visible(timeout=timeout)
    expect(diag).to_contain_text(expected_rx, timeout=timeout)
    return diag


def assert_no_password_leaked(
    page: Page,
    base_url: str,
    secret_password: str,
    *,
    server: RunningServer | None = None,
    check_visible_dom: bool = True,
) -> None:
    """Verify `secret_password` NEVER leaks to Web Storage, visible DOM, history, or server logs."""
    storage_dump = page.evaluate(
        """() => ({
            localStorage: Object.entries(window.localStorage || {}),
            sessionStorage: Object.entries(window.sessionStorage || {}),
        })"""
    )
    assert secret_password not in str(storage_dump), f"Password leaked in Web Storage: {storage_dump}"

    if check_visible_dom:
        body_text = page.evaluate("() => (document.body && document.body.innerText) || ''")
        assert secret_password not in body_text, "Password leaked in visible page DOM"

    hist_dom = history_panel(page)
    if hist_dom.count() > 0:
        assert secret_password not in (hist_dom.first.inner_text() or ""), "Password leaked in history DOM"

    resp = page.request.get(f"{base_url.rstrip('/')}/api/history")
    assert resp.status == 200, f"GET /api/history failed with HTTP {resp.status}"
    assert secret_password not in resp.text(), "Password leaked in /api/history JSON"

    if server is not None:
        stdout_log, stderr_log = server.read_logs()
        assert secret_password not in stdout_log, "Password leaked in server stdout logs"
        assert secret_password not in stderr_log, "Password leaked in server stderr logs"


def inject_camera_error(context: BrowserContext, error_name: str = "NotAllowedError") -> None:
    """Inject a prototype-safe `DOMException` on `navigator.mediaDevices.getUserMedia`.

    Preserves `navigator.mediaDevices` as a genuine `EventTarget` so `addEventListener('devicechange', ...)`
    remains functional. Primarily used for `NotReadableError` (busy camera), while Chromium flags handle
    authentic `NotAllowedError` and `NotFoundError`.
    """
    if error_name not in {"NotAllowedError", "NotFoundError", "NotReadableError"}:
        raise ValueError(f"Unsupported camera error_name: {error_name!r}")
    context.add_init_script(
        f"""
        (() => {{
            const md = navigator.mediaDevices;
            if (!md) return;
            Object.defineProperty(md, 'getUserMedia', {{
                value: async () => {{
                    throw new DOMException('Simulated {error_name}', '{error_name}');
                }},
                configurable: true,
                writable: true,
            }});
            if ('{error_name}' === 'NotFoundError') {{
                Object.defineProperty(md, 'enumerateDevices', {{
                    value: async () => [],
                    configurable: true,
                    writable: true,
                }});
            }}
        }})();
        """
    )
