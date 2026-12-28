"""App-independent harness self-checks for `tests/e2e/`.

These 7 self-checks verify the E2E harness itself (zero internal imports, real QR generation
& independent decoding, all 7 image transforms, `.y4m` byte math & frame decodability,
and authentic Playwright Chromium fake-camera & error-mode behavior) without needing the
application under test to be running.
"""

from __future__ import annotations

import ast
import base64
import io
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from PIL import Image, UnidentifiedImageError

from .helpers import (
    RunningServer,
    blank_image,
    corrupted_bytes,
    dark_mode_invert,
    extract_y4m_frame_luma,
    gaussian_blur,
    independent_decode_qr,
    low_contrast,
    make_qr_image,
    make_qr_png,
    parse_y4m_metadata,
    png_to_y4m,
    rotate_image,
    small_in_frame,
    write_qr_y4m,
)


def _start_probe_http_server(html_body: str) -> tuple[ThreadingHTTPServer, str, threading.Thread]:
    body_bytes = html_body.encode("utf-8")

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body_bytes)))
            self.end_headers()
            self.wfile.write(body_bytes)

        def log_message(self, format: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}/", thread


def test_selfcheck_01_zero_internal_imports_in_e2e_suite() -> None:
    """AST-verify that ZERO files in `tests/e2e/` import internal `wifi_qr_connect` modules."""
    e2e_dir = Path(__file__).resolve().parent
    py_files = sorted(e2e_dir.glob("*.py"))
    assert len(py_files) >= 4, f"Expected E2E suite files under {e2e_dir}, found {py_files}"

    violations: list[str] = []
    for py_file in py_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "wifi_qr_connect" or alias.name.startswith("wifi_qr_connect."):
                        violations.append(f"{py_file.name}:{node.lineno} import {alias.name}")
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                if mod == "wifi_qr_connect" or mod.startswith("wifi_qr_connect."):
                    violations.append(f"{py_file.name}:{node.lineno} from {mod} import ...")

    assert violations == [], f"Opaque-box violation! Internal imports found: {violations}"


def test_selfcheck_02_qr_png_generator_roundtrip_variants() -> None:
    """Verify real QR PNG generation preserves standard, escaped, UTF-8/U+2019/emoji, and DPP payloads."""
    variants = [
        "WIFI:T:WPA;S:MiRedCasa;P:Clave2026!;;",
        r'WIFI:T:WPA;S:A\;B\:C\\D;P:p\;w\"\\1;;',
        "WIFI:T:SAE;S:Caf\u00e9 \u2615\u2019s;P:contrase\u00f1a123;;",
        "DPP:C:81/1;K:MDkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDIgAC;;",
    ]
    for payload in variants:
        png_bytes = make_qr_png(payload)
        assert png_bytes[:8] == b"\x89PNG\r\n\x1a\n"
        decoded = independent_decode_qr(png_bytes)
        assert decoded == payload, f"QR round-trip mismatch: expected {payload!r}, got {decoded!r}"


def test_selfcheck_03_image_transforms_and_negative_inputs() -> None:
    """Verify all 7 deterministic image transforms produce expected visual & decoding properties."""
    payload = "WIFI:T:WPA;S:TransformNet;P:Clave2026;;"
    base = make_qr_image(payload, error_correction="H")

    # 1. dark_mode_invert: background corner becomes dark (0, 0, 0) and still decodes via inverted pass
    inverted = dark_mode_invert(base)
    assert inverted.getpixel((2, 2)) == (0, 0, 0)
    assert independent_decode_qr(inverted) == payload

    # 2. rotate_image (15 deg & 90 deg)
    rot90 = rotate_image(base, 90)
    assert rot90.size == (base.size[1], base.size[0])
    assert independent_decode_qr(rot90) == payload
    rot15 = rotate_image(base, 15)
    assert rot15.size[0] > base.size[0] and rot15.size[1] > base.size[1]

    # 3. gaussian_blur
    blurred = gaussian_blur(base, radius=1.2)
    assert blurred.size == base.size
    assert independent_decode_qr(blurred) == payload

    # 4. low_contrast
    low_c = low_contrast(base, factor=0.4)
    assert low_c.size == base.size
    lo_min, lo_max = low_c.convert("L").getextrema()
    assert lo_min > 20 and lo_max < 235

    # 5. small_in_frame
    small = small_in_frame(base, canvas_size=(1280, 720), qr_fraction=0.28)
    assert small.size == (1280, 720)
    assert independent_decode_qr(small) == payload

    # 6. blank_image decodes to None
    blank = blank_image((400, 400))
    assert blank.size == (400, 400)
    assert independent_decode_qr(blank) is None

    # 7. corrupted_bytes fails PIL Image.open with OSError / UnidentifiedImageError
    bad = corrupted_bytes()
    assert bad.startswith(b"\x89PNG\r\n\x1a\n")
    with pytest.raises((UnidentifiedImageError, OSError, SyntaxError)):
        Image.open(io.BytesIO(bad)).load()


def test_selfcheck_04_y4m_format_byte_math_and_frame_decodability(tmp_path: Path) -> None:
    """Verify `.y4m` header, exact file size math, `FRAME\\n` markers, and Y-plane QR decoding."""
    payload = "WIFI:T:WPA;S:Y4mSelfCheck;P:VideoClave26;;"
    y4m_path = tmp_path / "selfcheck.y4m"
    write_qr_y4m(payload, y4m_path, width=640, height=480, fps=10, num_frames=30)

    meta = parse_y4m_metadata(y4m_path)
    expected_header = b"YUV4MPEG2 W640 H480 F10:1 Ip A1:1 C420jpeg\n"
    expected_frame_size = (640 * 480 * 3) // 2
    expected_file_size = len(expected_header) + 30 * (6 + expected_frame_size)

    assert meta["header"] == expected_header
    assert meta["width"] == 640
    assert meta["height"] == 480
    assert meta["fps"] == "10:1"
    assert meta["colorspace"] == "420jpeg"
    assert meta["frame_count"] == 30
    assert meta["file_size"] == expected_file_size

    first_frame_luma = extract_y4m_frame_luma(y4m_path, 0)
    last_frame_luma = extract_y4m_frame_luma(y4m_path, 29)
    assert independent_decode_qr(first_frame_luma) == payload
    assert independent_decode_qr(last_frame_luma) == payload


def test_selfcheck_05_chromium_fake_camera_streams_decodable_qr_y4m(
    tmp_path: Path,
    camera_page_factory: Any,
) -> None:
    """Verify real Playwright Chromium streams our `.y4m` via `getUserMedia` into a decodable `<canvas>`."""
    expected_uri = "WIFI:T:WPA;S:ChromiumCamOK;P:StreamClave26;;"
    y4m_path = write_qr_y4m(expected_uri, tmp_path / "cam_probe.y4m", width=640, height=480, fps=10, num_frames=30)

    html = """<!doctype html>
    <html lang="es"><body>
      <video id="v" autoplay playsinline muted></video>
      <canvas id="c"></canvas>
      <script>
        window.__captureFrame = async () => {
          const stream = await navigator.mediaDevices.getUserMedia({ video: true });
          const v = document.getElementById('v');
          v.srcObject = stream;
          await new Promise((resolve) => {
            if (v.readyState >= 2 && v.videoWidth > 0) return resolve();
            v.onloadeddata = () => resolve();
          });
          await v.play();
          const c = document.getElementById('c');
          c.width = v.videoWidth;
          c.height = v.videoHeight;
          c.getContext('2d').drawImage(v, 0, 0);
          const dataUrl = c.toDataURL('image/png');
          stream.getTracks().forEach(t => t.stop());
          return { w: v.videoWidth, h: v.videoHeight, readyState: v.readyState, dataUrl };
        };
      </script>
    </body></html>"""

    server, url, _thread = _start_probe_http_server(html)
    try:
        session = camera_page_factory(camera_mode="y4m", y4m_path=y4m_path)
        session.page.goto(url, wait_until="domcontentloaded")
        result = session.page.evaluate("() => window.__captureFrame()")
        assert session.page_errors == []
        assert result["w"] == 640
        assert result["h"] == 480
        assert result["readyState"] >= 2
        png_b64 = result["dataUrl"].split(",", 1)[1]
        png_bytes = base64.b64decode(png_b64)
        assert independent_decode_qr(png_bytes) == expected_uri
    finally:
        server.shutdown()
        server.server_close()


def test_selfcheck_06_chromium_camera_error_modes_authentic(camera_page_factory: Any) -> None:
    """Verify authentic Chromium `NotAllowedError`, `NotFoundError`, and prototype-safe `NotReadableError`."""
    html = """<!doctype html>
    <html lang="es"><body>
      <script>
        window.__probeError = async () => {
          const hasEventTarget = typeof navigator.mediaDevices.addEventListener === 'function';
          try {
            const s = await navigator.mediaDevices.getUserMedia({ video: true });
            s.getTracks().forEach(t => t.stop());
            return { ok: true, name: null, hasEventTarget };
          } catch (err) {
            return { ok: false, name: err.name, message: String(err.message || ''), hasEventTarget };
          }
        };
      </script>
    </body></html>"""

    server, url, _thread = _start_probe_http_server(html)
    try:
        expected_modes = [
            ("denied", "NotAllowedError"),
            ("no_device", "NotFoundError"),
            ("not_readable", "NotReadableError"),
        ]
        for mode, expected_error_name in expected_modes:
            session = camera_page_factory(camera_mode=mode)
            session.page.goto(url, wait_until="domcontentloaded")
            res = session.page.evaluate("() => window.__probeError()")
            assert session.page_errors == []
            assert res["ok"] is False, f"Expected {expected_error_name} for mode={mode}, got {res}"
            assert res["name"] == expected_error_name, f"Mode {mode} returned {res}"
            assert res["hasEventTarget"] is True, f"MediaDevices EventTarget broken in mode={mode}"
    finally:
        server.shutdown()
        server.server_close()


def test_selfcheck_07_control_chars_pread_logs_and_input_validation(
    tmp_path: Path,
    camera_page_factory: Any,
) -> None:
    """Verify `TextMode.Plain` control-char preservation, `os.pread` log safety, and input validation."""
    # 1. Control characters (\x1b, \x00, \x7f) round-trip verbatim through independent_decode_qr
    for ctrl_payload in (
        "WIFI:T:WPA;S:CtrlEsc;P:pass\x1b1234;;",
        "WIFI:T:WPA;S:Net\x00Evil;P:pass1234;;",
        "WIFI:T:WPA;S:CtrlDel;P:pass\x7f1234;;",
    ):
        decoded = independent_decode_qr(make_qr_png(ctrl_payload))
        assert decoded == ctrl_payload, f"Control-char round-trip corrupted: expected {ctrl_payload!r}, got {decoded!r}"

    # 2. RunningServer.read_logs() uses os.pread and NEVER clobbers child's shared kernel write offset
    stdout_fh = tempfile.TemporaryFile(mode="w+", encoding="utf-8", errors="replace")  # noqa: SIM115
    stderr_fh = tempfile.TemporaryFile(mode="w+", encoding="utf-8", errors="replace")  # noqa: SIM115
    child_code = (
        "import sys, time; "
        "sys.stdout.write('FIRST_SECRET_LINE\\n'); sys.stdout.flush(); "
        "time.sleep(0.35); "
        "sys.stdout.write('SECOND_AFTER_READ\\n'); sys.stdout.flush()"
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", child_code],
        stdout=stdout_fh,
        stderr=stderr_fh,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    srv = RunningServer(
        host="127.0.0.1",
        port=0,
        base_url="http://127.0.0.1:0",
        session_token="test-token",
        backend="simulated",
        sim_scenario="internet_ok",
        process=proc,
        cmd=[],
        _stdout_file=stdout_fh,
        _stderr_file=stderr_fh,
    )
    try:
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            out_mid, _ = srv.read_logs()
            if "FIRST_SECRET_LINE" in out_mid:
                break
            time.sleep(0.05)
        proc.wait(timeout=5.0)
        out_final, _ = srv.read_logs()
        assert "FIRST_SECRET_LINE" in out_final, f"Earlier log line was clobbered: {out_final!r}"
        assert "SECOND_AFTER_READ" in out_final, f"Subsequent log line missing: {out_final!r}"
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=3.0)
        srv.close_log_files()

    # 3. Y4M & camera_page_factory input validation raises clean ValueError / FileNotFoundError
    missing_w = tmp_path / "missing_w.y4m"
    missing_w.write_bytes(b"YUV4MPEG2 H480 F10:1 Ip A1:1 C420jpeg\n")
    with pytest.raises(ValueError):
        parse_y4m_metadata(missing_w)

    odd_dim = tmp_path / "odd_dim.y4m"
    odd_dim.write_bytes(b"YUV4MPEG2 W641 H480 F10:1 Ip A1:1 C420jpeg\n")
    with pytest.raises(ValueError):
        parse_y4m_metadata(odd_dim)

    with pytest.raises(ValueError):
        write_qr_y4m("WIFI:T:WPA;S:X;P:12345678;;", tmp_path / "bad_frames.y4m", num_frames=0)
    with pytest.raises(ValueError):
        write_qr_y4m("WIFI:T:WPA;S:X;P:12345678;;", tmp_path / "bad_fps.y4m", fps=0)

    sample_png = make_qr_png("WIFI:T:WPA;S:X;P:12345678;;")
    with pytest.raises(ValueError):
        png_to_y4m(sample_png, tmp_path / "bad_png_frames.y4m", num_frames=0)
    with pytest.raises(ValueError):
        png_to_y4m(sample_png, tmp_path / "bad_png_fps.y4m", fps=0)

    with pytest.raises(FileNotFoundError):
        camera_page_factory(camera_mode="y4m", y4m_path=tmp_path / "nonexistent.y4m")
