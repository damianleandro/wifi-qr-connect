# -*- mode: python ; coding: utf-8 -*-
"""Cross-platform PyInstaller spec for Conector Wi-Fi por QR (Windows .exe & Linux)."""

from __future__ import annotations

import ctypes.util
import os
import sys
from pathlib import Path

from PyInstaller.utils.hooks import collect_all, collect_submodules

ROOT = Path(SPECPATH).resolve().parent
STATIC_SRC = ROOT / "src" / "wifi_qr_connect" / "web" / "static"
ICON_ICO = ROOT / "packaging" / "assets" / "icon.ico"
ICON_PNG = ROOT / "packaging" / "assets" / "icon.png"

datas: list[tuple[str, str]] = [
    (str(STATIC_SRC), "wifi_qr_connect/web/static"),
]
binaries: list[tuple[str, str]] = []
hiddenimports: list[str] = [
    "uvicorn.logging",
    "uvicorn.loops",
    "uvicorn.loops.auto",
    "uvicorn.protocols",
    "uvicorn.protocols.http",
    "uvicorn.protocols.http.auto",
    "uvicorn.protocols.http.h11_impl",
    "uvicorn.protocols.websockets",
    "uvicorn.protocols.websockets.auto",
    "uvicorn.lifespan",
    "uvicorn.lifespan.on",
    "multipart",
    "python_multipart",
    "email.mime.multipart",
    "ifaddr",
    "zxingcpp",
    "pyzbar",
]

for pkg in ("zxingcpp", "pyzbar", "uvicorn", "fastapi", "starlette", "pydantic"):
    try:
        pkg_datas, pkg_bins, pkg_hidden = collect_all(pkg)
        datas += pkg_datas
        binaries += pkg_bins
        hiddenimports += pkg_hidden
    except Exception:
        pass

# Include optional pywebview when installed (Windows Edge WebView2 / macOS WKWebView / Linux)
try:
    wv_datas, wv_bins, wv_hidden = collect_all("webview")
    datas += wv_datas
    binaries += wv_bins
    hiddenimports += wv_hidden
except Exception:
    pass

# Bundle native libzbar shared library on Linux when present
if sys.platform.startswith("linux"):
    libzbar_name = ctypes.util.find_library("zbar")
    for candidate in (
        "/lib/x86_64-linux-gnu/libzbar.so.0",
        "/usr/lib/x86_64-linux-gnu/libzbar.so.0",
        "/usr/lib/aarch64-linux-gnu/libzbar.so.0",
        libzbar_name or "",
    ):
        if candidate and Path(candidate).is_file():
            binaries.append((candidate, "."))
            break

hiddenimports += collect_submodules("wifi_qr_connect")

block_cipher = None
is_windows = sys.platform.startswith("win")
onefile = os.environ.get("WIFI_QR_ONEFILE", "0") == "1"

a = Analysis(
    [str(ROOT / "packaging" / "desktop_entry.py")],
    pathex=[str(ROOT / "src")],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["pytest", "playwright", "mypy", "ruff", "tkinter"],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

icon_path = str(ICON_ICO) if is_windows and ICON_ICO.is_file() else (str(ICON_PNG) if ICON_PNG.is_file() else None)

if onefile:
    exe = EXE(
        pyz,
        a.scripts,
        a.binaries,
        a.zipfiles,
        a.datas,
        [],
        name="ConectorWiFiQR",
        debug=False,
        bootloader_ignore_signals=False,
        strip=False,
        upx=False,
        runtime_tmpdir=None,
        console=not is_windows,
        disable_windowed_traceback=False,
        icon=icon_path,
    )
else:
    exe = EXE(
        pyz,
        a.scripts,
        [],
        exclude_binaries=True,
        name="ConectorWiFiQR",
        debug=False,
        bootloader_ignore_signals=False,
        strip=False,
        upx=False,
        console=not is_windows,
        disable_windowed_traceback=False,
        icon=icon_path,
    )
    coll = COLLECT(
        exe,
        a.binaries,
        a.zipfiles,
        a.datas,
        strip=False,
        upx=False,
        name="ConectorWiFiQR",
    )
