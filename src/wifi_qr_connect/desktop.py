"""Native desktop application launcher for Conector Wi-Fi por QR.

Starts an embedded localhost-only FastAPI/Uvicorn server on an ephemeral port and
opens a dedicated chromeless desktop window via:
  1. `pywebview` (Edge WebView2 on Windows, WKWebView on macOS, GTK/Qt on Linux), or
  2. Chromium/Edge/Chrome/Brave `--app=` isolated desktop window, or
  3. System browser fallback.

Shuts down the embedded server cleanly as soon as the desktop window closes.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import webbrowser
from pathlib import Path
from typing import Any

import uvicorn

from wifi_qr_connect.web.app import STATIC_DIR, create_app
from wifi_qr_connect.wifi.simulated import VALID_SIM_SCENARIOS

APP_TITLE = "Conector Wi-Fi por QR"
DEFAULT_WIDTH = 1160
DEFAULT_HEIGHT = 780
MIN_WIDTH = 820
MIN_HEIGHT = 620
WINDOW_MODES: tuple[str, ...] = ("auto", "webview", "app-browser", "browser", "headless-check")


def pick_free_port(host: str = "127.0.0.1") -> int:
    """Reserve and return an available ephemeral TCP port on loopback."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        return int(sock.getsockname()[1])


class EmbeddedServer:
    """Manages an in-process localhost-only Uvicorn server on a background thread."""

    def __init__(
        self,
        *,
        backend_mode: str = "auto",
        sim_scenario: str = "internet_ok",
        port: int = 0,
    ) -> None:
        self.host = "127.0.0.1"
        self.port = port if port > 0 else pick_free_port(self.host)
        self.app = create_app(backend_mode=backend_mode, sim_scenario=sim_scenario)
        self._config = uvicorn.Config(
            self.app,
            host=self.host,
            port=self.port,
            log_level="warning",
            access_log=False,
        )
        self._server = uvicorn.Server(self._config)
        # Disable Uvicorn's own signal handlers since it runs on a worker thread
        if hasattr(self._server, "install_signal_handlers"):
            self._server.install_signal_handlers = lambda: None
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self, *, timeout: float = 10.0) -> str:
        self._thread = threading.Thread(
            target=self._server.run,
            name="wifi-qr-connect-server",
            daemon=True,
        )
        self._thread.start()

        deadline = time.monotonic() + timeout
        status_url = f"{self.base_url}/api/system/status"
        while time.monotonic() < deadline:
            if not self._thread.is_alive():
                raise RuntimeError("El servidor interno se detuvo inesperadamente al iniciar.")
            try:
                with urllib.request.urlopen(status_url, timeout=0.5) as resp:
                    if resp.status == 200:
                        return f"{self.base_url}/"
            except (urllib.error.URLError, OSError):
                time.sleep(0.05)

        self.stop()
        raise TimeoutError(f"El servidor interno no respondió a tiempo en {status_url}.")

    def stop(self, *, timeout: float = 5.0) -> None:
        self._server.should_exit = True
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=timeout)
        self._thread = None

    def __enter__(self) -> EmbeddedServer:
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.stop()


def find_app_mode_browser(platform_name: str | None = None) -> str | None:
    """Locate a Chromium-family browser supporting chromeless `--app=<url>` desktop windows."""
    plat = (platform_name or sys.platform).lower()

    if plat.startswith("win"):
        candidates: list[str] = [
            "msedge",
            "chrome",
            "brave",
            str(Path(os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)")) / "Microsoft/Edge/Application/msedge.exe"),
            str(Path(os.environ.get("PROGRAMFILES", r"C:\Program Files")) / "Microsoft/Edge/Application/msedge.exe"),
            str(Path(os.environ.get("PROGRAMFILES", r"C:\Program Files")) / "Google/Chrome/Application/chrome.exe"),
            str(Path(os.environ.get("LOCALAPPDATA", "")) / "Google/Chrome/Application/chrome.exe"),
        ]
    elif plat == "darwin":
        candidates = [
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
        ]
    else:
        candidates = [
            "google-chrome",
            "google-chrome-stable",
            "chromium",
            "chromium-browser",
            "microsoft-edge",
            "microsoft-edge-stable",
            "brave-browser",
        ]

    for candidate in candidates:
        if not candidate:
            continue
        if Path(candidate).is_file():
            return candidate
        resolved = shutil.which(candidate)
        if resolved:
            return resolved
    return None


def _has_pywebview() -> bool:
    try:
        import webview  # noqa: F401
    except Exception:
        return False
    return True


def select_window_strategy(
    requested_mode: str = "auto",
    *,
    platform_name: str | None = None,
    webview_available: bool | None = None,
    app_browser_path: str | None = None,
) -> tuple[str, str | None]:
    """Choose the desktop window backend (`webview`, `app-browser`, `browser`, `headless-check`)."""
    mode = requested_mode.strip().lower()
    if mode not in WINDOW_MODES:
        allowed = ", ".join(WINDOW_MODES)
        raise ValueError(f"Modo de ventana inválido '{requested_mode}'. Opciones: {allowed}.")

    if mode == "headless-check":
        return "headless-check", None

    plat = (platform_name or sys.platform).lower()
    has_wv = _has_pywebview() if webview_available is None else webview_available
    browser_bin = find_app_mode_browser(plat) if app_browser_path is None else app_browser_path

    if mode == "webview":
        if has_wv:
            return "webview", None
        if browser_bin:
            return "app-browser", browser_bin
        return "browser", None

    if mode == "app-browser":
        if browser_bin:
            return "app-browser", browser_bin
        if has_wv:
            return "webview", None
        return "browser", None

    if mode == "browser":
        return "browser", None

    # Auto selection:
    # - Windows / macOS: prefer native OS WebView (Edge WebView2 / WKWebView) -> Chromium --app -> browser
    # - Linux: prefer Chromium/Chrome/Edge --app (best V4L2/PipeWire getUserMedia support) -> pywebview -> browser
    if plat.startswith("linux"):
        if browser_bin:
            return "app-browser", browser_bin
        if has_wv:
            return "webview", None
        return "browser", None

    if has_wv:
        return "webview", None
    if browser_bin:
        return "app-browser", browser_bin
    return "browser", None


def _launch_pywebview(url: str) -> int:
    import webview

    webview.create_window(
        title=APP_TITLE,
        url=url,
        width=DEFAULT_WIDTH,
        height=DEFAULT_HEIGHT,
        min_size=(MIN_WIDTH, MIN_HEIGHT),
        background_color="#0f172a",
    )
    gui_backend = "edgechromium" if sys.platform.startswith("win") else None
    if gui_backend:
        webview.start(gui=gui_backend, private_mode=True)
    else:
        webview.start(private_mode=True)
    return 0


def _launch_app_browser(url: str, browser_bin: str) -> int:
    profile_dir = tempfile.mkdtemp(prefix="wifi_qr_desktop_")
    try:
        argv = [
            browser_bin,
            f"--app={url}",
            f"--window-size={DEFAULT_WIDTH},{DEFAULT_HEIGHT}",
            f"--user-data-dir={profile_dir}",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-extensions",
            "--class=ConectorWiFiQR",
        ]
        subprocess.run(argv, check=False, shell=False)
        return 0
    finally:
        shutil.rmtree(profile_dir, ignore_errors=True)


def _launch_browser_fallback(url: str) -> int:
    print(f"{APP_TITLE} iniciado en {url}")
    print("Presiona Ctrl+C para cerrar la aplicación.")
    webbrowser.open(url)
    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        return 0


def _run_headless_check(base_url: str) -> int:
    with urllib.request.urlopen(f"{base_url}/", timeout=5.0) as html_resp:
        html_body = html_resp.read().decode("utf-8", errors="replace")
        html_ok = html_resp.status == 200 and 'name="session-token"' in html_body

    with urllib.request.urlopen(f"{base_url}/api/system/status", timeout=5.0) as api_resp:
        status_payload: dict[str, Any] = json.loads(api_resp.read().decode("utf-8"))
        api_ok = api_resp.status == 200 and "backend_name" in status_payload

    report = {
        "ok": bool(html_ok and api_ok),
        "url": f"{base_url}/",
        "html_ok": html_ok,
        "api_ok": api_ok,
        "system_status": status_payload,
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["ok"] else 1


def install_linux_desktop_entry(
    *,
    exec_path: str | None = None,
    applications_dir: Path | None = None,
    icons_dir: Path | None = None,
) -> Path:
    """Install a `.desktop` launcher and icon in `~/.local/share` for Linux desktop menus."""
    apps_dir = applications_dir or (Path.home() / ".local" / "share" / "applications")
    icon_target_dir = icons_dir or (
        Path.home() / ".local" / "share" / "icons" / "hicolor" / "256x256" / "apps"
    )
    apps_dir.mkdir(parents=True, exist_ok=True)
    icon_target_dir.mkdir(parents=True, exist_ok=True)

    icon_source = STATIC_DIR / "icon-512.png"
    icon_dest = icon_target_dir / "wifi-qr-connect.png"
    if icon_source.is_file():
        shutil.copy2(icon_source, icon_dest)

    if exec_path:
        resolved_exec = exec_path
    elif getattr(sys, "frozen", False):
        resolved_exec = sys.executable
    else:
        resolved_exec = shutil.which("wifi-qr-connect-desktop") or f"{sys.executable} -m wifi_qr_connect desktop"

    desktop_content = (
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Version=1.0\n"
        f"Name={APP_TITLE}\n"
        "GenericName=Escáner Wi-Fi por QR\n"
        "Comment=Escanea el código QR Wi-Fi de un celular con la cámara integrada para conectarte a internet\n"
        f"Exec={resolved_exec}\n"
        f"Icon={icon_dest}\n"
        "Terminal=false\n"
        "Categories=Network;Utility;\n"
        "StartupWMClass=ConectorWiFiQR\n"
        "Keywords=wifi;qr;camara;internet;red;\n"
    )
    desktop_file = apps_dir / "wifi-qr-connect.desktop"
    desktop_file.write_text(desktop_content, encoding="utf-8")
    with contextlib.suppress(OSError):
        os.chmod(desktop_file, 0o755)
    return desktop_file


def launch_desktop_app(
    *,
    backend_mode: str = "auto",
    sim_scenario: str = "internet_ok",
    port: int = 0,
    window_mode: str = "auto",
) -> int:
    """Start the embedded server and run the desktop application window."""
    strategy, browser_bin = select_window_strategy(window_mode)
    with EmbeddedServer(
        backend_mode=backend_mode,
        sim_scenario=sim_scenario,
        port=port,
    ) as server:
        url = f"{server.base_url}/"
        if strategy == "headless-check":
            return _run_headless_check(server.base_url)
        if strategy == "webview":
            try:
                return _launch_pywebview(url)
            except Exception as exc:
                fallback_browser = find_app_mode_browser()
                print(
                    f"Aviso: no se pudo iniciar la ventana nativa WebView ({exc}). "
                    "Usando modo alternativo…",
                    file=sys.stderr,
                )
                if fallback_browser:
                    return _launch_app_browser(url, fallback_browser)
                return _launch_browser_fallback(url)
        if strategy == "app-browser" and browser_bin:
            return _launch_app_browser(url, browser_bin)
        return _launch_browser_fallback(url)


def build_desktop_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wifi-qr-connect-desktop",
        description=f"Lanzador de aplicación de escritorio para {APP_TITLE}.",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=0,
        help="Puerto TCP local (0 elige un puerto libre automáticamente).",
    )
    parser.add_argument(
        "--backend",
        choices=["auto", "dry-run", "simulated"],
        default="auto",
        help="Backend Wi-Fi a utilizar.",
    )
    parser.add_argument(
        "--sim-scenario",
        choices=sorted(VALID_SIM_SCENARIOS),
        default="internet_ok",
        help="Escenario determinista cuando --backend=simulated.",
    )
    parser.add_argument(
        "--window-mode",
        choices=list(WINDOW_MODES),
        default="auto",
        help="Motor de ventana de escritorio (auto, webview, app-browser, browser, headless-check).",
    )
    parser.add_argument(
        "--install-shortcut",
        action="store_true",
        help="Instala un acceso directo (.desktop) en el menú de aplicaciones de Linux.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_desktop_parser()
    args = parser.parse_args(argv)
    if args.install_shortcut:
        desktop_file = install_linux_desktop_entry()
        print(f"Acceso directo de escritorio instalado en: {desktop_file}")
        return 0
    return launch_desktop_app(
        backend_mode=args.backend,
        sim_scenario=args.sim_scenario,
        port=args.port,
        window_mode=args.window_mode,
    )


if __name__ == "__main__":
    raise SystemExit(main())
