"""Pytest fixtures for the strict opaque-box E2E test suite (`tests/e2e/`).

HARD RULE: Never import `wifi_qr_connect` here. All servers run as real subprocesses via
`[sys.executable, "-m", "wifi_qr_connect", "serve", ...]` and all browsers run real Playwright Chromium.
"""

from __future__ import annotations

import contextlib
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

import pytest

from .helpers import (
    E2EApiClient,
    RunningServer,
    inject_camera_error,
    make_qr_png,
    resolve_chromium_executable,
    start_server_subprocess,
    stop_server_subprocess,
    write_qr_y4m,
)

if TYPE_CHECKING:
    from playwright.sync_api import Browser, BrowserContext, Page, Playwright


CameraMode = Literal["y4m", "denied", "no_device", "not_readable", "plain"]


@dataclass
class CameraPageSession:
    """Bundled Playwright page, context, and error collectors for a single browser test."""

    page: Page
    context: BrowserContext
    page_errors: list[Any] = field(default_factory=list)
    console_errors: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# 1. Playwright Session Fixture
# ---------------------------------------------------------------------------


@pytest.fixture(scope="session")
def playwright_instance() -> Iterator[Playwright]:
    from playwright.sync_api import sync_playwright

    with sync_playwright() as pw:
        yield pw


# ---------------------------------------------------------------------------
# 2. Server Subprocess Fixtures (Function Factory + Module-Scoped Shared Servers)
# ---------------------------------------------------------------------------


@pytest.fixture(scope="function")
def server_factory() -> Iterator[Callable[..., RunningServer]]:
    """Start ephemeral `wifi-qr-connect serve` subprocesses and stop all on teardown."""
    started: list[RunningServer] = []

    def _start(
        *,
        backend: str = "simulated",
        sim_scenario: str = "internet_ok",
        host: str = "127.0.0.1",
        startup_timeout: float = 15.0,
    ) -> RunningServer:
        srv = start_server_subprocess(
            backend=backend,
            sim_scenario=sim_scenario,
            host=host,
            startup_timeout=startup_timeout,
        )
        started.append(srv)
        return srv

    try:
        yield _start
    finally:
        for srv in reversed(started):
            stop_server_subprocess(srv)


def _start_module_server(backend: str, sim_scenario: str = "internet_ok") -> Iterator[RunningServer]:
    srv = start_server_subprocess(backend=backend, sim_scenario=sim_scenario)
    try:
        yield srv
    finally:
        stop_server_subprocess(srv)


@pytest.fixture(scope="module")
def sim_server() -> Iterator[RunningServer]:
    yield from _start_module_server("simulated", "internet_ok")


@pytest.fixture(scope="module")
def dry_run_server() -> Iterator[RunningServer]:
    yield from _start_module_server("dry-run", "internet_ok")


@pytest.fixture(scope="module")
def auto_server() -> Iterator[RunningServer]:
    yield from _start_module_server("auto", "internet_ok")


@pytest.fixture(scope="module")
def captive_portal_server() -> Iterator[RunningServer]:
    yield from _start_module_server("simulated", "captive_portal")


@pytest.fixture(scope="module")
def wifi_no_internet_server() -> Iterator[RunningServer]:
    yield from _start_module_server("simulated", "wifi_no_internet")


@pytest.fixture(scope="module")
def auth_failed_server() -> Iterator[RunningServer]:
    yield from _start_module_server("simulated", "auth_failed")


@pytest.fixture(scope="module")
def network_not_found_server() -> Iterator[RunningServer]:
    yield from _start_module_server("simulated", "network_not_found")


# ---------------------------------------------------------------------------
# 3. API Client & History Isolation Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(scope="function")
def make_api_client() -> Iterator[Callable[[RunningServer], E2EApiClient]]:
    """Create `E2EApiClient` instances bound to any `RunningServer`, auto-closing on teardown."""
    clients: list[E2EApiClient] = []

    def _create(server: RunningServer, *, timeout: float = 15.0) -> E2EApiClient:
        client = E2EApiClient(server.base_url, server.session_token, timeout=timeout)
        clients.append(client)
        return client

    try:
        yield _create
    finally:
        for client in reversed(clients):
            client.close()


@pytest.fixture(scope="function")
def reset_history(make_api_client: Callable[[RunningServer], E2EApiClient]) -> Callable[[RunningServer], None]:
    """Reset `/api/history` on any running server for strict cross-test isolation."""

    def _reset(server: RunningServer) -> None:
        client = make_api_client(server)
        client.reset_history()

    return _reset


@pytest.fixture(scope="function")
def api_client(
    sim_server: RunningServer,
    make_api_client: Callable[[RunningServer], E2EApiClient],
) -> E2EApiClient:
    """Default `E2EApiClient` targeting `sim_server` (`simulated/internet_ok`)."""
    return make_api_client(sim_server)


# ---------------------------------------------------------------------------
# 4. Playwright Chromium Camera Page Factory
# ---------------------------------------------------------------------------


@pytest.fixture(scope="function")
def camera_page_factory(
    playwright_instance: Playwright,
) -> Iterator[Callable[..., CameraPageSession]]:
    """Launch real headless Chromium configured for a specific camera mode.

    Supported `camera_mode` values:
    - `"y4m"`: real `getUserMedia()` streaming `y4m_path` via `--use-file-for-fake-video-capture`.
    - `"denied"`: authentic Chromium `NotAllowedError` (`--use-fake-ui-for-media-stream=deny`).
    - `"no_device"`: authentic Chromium `NotFoundError` (omits fake device flag).
    - `"not_readable"`: prototype-safe `DOMException(..., "NotReadableError")` via `add_init_script`.
    - `"plain"`: standard Chromium launch without fake camera stream (for upload/generator flows).
    """
    browsers: list[Browser] = []
    contexts: list[BrowserContext] = []
    executable_path = resolve_chromium_executable(playwright_instance)

    def _open_page(
        *,
        camera_mode: CameraMode = "plain",
        y4m_path: Path | None = None,
        viewport: dict[str, int] | None = None,
    ) -> CameraPageSession:
        args: list[str] = ["--no-sandbox"]
        if camera_mode == "y4m":
            if y4m_path is None:
                raise ValueError("camera_mode='y4m' requires y4m_path")
            if not Path(y4m_path).exists():
                raise FileNotFoundError(f"y4m_path does not exist: {y4m_path}")
            args.extend(
                [
                    "--use-fake-device-for-media-stream",
                    "--use-fake-ui-for-media-stream",
                    f"--use-file-for-fake-video-capture={y4m_path}",
                ]
            )
        elif camera_mode == "denied":
            args.extend(
                [
                    "--use-fake-device-for-media-stream",
                    "--use-fake-ui-for-media-stream=deny",
                ]
            )
        elif camera_mode == "no_device":
            args.append("--use-fake-ui-for-media-stream")
        elif camera_mode in ("not_readable", "plain"):
            pass
        else:
            raise ValueError(f"Unsupported camera_mode: {camera_mode!r}")

        launch_kwargs: dict[str, Any] = {"headless": True, "args": args}
        if executable_path is not None:
            launch_kwargs["executable_path"] = executable_path

        browser = playwright_instance.chromium.launch(**launch_kwargs)
        browsers.append(browser)

        context = browser.new_context(viewport=viewport or {"width": 1280, "height": 900})
        contexts.append(context)

        if camera_mode == "not_readable":
            inject_camera_error(context, "NotReadableError")

        page = context.new_page()
        page_errors: list[Any] = []
        console_errors: list[str] = []
        page.on("pageerror", lambda err: page_errors.append(err))
        page.on(
            "console",
            lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
        )
        return CameraPageSession(
            page=page,
            context=context,
            page_errors=page_errors,
            console_errors=console_errors,
        )

    try:
        yield _open_page
    finally:
        for ctx in reversed(contexts):
            with contextlib.suppress(Exception):
                ctx.close()
        for br in reversed(browsers):
            with contextlib.suppress(Exception):
                br.close()


# ---------------------------------------------------------------------------
# 5. Synthetic QR Media Factories (`.y4m` and `.png`)
# ---------------------------------------------------------------------------


@pytest.fixture(scope="function")
def qr_y4m_factory(tmp_path: Path) -> Callable[..., Path]:
    """Generate real QR `.y4m` video files inside `tmp_path`."""
    counter = 0

    def _make(
        payload: str,
        *,
        name: str | None = None,
        dark_mode: bool = False,
        width: int = 640,
        height: int = 480,
        fps: int = 10,
        num_frames: int = 30,
        error_correction: str | int = "M",
    ) -> Path:
        nonlocal counter
        counter += 1
        filename = name or f"qr_{counter}.y4m"
        out = tmp_path / filename
        return write_qr_y4m(
            payload,
            out,
            dark_mode=dark_mode,
            width=width,
            height=height,
            fps=fps,
            num_frames=num_frames,
            error_correction=error_correction,
        )

    return _make


@pytest.fixture(scope="function")
def qr_png_factory(tmp_path: Path) -> Callable[..., Path]:
    """Generate real QR `.png` (or JPEG/WebP) files inside `tmp_path`."""
    counter = 0

    def _make(
        payload: str,
        *,
        name: str | None = None,
        **qr_kwargs: Any,
    ) -> Path:
        nonlocal counter
        counter += 1
        fmt = str(qr_kwargs.get("fmt", "PNG")).lower()
        ext = "jpg" if fmt == "jpeg" else fmt
        filename = name or f"qr_{counter}.{ext}"
        out = tmp_path / filename
        out.write_bytes(make_qr_png(payload, **qr_kwargs))
        return out

    return _make
