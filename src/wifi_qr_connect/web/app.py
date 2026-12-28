"""Secure localhost-only FastAPI server and REST API for Conector Wi-Fi por QR."""

from __future__ import annotations

import base64
import html
import secrets
import sys
import urllib.parse
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, HTTPException, Request, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from wifi_qr_connect.connectivity.verifier import verify_connectivity
from wifi_qr_connect.models import (
    ConnectivityReport,
    ConnectivityState,
    ConnectResult,
    ConnectStatus,
    HistoryEntry,
    QrDecodeResult,
    SecurityType,
    SystemStatus,
    WifiCredentials,
)
from wifi_qr_connect.qr.decoder import MAX_IMAGE_BYTES, decode_qr_image
from wifi_qr_connect.qr.generator import generate_wifi_qr_png
from wifi_qr_connect.qr.parser import parse_qr_payload, serialize_wifi_uri
from wifi_qr_connect.wifi.factory import create_wifi_backend
from wifi_qr_connect.wifi.simulated import SimulatedBackend


def _resolve_static_dir() -> Path:
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        bundled = Path(meipass) / "wifi_qr_connect" / "web" / "static"
        if bundled.is_dir():
            return bundled
    return Path(__file__).resolve().parent / "static"


STATIC_DIR = _resolve_static_dir()
_ALLOWED_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1", "[::1]", "testserver"})
_ALLOWED_ORIGIN_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
_MUTATING_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_MAX_HISTORY_ITEMS = 50


class ConnectRequest(BaseModel):
    ssid: str
    security: SecurityType
    password: str | None = None
    hidden: bool = False
    transition_disable_mask: int = 0


class ConnectResponse(BaseModel):
    connect: ConnectResult
    connectivity: ConnectivityReport


class GenerateQrRequest(BaseModel):
    ssid: str
    security: SecurityType = SecurityType.WPA_PSK
    password: str | None = None
    hidden: bool = False
    dark_mode: bool = False
    transition_disable_mask: int = 0


class GenerateQrResponse(BaseModel):
    png_base64: str
    wifi_uri: str
    ssid: str


class ClearHistoryResponse(BaseModel):
    cleared: bool = Field(default=True)


def _extract_host_without_port(host_header: str) -> str:
    raw = host_header.strip().lower()
    if not raw:
        return ""
    if raw.startswith("["):
        end = raw.find("]")
        if end != -1:
            return raw[: end + 1]
        return raw
    return raw.split(":", 1)[0]


def _is_loopback_origin(origin_header: str) -> bool:
    try:
        parsed = urllib.parse.urlparse(origin_header.strip())
    except ValueError:
        return False
    if parsed.scheme not in ("http", "https"):
        return False
    hostname = (parsed.hostname or "").lower()
    return hostname in _ALLOWED_ORIGIN_HOSTS


def create_app(
    *,
    backend_mode: str = "auto",
    sim_scenario: str = "internet_ok",
    session_token: str | None = None,
) -> FastAPI:
    """Create the configured localhost-only FastAPI application."""
    backend = create_wifi_backend(mode=backend_mode, sim_scenario=sim_scenario)
    token = session_token or secrets.token_urlsafe(32)
    history: list[HistoryEntry] = []

    app = FastAPI(
        title="Conector Wi-Fi por QR",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.session_token = token
    app.state.backend = backend
    app.state.backend_mode = backend_mode
    app.state.sim_scenario = sim_scenario
    app.state.history = history

    @app.middleware("http")
    async def security_guard_middleware(request: Request, call_next: Any) -> Any:
        # 1. Host header validation (DNS rebinding protection)
        host_header = request.headers.get("host", "")
        host_only = _extract_host_without_port(host_header)
        if host_only not in _ALLOWED_HOSTS:
            return JSONResponse(
                status_code=403,
                content={"detail": "Encabezado Host no permitido. Solo se acepta acceso local."},
            )

        # 2. Mutating request CSRF & Origin protection
        if request.method.upper() in _MUTATING_METHODS:
            origin = request.headers.get("origin")
            if origin is not None and not _is_loopback_origin(origin):
                return JSONResponse(
                    status_code=403,
                    content={"detail": "Origen (Origin) no permitido para solicitudes locales."},
                )

            req_token = request.headers.get("x-session-token", "")
            if not req_token or not secrets.compare_digest(req_token, token):
                return JSONResponse(
                    status_code=403,
                    content={"detail": "Token de sesión (X-Session-Token) ausente o inválido."},
                )

        response = await call_next(request)

        # 3. Hardened security headers
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin-allow-popups"
        response.headers["Permissions-Policy"] = "camera=(self), microphone=(), geolocation=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self'; "
            "img-src 'self' data: blob:; "
            "connect-src 'self'; "
            "object-src 'none'; "
            "base-uri 'none'; "
            "frame-ancestors 'none'; "
            "form-action 'self'"
        )
        if request.url.path == "/" or request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"

        return response

    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/", response_class=HTMLResponse)
    async def index() -> HTMLResponse:
        index_path = STATIC_DIR / "index.html"
        raw_html = index_path.read_text(encoding="utf-8")
        rendered = raw_html.replace("__SESSION_TOKEN__", html.escape(token, quote=True))
        return HTMLResponse(content=rendered)

    @app.get("/api/system/status", response_model=SystemStatus)
    async def system_status() -> SystemStatus:
        return await run_in_threadpool(backend.get_status)

    async def _read_upload_bounded(upload: UploadFile) -> bytes:
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = await upload.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_IMAGE_BYTES:
                raise HTTPException(
                    status_code=413,
                    detail="La imagen supera el límite máximo permitido de 15 MB.",
                )
            chunks.append(chunk)
        return b"".join(chunks)

    @app.post("/api/scan/frame", response_model=QrDecodeResult)
    async def scan_frame(file: UploadFile = File(...)) -> QrDecodeResult:  # noqa: B008
        data = await _read_upload_bounded(file)
        return await run_in_threadpool(decode_qr_image, data, fast_mode=True)

    @app.post("/api/scan/image", response_model=QrDecodeResult)
    async def scan_image(file: UploadFile = File(...)) -> QrDecodeResult:  # noqa: B008
        data = await _read_upload_bounded(file)
        return await run_in_threadpool(decode_qr_image, data, fast_mode=False)

    @app.post("/api/wifi/connect", response_model=ConnectResponse)
    async def wifi_connect(req: ConnectRequest) -> ConnectResponse:
        if req.security == SecurityType.WPA_EAP:
            creds = WifiCredentials(
                ssid=req.ssid,
                security=SecurityType.WPA_EAP,
                password=None,
                hidden=req.hidden,
                transition_disable_mask=req.transition_disable_mask,
            )
        else:
            try:
                canonical_uri = serialize_wifi_uri(
                    ssid=req.ssid,
                    security=req.security,
                    password=req.password,
                    hidden=req.hidden,
                    transition_disable_mask=req.transition_disable_mask,
                )
            except ValueError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from None

            parsed = parse_qr_payload(canonical_uri)
            if not parsed.ok or parsed.credentials is None:
                raise HTTPException(
                    status_code=422,
                    detail=parsed.message_es or "Parámetros de conexión Wi-Fi inválidos.",
                )
            creds = parsed.credentials

        connect_res = await run_in_threadpool(backend.connect, creds)

        if connect_res.status == ConnectStatus.CONNECTED:
            if isinstance(backend, SimulatedBackend):
                connectivity_rep = await run_in_threadpool(
                    verify_connectivity,
                    interface=connect_res.interface,
                    ssid=connect_res.ssid,
                    simulated_state=backend.expected_connectivity_state(),
                )
            else:
                connectivity_rep = await run_in_threadpool(
                    verify_connectivity,
                    interface=connect_res.interface,
                    ssid=connect_res.ssid,
                )
        elif connect_res.status == ConnectStatus.DRY_RUN:
            connectivity_rep = ConnectivityReport(
                state=ConnectivityState.DISCONNECTED,
                interface=connect_res.interface,
                ssid=connect_res.ssid,
                message_es=(
                    "Modo dry-run: no se realizó una conexión real ni comprobación de internet."
                ),
            )
        else:
            connectivity_rep = ConnectivityReport(
                state=ConnectivityState.DISCONNECTED,
                interface=connect_res.interface,
                ssid=connect_res.ssid,
                message_es=(
                    "No se comprobó la salida a internet porque la conexión Wi-Fi no se completó."
                ),
            )

        entry = HistoryEntry(
            timestamp=datetime.now(UTC).isoformat(),
            ssid=creds.ssid,
            security=creds.security,
            hidden=creds.hidden,
            connect_status=connect_res.status,
            connectivity_state=connectivity_rep.state,
        )
        history.insert(0, entry)
        if len(history) > _MAX_HISTORY_ITEMS:
            del history[_MAX_HISTORY_ITEMS:]

        return ConnectResponse(connect=connect_res, connectivity=connectivity_rep)

    @app.post("/api/connectivity/check", response_model=ConnectivityReport)
    async def connectivity_check() -> ConnectivityReport:
        status = await run_in_threadpool(backend.get_status)
        if isinstance(backend, SimulatedBackend):
            return await run_in_threadpool(
                verify_connectivity,
                interface=status.wifi_interface,
                ssid=status.current_ssid,
                simulated_state=backend.expected_connectivity_state(),
            )
        return await run_in_threadpool(
            verify_connectivity,
            interface=status.wifi_interface,
            ssid=status.current_ssid,
        )

    @app.post("/api/qr/generate", response_model=GenerateQrResponse)
    async def generate_qr(req: GenerateQrRequest) -> GenerateQrResponse:
        try:
            png_bytes, wifi_uri = await run_in_threadpool(
                generate_wifi_qr_png,
                req.ssid,
                req.security,
                req.password,
                req.hidden,
                dark_mode=req.dark_mode,
                transition_disable_mask=req.transition_disable_mask,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None

        return GenerateQrResponse(
            png_base64=base64.b64encode(png_bytes).decode("ascii"),
            wifi_uri=wifi_uri,
            ssid=req.ssid,
        )

    @app.get("/api/history", response_model=list[HistoryEntry])
    async def get_history() -> list[HistoryEntry]:
        return list(history)

    @app.delete("/api/history", response_model=ClearHistoryResponse)
    async def delete_history() -> ClearHistoryResponse:
        history.clear()
        return ClearHistoryResponse(cleared=True)

    return app


__all__ = ["create_app"]
