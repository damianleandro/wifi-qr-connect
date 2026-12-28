"""Shared Wi-Fi backend protocols, safe subprocess runner, and secret-handling helpers."""

from __future__ import annotations

import contextlib
import os
import shlex
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from wifi_qr_connect.models import (
    ConnectResult,
    ConnectStatus,
    SecurityType,
    SystemStatus,
    WifiCredentials,
)


@dataclass(frozen=True)
class CommandOutput:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False
    not_found: bool = False


class CommandRunner(Protocol):
    def run(
        self,
        argv: list[str],
        *,
        stdin_text: str | None = None,
        timeout: float = 25.0,
    ) -> CommandOutput: ...


class SubprocessCommandRunner:
    """Safe subprocess runner enforcing shell=False on every invocation."""

    def run(
        self,
        argv: list[str],
        *,
        stdin_text: str | None = None,
        timeout: float = 25.0,
    ) -> CommandOutput:
        if not argv:
            return CommandOutput(returncode=1, stdout="", stderr="Empty command")
        try:
            proc = subprocess.run(
                argv,
                input=stdin_text,
                capture_output=True,
                text=True,
                timeout=timeout,
                shell=False,
                check=False,
            )
            return CommandOutput(
                returncode=proc.returncode,
                stdout=proc.stdout or "",
                stderr=proc.stderr or "",
            )
        except FileNotFoundError as exc:
            return CommandOutput(
                returncode=127,
                stdout="",
                stderr=str(exc),
                not_found=True,
            )
        except subprocess.TimeoutExpired as exc:
            stdout_str = (
                exc.stdout.decode("utf-8", errors="replace")
                if isinstance(exc.stdout, bytes)
                else (exc.stdout or "")
            )
            stderr_str = (
                exc.stderr.decode("utf-8", errors="replace")
                if isinstance(exc.stderr, bytes)
                else (exc.stderr or "")
            )
            return CommandOutput(
                returncode=124,
                stdout=stdout_str,
                stderr=stderr_str,
                timed_out=True,
            )


class WifiBackend(Protocol):
    name: str

    def is_available(self) -> bool: ...

    def get_status(self) -> SystemStatus: ...

    def connect(self, creds: WifiCredentials) -> ConnectResult: ...


def write_secret_temp_file(content: str, *, suffix: str = ".tmp") -> Path:
    """Atomically create a 0600 temporary file containing sensitive content."""
    fd, raw_path = tempfile.mkstemp(prefix="wifi_qr_", suffix=suffix)
    path = Path(raw_path)
    try:
        with contextlib.suppress(OSError):
            os.chmod(path, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
            handle.flush()
    except Exception:
        secure_delete_file(path)
        raise
    return path


def secure_delete_file(path: str | Path) -> None:
    """Overwrite a temporary secret file with zero bytes and unlink it."""
    target = Path(path)
    if not target.exists():
        return
    with contextlib.suppress(OSError):
        size = target.stat().st_size
        if size > 0:
            with open(target, "r+b") as handle:
                handle.write(b"\x00" * size)
                handle.flush()
                os.fsync(handle.fileno())
    with contextlib.suppress(OSError):
        target.unlink()


def redact_command(argv: list[str], secrets: list[str | None] | None = None) -> str:
    """Format an argv list for display while redacting any sensitive strings."""
    secret_values = [s for s in (secrets or []) if s]
    safe_tokens: list[str] = []
    for token in argv:
        masked = token
        for secret in secret_values:
            if secret in masked:
                masked = masked.replace(secret, "<REDACTED>")
        safe_tokens.append(shlex.quote(masked))
    return " ".join(safe_tokens)


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) <= 0x1F or ord(ch) == 0x7F for ch in value)


def validate_connect_creds(creds: WifiCredentials, backend_name: str) -> ConnectResult | None:
    """Validate credentials before invoking any Wi-Fi backend."""
    if creds.security == SecurityType.WPA_EAP:
        return ConnectResult(
            status=ConnectStatus.ENTERPRISE_UNSUPPORTED,
            backend=backend_name,
            ssid=creds.ssid,
            message_es=(
                "Las redes empresariales (WPA2/WPA3-Enterprise EAP) requieren certificados o "
                "autenticación corporativa y deben configurarse manualmente en el sistema."
            ),
        )
    if not creds.ssid or _has_control_chars(creds.ssid) or len(creds.ssid.encode("utf-8")) > 32:
        return ConnectResult(
            status=ConnectStatus.ERROR,
            backend=backend_name,
            ssid=creds.ssid,
            message_es="El nombre de red (SSID) no es válido para iniciar la conexión.",
        )
    if creds.password is not None and _has_control_chars(creds.password):
        return ConnectResult(
            status=ConnectStatus.ERROR,
            backend=backend_name,
            ssid=creds.ssid,
            message_es="La contraseña contiene caracteres de control no permitidos.",
        )
    if creds.security != SecurityType.OPEN and not creds.password:
        return ConnectResult(
            status=ConnectStatus.AUTH_FAILED,
            backend=backend_name,
            ssid=creds.ssid,
            message_es="Falta la contraseña requerida para conectar a esta red protegida.",
        )
    return None


__all__ = [
    "CommandOutput",
    "CommandRunner",
    "SubprocessCommandRunner",
    "WifiBackend",
    "redact_command",
    "secure_delete_file",
    "validate_connect_creds",
    "write_secret_temp_file",
]
