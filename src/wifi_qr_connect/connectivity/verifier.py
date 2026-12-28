"""3-stage real internet connectivity and captive portal verifier."""

from __future__ import annotations

import ipaddress
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

import ifaddr

from wifi_qr_connect.models import ConnectivityReport, ConnectivityState

_HTTP_PROBE_URLS: tuple[str, ...] = (
    "http://connectivitycheck.gstatic.com/generate_204",
    "http://cp.cloudflare.com/generate_204",
)
_DNS_PROBE_HOST = "connectivitycheck.gstatic.com"


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        return None


def _is_usable_ip(raw_ip: str) -> bool:
    """Return True if IP is non-loopback, non-APIPA (169.254.x.x), non-link-local."""
    cleaned = raw_ip.split("%", 1)[0].strip()
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    return not (
        addr.is_loopback or addr.is_link_local or addr.is_unspecified or addr.is_multicast
    )


def _detect_local_ip(interface: str | None = None) -> tuple[str | None, str | None]:
    """Stage 1: Discover an active non-loopback, non-APIPA IP address."""
    try:
        adapters = ifaddr.get_adapters()
    except Exception:
        return interface, None

    matched_ipv4: tuple[str, str] | None = None
    matched_ipv6: tuple[str, str] | None = None
    fallback_ipv4: tuple[str, str] | None = None
    fallback_ipv6: tuple[str, str] | None = None

    for adapter in adapters:
        adapter_name = getattr(adapter, "name", None) or getattr(adapter, "nice_name", "")
        is_target = interface is not None and adapter_name == interface
        for ip_entry in getattr(adapter, "ips", []):
            raw_val = ip_entry.ip[0] if isinstance(ip_entry.ip, tuple) else str(ip_entry.ip)
            if not _is_usable_ip(raw_val):
                continue
            addr = ipaddress.ip_address(raw_val.split("%", 1)[0])
            if addr.version == 4:
                if is_target and matched_ipv4 is None:
                    matched_ipv4 = (adapter_name, str(addr))
                elif fallback_ipv4 is None:
                    fallback_ipv4 = (adapter_name, str(addr))
            else:
                if is_target and matched_ipv6 is None:
                    matched_ipv6 = (adapter_name, str(addr))
                elif fallback_ipv6 is None:
                    fallback_ipv6 = (adapter_name, str(addr))

    chosen = matched_ipv4 or matched_ipv6 or (None if interface else (fallback_ipv4 or fallback_ipv6))
    if chosen is not None:
        return chosen
    if fallback_ipv4 or fallback_ipv6:
        return fallback_ipv4 or fallback_ipv6  # type: ignore[return-value]
    return interface, None


def _check_dns(timeout: float) -> tuple[bool, float | None]:
    """Stage 2: Resolve a well-known hostname and measure latency in ms."""
    start = time.perf_counter()
    prev_timeout = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(timeout)
        socket.getaddrinfo(_DNS_PROBE_HOST, 80, type=socket.SOCK_STREAM)
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 1)
        return True, elapsed_ms
    except OSError:
        return False, None
    finally:
        socket.setdefaulttimeout(prev_timeout)


def _is_safe_http_url(url: str) -> bool:
    parsed = urllib.parse.urlparse(url)
    return parsed.scheme in ("http", "https") and bool(parsed.netloc)


def _probe_http_204(timeout: float) -> tuple[bool, int | None, float | None, str | None]:
    """Stage 3: Probe HTTP 204 endpoints with redirects disabled.

    Returns ``(http_ok, http_status, latency_ms, captive_portal_url)``.
    """
    opener = urllib.request.build_opener(_NoRedirectHandler())
    last_status: int | None = None
    last_latency: float | None = None

    for url in _HTTP_PROBE_URLS:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "wifi-qr-connect/0.1", "Cache-Control": "no-cache"},
            method="GET",
        )
        start = time.perf_counter()
        try:
            with opener.open(req, timeout=timeout) as resp:
                status = int(getattr(resp, "status", resp.getcode()))
                body = resp.read(2048)
                elapsed_ms = round((time.perf_counter() - start) * 1000.0, 1)
                last_status = status
                last_latency = elapsed_ms
                if status == 204:
                    return True, 204, elapsed_ms, None
                if status == 200 and len(body.strip()) > 0:
                    return False, status, elapsed_ms, url
        except urllib.error.HTTPError as exc:
            elapsed_ms = round((time.perf_counter() - start) * 1000.0, 1)
            status = int(exc.code)
            last_status = status
            last_latency = elapsed_ms
            if status in (301, 302, 303, 307, 308):
                location = exc.headers.get("Location") if exc.headers else None
                portal_url = location if (location and _is_safe_http_url(location)) else url
                return False, status, elapsed_ms, portal_url
        except (urllib.error.URLError, OSError, TimeoutError):
            continue

    return False, last_status, last_latency, None


def _build_simulated_report(
    simulated_state: ConnectivityState,
    *,
    interface: str | None,
    ssid: str | None,
) -> ConnectivityReport:
    iface = interface or "wlan0-sim"
    if simulated_state == ConnectivityState.INTERNET_OK:
        return ConnectivityReport(
            state=ConnectivityState.INTERNET_OK,
            interface=iface,
            ssid=ssid,
            ip_address="192.168.43.102",
            dns_ok=True,
            dns_latency_ms=14.2,
            http_ok=True,
            http_status=204,
            http_latency_ms=38.5,
            captive_portal_url=None,
            message_es="Conexión a internet verificada correctamente (DNS y HTTP 204 activos).",
        )
    if simulated_state == ConnectivityState.CAPTIVE_PORTAL:
        return ConnectivityReport(
            state=ConnectivityState.CAPTIVE_PORTAL,
            interface=iface,
            ssid=ssid,
            ip_address="192.168.43.102",
            dns_ok=True,
            dns_latency_ms=19.8,
            http_ok=False,
            http_status=302,
            http_latency_ms=42.0,
            captive_portal_url="http://portal.wifi.local/login",
            message_es=(
                "Portal cautivo detectado: la red Wi-Fi requiere iniciar sesión en el navegador "
                "para acceder a internet."
            ),
        )
    if simulated_state == ConnectivityState.WIFI_NO_INTERNET:
        return ConnectivityReport(
            state=ConnectivityState.WIFI_NO_INTERNET,
            interface=iface,
            ssid=ssid,
            ip_address="192.168.43.102",
            dns_ok=False,
            dns_latency_ms=None,
            http_ok=False,
            http_status=None,
            http_latency_ms=None,
            captive_portal_url=None,
            message_es=(
                "Conectado a la red Wi-Fi con dirección IP local, pero sin acceso a internet."
            ),
        )
    return ConnectivityReport(
        state=ConnectivityState.DISCONNECTED,
        interface=interface,
        ssid=ssid,
        ip_address=None,
        dns_ok=False,
        dns_latency_ms=None,
        http_ok=False,
        http_status=None,
        http_latency_ms=None,
        captive_portal_url=None,
        message_es="Sin conexión de red activa (no se obtuvo una dirección IP utilizable).",
    )


def verify_connectivity(
    *,
    interface: str | None = None,
    ssid: str | None = None,
    timeout: float = 4.0,
    simulated_state: ConnectivityState | None = None,
) -> ConnectivityReport:
    """Verify internet connectivity across IP, DNS, and HTTP 204 stages."""
    if simulated_state is not None:
        return _build_simulated_report(simulated_state, interface=interface, ssid=ssid)

    detected_iface, ip_address = _detect_local_ip(interface)
    if not ip_address:
        return ConnectivityReport(
            state=ConnectivityState.DISCONNECTED,
            interface=detected_iface,
            ssid=ssid,
            ip_address=None,
            dns_ok=False,
            http_ok=False,
            message_es="Sin dirección IP válida (red desconectada o solo dirección APIPA 169.254.x.x).",
        )

    dns_ok, dns_ms = _check_dns(timeout=timeout)
    http_ok, http_status, http_ms, portal_url = _probe_http_204(timeout=timeout)

    if http_ok:
        return ConnectivityReport(
            state=ConnectivityState.INTERNET_OK,
            interface=detected_iface,
            ssid=ssid,
            ip_address=ip_address,
            dns_ok=dns_ok,
            dns_latency_ms=dns_ms,
            http_ok=True,
            http_status=http_status,
            http_latency_ms=http_ms,
            captive_portal_url=None,
            message_es="Conexión a internet verificada correctamente.",
        )

    if portal_url is not None:
        return ConnectivityReport(
            state=ConnectivityState.CAPTIVE_PORTAL,
            interface=detected_iface,
            ssid=ssid,
            ip_address=ip_address,
            dns_ok=dns_ok,
            dns_latency_ms=dns_ms,
            http_ok=False,
            http_status=http_status,
            http_latency_ms=http_ms,
            captive_portal_url=portal_url,
            message_es=(
                "Se detectó un portal cautivo: abre el enlace para iniciar sesión "
                "y habilitar el acceso a internet."
            ),
        )

    return ConnectivityReport(
        state=ConnectivityState.WIFI_NO_INTERNET,
        interface=detected_iface,
        ssid=ssid,
        ip_address=ip_address,
        dns_ok=dns_ok,
        dns_latency_ms=dns_ms,
        http_ok=False,
        http_status=http_status,
        http_latency_ms=http_ms,
        captive_portal_url=None,
        message_es=(
            "Conectado a la red local con dirección IP, pero sin acceso a internet."
        ),
    )


__all__ = ["verify_connectivity"]
