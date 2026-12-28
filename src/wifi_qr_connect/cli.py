"""Command-line interface (`wifi-qr-connect`) for serving, scanning, connecting, checking, and generating Wi-Fi QRs."""

from __future__ import annotations

import argparse
import json
import sys
import threading
import webbrowser
from pathlib import Path
from typing import Any

import uvicorn

from wifi_qr_connect.connectivity.verifier import verify_connectivity
from wifi_qr_connect.models import (
    ConnectivityReport,
    ConnectivityState,
    ConnectStatus,
    QrPayloadType,
    SecurityType,
)
from wifi_qr_connect.qr.decoder import decode_qr_image
from wifi_qr_connect.qr.generator import generate_wifi_qr_png
from wifi_qr_connect.qr.parser import parse_qr_payload
from wifi_qr_connect.web.app import create_app
from wifi_qr_connect.wifi.factory import create_wifi_backend
from wifi_qr_connect.wifi.simulated import VALID_SIM_SCENARIOS, SimulatedBackend

_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})


def _redact_decode_dict(data: dict[str, Any], *, show_password: bool) -> dict[str, Any]:
    if show_password:
        return data
    parse_res = data.get("parse_result")
    if isinstance(parse_res, dict):
        creds = parse_res.get("credentials")
        if isinstance(creds, dict) and creds.get("password") is not None:
            creds["password"] = "<REDACTED>"
    return data


def _cmd_serve(args: argparse.Namespace) -> int:
    host = str(args.host).strip()
    if host.lower() not in _LOOPBACK_HOSTS:
        print(
            f"Error de seguridad: solo se permite enlazar en direcciones locales (127.0.0.1, localhost o ::1), no '{host}'.",
            file=sys.stderr,
        )
        return 2

    try:
        app = create_app(backend_mode=args.backend, sim_scenario=args.sim_scenario)
    except ValueError as exc:
        print(f"Error de configuración: {exc}", file=sys.stderr)
        return 2

    url = f"http://{host}:{args.port}/"
    print(f"Conector Wi-Fi por QR disponible en {url} (backend={args.backend})")

    if not args.no_open:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()

    uvicorn.run(
        app,
        host=host,
        port=args.port,
        log_level="warning",
        access_log=False,
    )
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    img_path = Path(args.image_path)
    if not img_path.is_file():
        msg = f"No se encontró el archivo de imagen: {img_path}"
        if args.json:
            print(json.dumps({"found": False, "message_es": msg}, ensure_ascii=False))
        else:
            print(f"Error: {msg}", file=sys.stderr)
        return 1

    try:
        raw_bytes = img_path.read_bytes()
    except OSError as exc:
        msg = f"No se pudo leer el archivo '{img_path}': {exc}"
        if args.json:
            print(json.dumps({"found": False, "message_es": msg}, ensure_ascii=False))
        else:
            print(f"Error: {msg}", file=sys.stderr)
        return 1

    result = decode_qr_image(raw_bytes, fast_mode=False)
    is_valid_wifi = bool(
        result.found
        and result.payload_type == QrPayloadType.WIFI
        and result.parse_result is not None
        and result.parse_result.ok
        and result.parse_result.credentials is not None
    )

    if args.json:
        payload = _redact_decode_dict(
            result.model_dump(mode="json"),
            show_password=bool(args.show_password),
        )
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0 if is_valid_wifi else 1

    if not result.found:
        print(result.message_es, file=sys.stderr)
        return 1

    if not is_valid_wifi or result.parse_result is None or result.parse_result.credentials is None:
        print(f"Tipo detectado: {result.payload_type.value}", file=sys.stderr)
        print(result.message_es, file=sys.stderr)
        if result.parse_result and result.parse_result.safe_preview:
            print(f"Vista previa segura: {result.parse_result.safe_preview}", file=sys.stderr)
        return 1

    creds = result.parse_result.credentials
    print(f"SSID: {creds.ssid}")
    print(f"Seguridad: {creds.security.value}")
    print(f"Red oculta: {'Sí' if creds.hidden else 'No'}")
    if creds.password is not None:
        pw_display = creds.password if args.show_password else "<REDACTED>"
        print(f"Contraseña: {pw_display}")
    else:
        print("Contraseña: (ninguna)")
    for warn in creds.warnings:
        print(f"Advertencia: {warn}")
    return 0


def _cmd_connect(args: argparse.Namespace) -> int:
    parsed = parse_qr_payload(args.wifi_uri)
    if not parsed.ok or parsed.credentials is None:
        if args.json:
            print(
                json.dumps(
                    {
                        "error_code": parsed.error_code.value if parsed.error_code else None,
                        "payload_type": parsed.payload_type.value,
                        "message_es": parsed.message_es,
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
        else:
            print(f"Error: {parsed.message_es}", file=sys.stderr)
        return 1

    creds = parsed.credentials

    if not args.yes:
        if not sys.stdin.isatty():
            msg = (
                "Confirmación requerida: vuelve a ejecutar con --yes para autorizar "
                f"la conexión a '{creds.display_ssid or creds.ssid}'."
            )
            if args.json:
                print(json.dumps({"confirmed": False, "message_es": msg}, ensure_ascii=False))
            else:
                print(msg, file=sys.stderr)
            return 1

        print(f"Red detectada: {creds.display_ssid or creds.ssid} ({creds.security.value})")
        for warn in creds.warnings:
            print(f"Advertencia: {warn}")
        answer = input("¿Deseas conectar a esta red Wi-Fi? [s/N]: ").strip().lower()
        if answer not in ("s", "si", "sí", "y", "yes"):
            print("Conexión cancelada por el usuario.")
            return 1

    try:
        backend = create_wifi_backend(mode=args.backend, sim_scenario=args.sim_scenario)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    connect_res = backend.connect(creds)

    if connect_res.status == ConnectStatus.CONNECTED:
        if isinstance(backend, SimulatedBackend):
            connectivity = verify_connectivity(
                interface=connect_res.interface,
                ssid=connect_res.ssid,
                simulated_state=backend.expected_connectivity_state(),
            )
        else:
            connectivity = verify_connectivity(
                interface=connect_res.interface,
                ssid=connect_res.ssid,
            )
    elif connect_res.status == ConnectStatus.DRY_RUN:
        connectivity = ConnectivityReport(
            state=ConnectivityState.DISCONNECTED,
            interface=connect_res.interface,
            ssid=connect_res.ssid,
            message_es="Modo dry-run: no se aplicaron cambios reales ni verificación de internet.",
        )
    else:
        connectivity = ConnectivityReport(
            state=ConnectivityState.DISCONNECTED,
            interface=connect_res.interface,
            ssid=connect_res.ssid,
            message_es="No se comprobó internet porque la conexión Wi-Fi no se completó.",
        )

    if args.json:
        print(
            json.dumps(
                {
                    "connect": connect_res.model_dump(mode="json"),
                    "connectivity": connectivity.model_dump(mode="json"),
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        print(f"Estado Wi-Fi: {connect_res.status.value} ({connect_res.backend})")
        print(connect_res.message_es)
        for cmd in connect_res.planned_commands:
            print(f"  [plan] {cmd}")
        print(f"Internet: {connectivity.state.value} — {connectivity.message_es}")
        if connectivity.captive_portal_url:
            print(f"Portal cautivo: {connectivity.captive_portal_url}")

    return 0 if connect_res.status in (ConnectStatus.CONNECTED, ConnectStatus.DRY_RUN) else 1


def _cmd_check(args: argparse.Namespace) -> int:
    report = verify_connectivity()
    if args.json:
        print(json.dumps(report.model_dump(mode="json"), ensure_ascii=False, indent=2))
    else:
        print(f"Estado: {report.state.value}")
        print(report.message_es)
        if report.ip_address:
            print(f"IP: {report.ip_address} ({report.interface or 'red local'})")
        print(f"DNS: {'OK' if report.dns_ok else 'Fallo'}")
        print(f"HTTP 204: {'OK' if report.http_ok else 'No disponible'} (código: {report.http_status})")
        if report.captive_portal_url:
            print(f"Portal cautivo: {report.captive_portal_url}")
    return 0


def _cmd_generate(args: argparse.Namespace) -> int:
    try:
        security = SecurityType(args.security)
    except ValueError:
        print(
            f"Error: tipo de seguridad inválido '{args.security}'. Usa WPA_PSK, WPA3_SAE, WEP u OPEN.",
            file=sys.stderr,
        )
        return 1

    try:
        png_bytes, _wifi_uri = generate_wifi_qr_png(
            ssid=args.ssid,
            security=security,
            password=args.password,
            hidden=bool(args.hidden),
            dark_mode=bool(args.dark_mode),
        )
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    out_path = Path(args.output)
    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(png_bytes)
    except OSError as exc:
        print(f"Error al escribir '{out_path}': {exc}", file=sys.stderr)
        return 1

    print(f"Código QR Wi-Fi generado en {out_path} para la red '{args.ssid}' ({security.value}).")
    return 0


def _cmd_desktop(args: argparse.Namespace) -> int:
    from wifi_qr_connect.desktop import install_linux_desktop_entry, launch_desktop_app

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


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wifi-qr-connect",
        description=(
            "Aplicación local para escanear códigos QR Wi-Fi de un celular con la cámara integrada "
            "y conectarse a internet de forma segura."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="Inicia la interfaz web local con cámara en vivo.")
    p_serve.add_argument("--host", default="127.0.0.1", help="Dirección local (por defecto 127.0.0.1).")
    p_serve.add_argument("--port", type=int, default=8765, help="Puerto TCP local (por defecto 8765).")
    p_serve.add_argument(
        "--backend",
        choices=["auto", "dry-run", "simulated"],
        default="auto",
        help="Backend Wi-Fi a utilizar.",
    )
    p_serve.add_argument(
        "--sim-scenario",
        choices=sorted(VALID_SIM_SCENARIOS),
        default="internet_ok",
        help="Escenario determinista cuando --backend=simulated.",
    )
    p_serve.add_argument(
        "--no-open",
        action="store_true",
        help="No abrir automáticamente el navegador al iniciar.",
    )
    p_serve.set_defaults(func=_cmd_serve)

    p_scan = sub.add_parser("scan", help="Decodifica una imagen con un código QR Wi-Fi.")
    p_scan.add_argument("image_path", help="Ruta a la imagen (PNG, JPG, WebP).")
    p_scan.add_argument("--json", action="store_true", help="Salida estructurada en JSON.")
    p_scan.add_argument(
        "--show-password",
        action="store_true",
        help="Mostrar la contraseña en texto plano (redactada por defecto).",
    )
    p_scan.set_defaults(func=_cmd_scan)

    p_conn = sub.add_parser("connect", help="Conecta a una red Wi-Fi a partir de un payload WIFI:.")
    p_conn.add_argument("wifi_uri", help="Cadena WIFI:... decodificada de un código QR.")
    p_conn.add_argument(
        "--backend",
        choices=["auto", "dry-run", "simulated"],
        default="auto",
        help="Backend Wi-Fi a utilizar.",
    )
    p_conn.add_argument(
        "--sim-scenario",
        choices=sorted(VALID_SIM_SCENARIOS),
        default="internet_ok",
        help="Escenario determinista cuando --backend=simulated.",
    )
    p_conn.add_argument("--yes", action="store_true", help="Confirmar la conexión sin preguntar.")
    p_conn.add_argument("--json", action="store_true", help="Salida estructurada en JSON.")
    p_conn.set_defaults(func=_cmd_connect)

    p_check = sub.add_parser("check", help="Verifica la conectividad real a internet (IP, DNS, HTTP 204).")
    p_check.add_argument("--json", action="store_true", help="Salida estructurada en JSON.")
    p_check.set_defaults(func=_cmd_check)

    p_gen = sub.add_parser("generate", help="Genera una imagen PNG con un código QR Wi-Fi.")
    p_gen.add_argument("--ssid", required=True, help="Nombre de la red Wi-Fi (SSID).")
    p_gen.add_argument(
        "--security",
        choices=["WPA_PSK", "WPA3_SAE", "WEP", "OPEN"],
        default="WPA_PSK",
        help="Tipo de seguridad Wi-Fi.",
    )
    p_gen.add_argument("--password", default=None, help="Contraseña de la red (omitir en redes OPEN).")
    p_gen.add_argument("--hidden", action="store_true", help="Marcar la red como oculta (H:true).")
    p_gen.add_argument("--dark-mode", action="store_true", help="Generar QR invertido para modo oscuro.")
    p_gen.add_argument("--output", required=True, help="Ruta de salida para el archivo PNG.")
    p_gen.set_defaults(func=_cmd_generate)

    p_desk = sub.add_parser(
        "desktop",
        help="Abre la aplicación de escritorio en una ventana propia.",
    )
    p_desk.add_argument(
        "--port",
        type=int,
        default=0,
        help="Puerto TCP local (0 elige un puerto libre automáticamente).",
    )
    p_desk.add_argument(
        "--backend",
        choices=["auto", "dry-run", "simulated"],
        default="auto",
        help="Backend Wi-Fi a utilizar.",
    )
    p_desk.add_argument(
        "--sim-scenario",
        choices=sorted(VALID_SIM_SCENARIOS),
        default="internet_ok",
        help="Escenario determinista cuando --backend=simulated.",
    )
    p_desk.add_argument(
        "--window-mode",
        choices=["auto", "webview", "app-browser", "browser", "headless-check"],
        default="auto",
        help="Motor de ventana de escritorio.",
    )
    p_desk.add_argument(
        "--install-shortcut",
        action="store_true",
        help="Instala un acceso directo (.desktop) en Linux.",
    )
    p_desk.set_defaults(func=_cmd_desktop)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    func = getattr(args, "func", None)
    if func is None:
        parser.print_help()
        return 2
    return int(func(args))


if __name__ == "__main__":
    raise SystemExit(main())
