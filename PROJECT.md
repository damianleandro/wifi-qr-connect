# Project: Conector Wi-Fi por QR (`wifi-qr-connect`)

> **Original Request** (`/home/antigravity/.agents/teamwork/ORIGINAL_REQUEST.md`):
> *"Podrías hacer una aplicación que permita escanear el código QR de un celular para conectarse a internet utilizando la cámara integrada?"*

---

## Architecture

### Overview
**Local Python Full-Stack Web Application (FastAPI + Spanish-first HTML5/CSS3/Vanilla ES Modules UI) + CLI (`wifi-qr-connect`)**, bound strictly to `127.0.0.1` (W3C Secure Context for `navigator.mediaDevices.getUserMedia` + loopback CSRF safety).

- **Camera Capture (Frontend + Optional CLI)**:
  - Primary UI uses `navigator.mediaDevices.getUserMedia` over `http://127.0.0.1:<port>` (cross-platform Linux V4L2/PipeWire, Windows MSMF/DirectShow, macOS AVFoundation without native driver fragility).
  - Supports camera enumeration & switching (stopping old tracks before switching), mirror toggle (display-only, never mirroring decoded pixels), live `<canvas>` viewfinder with real-time 4-corner QR polygon overlay, duplicate-scan debouncing, graceful Spanish error states (`NotAllowedError`, `NotFoundError`, `NotReadableError`), and drag-and-drop / file picker / `Ctrl+V` paste image fallback.
- **QR Decoding & Generation (`src/wifi_qr_connect/qr/`)**:
  - Server-authoritative multi-pass decoder: **`zxing-cpp`** primary (`try_invert=True`, `try_rotate=True`, `try_downscale=True`, exact 4-corner coordinates) → Pass 2 Pillow preprocessing recovery (anti-moiré `GaussianBlur` + `autocontrast`, `UnsharpMask` + `autocontrast`) → optional **`pyzbar` (`libzbar.so.0`)** fallback (normal + inverted).
  - Handles real smartphone screens: dark-mode inverted QRs, glare, tilt, OLED moiré, and full UTF-8/ECI.
  - Built-in canonical `WIFI:` QR code generator (`qrcode` + `Pillow`) for sharing networks and testing.
- **Wi-Fi / DPP QR Protocol Parser (`src/wifi_qr_connect/qr/parser.py`)**:
  - Single-pass finite-state lexer & unescaper for ZXing / AOSP / iOS / WFA WPA3 `WIFI:` payloads (backslash escaping `\ ; , : "`, `\\;` boundary correctness, arbitrary field order, BOM/CR/LF trimming, missing trailing `;;` tolerance, stop at `;;`, duplicate critical key rejection).
  - Full `T:` normalization (`OPEN`, `WEP`, `WPA_PSK`, `WPA3_SAE`, `WPA_EAP`), WPA3 Transition Disable `R:` bitmask & SAE-PK `K:`, `H:` boolean & legacy Phase-2 collision, dual `I:` disambiguation, `DPP:` Easy Connect detection & guided explanation, non-Wi-Fi QR classification, IEEE 802.11 1–32 UTF-8 byte SSID validation (preserving iOS curly apostrophe `’` U+2019, accents, emoji, spaces), BiDi/whitespace spoofing detection, security-aware password validation, and password redaction.
- **OS Wi-Fi Connection Backends (`src/wifi_qr_connect/wifi/`)**:
  - Pluggable `WifiBackend` protocol with injectable `CommandRunner` (`shell=False` exclusively).
  - Auto-detection defaults to genuine OS backends:
    - Linux: `nmcli` (`connection add` + `connection up passwd-file <0600_tmp>`, `--` separator, zero password on argv) → `iwctl` (POSIX PTY passphrase) → `wpa_cli` (interactive stdin pipe with hex SSID & PBKDF2 PSK).
    - Windows: `netsh wlan` XML profile (`ElementTree` XML-escaped, `<SSID><hex>` UTF-8 bytes, `<nonBroadcast>`, `user=current`, `0600` temp file zero-overwritten & unlinked).
    - macOS: `networksetup` (dynamic Wi-Fi BSD device discovery via `-listallhardwareports`).
  - When no Wi-Fi hardware/CLI exists (e.g., headless VM or desktop without Wi-Fi), reports `NO_WIFI_ADAPTER` clearly in Spanish — NEVER silently fakes success. Explicit opt-in `--backend dry-run` (redacted planned commands) and `--backend simulated` (deterministic test scenarios) modes support safe development & E2E verification.
- **Real Internet Connectivity Verification (`src/wifi_qr_connect/connectivity/verifier.py`)**:
  - 3-stage post-connect check: (1) Interface/IP check rejecting `169.254.x.x` APIPA → (2) DNS resolution + latency → (3) HTTP/HTTPS `204` probes (`connectivitycheck.gstatic.com/generate_204`, `cp.cloudflare.com/generate_204`, `allow_redirects=False`) distinguishing `internet_ok`, `captive_portal` (with redirect URL), `wifi_no_internet`, and `disconnected`.
- **Security & Confirmation Guardrails**:
  - Strict `127.0.0.1` binding, `Host`/`Origin` loopback validation, per-launch random `X-Session-Token` CSRF header on mutating endpoints.
  - Explicit Spanish user confirmation card before connecting (never silent auto-connect), masked password with Mostrar/Ocultar toggle, warnings for `OPEN`, `WEP`, `H:true` hidden-network probe tracking, BiDi/whitespace spoofing, and zero plaintext password persistence in logs or session history.

---

## Environment & Toolchain Constraints
- **Python**: `3.12.16` (`/opt/pyenv/shims/python3`), isolated project virtual environment at `/home/antigravity/.venv`.
- **IMPORTANT**: Do NOT invoke global `/opt/pipx/bin/pytest` (isolated pipx venv). Always use `/home/antigravity/.venv/bin/pytest` and `/home/antigravity/.venv/bin/python`.
- **Preinstalled Native Libraries & Browsers**: `libzbar.so.0` (verified loadable), Playwright Chromium at `/opt/ms-playwright/chromium-1255`, `Xvfb :99`.
- **Container Hardware Note**: No `/dev/video*` or physical Wi-Fi NIC / `nmcli` inside the container. Real camera E2E verification uses Playwright Chromium `--use-fake-device-for-media-stream --use-fake-ui-for-media-stream --use-file-for-fake-video-capture=<generated_qr.y4m>` (pure Python + Pillow YUV420p `.y4m` generator — no external `ffmpeg` needed).

---

## Code Layout

```
/home/antigravity/
├── PROJECT.md
├── TEST_INFRA.md                       # Owned by E2E Testing Track
├── TEST_READY.md                       # Owned by E2E Testing Track
├── pyproject.toml                      # Owned by M1
├── .gitignore                          # Owned by M1
├── README.md                           # Owned by M4
├── .venv/                              # Project virtual environment (created in M1)
├── src/
│   └── wifi_qr_connect/
│       ├── __init__.py                 # Owned by M1
│       ├── __main__.py                 # Owned by M4
│       ├── models.py                   # Owned by M1 (shared contracts)
│       ├── cli.py                      # Owned by M4
│       ├── qr/
│       │   ├── __init__.py             # Owned by M1
│       │   ├── parser.py               # Owned by M1
│       │   ├── decoder.py              # Owned by M2
│       │   └── generator.py            # Owned by M2
│       ├── wifi/
│       │   ├── __init__.py             # Owned by M3
│       │   ├── base.py                 # Owned by M3
│       │   ├── linux_nmcli.py          # Owned by M3
│       │   ├── linux_iwctl.py          # Owned by M3
│       │   ├── linux_wpa_cli.py        # Owned by M3
│       │   ├── windows_netsh.py        # Owned by M3
│       │   ├── macos_networksetup.py   # Owned by M3
│       │   ├── simulated.py            # Owned by M3
│       │   └── factory.py              # Owned by M3
│       ├── connectivity/
│       │   ├── __init__.py             # Owned by M3
│       │   └── verifier.py             # Owned by M3
│       └── web/
│           ├── __init__.py             # Owned by M4
│           ├── app.py                  # Owned by M4
│           └── static/
│               ├── index.html          # Owned by M4
│               ├── styles.css          # Owned by M4
│               └── app.js              # Owned by M4
└── tests/
    ├── unit/
    │   ├── test_qr_parser.py           # Owned by M1
    │   ├── test_qr_decoder.py          # Owned by M2
    │   ├── test_wifi_backends.py       # Owned by M3
    │   └── test_connectivity.py        # Owned by M3
    ├── integration/
    │   ├── test_api.py                 # Owned by M4
    │   └── test_cli.py                 # Owned by M4
    └── e2e/                            # Owned EXCLUSIVELY by E2E Testing Track (and Tier 5)
        └── ...
```

---

## Feature Inventory

Every Survey feature is assigned a Milestone (zero unassigned):

| # | ID | Feature | Description | Milestone | Source |
|---|---|---|---|---|---|
| 1 | F1 | QR Scheme & Type Classification | Classify decoded text into `WIFI`, `DPP_EASY_CONNECT`, or specific `NON_WIFI` types (`URL`, `VCARD`, `MECARD`, `VEVENT`, `MAILTO`, `TEL`, `SMS`, `GEO`, `OTPAUTH`, `PLAIN_TEXT`, `EMPTY`) with safe preview | M1 | survey (Spec Miner 2) |
| 2 | F2 | Single-Pass `WIFI:` Lexer & Unescaper | Finite-state lexer handling arbitrary field order, backslash escapes (`\\`, `\;`, `\,`, `\:`, `\"`, tolerant `\x`), `\\;` delimiter boundary, outer BOM/CR/LF trim, missing trailing `;;`, stop at `;;`, duplicate critical key rejection | M1 | survey (Spec Miner 2) |
| 3 | F3 | Security Normalization, `R:` & `K:` | Normalize `T:` (`WPA`, `WPA2`, `WPA3`, `SAE`, `WPA2/WPA3`, `WPA/WPA2`, `SAE-MIXED`, `WEP`, `nopass`, empty/omitted, `NONE`, `OPEN`, `OWE`, `WPA2-EAP`, `WPA3-EAP`), WPA3 Transition Disable `R:` bitmask (`R:1`, `R:3`), SAE-PK `K:` Base64 public key | M1 | survey (Spec Miner 2) |
| 4 | F4 | Hidden (`H:`) & Enterprise (`WPA2-EAP`) Fields | Parse `H:` (`true`/`false`/empty + legacy ZXing non-boolean Phase-2 fallback), `E:`, `A:`, `PH2:`, and context-disambiguated `I:` (EAP Identity vs SAE Password ID); clean `ERR_ENTERPRISE_UNSUPPORTED` with parsed fields | M1 | survey (Spec Miner 2) |
| 5 | F5 | Wi-Fi Easy Connect (`DPP:`) Detector & Parser | Detect `DPP:` QR codes, parse `C:`, `M:`, `I:`, `V:`, `H:`, required `K:`, return `ERR_DPP_NOT_DIRECT_WIFI` with clear Spanish user guidance | M1 | survey (Spec Miner 2) |
| 6 | F6 | SSID/Password Validation, Spoofing Flags & Redaction | IEEE 802.11 1–32 UTF-8 byte SSID (preserving iOS `’` U+2019, accents, emoji, spaces), control-char/NUL rejection, security-aware password rules (`OPEN`, `WPA_PSK` 8–63 ASCII/64-hex PMK, `WPA3_SAE` 1–128 UTF-8, `WEP` 5/13 ASCII or 10/26 hex), BiDi/whitespace spoofing warnings, deterministic error codes, canonical `WIFI:` serializer, password redaction | M1 | survey (Spec Miner 2) |
| 7 | F7 | Multi-Pass QR Image Decoder | `zxing-cpp` primary (`try_invert`, `try_rotate`, `try_downscale`, 4-corner polygon) + Pillow recovery (anti-moiré blur, autocontrast, unsharp mask) + `pyzbar` (`libzbar0`) fallback handling rotated, blurry, low-contrast, dark-mode inverted phone QRs | M2 | survey (Explorers 1 & 3) |
| 8 | F8 | Built-In Wi-Fi QR Code Generator | Generate genuine scannable PNG Wi-Fi QR codes from SSID/security/password/hidden using canonical `WIFI:` escaping (supports normal & dark-mode styling) | M2 | survey (Explorer 1) |
| 9 | F9 | Cross-Platform Injection-Proof OS Wi-Fi Backends | `WifiBackend` protocol + `CommandRunner` (`shell=False`): Linux `nmcli` (`passwd-file` `0600`), `iwctl` (PTY), `wpa_cli` (stdin hex SSID + PBKDF2 PSK); Windows `netsh wlan` XML (`<hex>`, `<nonBroadcast>`, `0600` cleanup); macOS `networksetup`; auto-detect + explicit `dry-run`/`simulated` modes; zero password in logs/argv | M3 | survey (Explorers 1, 2, 3) |
| 10 | F10 | 3-Stage Internet & Captive Portal Verifier | Link/IP check (rejecting `169.254.x.x` APIPA) → DNS latency → HTTP/HTTPS 204 probe classifying `internet_ok`, `captive_portal` (with URL), `wifi_no_internet`, `disconnected` | M3 | survey (Explorers 2 & 3) |
| 11 | F11 | Secure Localhost FastAPI Server & REST API | Strict `127.0.0.1` bind, `Host`/`Origin` loopback check, per-launch `X-Session-Token` CSRF guard, scan/connect/check/generate/status/history endpoints, in-memory password-free session history | M4 | survey (Explorers 1 & 3) |
| 12 | F12 | Spanish Live Integrated Camera Web UI | `getUserMedia` live preview, camera dropdown & switcher, mirror toggle, `<canvas>` viewfinder + 4-corner QR polygon overlay, duplicate-scan debounce, graceful Spanish camera-error states | M4 | survey (Explorers 1 & 3) |
| 13 | F13 | Image Fallback Scanner & QR Generator UI | Drag-and-drop, file picker, and `Ctrl+V` clipboard paste image scanning + built-in "Generar QR Wi-Fi" tab | M4 | survey (Explorers 1 & 3) |
| 14 | F14 | Pre-Connection Confirmation Card & Stepper UX | Explicit user confirmation card (SSID + whitespace/BiDi warnings, security badge, `OPEN`/`WEP`/`H:true` warnings, masked password + Mostrar/Ocultar toggle, "Conectar a esta red" CTA) + 3-step connection & internet verification stepper | M4 | survey (Explorers 1, 2, 3) |
| 15 | F15 | CLI (`wifi-qr-connect`) & Spanish `README.md` | CLI commands (`serve`, `scan`, `connect`, `check`, `generate`) with `--backend`, `--port`, `--no-open`, `--yes` + comprehensive Spanish README | M4 | survey (Explorers 1 & 3) |
| 16 | F16 | 4-Tier Opaque-Box E2E Suite & Tier-5 Adversarial Hardening | Full 4-tier E2E suite (incl. real Chromium `.y4m` live camera stream) passing 100% + white-box Tier-5 adversarial hardening with zero remaining gaps | M5 | Project Pattern |

---

## Milestones

| # | Name | Scope | Dependencies | Status | Sub-Orchestrator Conv ID |
|---|---|---|---|---|---|
| M1 | Scaffold, Models & Wi-Fi/DPP Parser | `pyproject.toml`, `.venv`, `models.py`, `qr/parser.py`, `tests/unit/test_qr_parser.py` | none | DONE (123/123 tests, 5/5 PASS) | b71a427c8dd1021f3c1e17fd6ad4bbb4 |
| M2 | Multi-Pass QR Decoder & Generator | `qr/decoder.py`, `qr/generator.py`, `tests/unit/test_qr_decoder.py` | M1 | IN_PROGRESS | b075c295fb4c752c7221a0207c51a7ab |
| M3 | OS Wi-Fi Backends & Connectivity Verifier | `wifi/*`, `connectivity/verifier.py`, `tests/unit/test_wifi_backends.py`, `tests/unit/test_connectivity.py` | M1 | IN_PROGRESS | 65686c9431ed54ea1bedf0183878952f |
| M4 | FastAPI Server, Spanish Web UI & CLI | `web/*`, `cli.py`, `__main__.py`, `README.md`, `tests/integration/*` | M2, M3 | PLANNED | TBD |
| E2E | E2E Testing Track (Parallel) | `TEST_INFRA.md`, `TEST_READY.md`, `tests/e2e/*` (4-Tier opaque-box suite) | none (parallel) | IN_PROGRESS (Iter 2) | 92fe4a499575ddc7e0c945c47ff96af1 |
| M5 | Final Milestone (E2E Tiers 1–4 + Tier 5 Hardening) | Phase 1: 100% E2E pass Tiers 1–4; Phase 2: Tier 5 adversarial hardening | M4, E2E (`TEST_READY.md`) | PLANNED | TBD |

---

## Interface Contracts

### 1. Shared Data Models (`src/wifi_qr_connect/models.py`)

```python
from enum import Enum
from typing import Any
from pydantic import BaseModel, Field

class QrPayloadType(str, Enum):
    WIFI = "wifi"
    DPP_EASY_CONNECT = "dpp_easy_connect"
    URL = "url"
    VCARD = "vcard"
    MECARD = "mecard"
    VEVENT = "vevent"
    MAILTO = "mailto"
    TEL = "tel"
    SMS = "sms"
    GEO = "geo"
    OTPAUTH = "otpauth"
    PLAIN_TEXT = "plain_text"
    EMPTY = "empty"

class SecurityType(str, Enum):
    OPEN = "OPEN"          # nopass / omitted / NONE / OPEN / OWE
    WEP = "WEP"
    WPA_PSK = "WPA_PSK"    # WPA / WPA2 / WPA2-WPA3 transition
    WPA3_SAE = "WPA3_SAE"  # T:SAE / T:WPA3 / or R bit 0 set
    WPA_EAP = "WPA_EAP"    # WPA2-EAP / WPA3-EAP / EAP

class KeyFormat(str, Enum):
    NONE = "none"
    PASSPHRASE = "passphrase"
    HEX_KEY = "hex_key"

class ParseErrorCode(str, Enum):
    ERR_EMPTY_PAYLOAD = "ERR_EMPTY_PAYLOAD"
    ERR_NOT_WIFI_QR = "ERR_NOT_WIFI_QR"
    ERR_DPP_NOT_DIRECT_WIFI = "ERR_DPP_NOT_DIRECT_WIFI"
    ERR_INVALID_DPP_QR = "ERR_INVALID_DPP_QR"
    ERR_ENTERPRISE_UNSUPPORTED = "ERR_ENTERPRISE_UNSUPPORTED"
    ERR_MALFORMED_ESCAPE = "ERR_MALFORMED_ESCAPE"
    ERR_MALFORMED_FIELD = "ERR_MALFORMED_FIELD"
    ERR_DUPLICATE_FIELD = "ERR_DUPLICATE_FIELD"
    ERR_MISSING_SSID = "ERR_MISSING_SSID"
    ERR_SSID_TOO_LONG = "ERR_SSID_TOO_LONG"
    ERR_INVALID_SSID_CHARS = "ERR_INVALID_SSID_CHARS"
    ERR_UNSUPPORTED_SECURITY_TYPE = "ERR_UNSUPPORTED_SECURITY_TYPE"
    ERR_INVALID_TRANSITION_DISABLE = "ERR_INVALID_TRANSITION_DISABLE"
    ERR_INVALID_SAEPK_KEY = "ERR_INVALID_SAEPK_KEY"
    ERR_MISSING_PASSWORD = "ERR_MISSING_PASSWORD"
    ERR_INVALID_PASSWORD_LENGTH = "ERR_INVALID_PASSWORD_LENGTH"
    ERR_INVALID_PASSWORD_CHARS = "ERR_INVALID_PASSWORD_CHARS"

class Point(BaseModel):
    x: float
    y: float

class EapConfig(BaseModel):
    method: str | None = None
    anonymous_identity: str | None = None
    identity: str | None = None
    phase2_method: str | None = None

class DppPayload(BaseModel):
    public_key: str
    channels: str | None = None
    mac: str | None = None
    information: str | None = None
    version: str | None = None
    host: str | None = None

class WifiCredentials(BaseModel):
    ssid: str
    security: SecurityType
    password: str | None = None
    key_format: KeyFormat = KeyFormat.NONE
    hidden: bool = False
    raw_security_tag: str = ""
    transition_disable_mask: int = 0
    wpa3_only: bool = False
    sae_pk_public_key: str | None = None
    sae_password_id: str | None = None
    eap: EapConfig | None = None
    ssid_byte_length: int = 0
    has_leading_or_trailing_spaces: bool = False
    has_bidi_or_invisible_chars: bool = False
    display_ssid: str = ""       # BiDi-safe display representation
    warnings: list[str] = Field(default_factory=list)
    # __repr__ and __str__ MUST redact `password`!

class ParseResult(BaseModel):
    ok: bool
    payload_type: QrPayloadType
    credentials: WifiCredentials | None = None
    dpp: DppPayload | None = None
    error_code: ParseErrorCode | None = None
    message_es: str = ""
    safe_preview: str = ""       # Redacted/truncated preview (never raw password!)
    warnings: list[str] = Field(default_factory=list)

class QrDecodeResult(BaseModel):
    found: bool
    payload_type: QrPayloadType = QrPayloadType.EMPTY
    parse_result: ParseResult | None = None
    corners: list[Point] = Field(default_factory=list)
    image_width: int = 0
    image_height: int = 0
    decoder_used: str | None = None
    error_code: ParseErrorCode | None = None
    message_es: str = ""

class ConnectStatus(str, Enum):
    CONNECTED = "connected"
    DRY_RUN = "dry_run"
    AUTH_FAILED = "auth_failed"
    NETWORK_NOT_FOUND = "network_not_found"
    PERMISSION_DENIED = "permission_denied"
    NO_WIFI_ADAPTER = "no_wifi_adapter"
    ENTERPRISE_UNSUPPORTED = "enterprise_unsupported"
    TIMEOUT = "timeout"
    ERROR = "error"

class ConnectResult(BaseModel):
    status: ConnectStatus
    backend: str
    ssid: str
    interface: str | None = None
    message_es: str
    planned_commands: list[str] = Field(default_factory=list)  # ALWAYS redacted!

class ConnectivityState(str, Enum):
    INTERNET_OK = "internet_ok"
    CAPTIVE_PORTAL = "captive_portal"
    WIFI_NO_INTERNET = "wifi_no_internet"
    DISCONNECTED = "disconnected"

class ConnectivityReport(BaseModel):
    state: ConnectivityState
    interface: str | None = None
    ssid: str | None = None
    ip_address: str | None = None
    dns_ok: bool = False
    dns_latency_ms: float | None = None
    http_ok: bool = False
    http_status: int | None = None
    http_latency_ms: float | None = None
    captive_portal_url: str | None = None
    message_es: str

class SystemStatus(BaseModel):
    os_platform: str
    backend_name: str
    backend_available: bool
    backend_mode: str              # "auto" | "dry-run" | "simulated"
    wifi_interface: str | None = None
    current_ssid: str | None = None
    message_es: str

class HistoryEntry(BaseModel):
    timestamp: str
    ssid: str
    security: SecurityType
    hidden: bool
    connect_status: ConnectStatus | None = None
    connectivity_state: ConnectivityState | None = None
    # NEVER includes password!
```

### 2. Module Function Signatures
- `wifi_qr_connect.qr.parser`:
  - `classify_qr_payload(raw_text: str) -> QrPayloadType`
  - `parse_qr_payload(raw_text: str) -> ParseResult`
  - `serialize_wifi_uri(ssid: str, security: SecurityType, password: str | None = None, hidden: bool = False, transition_disable_mask: int = 0) -> str`
  - `redact_wifi_payload(raw_text: str) -> str`
- `wifi_qr_connect.qr.decoder`:
  - `decode_qr_image(image_bytes: bytes, *, fast_mode: bool = False) -> QrDecodeResult`
  - `decode_qr_pil(image: PIL.Image.Image, *, fast_mode: bool = False) -> QrDecodeResult`
- `wifi_qr_connect.qr.generator`:
  - `generate_wifi_qr_png(ssid: str, security: SecurityType, password: str | None = None, hidden: bool = False, *, dark_mode: bool = False, box_size: int = 10, border: int = 4) -> tuple[bytes, str]` (returns `(png_bytes, wifi_uri)`)
- `wifi_qr_connect.wifi.base` & `factory`:
  - `class CommandRunner(Protocol): def run(self, argv: list[str], *, stdin_text: str | None = None, timeout: float = 25.0) -> CommandOutput`
  - `class WifiBackend(Protocol): name: str; def is_available(self) -> bool; def get_status(self) -> SystemStatus; def connect(self, creds: WifiCredentials) -> ConnectResult`
  - `create_wifi_backend(mode: str = "auto", *, runner: CommandRunner | None = None, sim_scenario: str = "internet_ok") -> WifiBackend`
- `wifi_qr_connect.connectivity.verifier`:
  - `verify_connectivity(*, interface: str | None = None, ssid: str | None = None, timeout: float = 4.0, simulated_state: ConnectivityState | None = None) -> ConnectivityReport`
- `wifi_qr_connect.web.app`:
  - `create_app(*, backend_mode: str = "auto", sim_scenario: str = "internet_ok", session_token: str | None = None) -> FastAPI`

### 3. REST API Contract (`http://127.0.0.1:<port>`)
- `GET /` — Returns Spanish HTML UI with `<meta name="session-token" content="<token>">`
- `GET /api/system/status` — Returns `SystemStatus` JSON
- `POST /api/scan/frame` — Multipart `file` (JPEG/PNG) + header `X-Session-Token` → `QrDecodeResult` (fast live-camera path)
- `POST /api/scan/image` — Multipart `file` (PNG/JPG/WebP) + header `X-Session-Token` → `QrDecodeResult` (full multi-pass path)
- `POST /api/wifi/connect` — JSON `{ "ssid", "security", "password", "hidden", "transition_disable_mask" }` + header `X-Session-Token` + loopback `Origin` → `{ "connect": ConnectResult, "connectivity": ConnectivityReport }`
- `POST /api/connectivity/check` — Header `X-Session-Token` → `ConnectivityReport`
- `POST /api/qr/generate` — JSON `{ "ssid", "security", "password", "hidden", "dark_mode" }` + header `X-Session-Token` → `{ "png_base64": "...", "wifi_uri": "...", "ssid": "..." }`
- `GET /api/history` — Returns `list[HistoryEntry]` (never includes passwords)
- `DELETE /api/history` — Header `X-Session-Token` → `{ "cleared": true }`

### 4. CLI Contract (`wifi-qr-connect` / `python -m wifi_qr_connect`)
- `wifi-qr-connect serve [--host 127.0.0.1] [--port 8765] [--backend auto|dry-run|simulated] [--sim-scenario internet_ok|captive_portal|wifi_no_internet|auth_failed|network_not_found] [--no-open]`
- `wifi-qr-connect scan <image_path> [--json]` (decodes QR image, prints parsed Wi-Fi details with redacted password unless `--show-password` is explicitly passed; exits 0 on valid Wi-Fi QR, non-zero on error/not-found/non-Wi-Fi)
- `wifi-qr-connect connect <wifi_uri> [--backend auto|dry-run|simulated] [--sim-scenario ...] [--yes] [--json]` (requires `--yes` or interactive confirmation; connects + runs internet connectivity check)
- `wifi-qr-connect check [--json]` (runs 3-stage internet connectivity check)
- `wifi-qr-connect generate --ssid <SSID> [--security WPA_PSK|WPA3_SAE|WEP|OPEN] [--password <PW>] [--hidden] [--dark-mode] --output <path.png>`
