# Test Infrastructure — Conector Wi-Fi por QR (`wifi-qr-connect`)

> **Owner**: E2E Testing Track (Opaque-Box Requirement-Driven E2E Test Suite)
> **Original Request**: `/home/antigravity/.agents/teamwork/ORIGINAL_REQUEST.md`
> **Project Contract**: `/home/antigravity/PROJECT.md`

---

## 1. Environment & Toolchain

- **OS / Runtime**: Ubuntu 24.04.5 LTS (`x86_64`), Python `3.12.16` (`/home/antigravity/.venv/bin/python`).
- **Pytest Binary**: ALWAYS run `/home/antigravity/.venv/bin/pytest` (NEVER `/opt/pipx/bin/pytest`, which lives in an isolated pipx venv).
- **Playwright & Browser**:
  - `PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright` (preinstalled `/opt/ms-playwright/chromium-1255` matching `playwright==1.65.2`).
  - `tests/e2e/helpers.py` defines `resolve_chromium_executable()` (imported and used by `tests/e2e/conftest.py`) so even if `.venv` installs a newer Playwright version, it automatically locates `/opt/ms-playwright/chromium-*/chrome-linux*/chrome` without downloading browsers.
  - Headless Chromium runs cleanly in this container both with and without `--no-sandbox`.
- **Native Libraries**: `libzbar.so.0` preinstalled (`/lib/x86_64-linux-gnu/libzbar.so.0`), `Xvfb :99` active.
- **No Physical Camera / Wi-Fi NIC in Sandbox**:
  - Live integrated camera tests use real Chromium `navigator.mediaDevices.getUserMedia()` backed by pure-Python Pillow YUV420p `.y4m` video files containing genuine QR codes (zero external `ffmpeg` dependency).
  - Wi-Fi association tests exercise the real FastAPI server & CLI with `--backend simulated --sim-scenario <scenario>` and `--backend dry-run` (plus `--backend auto` to verify honest `no_wifi_adapter` reporting without faking success).

---

## 2. Strict Opaque-Box Architecture (`tests/e2e/`)

**Hard Rule**: Zero files under `tests/e2e/` may import `wifi_qr_connect` or read internal `src/` implementation details. This rule is enforced automatically by an AST check in `tests/e2e/test_harness_selfcheck.py`.

Every E2E test interacts ONLY with external user-facing surfaces:
1. **HTTP REST API (`http://127.0.0.1:<ephemeral_port>`)**: Launched as a real subprocess via `[sys.executable, "-m", "wifi_qr_connect", "serve", "--host", "127.0.0.1", "--port", "<port>", "--backend", "<mode>", "--sim-scenario", "<scenario>", "--no-open"]`, with readiness polled on `GET /api/system/status`, CSRF token extracted from `<meta name="session-token" content="...">` on `GET /`, and stdout/stderr captured in seekable temporary files read via `os.pread` (preventing pipe deadlocks, preserving shared child write offsets, and enabling zero-password-leak log assertions).
2. **Real Web UI (Playwright Chromium)**: Drives `http://127.0.0.1:<ephemeral_port>/` (W3C Secure Context for `getUserMedia`) with zero uncaught `pageerror` exceptions.
3. **Real CLI Subprocess**: Invokes `[sys.executable, "-m", "wifi_qr_connect", ...]` and `/home/antigravity/.venv/bin/wifi-qr-connect ...` (`scan`, `connect`, `check`, `generate`, `--help`).

---

## 3. Synthetic Media & Camera Harness (`tests/e2e/helpers.py`, `tests/e2e/conftest.py`)

### 3.1 Pure-Python Pillow `.y4m` Fake-Webcam Video Generator
- **Format**: `YUV4MPEG2 W640 H480 F10:1 Ip A1:1 C420jpeg\n` (BT.601 full-range 4:2:0 planar, matching Pillow `Image.convert("YCbCr")`).
- **Framing**: Crisp `NEAREST`-scaled QR (`360x360`) centered on a `640x480` white (or `#121212` dark-mode) canvas, guaranteeing >= 60px margin on top of the QR's 4-module quiet zone.
- **Byte Exactness**: `len(header) + num_frames * (6 + width * height * 3 // 2)` with `b"FRAME\n"` framing per frame.

### 3.2 Real QR PNG Generator & Image Transformations
- Uses `qrcode` (`add_data(payload.encode("utf-8"), optimize=0)` explicit Byte mode to preserve UTF-8 BOM, U+2019 curly apostrophes, emojis, BiDi chars, spaces, and control characters verbatim) + `Pillow`.
- Deterministic transforms for multi-pass decoder stress testing: `dark_mode_invert`, `rotate_image`, `gaussian_blur`, `low_contrast`, `small_in_frame`, `blank_image`, `corrupted_bytes`.
- Independent self-check decoder (`independent_decode_qr`) tries `zxingcpp` (`text_mode=zxingcpp.TextMode.Plain` so control characters like `\x00`, `\x1b`, `\x7f` round-trip verbatim) → `pyzbar` → `ctypes` `libzbar.so.0` (with inverted retry) without touching `wifi_qr_connect`.

### 3.3 Chromium Camera Modes
| Mode | Mechanism | Genuine Browser Behavior |
|---|---|---|
| `y4m` (live QR stream) | `--use-fake-device-for-media-stream --use-fake-ui-for-media-stream --use-file-for-fake-video-capture=<qr.y4m>` | Real `MediaStream` (`640x480`, `readyState >= 2`) |
| `denied` (`NotAllowedError`) | `--use-fake-device-for-media-stream --use-fake-ui-for-media-stream=deny` | Genuine `NotAllowedError` from Chromium |
| `no_device` (`NotFoundError`) | `--use-fake-ui-for-media-stream` (omitting fake device flag) | Genuine `NotFoundError` (no `/dev/video*`) |
| `not_readable` (`NotReadableError`) | Prototype-safe `context.add_init_script` throwing `DOMException(..., "NotReadableError")` | Simulates OS camera busy/locked by another app |

---

## 4. Resilient UI Selector Contract (M4 ↔ E2E ↔ M5 Alignment)

All Playwright E2E locators use priority-preferring helpers (`prefer_testid` / `resolve_preferred`) that strictly select semantic `data-testid` hooks whenever present before evaluating scoped ARIA roles, labels, and Spanish text fallbacks (preventing Playwright `.or_().first` ancestor/sibling DOM-order hijacking). Implementation Track **M4** should expose these hooks in `src/wifi_qr_connect/web/static/index.html` and `app.js`:

### 4.1 Document Head & Header
- `<html lang="es">`
- `<meta name="session-token" content="<token>">` (sent as `X-Session-Token` on all mutating `POST`/`DELETE` requests)
- `data-testid="app-title"` (`<h1>` containing `Conector Wi-Fi por QR`)
- `data-testid="system-status-bar"`, `data-testid="backend-badge"`, `data-testid="connection-badge"`

### 4.2 Navigation Tabs
- `data-testid="tab-camera"` (`role="tab"` / `<button>`, Spanish label matching `Cámara`)
- `data-testid="tab-upload"` (`role="tab"` / `<button>`, Spanish label matching `Subir|Imagen|Archivo`)
- `data-testid="tab-generate"` (`role="tab"` / `<button>`, Spanish label matching `Generar`)

### 4.3 Live Camera Panel (`data-testid="panel-camera"`)
- `data-testid="camera-video"` (`<video autoplay playsinline muted>`)
- `data-testid="camera-overlay"` (visible `<canvas>` viewfinder + 4-corner QR polygon overlay)
- `data-testid="camera-select"` (`<select aria-label="Seleccionar cámara">`)
- `data-testid="btn-camera-toggle"` (`<button>` Iniciar / Pausar cámara)
- `data-testid="btn-camera-mirror"` (`<button aria-pressed>` or checkbox, Espejar vista — display-only transform, NEVER mirrors pixels sent to `/api/scan/frame`)
- `data-testid="camera-error"` (`role="alert"`, optional `data-error-name="NotAllowedError|NotFoundError|NotReadableError"`)
- `data-testid="btn-camera-retry"`, `data-testid="btn-fallback-upload"`

### 4.4 Image Upload Panel (`data-testid="panel-upload"`)
- `data-testid="upload-dropzone"`, `data-testid="upload-file-input"` (`<input type="file" accept="image/*">`), `data-testid="upload-preview"`

### 4.5 Non-Wi-Fi / DPP / Enterprise / Parse Error Card (`data-testid="scan-error-card"`)
- `data-testid="scan-error-card"` (`role="alert"`), `data-testid="scan-error-type"`, `data-testid="scan-error-message"`, `data-testid="scan-error-preview"` (plain text ONLY — NEVER auto-navigates or opens URLs), `data-testid="btn-dismiss-scan-error"`

### 4.6 Pre-Connection Confirmation Card (`data-testid="confirmation-card"`)
- **Security Guardrail**: Scanning MUST pause frame submission and require explicit user click on `btn-connect` before calling `POST /api/wifi/connect`. Switching off the camera tab MUST also pause live frame submission.
- `data-testid="confirmation-card"` (`role="region"`), `data-testid="confirm-ssid"` (verbatim UTF-8 text; never ASCII-fold U+2019 `’`; never execute HTML/XSS), `data-testid="confirm-security"`, `data-testid="confirm-hidden-badge"` (when `hidden=true`), `data-testid="confirm-warnings"` (`OPEN`/`WEP`/`H:true`/BiDi/whitespace warnings)
- `data-testid="confirm-password"` (either Pattern A masked `<span>••••••••</span>` OR Pattern B `<input type="password" readonly>`; omitted for `OPEN`)
- `data-testid="btn-toggle-password"` (`Mostrar` / `Ocultar`), `data-testid="btn-connect"` (`Conectar a esta red`), `data-testid="btn-cancel-confirm"` (`Cancelar` / `Escanear otro QR`)

### 4.7 Connection Stepper & Result Banner
- `data-testid="connection-stepper"` (`step-profile`, `step-associate`, `step-internet`)
- `data-testid="result-banner"` (`data-outcome="internet_ok|captive_portal|wifi_no_internet|auth_failed|network_not_found|no_wifi_adapter|dry_run|error"`), `data-testid="result-message"`, `data-testid="result-diagnostics"` (`result-ip`, `result-dns`, `result-http`)
- `data-testid="captive-portal-link"` (`<a href="http..." target="_blank" rel="noopener noreferrer">`, rendered on `captive_portal`)
- `data-testid="btn-recheck-connectivity"` (calls `POST /api/connectivity/check`), `data-testid="btn-retry-scan"`

### 4.8 QR Generator Panel (`data-testid="panel-generate"`)
- `data-testid="generate-form"`, `data-testid="gen-ssid"`, `data-testid="gen-security"`, `data-testid="gen-password"`, `data-testid="gen-hidden"`, `data-testid="gen-dark-mode"`, `data-testid="btn-generate-qr"`
- `data-testid="generated-qr-result"`, `data-testid="generated-qr-img"` (`<img src="data:image/png;base64,...">`), `data-testid="generated-wifi-uri"`, `data-testid="btn-download-qr"`

### 4.9 Session History Panel (`data-testid="history-panel"`)
- **History Contract**: In-memory only (cleared on restart or `DELETE /api/history`), NEVER stores or displays passwords (neither DOM, `/api/history`, `localStorage`, nor `sessionStorage`), records connection attempts (`POST /api/wifi/connect`) so cancelled scans leave history empty.
- `data-testid="history-panel"`, `data-testid="history-list"`, `data-testid="history-item"`, `data-testid="history-empty"`, `data-testid="btn-clear-history"`

---

## 5. 4-Tier Suite Layout & Execution Commands

| Module | Tier / Purpose | Minimum Target |
|---|---|---|
| `tests/e2e/test_harness_selfcheck.py` | Harness Self-Check (AST opaque-box check, `.y4m` byte math, real QR & control-char round-trips, `os.pread` log safety, validation, real Chromium camera modes) | >= 6 self-checks |
| `tests/e2e/test_tier1_features.py` | Tier 1 — Happy-Path Feature Coverage across **F1–F15** (>= 5 per feature) | >= 75 tests |
| `tests/e2e/test_tier2_boundaries.py` | Tier 2 — Boundaries, Corner Cases & Negative Tests covering **ALL 30 spec edge cases (`EC-01`..`EC-30`)** + CSRF/Origin/Host + Image Robustness + Camera Errors | >= 75 tests |
| `tests/e2e/test_tier3_combinations.py` | Tier 3 — Pairwise Cross-Feature Combinations (API + CLI + UI + `.y4m` camera + backends + security) | >= 15 tests |
| `tests/e2e/test_tier4_scenarios.py` | Tier 4 — Realistic End-to-End Spanish User Workflows in Real Playwright Chromium | >= 8 tests |

### Canonical Execution Commands
```bash
# Harness self-check (app-independent)
PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright /home/antigravity/.venv/bin/pytest tests/e2e/test_harness_selfcheck.py -v

# Collect all E2E tests
PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright /home/antigravity/.venv/bin/pytest --collect-only tests/e2e

# Run full 4-tier E2E suite (after M4 completes)
PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright /home/antigravity/.venv/bin/pytest tests/e2e -v

# Per-tier execution
PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright /home/antigravity/.venv/bin/pytest tests/e2e/test_tier1_features.py -v
PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright /home/antigravity/.venv/bin/pytest tests/e2e/test_tier2_boundaries.py -v
PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright /home/antigravity/.venv/bin/pytest tests/e2e/test_tier3_combinations.py -v
PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright /home/antigravity/.venv/bin/pytest tests/e2e/test_tier4_scenarios.py -v
```
