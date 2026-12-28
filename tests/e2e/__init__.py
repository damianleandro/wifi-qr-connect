"""Strict opaque-box 4-tier E2E test suite for Conector Wi-Fi por QR (wifi-qr-connect).

HARD RULE: Never import internal `wifi_qr_connect.*` modules anywhere under `tests/e2e/`.
All tests interact solely through external surfaces (HTTP REST API, Playwright Chromium Web UI,
and CLI subprocesses).
"""
