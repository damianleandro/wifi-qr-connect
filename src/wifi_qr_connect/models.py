from collections.abc import Iterator
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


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
    OPEN = "OPEN"  # nopass / omitted / NONE / OPEN / OWE
    WEP = "WEP"
    WPA_PSK = "WPA_PSK"  # WPA / WPA2 / WPA2-WPA3 transition
    WPA3_SAE = "WPA3_SAE"  # T:SAE / T:WPA3 / or R bit 0 set
    WPA_EAP = "WPA_EAP"  # WPA2-EAP / WPA3-EAP / EAP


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
    display_ssid: str = ""
    warnings: list[str] = Field(default_factory=list)

    def __repr_args__(self) -> Iterator[tuple[str | None, Any]]:
        for key, value in super().__repr_args__():
            if key == "password":
                yield (key, "<REDACTED>" if value is not None else None)
            else:
                yield (key, value)

    def __repr__(self) -> str:
        return super().__repr__()

    def __str__(self) -> str:
        return super().__str__()


class ParseResult(BaseModel):
    ok: bool
    payload_type: QrPayloadType
    credentials: WifiCredentials | None = None
    dpp: DppPayload | None = None
    error_code: ParseErrorCode | None = None
    message_es: str = ""
    safe_preview: str = ""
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
    planned_commands: list[str] = Field(default_factory=list)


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
    backend_mode: str
    wifi_interface: str | None = None
    current_ssid: str | None = None
    message_es: str


class HistoryEntry(BaseModel):
    model_config = ConfigDict(extra="ignore")

    timestamp: str
    ssid: str
    security: SecurityType
    hidden: bool
    connect_status: ConnectStatus | None = None
    connectivity_state: ConnectivityState | None = None


__all__ = [
    "ConnectResult",
    "ConnectStatus",
    "ConnectivityReport",
    "ConnectivityState",
    "DppPayload",
    "EapConfig",
    "HistoryEntry",
    "KeyFormat",
    "ParseErrorCode",
    "ParseResult",
    "Point",
    "QrDecodeResult",
    "QrPayloadType",
    "SecurityType",
    "SystemStatus",
    "WifiCredentials",
]
