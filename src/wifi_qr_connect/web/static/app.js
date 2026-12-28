/**
 * Conector Wi-Fi por QR — Frontend Vanilla ES Module
 * - Strict DOM safety: never uses innerHTML with untrusted data (textContent only).
 * - Zero password persistence: never writes to localStorage or sessionStorage.
 * - Explicit user confirmation required before any POST /api/wifi/connect call.
 */

const SESSION_TOKEN =
  document.querySelector('meta[name="session-token"]')?.getAttribute("content") || "";

const SECURITY_LABELS = {
  OPEN: "Abierta (sin contraseña)",
  WEP: "WEP (Inseguro)",
  WPA_PSK: "WPA / WPA2",
  WPA3_SAE: "WPA3 (SAE)",
  WPA_EAP: "Empresarial (WPA-Enterprise)",
};

const PAYLOAD_TYPE_LABELS = {
  url: "Enlace web (URL)",
  vcard: "Tarjeta de contacto (vCard)",
  mecard: "Tarjeta de contacto (MeCard)",
  vevent: "Evento de calendario",
  mailto: "Correo electrónico",
  tel: "Teléfono",
  sms: "Mensaje SMS",
  geo: "Ubicación geográfica",
  otpauth: "Clave 2FA (OTP)",
  dpp_easy_connect: "Wi-Fi Easy Connect (DPP)",
  plain_text: "Texto plano",
  empty: "Código QR vacío",
  wifi: "Red Wi-Fi",
};

const STATUS_LABELS = {
  connected: "Conectado",
  dry_run: "Simulación (dry-run)",
  auth_failed: "Error de contraseña",
  network_not_found: "Red no encontrada",
  permission_denied: "Permiso denegado",
  no_wifi_adapter: "Sin adaptador Wi-Fi",
  enterprise_unsupported: "Empresarial no soportada",
  timeout: "Tiempo agotado",
  error: "Error",
};

const CONNECTIVITY_LABELS = {
  internet_ok: "Internet OK",
  captive_portal: "Portal cautivo",
  wifi_no_internet: "Wi-Fi sin internet",
  disconnected: "Desconectado",
};

const els = {
  backendBadge: document.querySelector('[data-testid="backend-badge"]'),
  connectionBadge: document.querySelector('[data-testid="connection-badge"]'),

  tabs: {
    camera: document.querySelector('[data-testid="tab-camera"]'),
    upload: document.querySelector('[data-testid="tab-upload"]'),
    generate: document.querySelector('[data-testid="tab-generate"]'),
  },
  panels: {
    camera: document.querySelector('[data-testid="panel-camera"]'),
    upload: document.querySelector('[data-testid="panel-upload"]'),
    generate: document.querySelector('[data-testid="panel-generate"]'),
  },

  cameraVideo: document.querySelector('[data-testid="camera-video"]'),
  cameraOverlay: document.querySelector('[data-testid="camera-overlay"]'),
  cameraStatusPill: document.getElementById("camera-status-pill"),
  cameraSelect: document.querySelector('[data-testid="camera-select"]'),
  btnCameraToggle: document.querySelector('[data-testid="btn-camera-toggle"]'),
  btnCameraMirror: document.querySelector('[data-testid="btn-camera-mirror"]'),
  cameraError: document.querySelector('[data-testid="camera-error"]'),
  cameraErrorTitle: document.getElementById("camera-error-title"),
  cameraErrorDesc: document.getElementById("camera-error-desc"),
  btnCameraRetry: document.querySelector('[data-testid="btn-camera-retry"]'),
  btnFallbackUpload: document.querySelector('[data-testid="btn-fallback-upload"]'),

  uploadDropzone: document.querySelector('[data-testid="upload-dropzone"]'),
  uploadFileInput: document.querySelector('[data-testid="upload-file-input"]'),
  uploadPreviewWrap: document.getElementById("upload-preview-wrap"),
  uploadPreview: document.querySelector('[data-testid="upload-preview"]'),

  scanErrorCard: document.querySelector('[data-testid="scan-error-card"]'),
  scanErrorType: document.querySelector('[data-testid="scan-error-type"]'),
  scanErrorMessage: document.querySelector('[data-testid="scan-error-message"]'),
  scanErrorPreviewWrap: document.getElementById("scan-error-preview-wrap"),
  scanErrorPreview: document.querySelector('[data-testid="scan-error-preview"]'),
  btnDismissScanError: document.querySelector('[data-testid="btn-dismiss-scan-error"]'),

  confirmCard: document.querySelector('[data-testid="confirmation-card"]'),
  confirmSsid: document.querySelector('[data-testid="confirm-ssid"]'),
  confirmSecurity: document.querySelector('[data-testid="confirm-security"]'),
  confirmHiddenBadge: document.querySelector('[data-testid="confirm-hidden-badge"]'),
  confirmPasswordRow: document.getElementById("confirm-password-row"),
  confirmPassword: document.querySelector('[data-testid="confirm-password"]'),
  btnTogglePassword: document.querySelector('[data-testid="btn-toggle-password"]'),
  confirmWarnings: document.querySelector('[data-testid="confirm-warnings"]'),
  btnConnect: document.querySelector('[data-testid="btn-connect"]'),
  btnCancelConfirm: document.querySelector('[data-testid="btn-cancel-confirm"]'),

  stepper: document.querySelector('[data-testid="connection-stepper"]'),
  stepProfile: document.querySelector('[data-testid="step-profile"]'),
  stepAssociate: document.querySelector('[data-testid="step-associate"]'),
  stepInternet: document.querySelector('[data-testid="step-internet"]'),

  resultBanner: document.querySelector('[data-testid="result-banner"]'),
  resultMessage: document.querySelector('[data-testid="result-message"]'),
  resultIp: document.querySelector('[data-testid="result-ip"]'),
  resultDns: document.querySelector('[data-testid="result-dns"]'),
  resultHttp: document.querySelector('[data-testid="result-http"]'),
  plannedCommandsWrap: document.getElementById("planned-commands-wrap"),
  plannedCommandsBox: document.getElementById("planned-commands-box"),
  captivePortalLink: document.querySelector('[data-testid="captive-portal-link"]'),
  btnRecheckConnectivity: document.querySelector('[data-testid="btn-recheck-connectivity"]'),
  btnRetryScan: document.querySelector('[data-testid="btn-retry-scan"]'),

  generateForm: document.querySelector('[data-testid="generate-form"]'),
  genSsid: document.querySelector('[data-testid="gen-ssid"]'),
  genSecurity: document.querySelector('[data-testid="gen-security"]'),
  genPasswordField: document.getElementById("gen-password-field"),
  genPassword: document.querySelector('[data-testid="gen-password"]'),
  genHidden: document.querySelector('[data-testid="gen-hidden"]'),
  genDarkMode: document.querySelector('[data-testid="gen-dark-mode"]'),
  generateError: document.getElementById("generate-error"),
  generatedResult: document.querySelector('[data-testid="generated-qr-result"]'),
  generatedImg: document.querySelector('[data-testid="generated-qr-img"]'),
  generatedUri: document.querySelector('[data-testid="generated-wifi-uri"]'),
  btnDownloadQr: document.querySelector('[data-testid="btn-download-qr"]'),

  historyList: document.querySelector('[data-testid="history-list"]'),
  historyEmpty: document.querySelector('[data-testid="history-empty"]'),
  btnClearHistory: document.querySelector('[data-testid="btn-clear-history"]'),
};

const state = {
  activeTab: "camera",
  stream: null,
  selectedDeviceId: "",
  isCameraRunning: false,
  isMirrored: false,
  scanTimerId: null,
  scanInFlight: false,
  scanPausedForModal: false,
  pendingCredentials: null,
  passwordVisible: false,
  lastCorners: [],
  lastImageDims: { width: 640, height: 480 },
  captureCanvas: document.createElement("canvas"),
};

function apiHeaders(extra = {}) {
  return {
    "X-Session-Token": SESSION_TOKEN,
    ...extra,
  };
}

function isSafeHttpUrl(raw) {
  if (typeof raw !== "string") return false;
  try {
    const u = new URL(raw);
    return u.protocol === "http:" || u.protocol === "https:";
  } catch {
    return false;
  }
}

const BIDI_RE = /[\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]/g;

function formatSafeSsid(raw) {
  return String(raw || "").replace(BIDI_RE, (ch) => {
    const hex = ch.codePointAt(0).toString(16).toUpperCase().padStart(4, "0");
    return `[U+${hex}]`;
  });
}

async function fetchSystemStatus() {
  try {
    const res = await fetch("/api/system/status", { cache: "no-store" });
    if (!res.ok) return;
    const data = await res.json();
    const modeLabel =
      data.backend_mode === "simulated"
        ? `Simulado (${data.backend_name})`
        : data.backend_mode === "dry-run"
          ? "Simulación sin cambios (dry-run)"
          : data.backend_available
            ? `Wi-Fi listo (${data.backend_name})`
            : "Sin adaptador Wi-Fi";

    els.backendBadge.textContent = modeLabel;
    els.backendBadge.className =
      "badge " + (data.backend_available ? "badge-neutral" : "badge-warn");

    if (data.current_ssid) {
      els.connectionBadge.textContent = `Conectado: ${formatSafeSsid(data.current_ssid)}`;
      els.connectionBadge.className = "badge badge-success";
    } else {
      els.connectionBadge.textContent = "Sin conexión Wi-Fi activa";
      els.connectionBadge.className = "badge badge-muted";
    }
  } catch {
    els.backendBadge.textContent = "Servidor local";
  }
}

async function fetchHistory() {
  try {
    const res = await fetch("/api/history", { cache: "no-store" });
    if (!res.ok) return;
    const entries = await res.json();
    renderHistory(Array.isArray(entries) ? entries : []);
  } catch {
    // Ignore transient errors
  }
}

function renderHistory(entries) {
  els.historyList.textContent = "";
  if (!entries.length) {
    els.historyEmpty.hidden = false;
    return;
  }
  els.historyEmpty.hidden = true;
  for (const item of entries) {
    const li = document.createElement("li");
    li.className = "history-item";
    li.setAttribute("data-testid", "history-item");

    const ssidEl = document.createElement("span");
    ssidEl.className = "history-ssid";
    ssidEl.textContent = item.ssid ? formatSafeSsid(item.ssid) : "(sin SSID)";

    const metaEl = document.createElement("span");
    metaEl.className = "history-meta";
    const secLabel = SECURITY_LABELS[item.security] || item.security || "";
    const statusLabel = STATUS_LABELS[item.connect_status] || item.connect_status || "";
    const connLabel = CONNECTIVITY_LABELS[item.connectivity_state] || "";
    metaEl.textContent = [secLabel, statusLabel, connLabel].filter(Boolean).join(" · ");

    li.appendChild(ssidEl);
    li.appendChild(metaEl);
    els.historyList.appendChild(li);
  }
}

function drawCameraOverlay(corners = [], imgW = 640, imgH = 480) {
  const canvas = els.cameraOverlay;
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  if (!ctx) return;

  const w = canvas.width;
  const h = canvas.height;
  ctx.clearRect(0, 0, w, h);

  // Subtle viewfinder guide corners
  const padX = Math.round(w * 0.18);
  const padY = Math.round(h * 0.14);
  const boxW = w - padX * 2;
  const boxH = h - padY * 2;
  const arm = 28;

  ctx.strokeStyle = "rgba(56, 189, 248, 0.78)";
  ctx.lineWidth = 3;
  ctx.beginPath();
  // Top-left
  ctx.moveTo(padX, padY + arm);
  ctx.lineTo(padX, padY);
  ctx.lineTo(padX + arm, padY);
  // Top-right
  ctx.moveTo(padX + boxW - arm, padY);
  ctx.lineTo(padX + boxW, padY);
  ctx.lineTo(padX + boxW, padY + arm);
  // Bottom-right
  ctx.moveTo(padX + boxW, padY + boxH - arm);
  ctx.lineTo(padX + boxW, padY + boxH);
  ctx.lineTo(padX + boxW - arm, padY + boxH);
  // Bottom-left
  ctx.moveTo(padX + arm, padY + boxH);
  ctx.lineTo(padX, padY + boxH);
  ctx.lineTo(padX, padY + boxH - arm);
  ctx.stroke();

  if (Array.isArray(corners) && corners.length >= 4 && imgW > 0 && imgH > 0) {
    const sx = w / imgW;
    const sy = h / imgH;
    ctx.strokeStyle = "#22c55e";
    ctx.fillStyle = "rgba(34, 197, 94, 0.18)";
    ctx.lineWidth = 4;
    ctx.beginPath();
    corners.forEach((pt, idx) => {
      const px = state.isMirrored ? w - pt.x * sx : pt.x * sx;
      const py = pt.y * sy;
      if (idx === 0) ctx.moveTo(px, py);
      else ctx.lineTo(px, py);
    });
    ctx.closePath();
    ctx.fill();
    ctx.stroke();
  }
}

function stopScanLoop() {
  if (state.scanTimerId !== null) {
    window.clearInterval(state.scanTimerId);
    state.scanTimerId = null;
  }
}

function startScanLoop() {
  stopScanLoop();
  if (state.activeTab !== "camera" || !state.isCameraRunning || state.scanPausedForModal) {
    return;
  }
  state.scanTimerId = window.setInterval(() => {
    void captureAndScanFrame();
  }, 350);
  // Also trigger one immediate capture shortly after video is ready
  window.setTimeout(() => {
    void captureAndScanFrame();
  }, 150);
}

function stopCameraTracks() {
  stopScanLoop();
  if (state.stream) {
    for (const track of state.stream.getTracks()) {
      track.stop();
    }
    state.stream = null;
  }
  els.cameraVideo.srcObject = null;
  state.isCameraRunning = false;
  els.btnCameraToggle.textContent = "Iniciar cámara";
  els.cameraStatusPill.textContent = "Cámara en pausa";
}

function normalizeCameraError(err) {
  const rawName = (err && err.name) || "UnknownError";
  if (rawName === "NotAllowedError" || rawName === "PermissionDeniedError") {
    return {
      name: "NotAllowedError",
      title: "Permiso de cámara denegado",
      desc: "Autoriza el acceso a la cámara en el navegador y vuelve a intentarlo, o sube una imagen del código QR.",
    };
  }
  if (rawName === "NotFoundError" || rawName === "DevicesNotFoundError") {
    return {
      name: "NotFoundError",
      title: "No se encontró ninguna cámara",
      desc: "No se detectó una cámara integrada o conectada en este dispositivo. Puedes subir o pegar una imagen del QR.",
    };
  }
  if (rawName === "NotReadableError" || rawName === "TrackStartError") {
    return {
      name: "NotReadableError",
      title: "La cámara está ocupada o no responde",
      desc: "Cierra otras aplicaciones que estén usando la cámara (videollamadas, cámara del sistema) e inténtalo de nuevo.",
    };
  }
  return {
    name: rawName,
    title: "Error al iniciar la cámara",
    desc: "No se pudo abrir la transmisión de video. Puedes reintentar o subir una imagen del código QR.",
  };
}

function showCameraError(err) {
  const info = normalizeCameraError(err);
  els.cameraError.dataset.errorName = info.name;
  els.cameraErrorTitle.textContent = info.title;
  els.cameraErrorDesc.textContent = info.desc;
  els.cameraError.hidden = false;
  els.cameraStatusPill.textContent = info.title;
}

async function refreshCameraDevices() {
  if (!navigator.mediaDevices || typeof navigator.mediaDevices.enumerateDevices !== "function") {
    return;
  }
  try {
    const devices = await navigator.mediaDevices.enumerateDevices();
    const videoInputs = devices.filter((d) => d.kind === "videoinput");
    const prevVal = state.selectedDeviceId || els.cameraSelect.value;
    els.cameraSelect.textContent = "";
    if (!videoInputs.length) {
      const opt = document.createElement("option");
      opt.value = "";
      opt.textContent = "Sin cámaras detectadas";
      els.cameraSelect.appendChild(opt);
      return;
    }
    videoInputs.forEach((dev, index) => {
      const opt = document.createElement("option");
      opt.value = dev.deviceId;
      opt.textContent = dev.label || `Cámara ${index + 1}`;
      els.cameraSelect.appendChild(opt);
    });
    if (prevVal && videoInputs.some((d) => d.deviceId === prevVal)) {
      els.cameraSelect.value = prevVal;
    } else {
      state.selectedDeviceId = videoInputs[0].deviceId;
      els.cameraSelect.value = state.selectedDeviceId;
    }
  } catch {
    // Ignore enumerateDevices errors
  }
}

async function startCamera(deviceId = "") {
  stopCameraTracks();
  els.cameraError.hidden = true;
  els.cameraStatusPill.textContent = "Solicitando acceso a la cámara…";

  if (!navigator.mediaDevices || typeof navigator.mediaDevices.getUserMedia !== "function") {
    showCameraError({ name: "NotFoundError" });
    return;
  }

  const videoConstraint = deviceId
    ? { deviceId: { exact: deviceId } }
    : { facingMode: { ideal: "environment" } };

  let stream = null;
  try {
    stream = await navigator.mediaDevices.getUserMedia({ video: videoConstraint, audio: false });
  } catch (err) {
    if (!deviceId && err && err.name === "OverconstrainedError") {
      try {
        stream = await navigator.mediaDevices.getUserMedia({ video: true, audio: false });
      } catch (err2) {
        showCameraError(err2);
        return;
      }
    } else {
      showCameraError(err);
      return;
    }
  }

  state.stream = stream;
  els.cameraVideo.srcObject = stream;
  try {
    await els.cameraVideo.play();
  } catch {
    // Autoplay may resolve asynchronously once metadata arrives
  }

  state.isCameraRunning = true;
  els.btnCameraToggle.textContent = "Pausar cámara";
  els.cameraStatusPill.textContent = "Buscando código QR Wi-Fi…";
  drawCameraOverlay();
  await refreshCameraDevices();

  if (state.activeTab === "camera" && !state.scanPausedForModal) {
    startScanLoop();
  }
}

async function captureAndScanFrame() {
  if (
    state.scanInFlight ||
    !state.isCameraRunning ||
    state.activeTab !== "camera" ||
    state.scanPausedForModal
  ) {
    return;
  }
  const video = els.cameraVideo;
  if (!video || video.readyState < 2 || !video.videoWidth || !video.videoHeight) {
    return;
  }

  state.scanInFlight = true;
  try {
    // Capture unmirrored raw pixels so QR decoding is NEVER corrupted by display mirror
    const cw = video.videoWidth;
    const ch = video.videoHeight;
    state.captureCanvas.width = cw;
    state.captureCanvas.height = ch;
    const ctx = state.captureCanvas.getContext("2d");
    if (!ctx) return;
    ctx.drawImage(video, 0, 0, cw, ch);

    const blob = await new Promise((resolve) =>
      state.captureCanvas.toBlob(resolve, "image/jpeg", 0.9)
    );
    if (!blob) return;

    const form = new FormData();
    form.append("file", blob, "frame.jpg");

    const res = await fetch("/api/scan/frame", {
      method: "POST",
      headers: apiHeaders(),
      body: form,
    });
    if (!res.ok) return;
    const data = await res.json();

    if (data.found) {
      state.lastCorners = data.corners || [];
      state.lastImageDims = {
        width: data.image_width || cw,
        height: data.image_height || ch,
      };
      drawCameraOverlay(state.lastCorners, state.lastImageDims.width, state.lastImageDims.height);
      handleDecodeResult(data, "camera");
    } else {
      state.lastCorners = [];
      drawCameraOverlay();
    }
  } catch {
    // Ignore transient network errors during live frame polling
  } finally {
    state.scanInFlight = false;
  }
}

function hideAllResultCards() {
  els.scanErrorCard.hidden = true;
  els.confirmCard.hidden = true;
  els.stepper.hidden = true;
  els.resultBanner.hidden = true;
  state.pendingCredentials = null;
  state.passwordVisible = false;
}

function showScanError(typeLabel, message, safePreview = "") {
  hideAllResultCards();
  state.scanPausedForModal = true;
  stopScanLoop();

  els.scanErrorType.textContent = typeLabel;
  els.scanErrorMessage.textContent = message;

  if (safePreview) {
    els.scanErrorPreview.textContent = safePreview;
    els.scanErrorPreviewWrap.hidden = false;
  } else {
    els.scanErrorPreview.textContent = "";
    els.scanErrorPreviewWrap.hidden = true;
  }
  els.scanErrorCard.hidden = false;
}

function showConfirmationCard(creds, extraWarnings = []) {
  hideAllResultCards();
  state.scanPausedForModal = true;
  stopScanLoop();
  state.pendingCredentials = creds;
  state.passwordVisible = false;

  els.confirmSsid.textContent = creds.display_ssid || creds.ssid;
  els.confirmSecurity.textContent = SECURITY_LABELS[creds.security] || creds.security;
  els.confirmHiddenBadge.hidden = !creds.hidden;

  const isOpen = creds.security === "OPEN";
  if (isOpen || creds.password === null || creds.password === undefined) {
    els.confirmPasswordRow.hidden = true;
    els.confirmPassword.textContent = "";
    els.btnTogglePassword.setAttribute("aria-pressed", "false");
    els.btnTogglePassword.textContent = "Mostrar";
  } else {
    els.confirmPasswordRow.hidden = false;
    els.confirmPassword.textContent = "••••••••";
    els.btnTogglePassword.setAttribute("aria-pressed", "false");
    els.btnTogglePassword.textContent = "Mostrar";
  }

  const allWarnings = Array.from(new Set([...(creds.warnings || []), ...extraWarnings]));
  els.confirmWarnings.textContent = "";
  if (allWarnings.length > 0) {
    for (const w of allWarnings) {
      const li = document.createElement("li");
      li.textContent = w;
      els.confirmWarnings.appendChild(li);
    }
    els.confirmWarnings.hidden = false;
  } else {
    els.confirmWarnings.hidden = true;
  }

  els.btnConnect.disabled = false;
  els.confirmCard.hidden = false;
}

function handleDecodeResult(data, source) {
  if (!data || !data.found) {
    if (source === "upload") {
      showScanError(
        "Sin código QR",
        (data && data.message_es) || "No se detectó ningún código QR en la imagen.",
        ""
      );
    }
    return;
  }

  const parsed = data.parse_result;
  if (parsed && parsed.ok && parsed.credentials && data.payload_type === "wifi") {
    els.cameraStatusPill.textContent = `Red detectada: ${parsed.credentials.display_ssid || parsed.credentials.ssid}`;
    showConfirmationCard(parsed.credentials, parsed.warnings || []);
    return;
  }

  const typeLabel =
    parsed && parsed.error_code === "ERR_ENTERPRISE_UNSUPPORTED"
      ? "Red empresarial (WPA-Enterprise)"
      : PAYLOAD_TYPE_LABELS[data.payload_type] || "QR no compatible";
  const msg =
    (parsed && parsed.message_es) ||
    data.message_es ||
    "El código QR escaneado no corresponde a una red Wi-Fi válida.";
  const preview = (parsed && parsed.safe_preview) || "";

  showScanError(typeLabel, msg, preview);
}

async function scanUploadedFile(file) {
  if (!file) return;
  hideAllResultCards();

  try {
    const previewUrl = URL.createObjectURL(file);
    els.uploadPreview.onload = () => URL.revokeObjectURL(previewUrl);
    els.uploadPreview.src = previewUrl;
    els.uploadPreview.hidden = false;
    els.uploadPreviewWrap.hidden = false;
  } catch {
    // Ignore preview errors
  }

  const form = new FormData();
  form.append("file", file, file.name || "qr.png");

  try {
    const res = await fetch("/api/scan/image", {
      method: "POST",
      headers: apiHeaders(),
      body: form,
    });
    if (!res.ok) {
      const errBody = await res.json().catch(() => ({}));
      showScanError(
        "Error al procesar imagen",
        errBody.detail || "No se pudo procesar la imagen cargada."
      );
      return;
    }
    const data = await res.json();
    handleDecodeResult(data, "upload");
  } catch {
    showScanError("Error de red local", "No se pudo comunicar con el servidor local.");
  }
}

function setStepperStates(profileState, associateState, internetState) {
  els.stepProfile.dataset.stepState = profileState;
  els.stepAssociate.dataset.stepState = associateState;
  els.stepInternet.dataset.stepState = internetState;
}

function computeOutcome(connectRes, connectivity) {
  if (connectRes.status === "connected") {
    if (
      connectivity.state === "internet_ok" ||
      connectivity.state === "captive_portal" ||
      connectivity.state === "wifi_no_internet"
    ) {
      return connectivity.state;
    }
    return "error";
  }
  if (
    connectRes.status === "dry_run" ||
    connectRes.status === "auth_failed" ||
    connectRes.status === "network_not_found" ||
    connectRes.status === "no_wifi_adapter"
  ) {
    return connectRes.status;
  }
  return "error";
}

function renderConnectivityDiagnostics(connectivity) {
  els.resultIp.textContent = connectivity.ip_address || "Sin IP";
  els.resultDns.textContent = connectivity.dns_ok
    ? connectivity.dns_latency_ms !== null && connectivity.dns_latency_ms !== undefined
      ? `OK (${connectivity.dns_latency_ms} ms)`
      : "OK"
    : "No disponible";
  els.resultHttp.textContent = connectivity.http_ok
    ? `204 OK${connectivity.http_latency_ms ? ` (${connectivity.http_latency_ms} ms)` : ""}`
    : connectivity.http_status
      ? `HTTP ${connectivity.http_status}`
      : "Sin respuesta";

  if (
    connectivity.state === "captive_portal" &&
    isSafeHttpUrl(connectivity.captive_portal_url)
  ) {
    els.captivePortalLink.href = connectivity.captive_portal_url;
    els.captivePortalLink.hidden = false;
  } else {
    els.captivePortalLink.href = "#";
    els.captivePortalLink.hidden = true;
  }
}

async function performConnect() {
  const creds = state.pendingCredentials;
  if (!creds) return;

  els.btnConnect.disabled = true;
  els.confirmCard.hidden = true;
  els.stepper.hidden = false;
  els.resultBanner.hidden = true;
  setStepperStates("active", "pending", "pending");

  const payload = {
    ssid: creds.ssid,
    security: creds.security,
    password: creds.security === "OPEN" ? null : creds.password,
    hidden: Boolean(creds.hidden),
    transition_disable_mask: Number(creds.transition_disable_mask || 0),
  };

  // Clear pending plaintext password reference from state immediately
  state.pendingCredentials = null;
  state.passwordVisible = false;
  els.confirmPassword.textContent = "••••••••";

  try {
    setStepperStates("done", "active", "pending");
    const res = await fetch("/api/wifi/connect", {
      method: "POST",
      headers: apiHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify(payload),
    });

    if (!res.ok) {
      const errBody = await res.json().catch(() => ({}));
      setStepperStates("error", "pending", "pending");
      els.resultBanner.dataset.outcome = "error";
      els.resultMessage.textContent =
        errBody.detail || "No se pudo iniciar la conexión Wi-Fi.";
      els.resultBanner.hidden = false;
      return;
    }

    const { connect, connectivity } = await res.json();
    const outcome = computeOutcome(connect, connectivity);

    if (connect.status === "connected") {
      setStepperStates(
        "done",
        "done",
        connectivity.state === "internet_ok" ? "done" : "error"
      );
    } else if (connect.status === "dry_run") {
      setStepperStates("done", "done", "done");
    } else {
      setStepperStates("done", "error", "pending");
    }

    els.resultBanner.dataset.outcome = outcome;
    els.resultMessage.textContent =
      connect.status === "connected"
        ? `${connect.message_es} ${connectivity.message_es}`
        : connect.message_es;

    renderConnectivityDiagnostics(connectivity);

    if (Array.isArray(connect.planned_commands) && connect.planned_commands.length > 0) {
      els.plannedCommandsBox.textContent = connect.planned_commands.join("\n");
      els.plannedCommandsWrap.hidden = false;
    } else {
      els.plannedCommandsBox.textContent = "";
      els.plannedCommandsWrap.hidden = true;
    }

    els.resultBanner.hidden = false;
    await Promise.all([fetchSystemStatus(), fetchHistory()]);
  } catch {
    setStepperStates("done", "error", "pending");
    els.resultBanner.dataset.outcome = "error";
    els.resultMessage.textContent = "Error de comunicación con el servidor local.";
    els.resultBanner.hidden = false;
  }
}

async function recheckConnectivity() {
  els.btnRecheckConnectivity.disabled = true;
  try {
    const res = await fetch("/api/connectivity/check", {
      method: "POST",
      headers: apiHeaders(),
    });
    if (!res.ok) return;
    const report = await res.json();
    renderConnectivityDiagnostics(report);
    els.resultMessage.textContent = report.message_es;
    if (
      report.state === "internet_ok" ||
      report.state === "captive_portal" ||
      report.state === "wifi_no_internet"
    ) {
      els.resultBanner.dataset.outcome = report.state;
      els.stepInternet.dataset.stepState =
        report.state === "internet_ok" ? "done" : "error";
    } else {
      els.resultBanner.dataset.outcome = "error";
      els.stepInternet.dataset.stepState = "error";
    }
    await fetchSystemStatus();
  } finally {
    els.btnRecheckConnectivity.disabled = false;
  }
}

function resumeScanning() {
  hideAllResultCards();
  state.scanPausedForModal = false;
  state.lastCorners = [];
  drawCameraOverlay();
  if (state.activeTab === "camera") {
    if (state.isCameraRunning) {
      els.cameraStatusPill.textContent = "Buscando código QR Wi-Fi…";
      startScanLoop();
    } else {
      void startCamera(state.selectedDeviceId);
    }
  }
}

function switchTab(tabKey) {
  state.activeTab = tabKey;
  for (const [key, tabEl] of Object.entries(els.tabs)) {
    const selected = key === tabKey;
    tabEl.setAttribute("aria-selected", String(selected));
    tabEl.tabIndex = selected ? 0 : -1;
    tabEl.classList.toggle("is-active", selected);
    els.panels[key].hidden = !selected;
  }

  // Strictly pause live frame submission whenever leaving the camera tab
  if (tabKey !== "camera") {
    stopScanLoop();
  } else if (state.isCameraRunning && !state.scanPausedForModal) {
    startScanLoop();
  }
}

function syncGeneratePasswordVisibility() {
  const isOpen = els.genSecurity.value === "OPEN";
  els.genPasswordField.hidden = isOpen;
  els.genPassword.disabled = isOpen;
  if (isOpen) {
    els.genPassword.value = "";
  }
}

async function handleGenerateSubmit(event) {
  event.preventDefault();
  els.generateError.hidden = true;
  els.generateError.textContent = "";

  const ssid = els.genSsid.value;
  const security = els.genSecurity.value;
  const password = security === "OPEN" ? null : els.genPassword.value;
  const hidden = els.genHidden.checked;
  const dark_mode = els.genDarkMode.checked;

  try {
    const res = await fetch("/api/qr/generate", {
      method: "POST",
      headers: apiHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ ssid, security, password, hidden, dark_mode }),
    });
    if (!res.ok) {
      const errBody = await res.json().catch(() => ({}));
      els.generateError.textContent =
        errBody.detail || "No se pudo generar el código QR. Revisa los datos ingresados.";
      els.generateError.hidden = false;
      els.generatedResult.hidden = true;
      return;
    }
    const data = await res.json();
    const dataUrl = `data:image/png;base64,${data.png_base64}`;
    els.generatedImg.src = dataUrl;
    els.generatedUri.textContent = data.wifi_uri;
    els.btnDownloadQr.href = dataUrl;
    els.btnDownloadQr.download = `wifi-qr-${(data.ssid || "red").replace(/[^a-zA-Z0-9_-]+/g, "_")}.png`;
    els.generatedResult.hidden = false;
  } catch {
    els.generateError.textContent = "Error de comunicación con el servidor local.";
    els.generateError.hidden = false;
  }
}

function bindEvents() {
  const tabOrder = ["camera", "upload", "generate"];
  for (const key of tabOrder) {
    const tabEl = els.tabs[key];
    tabEl.addEventListener("click", () => switchTab(key));
    tabEl.addEventListener("keydown", (e) => {
      const idx = tabOrder.indexOf(key);
      if (e.key === "ArrowRight") {
        e.preventDefault();
        const next = tabOrder[(idx + 1) % tabOrder.length];
        switchTab(next);
        els.tabs[next].focus();
      } else if (e.key === "ArrowLeft") {
        e.preventDefault();
        const prev = tabOrder[(idx - 1 + tabOrder.length) % tabOrder.length];
        switchTab(prev);
        els.tabs[prev].focus();
      }
    });
  }

  els.btnCameraToggle.addEventListener("click", () => {
    if (state.isCameraRunning) {
      stopCameraTracks();
    } else {
      state.scanPausedForModal = false;
      void startCamera(state.selectedDeviceId);
    }
  });

  els.btnCameraMirror.addEventListener("click", () => {
    state.isMirrored = !state.isMirrored;
    els.btnCameraMirror.setAttribute("aria-pressed", String(state.isMirrored));
    els.cameraVideo.classList.toggle("is-mirrored", state.isMirrored);
    drawCameraOverlay(state.lastCorners, state.lastImageDims.width, state.lastImageDims.height);
  });

  els.cameraSelect.addEventListener("change", () => {
    state.selectedDeviceId = els.cameraSelect.value;
    if (state.isCameraRunning) {
      void startCamera(state.selectedDeviceId);
    }
  });

  els.btnCameraRetry.addEventListener("click", () => {
    void startCamera(state.selectedDeviceId);
  });

  els.btnFallbackUpload.addEventListener("click", () => {
    switchTab("upload");
  });

  els.uploadFileInput.addEventListener("change", () => {
    const file = els.uploadFileInput.files && els.uploadFileInput.files[0];
    if (file) {
      void scanUploadedFile(file);
      els.uploadFileInput.value = "";
    }
  });

  els.uploadDropzone.addEventListener("dragover", (e) => {
    e.preventDefault();
    els.uploadDropzone.classList.add("is-dragover");
  });
  els.uploadDropzone.addEventListener("dragleave", () => {
    els.uploadDropzone.classList.remove("is-dragover");
  });
  els.uploadDropzone.addEventListener("drop", (e) => {
    e.preventDefault();
    els.uploadDropzone.classList.remove("is-dragover");
    const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
    if (file) {
      void scanUploadedFile(file);
    }
  });

  // Global Ctrl+V paste support for images
  window.addEventListener("paste", (e) => {
    const items = e.clipboardData && e.clipboardData.items;
    if (!items) return;
    for (const item of items) {
      if (item.type && item.type.startsWith("image/")) {
        const file = item.getAsFile();
        if (file) {
          switchTab("upload");
          void scanUploadedFile(file);
          return;
        }
      }
    }
  });

  els.btnTogglePassword.addEventListener("click", () => {
    if (!state.pendingCredentials || state.pendingCredentials.password === null) return;
    state.passwordVisible = !state.passwordVisible;
    els.btnTogglePassword.setAttribute("aria-pressed", String(state.passwordVisible));
    els.btnTogglePassword.textContent = state.passwordVisible ? "Ocultar" : "Mostrar";
    els.confirmPassword.textContent = state.passwordVisible
      ? state.pendingCredentials.password
      : "••••••••";
  });

  els.btnConnect.addEventListener("click", () => {
    void performConnect();
  });

  els.btnCancelConfirm.addEventListener("click", () => {
    resumeScanning();
  });

  els.btnDismissScanError.addEventListener("click", () => {
    resumeScanning();
  });

  els.btnRecheckConnectivity.addEventListener("click", () => {
    void recheckConnectivity();
  });

  els.btnRetryScan.addEventListener("click", () => {
    resumeScanning();
  });

  els.genSecurity.addEventListener("change", syncGeneratePasswordVisibility);
  els.generateForm.addEventListener("submit", (e) => {
    void handleGenerateSubmit(e);
  });

  els.btnClearHistory.addEventListener("click", async () => {
    try {
      const res = await fetch("/api/history", {
        method: "DELETE",
        headers: apiHeaders(),
      });
      if (res.ok) {
        renderHistory([]);
      }
    } catch {
      // Ignore transient errors
    }
  });

  window.addEventListener("beforeunload", () => {
    stopCameraTracks();
  });
}

async function init() {
  bindEvents();
  syncGeneratePasswordVisibility();
  drawCameraOverlay();
  await Promise.all([fetchSystemStatus(), fetchHistory()]);
  await startCamera();
}

void init();
