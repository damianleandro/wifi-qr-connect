/* Inspector y Generador de QRs — 100% client-side mobile-first QR Security Inspector.
 * Universal decoding via bundled jsQR (zero BarcodeDetector required).
 * Strict DOM safety: never uses innerHTML with untrusted data.
 */
(() => {
  "use strict";

  const BIDI_RE = /[\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]/g;
  const SHORTENERS = new Set([
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rebrand.ly", "shorturl.at", "rb.gy", "lnkd.in", "t.ly",
  ]);
  const RISKY_TLDS = new Set([
    "zip", "mov", "xyz", "top", "click", "tk", "ml", "gq", "cf", "work", "loan", "kim", "men",
  ]);
  const PHISHING_KEYWORDS = [
    "login", "signin", "verify", "account", "secure", "update", "bank", "paypal", "wallet", "auth", "confirm", "soporte",
  ];
  const TRACKING_PARAMS = new Set([
    "fbclid", "gclid", "dclid", "msclkid", "mc_cid", "mc_eid", "igshid", "si", "yclid", "ref", "ref_src",
  ]);
  const TYPE_ICONS = {
    wifi: "📶", dpp: "📡", url: "🌐", otpauth: "🔐", mailto: "✉️",
    tel: "📞", sms: "💬", geo: "📍", contact: "👤", payment: "💳",
    dangerous_scheme: "⛔", text: "📝", empty: "⬜", wifi_invalid: "⚠️",
  };
  const VERDICT_META = {
    ok: {
      label: "Seguro para continuar",
      desc: "No se detectaron señales de riesgo. Aun así, verifica que el destino coincida con lo que esperabas.",
      svg: '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>',
    },
    warn: {
      label: "Precaución: revisa antes de continuar",
      desc: "Hay detalles que requieren tu atención (enlace acortado, sin cifrado o acción con coste).",
      svg: '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>',
    },
    danger: {
      label: "No recomendado continuar",
      desc: "Se detectaron señales de alto riesgo (posible phishing, protocolo peligroso o dato muy sensible).",
      svg: '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="4.93" y1="4.93" x2="19.07" y2="19.07"/></svg>',
    },
  };
  const SECURITY_LABELS = {
    OPEN: "Abierta (sin contraseña)",
    WEP: "WEP (Insegura)",
    WPA_PSK: "WPA / WPA2",
    WPA3_SAE: "WPA3 (SAE)",
    WPA_EAP: "Empresarial (WPA-Enterprise)",
  };

  function evaluatePasswordStrength(pw) {
    if (!pw) return null;
    const common = /^(12345678|123456789|password|qwerty123|admin123|00000000|11111111)$/i;
    let score = 0;
    if (pw.length >= 8) score++;
    if (pw.length >= 12) score++;
    if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) score++;
    if (/\d/.test(pw)) score++;
    if (/[^a-zA-Z0-9]/.test(pw)) score++;
    if (common.test(pw) || pw.length < 8) return { label: "Débil", cls: "strength-weak", weak: true };
    if (score <= 2) return { label: "Débil", cls: "strength-weak", weak: true };
    if (score === 3) return { label: "Media", cls: "strength-mid", weak: false };
    return { label: score >= 5 ? "Muy fuerte" : "Fuerte", cls: "strength-strong", weak: false };
  }

  function cleanTrackingUrl(urlObj) {
    const clean = new URL(urlObj.href);
    let removed = 0;
    for (const key of Array.from(clean.searchParams.keys())) {
      const low = key.toLowerCase();
      if (low.startsWith("utm_") || TRACKING_PARAMS.has(low)) {
        clean.searchParams.delete(key);
        removed++;
      }
    }
    return { cleanHref: clean.href, removed };
  }

  function computeSafetyScore(info) {
    let base = info.risk === "ok" ? 95 : info.risk === "warn" ? 58 : 18;
    const wCount = (info.warnings || []).length;
    if (info.risk === "ok") base = Math.max(80, base - wCount * 5);
    else if (info.risk === "warn") base = Math.max(35, base - Math.max(0, wCount - 1) * 8);
    else base = Math.max(5, base - Math.max(0, wCount - 1) * 5);
    return base;
  }

  function safeDisplay(str) {
    return String(str || "").replace(BIDI_RE, (ch) => {
      const hex = ch.codePointAt(0).toString(16).toUpperCase().padStart(4, "0");
      return `[U+${hex}]`;
    });
  }

  function redactWifiRaw(raw) {
    return String(raw || "").replace(/((?:^|[;:])P:)((?:\\.|[^;])*)/gi, "$1<OCULTO>");
  }

  function redactOtpRaw(raw) {
    return String(raw || "").replace(/([?&](?:secret|data)=)[^&#]*/gi, "$1<OCULTO>");
  }

  function escapeWifiField(val) {
    return String(val).replace(/([\\;,:"])/g, "\\$1");
  }

  function escapeXml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&apos;");
  }

  function toUtf8Hex(str) {
    return Array.from(new TextEncoder().encode(str))
      .map((b) => b.toString(16).toUpperCase().padStart(2, "0"))
      .join("");
  }

  function shQuote(str) {
    return `'${String(str).replace(/'/g, `'\\''`)}'`;
  }

  function serializeWifiUri({ ssid, security, password, hidden }) {
    if (!ssid) throw new Error("El nombre de la red (SSID) no puede estar vacío.");
    if (new TextEncoder().encode(ssid).length > 32) {
      throw new Error("El SSID supera el límite de 32 bytes UTF-8.");
    }
    if (/[\x00-\x1f\x7f]/.test(ssid)) {
      throw new Error("El SSID contiene caracteres de control no válidos.");
    }
    if (security !== "OPEN") {
      if (!password) throw new Error("Ingresa la contraseña para esta red protegida.");
      if (/[\x00-\x1f\x7f]/.test(password)) {
        throw new Error("La contraseña contiene caracteres de control.");
      }
      if (security === "WPA_PSK") {
        const isHex64 = /^[0-9a-fA-F]{64}$/.test(password);
        const isAscii = /^[\x20-\x7e]{8,63}$/.test(password);
        if (!isHex64 && !isAscii) {
          throw new Error("WPA/WPA2 requiere entre 8 y 63 caracteres ASCII (o 64 hex).");
        }
      } else if (security === "WEP") {
        const ok = [5, 13].includes(password.length) || (/^[0-9a-fA-F]+$/.test(password) && [10, 26].includes(password.length));
        if (!ok) throw new Error("WEP requiere 5 o 13 caracteres (o 10/26 hex).");
      }
    }
    const tagMap = { OPEN: "nopass", WEP: "WEP", WPA_PSK: "WPA", WPA3_SAE: "SAE" };
    const parts = [`T:${tagMap[security] || "WPA"}`, `S:${escapeWifiField(ssid)}`];
    if (security !== "OPEN" && password) parts.push(`P:${escapeWifiField(password)}`);
    if (hidden) parts.push("H:true");
    return `WIFI:${parts.join(";")};;`;
  }

  function buildWindowsBat(creds) {
    const auth = creds.security === "OPEN" ? "open" : creds.security === "WEP" ? "open" : creds.security === "WPA3_SAE" ? "WPA3SAE" : "WPA2PSK";
    const enc = creds.security === "OPEN" ? "none" : creds.security === "WEP" ? "WEP" : "AES";
    const hiddenTag = creds.hidden ? "\n    <nonBroadcast>true</nonBroadcast>" : "";
    const keyBlock = creds.security !== "OPEN" && creds.password
      ? `\n      <sharedKey>\n        <keyType>${creds.security === "WEP" ? "networkKey" : "passPhrase"}</keyType>\n        <protected>false</protected>\n        <keyMaterial>${escapeXml(creds.password)}</keyMaterial>\n      </sharedKey>`
      : "";
    const xml = `<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
  <name>${escapeXml(creds.ssid)}</name>
  <SSIDConfig>
    <SSID>
      <hex>${toUtf8Hex(creds.ssid)}</hex>
      <name>${escapeXml(creds.ssid)}</name>
    </SSID>${hiddenTag}
  </SSIDConfig>
  <connectionType>ESS</connectionType>
  <connectionMode>manual</connectionMode>
  <MSM>
    <security>
      <authEncryption>
        <authentication>${auth}</authentication>
        <encryption>${enc}</encryption>
        <useOneX>false</useOneX>
      </authEncryption>${keyBlock}
    </security>
  </MSM>
</WLANProfile>`;
    const xmlB64 = btoa(unescape(encodeURIComponent(xml)));
    const safeSsid = creds.ssid.replace(/["%^&|<>]/g, "");
    return [
      "@echo off",
      "chcp 65001 >nul",
      "setlocal",
      `set "TMPXML=%TEMP%\\wifi_qr_%RANDOM%.xml"`,
      `powershell -NoProfile -Command "[IO.File]::WriteAllBytes('%TMPXML%', [Convert]::FromBase64String('${xmlB64}'))"`,
      `netsh wlan add profile filename="%TMPXML%" user=current`,
      `powershell -NoProfile -Command "if (Test-Path '%TMPXML%') { $n = (Get-Item '%TMPXML%').Length; [IO.File]::WriteAllBytes('%TMPXML%', (New-Object byte[] $n)); Remove-Item -Force '%TMPXML%' }"`,
      `netsh wlan connect name="${safeSsid}" ssid="${safeSsid}"`,
      "echo.",
      "echo Este archivo se eliminara automaticamente al cerrar esta ventana.",
      "pause",
      `(goto) 2>nul & del /f /q "%~f0"`,
    ].join("\r\n");
  }

  /* =========================================================================
   * 1. INSPECTOR UNIVERSAL DE QR (analiza qué acción hay detrás antes de actuar)
   * ======================================================================= */
  function parseWifiFields(raw) {
    const body = raw.slice(5);
    const fields = new Map();
    let i = 0;
    while (i < body.length) {
      if (body[i] === ";") {
        if (body[i + 1] === ";") break;
        i++;
        continue;
      }
      const colonIdx = body.indexOf(":", i);
      if (colonIdx === -1) break;
      const key = body.slice(i, colonIdx).toUpperCase();
      i = colonIdx + 1;
      let val = "";
      while (i < body.length) {
        const ch = body[i];
        if (ch === "\\") {
          if (i + 1 >= body.length) return { error: "Secuencia de escape incompleta en el QR Wi-Fi." };
          val += body[i + 1];
          i += 2;
        } else if (ch === ";") {
          i += 1;
          break;
        } else {
          val += ch;
          i += 1;
        }
      }
      if (!fields.has(key)) fields.set(key, val);
    }
    return { fields };
  }

  function inspectQrPayload(rawText) {
    const trimmed = String(rawText || "").replace(/^[\ufeff\r\n]+|[\r\n]+$/g, "");
    if (!trimmed || !trimmed.trim()) {
      return {
        type: "empty",
        typeLabel: "QR vacío",
        risk: "warn",
        riskLabel: "Sin contenido",
        title: "Código QR vacío",
        summary: "No contiene datos ni acciones.",
        fields: [],
        warnings: [],
        actions: [],
        rawSafe: "",
      };
    }

    // 1) Red Wi-Fi
    if (/^wifi:/i.test(trimmed)) {
      const parsed = parseWifiFields(trimmed);
      if (parsed.error || !parsed.fields.get("S")) {
        return {
          type: "wifi_invalid",
          typeLabel: "Wi-Fi inválido",
          risk: "warn",
          riskLabel: "Incompleto",
          title: "Código QR Wi-Fi incompleto",
          summary: parsed.error || "Falta el nombre de red (SSID).",
          fields: [],
          warnings: [],
          actions: [],
          rawSafe: redactWifiRaw(trimmed),
        };
      }
      const f = parsed.fields;
      const ssid = f.get("S");
      const rawT = (f.get("T") || "").trim().toUpperCase();
      const rawR = (f.get("R") || "").trim();
      const hidden = ["true", "1"].includes((f.get("H") || "").trim().toLowerCase());
      const password = f.has("P") ? f.get("P") : null;

      let security = "OPEN";
      if (["", "NOPASS", "NONE", "OPEN", "OWE"].includes(rawT)) security = "OPEN";
      else if (rawT === "WEP") security = "WEP";
      else if (["SAE", "WPA3", "WPA3-SAE"].includes(rawT)) security = "WPA3_SAE";
      else if (["WPA2-EAP", "WPA3-EAP", "WPA-EAP", "EAP"].includes(rawT)) security = "WPA_EAP";
      else security = "WPA_PSK";
      if (security === "WPA_PSK" && rawR && (parseInt(rawR, 10) & 3) !== 0) security = "WPA3_SAE";

      const warnings = [];
      let risk = "ok";
      let riskLabel = "Seguridad buena";
      if (security === "WPA3_SAE") {
        risk = "ok";
        riskLabel = "Seguridad alta (WPA3)";
      } else if (security === "OPEN") {
        risk = "warn";
        riskLabel = "Red abierta (sin cifrado)";
        warnings.push("Cualquiera cerca podría interceptar tráfico sin cifrar. Evita banca o contraseñas.");
      } else if (security === "WEP") {
        risk = "danger";
        riskLabel = "Insegura (WEP)";
        warnings.push("El cifrado WEP está obsoleto y se puede descifrar en minutos.");
      } else if (security === "WPA_EAP") {
        risk = "warn";
        riskLabel = "Red empresarial (manual)";
        warnings.push("Requiere credenciales corporativas o certificados; configúrala manualmente en el sistema.");
      }
      if (hidden) warnings.push("Red oculta (H:true): tu dispositivo enviará sondeos activos buscando este nombre.");
      if (/^\s|\s$/.test(ssid)) warnings.push("El nombre de la red tiene espacios al inicio o al final.");
      if (BIDI_RE.test(ssid)) warnings.push("Se detectaron caracteres invisibles o bidireccionales en el SSID (posible suplantación).");

      const fieldsOut = [
        { key: "Nombre de la red (SSID)", value: safeDisplay(ssid), copyValue: ssid },
        { key: "Tipo de seguridad", value: SECURITY_LABELS[security] || security },
      ];
      if (security !== "OPEN" && security !== "WPA_EAP" && password !== null) {
        const strength = evaluatePasswordStrength(password);
        if (strength && strength.weak && risk === "ok") {
          warnings.push("La contraseña Wi-Fi parece corta o fácil de adivinar.");
        }
        fieldsOut.push({
          key: "Contraseña",
          value: password,
          masked: true,
          mono: true,
          copyValue: password,
          badge: strength ? { text: `Fortaleza: ${strength.label}`, cls: strength.cls } : null,
        });
      }

      const actions = [];
      if (security !== "WPA_EAP") {
        const creds = { ssid, displaySsid: safeDisplay(ssid), security, password: security === "OPEN" ? null : (password || ""), hidden };
        actions.push({ label: "Copiar contraseña", kind: "copy", value: password || "", hidden: security === "OPEN" || !password });
        actions.push({ label: "Descargar conectar-wifi.bat (Windows)", kind: "bat", creds });
        actions.push({
          label: "Copiar comando Linux (nmcli)",
          kind: "copy",
          value: security === "OPEN"
            ? `nmcli dev wifi connect ${shQuote(ssid)}${hidden ? " hidden yes" : ""}`
            : `nmcli dev wifi connect ${shQuote(ssid)} password ${shQuote(password || "")}${hidden ? " hidden yes" : ""}`,
        });
        actions.push({ label: "Tarjeta imprimible (PNG)", kind: "card", creds });
      }

      return {
        type: "wifi",
        typeLabel: "Red Wi-Fi",
        risk,
        riskLabel,
        title: `Conectar a «${safeDisplay(ssid)}»`,
        summary: "Acción detrás del QR: añadir y conectar tu dispositivo a esta red Wi-Fi.",
        fields: fieldsOut,
        warnings,
        actions,
        rawSafe: redactWifiRaw(trimmed),
        historySummary: `Wi-Fi: ${safeDisplay(ssid)}`,
      };
    }

    // 2) Wi-Fi Easy Connect (DPP)
    if (/^dpp:/i.test(trimmed)) {
      return {
        type: "dpp",
        typeLabel: "Wi-Fi DPP",
        risk: "warn",
        riskLabel: "No estándar",
        title: "Configuración Wi-Fi Easy Connect (DPP)",
        summary: "Este QR contiene una clave pública del router (DPP), no una contraseña Wi-Fi normal.",
        fields: [],
        warnings: ["Debes usar el asistente nativo de Android/fabricante para emparejar este dispositivo."],
        actions: [],
        rawSafe: trimmed.slice(0, 160),
        historySummary: "Wi-Fi Easy Connect (DPP)",
      };
    }

    // 2.5) Esquemas potencialmente peligrosos (javascript:, data:, intent:, file:, vbscript:)
    if (/^(?:javascript|data|vbscript|file|intent):/i.test(trimmed)) {
      const scheme = trimmed.split(":")[0].toLowerCase();
      return {
        type: "dangerous_scheme",
        typeLabel: "Esquema peligroso",
        risk: "danger",
        riskLabel: `Protocolo ${scheme}:`,
        title: `Contenido con esquema bloqueado (${scheme}:)`,
        summary: "Este QR intenta invocar código ejecutable, datos incrustados o un acceso local peligroso.",
        fields: [{ key: "Esquema detectado", value: `${scheme}:`, mono: true }],
        warnings: [
          `El protocolo «${scheme}:» se utiliza con frecuencia para ataques XSS, descargas ocultas o apertura forzada de apps.`,
          "No se ha ejecutado nada y se recomienda descartar este código QR.",
        ],
        actions: [{ label: "Copiar texto para análisis", kind: "copy", value: trimmed }],
        rawSafe: safeDisplay(trimmed.slice(0, 260)),
        historySummary: `Bloqueado (${scheme}:)`,
      };
    }

    // 3) Enlace web (HTTP / HTTPS)
    if (/^https?:\/\//i.test(trimmed)) {
      let url;
      try {
        url = new URL(trimmed);
      } catch {
        url = null;
      }
      if (url) {
        const host = url.hostname.toLowerCase();
        const isHttps = url.protocol === "https:";
        const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith("[");
        const isShortener = SHORTENERS.has(host);
        const isPunycode = host.includes("xn--");
        const tld = host.includes(".") ? host.split(".").pop() : "";
        const isRiskyTld = RISKY_TLDS.has(tld);
        const hasAtAuth = Boolean(url.username || url.password) || trimmed.includes("@");
        const subdomainCount = host.split(".").length - 2;
        const hasNonStdPort = Boolean(url.port && url.port !== "80" && url.port !== "443");
        const hasPhishWord = PHISHING_KEYWORDS.some((kw) => host.includes(kw));
        const { cleanHref, removed: trackingRemoved } = cleanTrackingUrl(url);

        const warnings = [];
        let risk = "ok";
        let riskLabel = "HTTPS";

        if (!isHttps) {
          risk = "warn";
          riskLabel = "HTTP sin cifrar";
          warnings.push("La conexión no usa HTTPS: evita introducir contraseñas o datos personales.");
        }
        if (isShortener) {
          if (risk === "ok") { risk = "warn"; riskLabel = "Enlace acortado"; }
          warnings.push("El destino real está oculto detrás de un acortador. Verifica antes de abrirlo.");
        }
        if (isRiskyTld) {
          if (risk === "ok") { risk = "warn"; riskLabel = `Dominio .${tld}`; }
          warnings.push(`La extensión «.${tld}» suele usarse con frecuencia en campañas de phishing o spam.`);
        }
        if (subdomainCount >= 3) {
          if (risk === "ok") { risk = "warn"; riskLabel = "Muchos subdominios"; }
          warnings.push("El dominio tiene demasiados subdominios, técnica común para ocultar el sitio real.");
        }
        if (hasNonStdPort) {
          if (risk === "ok") { risk = "warn"; riskLabel = `Puerto :${url.port}`; }
          warnings.push(`Usa un puerto inusual (:${url.port}) en lugar del tráfico web estándar.`);
        }
        if (url.href.length > 180) {
          warnings.push("URL muy larga (>180 caracteres): revisa los parámetros antes de abrirla.");
        }
        if (hasPhishWord && (isRiskyTld || subdomainCount >= 2 || !isHttps)) {
          risk = "danger";
          riskLabel = "Posible phishing";
          warnings.push("El dominio combina palabras de acceso/banca con una estructura sospechosa.");
        }
        if (hasAtAuth) {
          risk = "danger";
          riskLabel = "Engaño con @";
          warnings.push("La URL contiene «@», lo que puede disfrazar el dominio real al que te diriges.");
        }
        if (isIp) {
          risk = "danger";
          riskLabel = "Dirección IP";
          warnings.push("El enlace apunta a una IP numérica en lugar de un dominio conocido (frecuente en phishing o servidores locales).");
        }
        if (isPunycode) {
          risk = "danger";
          riskLabel = "Posible dominio falso";
          warnings.push("El dominio usa Punycode (caracteres especiales que imitan letras normales).");
        }

        const fields = [
          { key: "Dominio destino", value: url.hostname, mono: true },
          { key: "Protocolo", value: isHttps ? "HTTPS (cifrado)" : "HTTP (sin cifrar)" },
          { key: "Ruta y parámetros", value: (url.pathname || "/") + (url.search || ""), mono: true },
        ];
        if (trackingRemoved > 0) {
          fields.push({
            key: `Enlace limpio (${trackingRemoved} rastreador${trackingRemoved > 1 ? "es" : ""} eliminado${trackingRemoved > 1 ? "s" : ""})`,
            value: cleanHref,
            mono: true,
            copyValue: cleanHref,
          });
        }
        const urlActions = [
          { label: "Abrir enlace manualmente", kind: "link", href: trackingRemoved > 0 ? cleanHref : url.href },
          { label: trackingRemoved > 0 ? "Copiar enlace limpio" : "Copiar enlace", kind: "copy", value: trackingRemoved > 0 ? cleanHref : url.href },
        ];
        return {
          type: "url",
          typeLabel: "Enlace web",
          risk,
          riskLabel,
          title: `Abrir sitio web: ${url.hostname}`,
          summary: "Acción detrás del QR: abrir esta dirección en tu navegador. No se ha abierto automáticamente.",
          fields,
          warnings,
          actions: urlActions,
          rawSafe: url.href,
          historySummary: `Enlace: ${url.hostname}`,
        };
      }
    }

    // 4) Clave 2FA (otpauth)
    if (/^otpauth(?:-migration)?:\/\//i.test(trimmed)) {
      return {
        type: "otpauth",
        typeLabel: "Clave 2FA (OTP)",
        risk: "danger",
        riskLabel: "Dato altamente sensible",
        title: "Configuración de verificación en 2 pasos (2FA)",
        summary: "Acción detrás del QR: añadir una clave secreta de autenticación temporal.",
        fields: [
          { key: "Contenido (secreto oculto)", value: redactOtpRaw(trimmed), mono: true },
        ],
        warnings: ["NUNCA compartas este código QR ni su secreto con nadie."],
        actions: [],
        rawSafe: redactOtpRaw(trimmed),
        historySummary: "Clave 2FA (secreto oculto)",
      };
    }

    // 5) Correo (mailto:)
    if (/^mailto:/i.test(trimmed)) {
      let to = trimmed.slice(7);
      let subject = "";
      let body = "";
      try {
        const u = new URL(trimmed);
        to = decodeURIComponent(u.pathname || "");
        subject = u.searchParams.get("subject") || "";
        body = u.searchParams.get("body") || "";
      } catch { /* ignore */ }
      const fields = [{ key: "Destinatario", value: to, copyValue: to }];
      if (subject) fields.push({ key: "Asunto", value: subject });
      if (body) fields.push({ key: "Mensaje", value: body });
      return {
        type: "mailto",
        typeLabel: "Correo",
        risk: "ok",
        riskLabel: "Acción de correo",
        title: `Enviar correo a ${to || "(sin destinatario)"}`,
        summary: "Acción detrás del QR: abrir tu aplicación de correo con estos datos rellenados.",
        fields,
        warnings: [],
        actions: [{ label: "Abrir en app de correo", kind: "link", href: trimmed, sameTab: true }],
        rawSafe: trimmed,
        historySummary: `Correo: ${to}`,
      };
    }

    // 6) Teléfono (tel:)
    if (/^tel:/i.test(trimmed)) {
      const phone = trimmed.slice(4).trim();
      return {
        type: "tel",
        typeLabel: "Teléfono",
        risk: "warn",
        riskLabel: "Llamada",
        title: `Llamar a ${phone}`,
        summary: "Acción detrás del QR: abrir el marcador telefónico para llamar a este número.",
        fields: [{ key: "Número", value: phone, mono: true, copyValue: phone }],
        warnings: ["Verifica que el número no sea de tarificación especial antes de llamar."],
        actions: [
          { label: "Abrir marcador", kind: "link", href: `tel:${phone}`, sameTab: true },
          { label: "Copiar número", kind: "copy", value: phone },
        ],
        rawSafe: trimmed,
        historySummary: `Teléfono: ${phone}`,
      };
    }

    // 7) SMS (sms: / smsto:)
    if (/^(?:sms|smsto):/i.test(trimmed)) {
      const rest = trimmed.replace(/^(?:sms|smsto):/i, "");
      const [num, msg = ""] = rest.split(/[:?]/, 2);
      return {
        type: "sms",
        typeLabel: "SMS",
        risk: "warn",
        riskLabel: "Mensaje SMS",
        title: `Enviar SMS a ${num}`,
        summary: "Acción detrás del QR: abrir la app de mensajes para enviar un SMS.",
        fields: [
          { key: "Número", value: num, mono: true },
          ...(msg ? [{ key: "Texto del mensaje", value: msg }] : []),
        ],
        warnings: ["Revisa el número y el contenido antes de enviar (puede tener coste)."],
        actions: [{ label: "Copiar número", kind: "copy", value: num }],
        rawSafe: trimmed,
        historySummary: `SMS: ${num}`,
      };
    }

    // 8) Ubicación (geo:)
    if (/^geo:/i.test(trimmed)) {
      const coords = trimmed.slice(4).split("?")[0];
      return {
        type: "geo",
        typeLabel: "Ubicación",
        risk: "ok",
        riskLabel: "Coordenadas",
        title: "Abrir ubicación en el mapa",
        summary: "Acción detrás del QR: mostrar estas coordenadas en tu app de mapas.",
        fields: [{ key: "Coordenadas", value: coords, mono: true, copyValue: coords }],
        warnings: [],
        actions: [
          { label: "Abrir en Google Maps", kind: "link", href: `https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(coords)}` },
          { label: "Copiar coordenadas", kind: "copy", value: coords },
        ],
        rawSafe: trimmed,
        historySummary: `Ubicación: ${coords}`,
      };
    }

    // 9) Contacto (vCard / MeCard)
    if (/^begin:vcard/i.test(trimmed) || /^mecard:/i.test(trimmed)) {
      return {
        type: "contact",
        typeLabel: "Contacto",
        risk: "ok",
        riskLabel: "Tarjeta de contacto",
        title: "Guardar tarjeta de contacto",
        summary: "Acción detrás del QR: importar o revisar los datos de una persona/empresa.",
        fields: [{ key: "Datos del contacto", value: safeDisplay(trimmed.slice(0, 400)), mono: true }],
        warnings: [],
        actions: [{ label: "Copiar datos", kind: "copy", value: trimmed }],
        rawSafe: trimmed,
        historySummary: "Tarjeta de contacto",
      };
    }

    // 10) Criptomonedas / Pagos
    if (/^(?:bitcoin|ethereum|litecoin|upi):/i.test(trimmed)) {
      return {
        type: "payment",
        typeLabel: "Pago",
        risk: "danger",
        riskLabel: "Solicitud de pago",
        title: "Solicitud de pago / transferencia",
        summary: "Acción detrás del QR: iniciar un pago o transferencia económica.",
        fields: [{ key: "Dirección / payload", value: trimmed, mono: true, copyValue: trimmed }],
        warnings: ["Revisa cuidadosamente el destinatario y el importe antes de confirmar ningún pago."],
        actions: [{ label: "Copiar dirección", kind: "copy", value: trimmed }],
        rawSafe: trimmed,
        historySummary: "Solicitud de pago",
      };
    }

    // 11) Texto plano / desconocido
    return {
      type: "text",
      typeLabel: "Texto plano",
      risk: "ok",
      riskLabel: "Sin acción automática",
      title: "Texto detectado",
      summary: "Este código QR solo contiene texto plano y no ejecuta ninguna acción.",
      fields: [{ key: "Texto", value: safeDisplay(trimmed), copyValue: trimmed }],
      warnings: [],
      actions: [{ label: "Copiar texto", kind: "copy", value: trimmed }],
      rawSafe: trimmed,
      historySummary: `Texto: ${safeDisplay(trimmed).slice(0, 28)}`,
    };
  }

  /* =========================================================================
   * 2. MOTOR DE DECODIFICACIÓN MULTIPASO UNIVERSAL (jsQR)
   * ======================================================================= */
  function analyzeLighting(canvas) {
    const w = canvas.width;
    const h = canvas.height;
    if (!w || !h) return { mean: 128, contrast: 50, state: "ok", message: "Listo" };
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    const sx = Math.floor(w * 0.2);
    const sy = Math.floor(h * 0.15);
    const sw = Math.max(16, Math.floor(w * 0.6));
    const sh = Math.max(16, Math.floor(h * 0.7));
    const data = ctx.getImageData(sx, sy, sw, sh).data;

    let sum = 0, sumSq = 0, count = 0, white = 0, black = 0;
    for (let i = 0; i < data.length; i += 4 * 16) {
      const lum = 0.299 * data[i] + 0.587 * data[i + 1] + 0.114 * data[i + 2];
      sum += lum;
      sumSq += lum * lum;
      if (lum >= 245) white++;
      if (lum <= 15) black++;
      count++;
    }
    const mean = sum / Math.max(1, count);
    const std = Math.sqrt(Math.max(0, sumSq / Math.max(1, count) - mean * mean));

    if (white / Math.max(1, count) > 0.55 || mean > 215) {
      return { mean, contrast: std, state: "warn", message: "Demasiado brillo: baja el brillo del celular o inclínalo" };
    }
    if (black / Math.max(1, count) > 0.6 || mean < 45) {
      return { mean, contrast: std, state: "warn", message: "Poca luz: sube un poco el brillo del celular" };
    }
    if (std < 30) {
      return { mean, contrast: std, state: "warn", message: "Contraste bajo: acerca el QR o sube el contraste" };
    }
    return { mean, contrast: std, state: "ok", message: "Iluminación adecuada para escanear" };
  }

  function applyAutoLevels(imgData) {
    const d = imgData.data;
    const total = imgData.width * imgData.height;
    const hist = new Uint32Array(256);
    for (let i = 0; i < d.length; i += 4) {
      hist[Math.round(0.299 * d[i] + 0.587 * d[i + 1] + 0.114 * d[i + 2])]++;
    }
    let low = 0, high = 255, acc = 0;
    for (let i = 0; i < 256; i++) {
      acc += hist[i];
      if (acc >= total * 0.02) { low = i; break; }
    }
    acc = 0;
    for (let i = 0; i < 256; i++) {
      acc += hist[i];
      if (acc >= total * 0.98) { high = i; break; }
    }
    const range = Math.max(10, high - low);
    for (let i = 0; i < d.length; i += 4) {
      const lum = 0.299 * d[i] + 0.587 * d[i + 1] + 0.114 * d[i + 2];
      const v = Math.max(0, Math.min(255, Math.round(((lum - low) * 255) / range)));
      d[i] = d[i + 1] = d[i + 2] = v;
      d[i + 3] = 255;
    }
    return imgData;
  }

  function applyAdaptiveThreshold(imgData, radius = 16, bias = 8) {
    const w = imgData.width;
    const h = imgData.height;
    const d = imgData.data;
    const gray = new Uint8Array(w * h);
    for (let i = 0, p = 0; i < d.length; i += 4, p++) {
      gray[p] = Math.round(0.299 * d[i] + 0.587 * d[i + 1] + 0.114 * d[i + 2]);
    }
    const stride = w + 1;
    const integral = new Uint32Array(stride * (h + 1));
    for (let y = 0; y < h; y++) {
      let rowSum = 0;
      const rOff = (y + 1) * stride;
      const pOff = y * stride;
      const gOff = y * w;
      for (let x = 0; x < w; x++) {
        rowSum += gray[gOff + x];
        integral[rOff + x + 1] = integral[pOff + x + 1] + rowSum;
      }
    }
    for (let y = 0; y < h; y++) {
      const y0 = Math.max(0, y - radius);
      const y1 = Math.min(h - 1, y + radius);
      const r0 = y0 * stride;
      const r1 = (y1 + 1) * stride;
      for (let x = 0; x < w; x++) {
        const x0 = Math.max(0, x - radius);
        const x1 = Math.min(w - 1, x + radius);
        const area = (x1 - x0 + 1) * (y1 - y0 + 1);
        const mean = (integral[r1 + x1 + 1] - integral[r0 + x1 + 1] - integral[r1 + x0] + integral[r0 + x0]) / area;
        const out = gray[y * w + x] < mean - bias ? 0 : 255;
        const idx = (y * w + x) * 4;
        d[idx] = d[idx + 1] = d[idx + 2] = out;
        d[idx + 3] = 255;
      }
    }
    return imgData;
  }

  function decodeFrameWithJsQr(source, workCanvas, { brightness = 100, contrast = 100, zoom = 1, deep = false } = {}) {
    if (typeof window.jsQR !== "function") return null;
    const srcW = source.videoWidth || source.width || 640;
    const srcH = source.videoHeight || source.height || 480;
    const cropW = Math.max(64, Math.round(srcW / zoom));
    const cropH = Math.max(64, Math.round(srcH / zoom));
    const cropX = Math.round((srcW - cropW) / 2);
    const cropY = Math.round((srcH - cropH) / 2);

    const maxSide = deep ? 900 : 640;
    const scale = Math.min(1, maxSide / Math.max(cropW, cropH));
    const targetW = Math.max(64, Math.round(cropW * scale));
    const targetH = Math.max(64, Math.round(cropH * scale));
    workCanvas.width = targetW;
    workCanvas.height = targetH;
    const ctx = workCanvas.getContext("2d", { willReadFrequently: true });

    const run = (imgData, label) => {
      const code = window.jsQR(imgData.data, targetW, targetH, { inversionAttempts: "attemptBoth" });
      if (code && code.data) {
        const loc = code.location;
        const corners = loc ? [loc.topLeftCorner, loc.topRightCorner, loc.bottomRightCorner, loc.bottomLeftCorner].map((pt) => ({
          x: (pt.x / targetW) * cropW + cropX,
          y: (pt.y / targetH) * cropH + cropY,
        })) : [];
        return { rawValue: code.data, corners, passLabel: label, srcW, srcH };
      }
      return null;
    };

    // Pass 1: direct with user brightness/contrast/zoom (jsQR tests both normal & inverted)
    ctx.filter = `brightness(${brightness}%) contrast(${contrast}%)`;
    ctx.drawImage(source, cropX, cropY, cropW, cropH, 0, 0, targetW, targetH);
    ctx.filter = "none";
    let hit = run(ctx.getImageData(0, 0, targetW, targetH), "Directo");
    if (hit) return hit;

    // Pass 2: auto-levels normalization (handles dim/bright phone screens)
    const leveled = applyAutoLevels(ctx.getImageData(0, 0, targetW, targetH));
    hit = run(leveled, "Auto-contraste");
    if (hit) return hit;

    if (!deep) return null;

    // Pass 3: adaptive local threshold (handles harsh glare/shadows)
    ctx.drawImage(source, cropX, cropY, cropW, cropH, 0, 0, targetW, targetH);
    const adaptive = applyAdaptiveThreshold(ctx.getImageData(0, 0, targetW, targetH), 18, 8);
    hit = run(adaptive, "Umbral adaptativo");
    if (hit) return hit;

    // Pass 4: slight anti-moiré blur + auto-levels
    ctx.filter = "blur(0.8px) grayscale(1)";
    ctx.drawImage(source, cropX, cropY, cropW, cropH, 0, 0, targetW, targetH);
    ctx.filter = "none";
    const antiMoire = applyAutoLevels(ctx.getImageData(0, 0, targetW, targetH));
    hit = run(antiMoire, "Anti-moiré");
    return hit;
  }

  /* =========================================================================
   * 3. GENERADOR QR PURO JS (Versiones 1..10, Modo Byte, ECC M)
   * ======================================================================= */
  const QR_SPEC_M = [
    null,
    { size: 21, ecPerBlock: 10, blocks: [[1, 16]], align: [] },
    { size: 25, ecPerBlock: 16, blocks: [[1, 28]], align: [6, 18] },
    { size: 29, ecPerBlock: 26, blocks: [[1, 44]], align: [6, 22] },
    { size: 33, ecPerBlock: 18, blocks: [[2, 32]], align: [6, 26] },
    { size: 37, ecPerBlock: 24, blocks: [[2, 43]], align: [6, 30] },
    { size: 41, ecPerBlock: 16, blocks: [[4, 27]], align: [6, 34] },
    { size: 45, ecPerBlock: 18, blocks: [[4, 31]], align: [6, 22, 38] },
    { size: 49, ecPerBlock: 22, blocks: [[2, 38], [2, 39]], align: [6, 24, 42] },
    { size: 53, ecPerBlock: 22, blocks: [[3, 36], [2, 37]], align: [6, 26, 46] },
    { size: 57, ecPerBlock: 26, blocks: [[4, 43], [1, 44]], align: [6, 28, 50] },
  ];
  const GF_EXP = new Uint8Array(512);
  const GF_LOG = new Uint8Array(256);
  (() => {
    let x = 1;
    for (let i = 0; i < 255; i++) { GF_EXP[i] = x; GF_LOG[x] = i; x <<= 1; if (x & 0x100) x ^= 0x11d; }
    for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
  })();
  const gfMul = (a, b) => (a === 0 || b === 0 ? 0 : GF_EXP[GF_LOG[a] + GF_LOG[b]]);

  function rsEncode(data, ecCount) {
    let gen = [1];
    for (let i = 0; i < ecCount; i++) {
      const next = new Array(gen.length + 1).fill(0);
      for (let j = 0; j < gen.length; j++) { next[j] ^= gen[j]; next[j + 1] ^= gfMul(gen[j], GF_EXP[i]); }
      gen = next;
    }
    const rem = new Uint8Array(ecCount);
    for (const byte of data) {
      const coef = byte ^ rem[0];
      rem.copyWithin(0, 1);
      rem[ecCount - 1] = 0;
      if (coef !== 0) for (let j = 0; j < ecCount; j++) rem[j] ^= gfMul(gen[j + 1], coef);
    }
    return rem;
  }

  function encodeQrMatrix(text) {
    const bytes = new TextEncoder().encode(text);
    let version = -1;
    for (let v = 1; v < QR_SPEC_M.length; v++) {
      const cap = QR_SPEC_M[v].blocks.reduce((a, [c, l]) => a + c * l, 0);
      const maxB = Math.floor((cap * 8 - 4 - (v >= 10 ? 16 : 8)) / 8);
      if (bytes.length <= maxB) { version = v; break; }
    }
    if (version === -1) throw new Error("El contenido supera la capacidad máxima del generador QR.");
    const spec = QR_SPEC_M[version];
    const cap = spec.blocks.reduce((a, [c, l]) => a + c * l, 0);
    const bits = [];
    const push = (val, len) => { for (let b = len - 1; b >= 0; b--) bits.push((val >>> b) & 1); };
    push(0b0100, 4);
    push(bytes.length, version >= 10 ? 16 : 8);
    for (const byte of bytes) push(byte, 8);
    push(0, Math.min(4, cap * 8 - bits.length));
    while (bits.length % 8) bits.push(0);
    const cw = [];
    for (let i = 0; i < bits.length; i += 8) {
      let b = 0; for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j]; cw.push(b);
    }
    let t = 0; while (cw.length < cap) { cw.push(t ? 0x11 : 0xec); t ^= 1; }
    const dBlks = [], eBlks = []; let off = 0;
    for (const [cnt, len] of spec.blocks) {
      for (let b = 0; b < cnt; b++) {
        const s = cw.slice(off, off + len); off += len;
        dBlks.push(s); eBlks.push(rsEncode(s, spec.ecPerBlock));
      }
    }
    const out = [];
    const maxLen = Math.max(...dBlks.map((b) => b.length));
    for (let i = 0; i < maxLen; i++) for (const blk of dBlks) if (i < blk.length) out.push(blk[i]);
    for (let i = 0; i < spec.ecPerBlock; i++) for (const ec of eBlks) out.push(ec[i]);

    const N = spec.size;
    const grid = Array.from({ length: N }, () => new Int8Array(N).fill(-1));
    const isFunc = Array.from({ length: N }, () => new Uint8Array(N));
    const setM = (r, c, v, f = false) => { if (r >= 0 && c >= 0 && r < N && c < N) { grid[r][c] = v ? 1 : 0; if (f) isFunc[r][c] = 1; } };
    const finder = (r0, c0) => {
      for (let dr = -1; dr <= 7; dr++) for (let dc = -1; dc <= 7; dc++) {
        const sep = dr === -1 || dr === 7 || dc === -1 || dc === 7;
        setM(r0 + dr, c0 + dc, !sep && (dr === 0 || dr === 6 || dc === 0 || dc === 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4)), true);
      }
    };
    finder(0, 0); finder(0, N - 7); finder(N - 7, 0);
    for (const r of spec.align) for (const c of spec.align) {
      if (isFunc[r][c]) continue;
      for (let dr = -2; dr <= 2; dr++) for (let dc = -2; dc <= 2; dc++) setM(r + dr, c + dc, Math.max(Math.abs(dr), Math.abs(dc)) !== 1, true);
    }
    for (let i = 8; i < N - 8; i++) { if (!isFunc[6][i]) setM(6, i, i % 2 === 0, true); if (!isFunc[i][6]) setM(i, 6, i % 2 === 0, true); }
    setM(4 * version + 9, 8, true, true);
    for (let i = 0; i <= 8; i++) if (i !== 6) { isFunc[8][i] = 1; isFunc[i][8] = 1; }
    for (let i = N - 8; i < N; i++) { isFunc[8][i] = 1; isFunc[i][8] = 1; }
    if (version >= 7) {
      let rem = version; for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
      const vb = (version << 12) | rem;
      for (let i = 0; i < 18; i++) { const bit = (vb >>> i) & 1; const r = Math.floor(i / 3); const c = N - 11 + (i % 3); setM(r, c, bit, true); setM(c, r, bit, true); }
    }
    let bi = 0; let up = true;
    for (let col = N - 1; col >= 1; col -= 2) {
      if (col === 6) col = 5;
      for (let step = 0; step < N; step++) {
        const r = up ? N - 1 - step : step;
        for (let dc = 0; dc < 2; dc++) {
          const c = col - dc; if (isFunc[r][c]) continue;
          const bit = bi < out.length * 8 ? (out[bi >>> 3] >>> (7 - (bi & 7))) & 1 : 0;
          bi++; grid[r][c] = bit;
        }
      }
      up = !up;
    }
    const masks = [
      (r, c) => (r + c) % 2 === 0, (r) => r % 2 === 0, (_, c) => c % 3 === 0, (r, c) => (r + c) % 3 === 0,
      (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0, (r, c) => ((r * c) % 2) + ((r * c) % 3) === 0,
      (r, c) => (((r * c) % 2) + ((r * c) % 3)) % 2 === 0, (r, c) => (((r + c) % 2) + ((r * c) % 3)) % 2 === 0,
    ];
    let best = null, bestScore = Infinity;
    for (let m = 0; m < 8; m++) {
      const cand = grid.map((row) => Int8Array.from(row));
      for (let r = 0; r < N; r++) for (let c = 0; c < N; c++) if (!isFunc[r][c] && masks[m](r, c)) cand[r][c] ^= 1;
      let rem = m; for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
      const fb = ((m << 10) | rem) ^ 0x5412;
      for (let i = 0; i <= 5; i++) cand[8][i] = (fb >>> (14 - i)) & 1;
      cand[8][7] = (fb >>> 8) & 1; cand[8][8] = (fb >>> 7) & 1; cand[7][8] = (fb >>> 6) & 1;
      for (let i = 0; i <= 5; i++) cand[5 - i][8] = (fb >>> (5 - i)) & 1;
      for (let i = 0; i < 8; i++) cand[8][N - 1 - i] = (fb >>> i) & 1;
      for (let i = 0; i < 7; i++) cand[N - 1 - i][8] = (fb >>> (14 - i)) & 1;

      let sc = 0;
      for (let r = 0; r < N; r++) {
        let rr = 1, rc = 1;
        for (let i = 1; i < N; i++) {
          if (cand[r][i] === cand[r][i - 1]) rr++; else { if (rr >= 5) sc += rr - 2; rr = 1; }
          if (cand[i][r] === cand[i - 1][r]) rc++; else { if (rc >= 5) sc += rc - 2; rc = 1; }
        }
        if (rr >= 5) sc += rr - 2; if (rc >= 5) sc += rc - 2;
      }
      if (sc < bestScore) { bestScore = sc; best = cand; }
    }
    return best;
  }

  function renderQrCanvas(canvas, text, darkMode = false, size = 240) {
    const matrix = encodeQrMatrix(text);
    const N = matrix.length;
    const border = 4;
    const cell = Math.max(4, Math.floor(size / (N + border * 2)));
    const px = (N + border * 2) * cell;
    canvas.width = px; canvas.height = px;
    const ctx = canvas.getContext("2d");
    ctx.fillStyle = darkMode ? "#121212" : "#ffffff"; ctx.fillRect(0, 0, px, px);
    ctx.fillStyle = darkMode ? "#ffffff" : "#000000";
    for (let r = 0; r < N; r++) for (let c = 0; c < N; c++) if (matrix[r][c]) ctx.fillRect((c + border) * cell, (r + border) * cell, cell, cell);
  }

  function renderPrintableCard(cardCanvas, creds, showPw) {
    const uri = serializeWifiUri({ ssid: creds.ssid, security: creds.security, password: creds.password, hidden: creds.hidden });
    const tmp = document.createElement("canvas");
    renderQrCanvas(tmp, uri, false, 360);
    const W = 680, H = 860;
    cardCanvas.width = W; cardCanvas.height = H;
    const ctx = cardCanvas.getContext("2d");
    ctx.fillStyle = "#f8fafc"; ctx.fillRect(0, 0, W, H);
    const g = ctx.createLinearGradient(0, 0, W, 150); g.addColorStop(0, "#0284c7"); g.addColorStop(1, "#38bdf8");
    ctx.fillStyle = g; ctx.fillRect(0, 0, W, 150);
    ctx.fillStyle = "#fff"; ctx.textAlign = "center";
    ctx.font = "bold 40px system-ui, sans-serif"; ctx.fillText("Conéctate al Wi-Fi", W / 2, 76);
    ctx.font = "22px system-ui, sans-serif"; ctx.fillText("Escanea el QR con la cámara de tu celular", W / 2, 118);
    ctx.fillStyle = "#fff"; ctx.strokeStyle = "#cbd5e1"; ctx.lineWidth = 3;
    ctx.beginPath(); ctx.roundRect(70, 190, W - 140, 440, 24); ctx.fill(); ctx.stroke();
    ctx.drawImage(tmp, (W - 360) / 2, 230, 360, 360);
    ctx.fillStyle = "#0f172a"; ctx.font = "bold 20px system-ui, sans-serif"; ctx.fillText("RED (SSID)", W / 2, 680);
    ctx.font = "bold 34px system-ui, sans-serif"; ctx.fillText(creds.displaySsid || creds.ssid, W / 2, 722);
    ctx.fillStyle = "#475569"; ctx.font = "20px system-ui, sans-serif";
    const line = creds.security === "OPEN" ? "Red abierta · Sin contraseña" : showPw && creds.password ? `Contraseña: ${creds.password}` : `${SECURITY_LABELS[creds.security]} · Clave oculta`;
    ctx.fillText(line, W / 2, 772);
    return cardCanvas.toDataURL("image/png");
  }

  /* =========================================================================
   * 4. UI, CÁMARA E INTERACCIÓN
   * ======================================================================= */
  const els = {
    engineBadge: document.getElementById("engine-badge"),
    tabs: {
      scan: document.getElementById("tab-scan"),
      upload: document.getElementById("tab-upload"),
      generate: document.getElementById("tab-generate"),
    },
    panels: {
      scan: document.getElementById("panel-scan"),
      upload: document.getElementById("panel-upload"),
      generate: document.getElementById("panel-generate"),
    },
    lightDot: document.getElementById("light-dot"),
    lightText: document.getElementById("light-text"),
    lightMetrics: document.getElementById("light-metrics"),
    video: document.getElementById("camera-video"),
    overlay: document.getElementById("camera-overlay"),
    cameraPill: document.getElementById("camera-pill"),
    passBadge: document.getElementById("pass-badge"),
    cameraToggle: document.getElementById("btn-camera-toggle"),
    captureDeep: document.getElementById("btn-capture-deep"),
    cameraSelect: document.getElementById("camera-select"),
    sBright: document.getElementById("slider-brightness"),
    sContrast: document.getElementById("slider-contrast"),
    sZoom: document.getElementById("slider-zoom"),
    vBright: document.getElementById("val-brightness"),
    vContrast: document.getElementById("val-contrast"),
    vZoom: document.getElementById("val-zoom"),
    btnResetSliders: document.getElementById("btn-reset-sliders"),
    cameraError: document.getElementById("camera-error"),
    cameraErrorTitle: document.getElementById("camera-error-title"),
    cameraErrorDesc: document.getElementById("camera-error-desc"),
    btnCameraRetry: document.getElementById("btn-camera-retry"),
    btnGoUpload: document.getElementById("btn-go-upload"),

    dropzone: document.getElementById("dropzone"),
    fileInput: document.getElementById("file-input"),
    uploadPreview: document.getElementById("upload-preview"),
    uploadStatus: document.getElementById("upload-status"),
    manualInput: document.getElementById("manual-input"),
    btnInspectManual: document.getElementById("btn-inspect-manual"),
    btnDemoWifi: document.getElementById("btn-demo-wifi"),
    btnDemoUrl: document.getElementById("btn-demo-url"),

    genForm: document.getElementById("gen-form"),
    genType: document.getElementById("gen-type"),
    genFieldGroups: {
      wifi: document.getElementById("gen-fields-wifi"),
      mercadopago: document.getElementById("gen-fields-mercadopago"),
      google_review: document.getElementById("gen-fields-google_review"),
      whatsapp: document.getElementById("gen-fields-whatsapp"),
      url: document.getElementById("gen-fields-url"),
      contact: document.getElementById("gen-fields-contact"),
      text: document.getElementById("gen-fields-text"),
    },
    genSsid: document.getElementById("gen-ssid"),
    genSecurity: document.getElementById("gen-security"),
    genPwWrap: document.getElementById("gen-pw-wrap"),
    genPassword: document.getElementById("gen-password"),
    genHidden: document.getElementById("gen-hidden"),
    genDark: document.getElementById("gen-dark"),
    genCardPw: document.getElementById("gen-card-pw"),
    genMpLink: document.getElementById("gen-mp-link"),
    genMpTitle: document.getElementById("gen-mp-title"),
    genGmapsInput: document.getElementById("gen-gmaps-input"),
    genGmapsName: document.getElementById("gen-gmaps-name"),
    genWaPhone: document.getElementById("gen-wa-phone"),
    genWaMsg: document.getElementById("gen-wa-msg"),
    genUrlHref: document.getElementById("gen-url-href"),
    genUrlTitle: document.getElementById("gen-url-title"),
    genVcName: document.getElementById("gen-vc-name"),
    genVcPhone: document.getElementById("gen-vc-phone"),
    genVcEmail: document.getElementById("gen-vc-email"),
    genVcOrg: document.getElementById("gen-vc-org"),
    genTextVal: document.getElementById("gen-text-val"),
    genError: document.getElementById("gen-error"),
    genResult: document.getElementById("gen-result"),
    genCanvas: document.getElementById("gen-canvas"),
    genUri: document.getElementById("gen-uri"),
    btnDlQr: document.getElementById("btn-dl-qr"),
    btnDlCard: document.getElementById("btn-dl-card"),
    btnGenInspect: document.getElementById("btn-gen-inspect"),

    inspectCard: document.getElementById("inspect-card"),
    inspectVerdict: document.getElementById("inspect-verdict"),
    verdictIcon: document.getElementById("verdict-icon"),
    verdictLabel: document.getElementById("verdict-label"),
    verdictScore: document.getElementById("verdict-score"),
    verdictDesc: document.getElementById("verdict-desc"),
    verdictBar: document.getElementById("verdict-bar"),
    btnSpeakVerdict: document.getElementById("btn-speak-verdict"),
    inspectTip: document.getElementById("inspect-tip"),
    inspectDangerGate: document.getElementById("inspect-danger-gate"),
    chkAcceptRisk: document.getElementById("chk-accept-risk"),
    inspectType: document.getElementById("inspect-type"),
    inspectRisk: document.getElementById("inspect-risk"),
    inspectTitle: document.getElementById("inspect-title"),
    inspectSummary: document.getElementById("inspect-summary"),
    inspectFields: document.getElementById("inspect-fields"),
    inspectWarnings: document.getElementById("inspect-warnings"),
    inspectActions: document.getElementById("inspect-actions"),
    inspectRaw: document.getElementById("inspect-raw"),
    btnCloseInspect: document.getElementById("btn-close-inspect"),
    feedback: document.getElementById("feedback"),

    btnTorch: document.getElementById("btn-torch-toggle"),
    btnSound: document.getElementById("btn-sound-toggle"),
    btnTheme: document.getElementById("btn-theme-toggle"),

    historyEmpty: document.getElementById("history-empty"),
    historyList: document.getElementById("history-list"),
    btnExportHistory: document.getElementById("btn-export-history"),
    btnClearHistory: document.getElementById("btn-clear-history"),

    workCanvas: document.getElementById("work-canvas"),
    cardCanvas: document.getElementById("card-canvas"),
  };

  const state = {
    activeTab: "scan",
    stream: null,
    running: false,
    torchOn: false,
    soundOn: true,
    theme: "dark",
    selectedDeviceId: "",
    scanTimer: null,
    diagTimer: null,
    pausedForInspect: false,
    lastGenCreds: null,
    history: [],
  };

  function playDetectFeedback(risk) {
    try {
      if (navigator.vibrate) {
        navigator.vibrate(risk === "danger" ? [90, 60, 90] : risk === "warn" ? [70] : [35]);
      }
    } catch { /* ignore */ }
    if (!state.soundOn) return;
    try {
      const AudioCtx = window.AudioContext || window.webkitAudioContext;
      if (!AudioCtx) return;
      const ctx = new AudioCtx();
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = risk === "danger" ? "sawtooth" : "sine";
      osc.frequency.value = risk === "danger" ? 310 : risk === "warn" ? 520 : 780;
      gain.gain.setValueAtTime(0.06, ctx.currentTime);
      gain.gain.exponentialRampToValueAtTime(0.0001, ctx.currentTime + 0.16);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start();
      osc.stop(ctx.currentTime + 0.17);
      setTimeout(() => void ctx.close(), 250);
    } catch { /* ignore */ }
  }

  function exportHistoryCsv() {
    if (!state.history.length) return;
    const esc = (v) => `"${String(v || "").replace(/"/g, '""')}"`;
    const rows = [["Hora", "Tipo", "Veredicto", "Puntaje", "Resumen"].map(esc).join(",")];
    for (const it of state.history) {
      rows.push([it.time, it.typeLabel, it.verdictLabel, `${it.score}/100`, it.label].map(esc).join(","));
    }
    const blob = new Blob([rows.join("\n")], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    downloadUrl(url, "historial-inspector-qr.csv");
    setTimeout(() => URL.revokeObjectURL(url), 2000);
    showFeedback("Historial exportado a CSV (sin contraseñas).");
  }

  async function shareSafeSummary(info, score) {
    const meta = VERDICT_META[info.risk] || VERDICT_META.ok;
    const text = `Inspector y Generador de QRs\nTipo: ${info.typeLabel}\nVeredicto: ${meta.label} (${score}/100)\nDetalle: ${info.title}`;
    if (navigator.share) {
      try {
        await navigator.share({ title: "Inspector y Generador de QRs", text });
        showFeedback("Resumen seguro compartido.");
        return;
      } catch { /* user cancelled or unsupported */ }
    }
    await copyText(text, "Resumen seguro");
  }

  async function toggleTorch() {
    if (!state.stream) return;
    const track = state.stream.getVideoTracks()[0];
    if (!track || !track.applyConstraints) return;
    try {
      state.torchOn = !state.torchOn;
      await track.applyConstraints({ advanced: [{ torch: state.torchOn }] });
      els.btnTorch.setAttribute("aria-pressed", String(state.torchOn));
      els.btnTorch.textContent = state.torchOn ? "🔦 Linterna: ON" : "🔦 Linterna";
    } catch {
      state.torchOn = false;
      els.btnTorch.hidden = true;
    }
  }

  function showFeedback(msg) {
    els.feedback.textContent = msg;
    setTimeout(() => { if (els.feedback.textContent === msg) els.feedback.textContent = ""; }, 3000);
  }

  function downloadUrl(url, filename) {
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
  }

  async function copyText(text, label) {
    try {
      await navigator.clipboard.writeText(text);
      showFeedback(`${label} copiado.`);
    } catch {
      showFeedback("No se pudo copiar automáticamente; selecciónalo manualmente.");
    }
  }

  function getFilters() {
    return {
      brightness: Number(els.sBright.value || 100),
      contrast: Number(els.sContrast.value || 100),
      zoom: Number(els.sZoom.value || 1),
    };
  }

  function updateVisualFilters() {
    const { brightness, contrast, zoom } = getFilters();
    els.vBright.textContent = `${brightness}%`;
    els.vContrast.textContent = `${contrast}%`;
    els.vZoom.textContent = `${zoom.toFixed(2).replace(/\.00$/, ".0")}×`;
    els.video.style.filter = `brightness(${brightness}%) contrast(${contrast}%)`;
    els.video.style.transform = `scale(${zoom})`;
  }

  function drawOverlay(corners = [], imgW = 640, imgH = 480) {
    const canvas = els.overlay;
    const ctx = canvas.getContext("2d");
    const w = canvas.width, h = canvas.height;
    ctx.clearRect(0, 0, w, h);
    const px = Math.round(w * 0.2), py = Math.round(h * 0.15);
    const bw = w - px * 2, bh = h - py * 2, arm = 26;
    ctx.strokeStyle = "rgba(14, 165, 233, 0.9)";
    ctx.lineWidth = 4;
    ctx.beginPath();
    ctx.moveTo(px, py + arm); ctx.lineTo(px, py); ctx.lineTo(px + arm, py);
    ctx.moveTo(px + bw - arm, py); ctx.lineTo(px + bw, py); ctx.lineTo(px + bw, py + arm);
    ctx.moveTo(px + bw, py + bh - arm); ctx.lineTo(px + bw, py + bh); ctx.lineTo(px + bw - arm, py + bh);
    ctx.moveTo(px + arm, py + bh); ctx.lineTo(px, py + bh); ctx.lineTo(px, py + bh - arm);
    ctx.stroke();

    if (corners.length >= 4 && imgW > 0 && imgH > 0) {
      ctx.strokeStyle = "#22c55e";
      ctx.fillStyle = "rgba(34, 197, 94, 0.22)";
      ctx.lineWidth = 5;
      ctx.beginPath();
      corners.forEach((pt, idx) => {
        const x = (pt.x / imgW) * w;
        const y = (pt.y / imgH) * h;
        if (idx === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
      });
      ctx.closePath(); ctx.fill(); ctx.stroke();
    }
  }

  function renderHistory() {
    els.historyList.textContent = "";
    els.historyEmpty.hidden = state.history.length > 0;
    els.btnExportHistory.hidden = state.history.length === 0;
    for (const item of state.history) {
      const li = document.createElement("li");
      li.className = "history-item";
      const label = document.createElement("span");
      const icon = item.risk === "danger" ? "⛔" : item.risk === "warn" ? "⚠️" : "✅";
      label.textContent = `${icon} ${item.label}`;
      const badge = document.createElement("span");
      badge.className = `badge ${item.risk === "danger" ? "badge-danger" : item.risk === "warn" ? "badge-warn" : "badge-ok"}`;
      badge.textContent = `${item.score}/100`;
      li.appendChild(label);
      li.appendChild(badge);
      els.historyList.appendChild(li);
    }
  }

  const SECURITY_TIPS = {
    wifi: "Consejo de ciberseguridad: en redes públicas o abiertas, evita iniciar sesión en bancos o correos sin VPN.",
    url: "Consejo de ciberseguridad: revisa siempre el dominio exacto antes de escribir contraseñas (cuidado con letras parecidas o acortadores).",
    otpauth: "Consejo de ciberseguridad: un QR 2FA equivale a la llave maestra de tu cuenta; guárdalo solo en tu app autenticadora y nunca lo reenvíes.",
    payment: "Consejo de ciberseguridad: antes de pagar por QR, confirma el nombre del comercio y el monto en tu pantalla.",
    dangerous_scheme: "Consejo de ciberseguridad: un QR legítimo nunca necesita ejecutar scripts ni abrir rutas locales del sistema.",
    tel: "Consejo de ciberseguridad: comprueba el prefijo antes de llamar para evitar números de tarificación especial.",
    sms: "Consejo de ciberseguridad: desconfía de QRs que piden enviar un SMS para «verificar premios» o suscripciones.",
  };

  function speakVerdict(info, score) {
    if (!("speechSynthesis" in window)) {
      showFeedback("Tu navegador no soporta lectura en voz alta.");
      return;
    }
    try {
      window.speechSynthesis.cancel();
      const meta = VERDICT_META[info.risk] || VERDICT_META.ok;
      const parts = [
        `${meta.label}. Puntuación ${score} de 100.`,
        `Tipo: ${info.typeLabel}. ${info.title}.`,
      ];
      if (info.warnings && info.warnings.length) {
        parts.push(`Atención: ${info.warnings[0]}`);
      }
      const utter = new SpeechSynthesisUtterance(parts.join(" "));
      utter.lang = "es-ES";
      utter.rate = 1;
      window.speechSynthesis.speak(utter);
    } catch {
      showFeedback("No se pudo iniciar la lectura en voz alta.");
    }
  }

  function renderInspection(rawText) {
    const info = inspectQrPayload(rawText);
    const score = computeSafetyScore(info);
    const verdict = VERDICT_META[info.risk] || VERDICT_META.ok;
    const typeIcon = TYPE_ICONS[info.type] || "🔎";

    state.pausedForInspect = true;
    state.lastInspect = { info, score };
    stopLoops();
    playDetectFeedback(info.risk);

    els.inspectCard.className = `card inspect-card risk-${info.risk}`;
    els.inspectVerdict.className = `verdict-banner verdict-${info.risk}`;
    els.verdictIcon.innerHTML = verdict.svg;
    els.verdictLabel.textContent = verdict.label;
    els.verdictScore.textContent = `${score}/100`;
    els.verdictDesc.textContent = verdict.desc;
    els.verdictBar.style.width = `${score}%`;

    const tip = SECURITY_TIPS[info.type];
    if (tip) {
      els.inspectTip.textContent = `💡 ${tip}`;
      els.inspectTip.hidden = false;
    } else {
      els.inspectTip.hidden = true;
    }

    els.inspectType.textContent = `${typeIcon} ${info.typeLabel}`;
    els.inspectRisk.textContent = info.riskLabel;
    els.inspectRisk.className = `badge ${info.risk === "danger" ? "badge-danger" : info.risk === "warn" ? "badge-warn" : "badge-ok"}`;
    els.inspectTitle.textContent = info.title;
    els.inspectSummary.textContent = info.summary;
    els.inspectRaw.textContent = info.rawSafe || "(vacío)";

    els.inspectFields.textContent = "";
    for (const field of info.fields) {
      const box = document.createElement("div");
      box.className = "kv-box";
      const top = document.createElement("div");
      top.className = "kv-top";
      const key = document.createElement("span");
      key.className = "kv-key";
      key.textContent = field.key;
      if (field.badge) {
        const pill = document.createElement("span");
        pill.className = `strength-pill ${field.badge.cls}`;
        pill.textContent = field.badge.text;
        key.appendChild(pill);
      }
      top.appendChild(key);

      const val = document.createElement("div");
      val.className = `kv-val${field.mono ? " mono" : ""}`;
      if (field.masked) {
        let shown = false;
        val.textContent = "••••••••";
        const toggle = document.createElement("button");
        toggle.type = "button";
        toggle.className = "btn btn-link";
        toggle.textContent = "Mostrar";
        toggle.addEventListener("click", () => {
          shown = !shown;
          toggle.textContent = shown ? "Ocultar" : "Mostrar";
          val.textContent = shown ? field.value : "••••••••";
        });
        top.appendChild(toggle);
      } else {
        val.textContent = field.value;
      }

      if (field.copyValue) {
        const cp = document.createElement("button");
        cp.type = "button";
        cp.className = "btn btn-link";
        cp.textContent = "Copiar";
        cp.addEventListener("click", () => void copyText(field.copyValue, field.key));
        top.appendChild(cp);
      }
      box.appendChild(top);
      box.appendChild(val);
      els.inspectFields.appendChild(box);
    }

    els.inspectWarnings.textContent = "";
    if (info.warnings && info.warnings.length) {
      for (const w of info.warnings) {
        const li = document.createElement("li");
        li.textContent = w;
        els.inspectWarnings.appendChild(li);
      }
      els.inspectWarnings.hidden = false;
    } else {
      els.inspectWarnings.hidden = true;
    }

    els.inspectActions.textContent = "";
    const visibleActions = (info.actions || []).filter((a) => !a.hidden);
    for (const act of visibleActions) {
      if (act.kind === "link") {
        const a = document.createElement("a");
        a.className = "btn btn-primary";
        a.href = act.href;
        a.textContent = act.label;
        if (!act.sameTab) {
          a.target = "_blank";
          a.rel = "noopener noreferrer";
        }
        els.inspectActions.appendChild(a);
      } else {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = act.kind === "copy" ? "btn btn-secondary" : "btn btn-primary";
        btn.textContent = act.label;
        btn.addEventListener("click", () => {
          if (act.kind === "copy") void copyText(act.value, "Dato");
          else if (act.kind === "bat") {
            const blob = new Blob([buildWindowsBat(act.creds)], { type: "text/plain;charset=utf-8" });
            const url = URL.createObjectURL(blob);
            downloadUrl(url, `conectar-${act.creds.ssid.replace(/[^a-zA-Z0-9_-]+/g, "_") || "wifi"}.bat`);
            setTimeout(() => URL.revokeObjectURL(url), 2000);
            showFeedback("Archivo .bat descargado (autodestructivo tras conectar).");
          } else if (act.kind === "card") {
            const url = renderPrintableCard(els.cardCanvas, act.creds, true);
            downloadUrl(url, `tarjeta-wifi-${act.creds.ssid.replace(/[^a-zA-Z0-9_-]+/g, "_") || "red"}.png`);
            showFeedback("Tarjeta PNG descargada.");
          }
        });
        els.inspectActions.appendChild(btn);
      }
    }

    // Botón compartir resumen seguro (sin contraseñas ni secretos)
    const shareBtn = document.createElement("button");
    shareBtn.type = "button";
    shareBtn.className = "btn btn-secondary";
    shareBtn.textContent = "Compartir resumen";
    shareBtn.addEventListener("click", () => void shareSafeSummary(info, score));
    els.inspectActions.appendChild(shareBtn);

    // Bloqueo de confirmación explícita para QRs de riesgo alto
    const needsGate = info.risk === "danger" && visibleActions.length > 0;
    els.chkAcceptRisk.checked = false;
    els.inspectDangerGate.hidden = !needsGate;
    els.inspectActions.hidden = needsGate;

    if (info.historySummary) {
      const now = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
      state.history.unshift({
        time: now,
        label: info.historySummary,
        typeLabel: info.typeLabel,
        verdictLabel: verdict.label,
        score,
        risk: info.risk,
      });
      if (state.history.length > 15) state.history.pop();
      renderHistory();
    }

    els.inspectCard.hidden = false;
    els.inspectCard.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  function stopLoops() {
    if (state.scanTimer) { clearInterval(state.scanTimer); state.scanTimer = null; }
    if (state.diagTimer) { clearInterval(state.diagTimer); state.diagTimer = null; }
  }

  function stopCamera() {
    stopLoops();
    if (state.stream) {
      state.stream.getTracks().forEach((t) => t.stop());
      state.stream = null;
    }
    els.video.srcObject = null;
    state.running = false;
    state.torchOn = false;
    els.btnTorch.hidden = true;
    els.btnTorch.setAttribute("aria-pressed", "false");
    els.btnTorch.textContent = "🔦 Linterna";
    els.cameraToggle.textContent = "Iniciar cámara";
    els.captureDeep.disabled = true;
    els.cameraPill.textContent = "Cámara en pausa";
    els.passBadge.hidden = true;
  }

  function startLoops() {
    stopLoops();
    if (!state.running || state.activeTab !== "scan") return;
    state.diagTimer = setInterval(() => {
      if (!state.running || els.video.readyState < 2) return;
      const c = els.workCanvas;
      c.width = 240;
      c.height = Math.round((240 * (els.video.videoHeight || 480)) / (els.video.videoWidth || 640));
      const ctx = c.getContext("2d", { willReadFrequently: true });
      const { brightness, contrast } = getFilters();
      ctx.filter = `brightness(${brightness}%) contrast(${contrast}%)`;
      ctx.drawImage(els.video, 0, 0, c.width, c.height);
      ctx.filter = "none";
      const d = analyzeLighting(c);
      els.lightText.textContent = d.message;
      els.lightMetrics.textContent = `Luz: ${Math.round(d.mean)}`;
      els.lightDot.className = d.state === "ok" ? "dot dot-ok" : "dot dot-warn";
    }, 600);

    if (state.pausedForInspect) return;
    state.scanTimer = setInterval(() => {
      if (!state.running || state.pausedForInspect || els.video.readyState < 2) return;
      const hit = decodeFrameWithJsQr(els.video, els.workCanvas, { ...getFilters(), deep: false });
      if (hit) {
        drawOverlay(hit.corners, hit.srcW, hit.srcH);
        els.passBadge.textContent = `Leído: ${hit.passLabel}`;
        els.passBadge.hidden = false;
        els.cameraPill.textContent = "QR detectado — revisa los datos abajo";
        renderInspection(hit.rawValue);
      } else {
        drawOverlay();
      }
    }, 220);
  }

  async function populateCameras() {
    if (!navigator.mediaDevices || !navigator.mediaDevices.enumerateDevices) return;
    try {
      const devices = (await navigator.mediaDevices.enumerateDevices()).filter((d) => d.kind === "videoinput");
      const prev = state.selectedDeviceId || els.cameraSelect.value;
      els.cameraSelect.textContent = "";
      if (!devices.length) {
        const opt = document.createElement("option");
        opt.value = ""; opt.textContent = "Sin cámaras";
        els.cameraSelect.appendChild(opt);
        return;
      }
      devices.forEach((d, idx) => {
        const opt = document.createElement("option");
        opt.value = d.deviceId;
        opt.textContent = d.label || `Cámara ${idx + 1}`;
        els.cameraSelect.appendChild(opt);
      });
      if (prev && devices.some((d) => d.deviceId === prev)) els.cameraSelect.value = prev;
      else { state.selectedDeviceId = devices[0].deviceId; els.cameraSelect.value = state.selectedDeviceId; }
    } catch { /* ignore */ }
  }

  async function startCamera(deviceId = "") {
    stopCamera();
    els.cameraError.hidden = true;
    els.cameraPill.textContent = "Abriendo cámara…";
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      els.cameraErrorTitle.textContent = "Cámara no disponible";
      els.cameraErrorDesc.textContent = "Asegúrate de abrir la página desde HTTPS (GitHub Pages) o usa la pestaña Foto / Texto.";
      els.cameraError.hidden = false;
      return;
    }
    try {
      const constraint = deviceId
        ? { deviceId: { exact: deviceId }, width: { ideal: 1280 }, height: { ideal: 720 } }
        : { facingMode: { ideal: "environment" }, width: { ideal: 1280 }, height: { ideal: 720 } };
      state.stream = await navigator.mediaDevices.getUserMedia({ video: constraint, audio: false });
    } catch (err) {
      try {
        state.stream = await navigator.mediaDevices.getUserMedia({ video: true, audio: false });
      } catch (err2) {
        const e = err2 || err;
        els.cameraErrorTitle.textContent = e && e.name === "NotAllowedError" ? "Permiso de cámara denegado" : "No se pudo abrir la cámara";
        els.cameraErrorDesc.textContent = "Permite el acceso a la cámara en tu navegador o usa la pestaña Foto / Texto.";
        els.cameraError.hidden = false;
        els.cameraPill.textContent = "Error de cámara";
        return;
      }
    }
    els.video.srcObject = state.stream;
    try { await els.video.play(); } catch { /* async autoplay */ }
    state.running = true;
    const track = state.stream.getVideoTracks()[0];
    const caps = track && track.getCapabilities ? track.getCapabilities() : null;
    els.btnTorch.hidden = !(caps && caps.torch);
    els.cameraToggle.textContent = "Pausar cámara";
    els.captureDeep.disabled = false;
    els.cameraPill.textContent = "Apunta hacia cualquier código QR";
    updateVisualFilters();
    drawOverlay();
    await populateCameras();
    startLoops();
  }

  async function scanImageFile(file) {
    if (!file) return;
    const url = URL.createObjectURL(file);
    els.uploadPreview.onload = () => URL.revokeObjectURL(url);
    els.uploadPreview.src = url;
    els.uploadPreview.hidden = false;
    els.uploadStatus.textContent = "Analizando imagen con filtros multipaso…";

    try {
      const bitmap = await createImageBitmap(file);
      const hit = decodeFrameWithJsQr(bitmap, els.workCanvas, { brightness: 100, contrast: 100, zoom: 1, deep: true });
      bitmap.close();
      if (!hit) {
        els.uploadStatus.textContent = "No se encontró un QR legible. Intenta acercar más la foto o reducir reflejos.";
        return;
      }
      els.uploadStatus.textContent = `QR leído correctamente (${hit.passLabel}).`;
      renderInspection(hit.rawValue);
    } catch {
      els.uploadStatus.textContent = "No se pudo abrir esa imagen. Prueba con PNG o JPG.";
    }
  }

  function switchTab(target) {
    state.activeTab = target;
    for (const [k, btn] of Object.entries(els.tabs)) {
      const active = k === target;
      btn.setAttribute("aria-selected", String(active));
      btn.tabIndex = active ? 0 : -1;
      btn.classList.toggle("is-active", active);
      els.panels[k].hidden = !active;
    }
    if (target !== "scan") stopLoops();
    else if (state.running) startLoops();
  }

  function bindEvents() {
    Object.entries(els.tabs).forEach(([k, btn]) => btn.addEventListener("click", () => switchTab(k)));
    els.cameraToggle.addEventListener("click", () => {
      if (state.running) stopCamera();
      else { state.pausedForInspect = false; void startCamera(state.selectedDeviceId); }
    });
    els.btnTorch.addEventListener("click", () => void toggleTorch());
    els.btnSound.addEventListener("click", () => {
      state.soundOn = !state.soundOn;
      els.btnSound.setAttribute("aria-pressed", String(state.soundOn));
      els.btnSound.textContent = state.soundOn ? "🔊" : "🔇";
    });
    els.btnTheme.addEventListener("click", () => {
      state.theme = state.theme === "dark" ? "light" : "dark";
      document.documentElement.setAttribute("data-theme", state.theme);
      els.btnTheme.setAttribute("aria-pressed", String(state.theme === "light"));
      els.btnTheme.textContent = state.theme === "light" ? "🌙" : "☀️";
    });
    els.chkAcceptRisk.addEventListener("change", () => {
      els.inspectActions.hidden = !els.chkAcceptRisk.checked;
    });
    els.btnSpeakVerdict.addEventListener("click", () => {
      if (state.lastInspect) speakVerdict(state.lastInspect.info, state.lastInspect.score);
    });
    els.btnExportHistory.addEventListener("click", exportHistoryCsv);
    els.captureDeep.addEventListener("click", () => {
      if (!state.running || els.video.readyState < 2) return;
      const hit = decodeFrameWithJsQr(els.video, els.workCanvas, { ...getFilters(), deep: true });
      if (hit) {
        drawOverlay(hit.corners, hit.srcW, hit.srcH);
        els.passBadge.textContent = `Leído: ${hit.passLabel}`;
        els.passBadge.hidden = false;
        renderInspection(hit.rawValue);
      } else {
        els.cameraPill.textContent = "Sin QR legible: ajusta brillo/zoom o acércate";
      }
    });
    els.cameraSelect.addEventListener("change", () => {
      state.selectedDeviceId = els.cameraSelect.value;
      if (state.running) void startCamera(state.selectedDeviceId);
    });
    [els.sBright, els.sContrast, els.sZoom].forEach((s) => s.addEventListener("input", updateVisualFilters));
    els.btnResetSliders.addEventListener("click", () => {
      els.sBright.value = "100"; els.sContrast.value = "100"; els.sZoom.value = "1"; updateVisualFilters();
    });
    els.btnCameraRetry.addEventListener("click", () => void startCamera(state.selectedDeviceId));
    els.btnGoUpload.addEventListener("click", () => switchTab("upload"));

    els.fileInput.addEventListener("change", () => {
      const f = els.fileInput.files && els.fileInput.files[0];
      if (f) { void scanImageFile(f); els.fileInput.value = ""; }
    });
    els.dropzone.addEventListener("dragover", (e) => { e.preventDefault(); els.dropzone.classList.add("is-dragover"); });
    els.dropzone.addEventListener("dragleave", () => els.dropzone.classList.remove("is-dragover"));
    els.dropzone.addEventListener("drop", (e) => {
      e.preventDefault(); els.dropzone.classList.remove("is-dragover");
      const f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
      if (f) void scanImageFile(f);
    });
    window.addEventListener("paste", (e) => {
      const items = e.clipboardData && e.clipboardData.items;
      if (!items) return;
      for (const it of items) {
        if (it.type && it.type.startsWith("image/")) {
          const f = it.getAsFile();
          if (f) { switchTab("upload"); void scanImageFile(f); return; }
        }
      }
    });

    els.btnInspectManual.addEventListener("click", () => renderInspection(els.manualInput.value));
    els.btnDemoWifi.addEventListener("click", () => renderInspection("WIFI:T:SAE;S:Café ’ iPhone;P:ClaveDemo2026!;;"));
    els.btnDemoUrl.addEventListener("click", () => renderInspection("https://bit.ly/ejemplo-qr-seguro?utm_source=qr&fbclid=123"));

    function renderGenericPrintableCard(canvas, meta) {
      canvas.width = 680;
      canvas.height = 860;
      const ctx = canvas.getContext("2d");
      ctx.fillStyle = "#ffffff";
      ctx.fillRect(0, 0, 680, 860);
      ctx.fillStyle = meta.accent || "#0284c7";
      ctx.fillRect(0, 0, 680, 128);

      ctx.fillStyle = "#ffffff";
      ctx.font = "bold 34px system-ui, -apple-system, sans-serif";
      ctx.textAlign = "center";
      ctx.fillText(meta.header || "Escanea el código QR", 340, 74);
      ctx.font = "500 19px system-ui, -apple-system, sans-serif";
      ctx.fillText(meta.subHeader || "Inspector y Generador de QRs", 340, 108);

      const qrCanvas = document.createElement("canvas");
      renderQrCanvas(qrCanvas, meta.payload, false);
      ctx.drawImage(qrCanvas, 150, 175, 380, 380);

      ctx.fillStyle = "#0f172a";
      ctx.font = "bold 30px system-ui, -apple-system, sans-serif";
      ctx.fillText(String(meta.title || "").slice(0, 34), 340, 630);
      ctx.fillStyle = "#475569";
      ctx.font = "500 21px system-ui, -apple-system, sans-serif";
      ctx.fillText(String(meta.subtitle || "").slice(0, 52), 340, 676);

      ctx.fillStyle = "#64748b";
      ctx.font = "400 17px system-ui, -apple-system, sans-serif";
      ctx.fillText("Generado localmente · Inspector y Generador de QRs", 340, 818);
      return canvas.toDataURL("image/png");
    }

    function buildGeneratedQr() {
      const kind = els.genType.value;
      if (kind === "wifi") {
        const creds = {
          ssid: els.genSsid.value,
          displaySsid: safeDisplay(els.genSsid.value),
          security: els.genSecurity.value,
          password: els.genSecurity.value === "OPEN" ? null : els.genPassword.value,
          hidden: els.genHidden.checked,
        };
        const payload = serializeWifiUri(creds);
        const slug = creds.ssid.replace(/[^a-zA-Z0-9_-]+/g, "_") || "red";
        return { kind, payload, filename: `wifi-qr-${slug}.png`, cardFilename: `tarjeta-wifi-${slug}.png`, wifiCreds: creds };
      }

      if (kind === "mercadopago") {
        let raw = (els.genMpLink.value || "").trim();
        if (!raw) throw new Error("Ingresa tu link de pago de Mercado Pago o tu usuario.");
        if (!/^https?:\/\//i.test(raw)) {
          if (raw.includes(".")) raw = `https://${raw}`;
          else raw = `https://link.mercadopago.com.ar/${encodeURIComponent(raw.replace(/^@/, ""))}`;
        }
        let u;
        try { u = new URL(raw); } catch { throw new Error("El enlace de Mercado Pago no es una URL válida."); }
        const title = (els.genMpTitle.value || "").trim() || "Paga con Mercado Pago";
        const slug = title.replace(/[^a-zA-Z0-9_-]+/g, "_").slice(0, 28) || "mercadopago";
        return {
          kind,
          payload: u.href,
          filename: `qr-mercadopago-${slug}.png`,
          cardFilename: `tarjeta-mercadopago-${slug}.png`,
          cardMeta: {
            header: "💳 Paga con Mercado Pago",
            subHeader: "Escanea con la cámara o la app de Mercado Pago",
            title,
            subtitle: u.hostname,
            payload: u.href,
            accent: "#009ee3",
          },
        };
      }

      if (kind === "google_review") {
        const raw = (els.genGmapsInput.value || "").trim();
        if (!raw) throw new Error("Ingresa el enlace de reseña de Google Maps o el Place ID.");
        let href = "";
        if (/^https?:\/\//i.test(raw)) {
          try { href = new URL(raw).href; } catch { throw new Error("El enlace de Google Maps no es válido."); }
        } else if (/^[A-Za-z0-9_-]{10,}$/.test(raw)) {
          href = `https://search.google.com/local/writereview?placeid=${encodeURIComponent(raw)}`;
        } else {
          throw new Error("Pega un enlace https://... de Google o un Place ID válido (ej. ChIJ...).");
        }
        const name = (els.genGmapsName.value || "").trim() || "Tu opinión nos ayuda mucho";
        const slug = name.replace(/[^a-zA-Z0-9_-]+/g, "_").slice(0, 28) || "resena";
        return {
          kind,
          payload: href,
          filename: `qr-resena-google-${slug}.png`,
          cardFilename: `tarjeta-resena-google-${slug}.png`,
          cardMeta: {
            header: "⭐ ¡Déjanos tu reseña en Google!",
            subHeader: "Escanea con la cámara de tu celular",
            title: name,
            subtitle: "¡Gracias por valorar nuestro servicio!",
            payload: href,
            accent: "#1a73e8",
          },
        };
      }

      if (kind === "whatsapp") {
        const phone = (els.genWaPhone.value || "").replace(/\D+/g, "");
        if (phone.length < 7) throw new Error("Ingresa un número de WhatsApp válido con código de país (solo dígitos).");
        const msg = (els.genWaMsg.value || "").trim();
        const href = msg ? `https://wa.me/${phone}?text=${encodeURIComponent(msg)}` : `https://wa.me/${phone}`;
        return {
          kind,
          payload: href,
          filename: `qr-whatsapp-${phone}.png`,
          cardFilename: `tarjeta-whatsapp-${phone}.png`,
          cardMeta: {
            header: "💬 Escríbenos por WhatsApp",
            subHeader: "Escanea para iniciar un chat directo",
            title: `+${phone}`,
            subtitle: msg || "Atención directa por WhatsApp",
            payload: href,
            accent: "#16a34a",
          },
        };
      }

      if (kind === "url") {
        let raw = (els.genUrlHref.value || "").trim();
        if (!raw) throw new Error("Ingresa una dirección web (URL).");
        if (!/^https?:\/\//i.test(raw)) raw = `https://${raw}`;
        let u;
        try { u = new URL(raw); } catch { throw new Error("La dirección web no es válida."); }
        const title = (els.genUrlTitle.value || "").trim() || u.hostname;
        const slug = u.hostname.replace(/[^a-zA-Z0-9_-]+/g, "_").slice(0, 28) || "enlace";
        return {
          kind,
          payload: u.href,
          filename: `qr-enlace-${slug}.png`,
          cardFilename: `tarjeta-enlace-${slug}.png`,
          cardMeta: {
            header: "🌐 Escanea para visitar",
            subHeader: "Abre el enlace desde tu cámara",
            title,
            subtitle: u.hostname,
            payload: u.href,
            accent: "#0284c7",
          },
        };
      }

      if (kind === "contact") {
        const name = (els.genVcName.value || "").trim();
        const phone = (els.genVcPhone.value || "").trim();
        const email = (els.genVcEmail.value || "").trim();
        const org = (els.genVcOrg.value || "").trim();
        if (!name) throw new Error("Ingresa al menos el nombre completo del contacto.");
        const lines = ["BEGIN:VCARD", "VERSION:3.0", `FN:${name}`, `N:${name};;;;`];
        if (org) lines.push(`ORG:${org}`);
        if (phone) lines.push(`TEL;TYPE=CELL:${phone}`);
        if (email) lines.push(`EMAIL:${email}`);
        lines.push("END:VCARD");
        const payload = lines.join("\n");
        const slug = name.replace(/[^a-zA-Z0-9_-]+/g, "_").slice(0, 28) || "contacto";
        return {
          kind,
          payload,
          filename: `qr-contacto-${slug}.png`,
          cardFilename: `tarjeta-contacto-${slug}.png`,
          cardMeta: {
            header: "👤 Guardar contacto",
            subHeader: "Escanea para añadir a tu agenda",
            title: name,
            subtitle: [org, phone || email].filter(Boolean).join(" · "),
            payload,
            accent: "#4f46e5",
          },
        };
      }

      const txt = (els.genTextVal.value || "").trim();
      if (!txt) throw new Error("Escribe el texto que quieres convertir en código QR.");
      return {
        kind: "text",
        payload: txt,
        filename: "qr-texto.png",
        cardFilename: "tarjeta-qr-texto.png",
        cardMeta: {
          header: "📝 Código QR de texto",
          subHeader: "Escanea para leer el contenido",
          title: txt.slice(0, 32),
          subtitle: "Contenido en texto plano",
          payload: txt,
          accent: "#334155",
        },
      };
    }

    function updateGenTypeVisibility() {
      const active = els.genType.value;
      for (const [k, node] of Object.entries(els.genFieldGroups)) {
        if (node) node.hidden = k !== active;
      }
      els.genError.hidden = true;
      els.genResult.hidden = true;
    }

    els.genType.addEventListener("change", updateGenTypeVisibility);
    els.genSecurity.addEventListener("change", () => {
      const open = els.genSecurity.value === "OPEN";
      els.genPwWrap.hidden = open; els.genPassword.disabled = open;
      if (open) els.genPassword.value = "";
    });
    els.genForm.addEventListener("submit", (e) => {
      e.preventDefault();
      els.genError.hidden = true;
      try {
        const built = buildGeneratedQr();
        renderQrCanvas(els.genCanvas, built.payload, els.genDark.checked);
        state.lastGen = built;
        state.lastGenCreds = built.wifiCreds || null;
        els.genUri.textContent = built.payload;
        els.btnDlQr.href = els.genCanvas.toDataURL("image/png");
        els.btnDlQr.download = built.filename;
        els.genResult.hidden = false;
      } catch (err) {
        els.genError.textContent = err.message || "Error al generar QR.";
        els.genError.hidden = false;
        els.genResult.hidden = true;
      }
    });
    els.btnDlCard.addEventListener("click", () => {
      if (!state.lastGen) return;
      const dataUrl = state.lastGen.wifiCreds
        ? renderPrintableCard(els.cardCanvas, state.lastGen.wifiCreds, els.genCardPw.checked)
        : renderGenericPrintableCard(els.cardCanvas, state.lastGen.cardMeta);
      downloadUrl(dataUrl, state.lastGen.cardFilename);
    });
    els.btnGenInspect.addEventListener("click", () => {
      if (state.lastGen && state.lastGen.payload) renderInspection(state.lastGen.payload);
    });

    els.btnCloseInspect.addEventListener("click", () => {
      els.inspectCard.hidden = true;
      state.pausedForInspect = false;
      els.passBadge.hidden = true;
      drawOverlay();
      if (state.activeTab === "scan" && state.running) {
        els.cameraPill.textContent = "Apunta hacia cualquier código QR";
        startLoops();
      }
    });
    els.btnClearHistory.addEventListener("click", () => { state.history = []; renderHistory(); });
    window.addEventListener("beforeunload", stopCamera);
  }

  // Verificar que el motor jsQR local cargó correctamente
  if (typeof window.jsQR === "function") {
    els.engineBadge.textContent = "jsQR listo";
    els.engineBadge.className = "badge badge-ok";
  } else {
    els.engineBadge.textContent = "Error al cargar jsQR";
    els.engineBadge.className = "badge badge-danger";
  }

  // Registrar Service Worker para uso 100% offline tras la primera visita
  if ("serviceWorker" in navigator && location.protocol === "https:") {
    navigator.serviceWorker.register("./sw.js").catch(() => { /* ignore */ });
  }

  bindEvents();
  updateVisualFilters();
  drawOverlay();
})();
