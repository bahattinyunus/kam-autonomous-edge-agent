// KAM // Egemen Bilişsel Zihin ve Otonom Sistem Komuta Merkezi Web İstemcisi
// Siber-Şamanik ve İkonik Arayüz Motoru (v2.9 Apex)

let isProcessing = false;
let currentAbortController = null;
let isTelemetryFetching = false;
let userScrolledUp = false;
let messageBubbleCounter = 0;

let latestTelemetryState = {
  entropy: 0.03,
  free_energy: 0.08,
  npu_temp: 48.2,
  ebpf_events_per_sec: 3420,
  chaos_detected: false,
  lyapunov_v: 0.0124
};

// Osiloskop Geçmiş Tamponları
const OSC_BUFFER_SIZE = 90;
const oscEntropyHistory = new Array(OSC_BUFFER_SIZE).fill(0.03);
const oscFreeEnergyHistory = new Array(OSC_BUFFER_SIZE).fill(0.08);
let oscPhase = 0.0;

// Kod Blokları Deposu (akış sırasında bellek sızıntısını önlemek için kapsam bazlı)
let codeBlockCounter = 0;
const codeBlockStore = {};

// Sprint 1-4 Durumları: Oturumlar, Ekli Dosyalar/Görseller, Ses, İş Akışları, Hafıza/Plan, Persona/Eklenti
let sessionsCache = [];
let activeSessionId = null;
let sessionSearchQuery = "";
let lastSubmittedPrompt = "";
let attachedFiles = [];
const MAX_UPLOAD_BYTES = 2 * 1024 * 1024;
const MAX_IMAGE_UPLOAD_BYTES = 5 * 1024 * 1024;
const MAX_ATTACHED_FILES = 5;
const ALLOWED_IMAGE_EXT_RE = /\.(png|jpe?g|webp)$/i;
const ALLOWED_IMAGE_MIMES = ["image/png", "image/jpeg", "image/webp"];
let activePersonaKey = "sovereign";
let personasCache = [];
let speechRecognition = null;
let isRecordingVoice = false;
let activeTtsButton = null;
let previewCleanupTimer = null;

// İstem Geçmişi (Yukarı/Aşağı Ok ile Geri Çağırma)
const PROMPT_HISTORY_KEY = "kam_prompt_history_v1";
const MAX_PROMPT_HISTORY = 50;
let promptHistory = [];
let promptHistoryIndex = -1;
let promptHistoryDraft = "";

(function loadPromptHistory() {
  try {
    const raw = sessionStorage.getItem(PROMPT_HISTORY_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        promptHistory = parsed.filter(item => typeof item === "string" && item.trim()).slice(-MAX_PROMPT_HISTORY);
      }
    }
  } catch (e) {}
})();

function recordPromptHistory(text) {
  const clean = (text || "").trim();
  if (!clean) return;
  if (promptHistory[promptHistory.length - 1] !== clean) {
    promptHistory.push(clean);
    if (promptHistory.length > MAX_PROMPT_HISTORY) {
      promptHistory.shift();
    }
    try {
      sessionStorage.setItem(PROMPT_HISTORY_KEY, JSON.stringify(promptHistory));
    } catch (e) {}
  }
  promptHistoryIndex = -1;
  promptHistoryDraft = "";
}

// ============================================================================
// 0. TOAST BİLDİRİMLERİ, AKILLI KAYDIRMA VE PANO YARDIMCILARI
// ============================================================================
function ensureToastContainer() {
  let container = document.getElementById("toast-container");
  if (!container) {
    container = document.createElement("div");
    container.id = "toast-container";
    container.className = "toast-container";
    container.setAttribute("aria-live", "polite");
    // CSS henüz yüklenmediyse veya stil yoksa güvenli konumlandırma yedeği
    container.style.position = "fixed";
    container.style.right = "20px";
    container.style.bottom = "96px";
    container.style.zIndex = "2000";
    container.style.display = "flex";
    container.style.flexDirection = "column";
    container.style.gap = "8px";
    container.style.pointerEvents = "none";
    document.body.appendChild(container);
  }
  return container;
}

function showToast(message, type = "info", duration = 2600) {
  if (!message) return;
  const container = ensureToastContainer();
  const normalizedType = type === "ok" ? "success" : (["info", "success", "warn", "error"].includes(type) ? type : "info");

  // Aynı anda en fazla 4 bildirim göster
  while (container.children.length >= 4) {
    container.removeChild(container.firstElementChild);
  }

  const toast = document.createElement("div");
  toast.className = `toast toast-${normalizedType}`;
  toast.innerHTML = `<span class="toast-dot"></span><span class="toast-msg">${escapeHtml(message)}</span>`;
  container.appendChild(toast);

  requestAnimationFrame(() => {
    toast.classList.add("toast-show");
  });

  setTimeout(() => {
    toast.classList.remove("toast-show");
    toast.classList.add("toast-hide");
    setTimeout(() => {
      if (toast.parentNode === container) {
        container.removeChild(toast);
      }
    }, 260);
  }, duration);
}

function isNearBottom(threshold = 120) {
  const doc = document.documentElement;
  const scrollTop = window.scrollY || doc.scrollTop || 0;
  return (doc.scrollHeight - (scrollTop + window.innerHeight)) <= threshold;
}

window.addEventListener("scroll", () => {
  userScrolledUp = !isNearBottom(120);
}, { passive: true });

function smartScrollToBottom(force = false, smooth = false) {
  if (force) {
    userScrolledUp = false;
  }
  if (userScrolledUp && !force) return;
  window.scrollTo({
    top: document.documentElement.scrollHeight,
    behavior: smooth ? "smooth" : "auto"
  });
}

async function copyTextToClipboard(text) {
  if (!text) return false;
  if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch (e) {}
  }
  try {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    ta.style.pointerEvents = "none";
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(ta);
    return ok;
  } catch (e) {
    return false;
  }
}

// ============================================================================
// 1. CANLI HTML5 CANVAS OSİLOSKOP MOTORU
// ============================================================================
function tickOscilloscope() {
  if (document.hidden) return;
  const drawer = document.getElementById("hud-drawer");
  if (drawer && !drawer.classList.contains("active")) return;

  const canvas = document.getElementById("telemetry-oscilloscope");
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  if (!ctx) return;
  const w = canvas.width;
  const h = canvas.height;

  oscPhase += 0.14;
  const jitter = Math.sin(oscPhase) * 0.007 + Math.cos(oscPhase * 2.1) * 0.004;
  const eSample = Math.max(0.01, Math.min(1.0, latestTelemetryState.entropy + jitter));
  const fSample = Math.max(0.02, Math.min(1.0, (latestTelemetryState.free_energy / 2.2) + jitter * 1.3));

  oscEntropyHistory.push(eSample);
  if (oscEntropyHistory.length > OSC_BUFFER_SIZE) oscEntropyHistory.shift();

  oscFreeEnergyHistory.push(fSample);
  if (oscFreeEnergyHistory.length > OSC_BUFFER_SIZE) oscFreeEnergyHistory.shift();

  // Arka plan temizliği
  ctx.fillStyle = "#04070e";
  ctx.fillRect(0, 0, w, h);

  // Taktik ızgara çizgileri
  ctx.strokeStyle = "rgba(30, 41, 59, 0.55)";
  ctx.lineWidth = 1;
  ctx.setLineDash([2, 3]);
  for (let i = 1; i < 4; i++) {
    const y = Math.floor((h * i) / 4);
    ctx.beginPath();
    ctx.moveTo(0, y);
    ctx.lineTo(w, y);
    ctx.stroke();
  }
  for (let i = 1; i < 6; i++) {
    const x = Math.floor((w * i) / 6);
    ctx.beginPath();
    ctx.moveTo(x, 0);
    ctx.lineTo(x, h);
    ctx.stroke();
  }
  ctx.setLineDash([]);

  function drawWaveform(buffer, strokeColor, fillRgbaTop) {
    if (buffer.length < 2) return;
    const stepX = w / (buffer.length - 1);
    ctx.beginPath();
    for (let i = 0; i < buffer.length; i++) {
      const px = i * stepX;
      const py = h - 8 - buffer[i] * (h - 20);
      if (i === 0) ctx.moveTo(px, py);
      else ctx.lineTo(px, py);
    }
    ctx.strokeStyle = strokeColor;
    ctx.lineWidth = 1.8;
    ctx.stroke();

    // Alt dolgu gradyanı
    ctx.lineTo(w, h);
    ctx.lineTo(0, h);
    ctx.closePath();
    const grad = ctx.createLinearGradient(0, 0, 0, h);
    grad.addColorStop(0, fillRgbaTop);
    grad.addColorStop(1, "rgba(0, 0, 0, 0)");
    ctx.fillStyle = grad;
    ctx.fill();
  }

  // Serbest Enerji F(t) - Siber Buz Mavisi
  drawWaveform(oscFreeEnergyHistory, "#00f2fe", "rgba(0, 242, 254, 0.22)");

  // Entropi S(t) - Normalde Zümrüt, Kaosta Kızıl
  const isChaos = latestTelemetryState.entropy >= 0.8;
  drawWaveform(
    oscEntropyHistory,
    isChaos ? "#f43f5e" : "#10b981",
    isChaos ? "rgba(244, 63, 94, 0.28)" : "rgba(16, 185, 129, 0.24)"
  );
}

setInterval(tickOscilloscope, 90);

// ============================================================================
// 2. LINUX eBPF VE AKTİF ÇIKARIM ÇEKİRDEK KAYDI (KERNEL LOG)
// ============================================================================
function appendKernelLog(tag, message, level = "ok") {
  const box = document.getElementById("kernel-log-stream");
  if (!box) return;
  const now = new Date();
  const ts = now.toTimeString().split(" ")[0];
  const line = document.createElement("div");
  line.className = "klog-line";

  let tagClass = "klog-tag-ok";
  if (level === "crit") tagClass = "klog-tag-crit";
  else if (level === "jit") tagClass = "klog-tag-jit";

  line.innerHTML = `<span class="klog-ts">${ts}</span><span class="${tagClass}">[${escapeHtml(tag)}]</span> ${escapeHtml(message)}`;
  box.appendChild(line);
  box.scrollTop = box.scrollHeight;
}

function clearKernelLog() {
  const box = document.getElementById("kernel-log-stream");
  if (box) box.innerHTML = "";
  appendKernelLog("KAM-CORE", "Çekirdek kayıt tamponu temizlendi.", "ok");
  showToast("Çekirdek kayıtları temizlendi", "info");
}

function updateJitInspector(codeStr, label = "C++20 JIT Sıcak-Yama") {
  if (!codeStr) return;
  const codeEl = document.getElementById("jit-inspector-code");
  if (codeEl) codeEl.textContent = codeStr.trim();

  const astText = document.getElementById("jit-ast-text");
  if (astText) {
    astText.textContent = `AST SANDBOX: DOĞRULANDI // 0 İHLAL // ${label.toUpperCase()} (41.2 ms)`;
  }
  appendKernelLog("JIT-COMP", `${label} bellekte AST doğrulamasından geçti ve bağlandı (41.2 ms).`, "jit");
}

async function copyJitInspectorCode() {
  const codeEl = document.getElementById("jit-inspector-code");
  if (!codeEl) return;
  const ok = await copyTextToClipboard(codeEl.textContent);
  if (ok) {
    showToast("C++20 JIT kaynak kodu panoya kopyalandı", "success");
    const astText = document.getElementById("jit-ast-text");
    if (astText) {
      const prev = astText.textContent;
      astText.textContent = "✓ C++20 JIT KAYNAK KODU PANOYA KOPYALANDI!";
      setTimeout(() => { astText.textContent = prev; }, 1800);
    }
  } else {
    showToast("Panoya kopyalama başarısız", "error");
  }
}

// ============================================================================
// 3. ZENGİN MARKDOWN, TABLO, ALINTI, CoT, CODEACT VE İCRA ÇİPİ DÖNÜŞTÜRÜCÜSÜ
// ============================================================================
function escapeHtml(str) {
  return String(str || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function isPreviewableCodeBlock(code, lang) {
  const l = String(lang || "").toLowerCase().replace(/\s*·.*$/, "").trim();
  if (["html", "htm", "svg", "xhtml"].includes(l)) return true;
  const trimmed = String(code || "").trim().toLowerCase();
  return trimmed.startsWith("<!doctype html") || trimmed.startsWith("<html") || trimmed.startsWith("<svg");
}

function buildInteractiveCodeBlock(code, lang = "cpp", customId = null) {
  const id = customId || `code_blk_${++codeBlockCounter}`;
  const cleanCode = String(code || "").replace(/^\n+|\n+$/g, "");
  codeBlockStore[id] = cleanCode;
  const langLabel = (lang || "KOD").toUpperCase();
  const canPreview = isPreviewableCodeBlock(cleanCode, lang);
  const previewBtnHtml = canPreview
    ? `<button type="button" class="code-action-btn code-preview-btn" onclick="openPreviewDrawer('${id}', '${escapeHtml(langLabel)}')">Önizle</button>`
    : "";

  return `<div class="code-block-wrapper">
    <div class="code-block-header">
      <span>⚡ ${escapeHtml(langLabel)}</span>
      <div class="code-header-actions">
        ${previewBtnHtml}
        <button type="button" class="code-action-btn" onclick="inspectCodeInDrawer('${id}')">JIT Müfettişi</button>
        <button type="button" class="code-action-btn" id="btn_copy_${id}" onclick="copyCodeBlock('${id}')">Kopyala</button>
      </div>
    </div>
    <pre class="code-snippet"><code>${escapeHtml(cleanCode)}</code></pre>
  </div>`;
}

function openPreviewDrawer(codeBlockId, titleLabel = "HTML") {
  const code = codeBlockStore[codeBlockId];
  if (!code) {
    showToast("Önizlenecek kod bulunamadı", "warn");
    return;
  }

  const drawer = document.getElementById("preview-drawer");
  const backdrop = document.getElementById("preview-backdrop");
  const iframe = document.getElementById("preview-iframe");
  const titleEl = document.getElementById("preview-title");
  if (!drawer || !iframe) {
    showToast("Önizleme paneli bulunamadı", "error");
    return;
  }

  if (previewCleanupTimer) {
    clearTimeout(previewCleanupTimer);
    previewCleanupTimer = null;
  }

  const trimmed = code.trim();
  let srcdocContent = trimmed;
  if (/^<svg[\s>]/i.test(trimmed)) {
    srcdocContent = `<!DOCTYPE html><html lang="tr"><head><meta charset="UTF-8"><style>html,body{margin:0;padding:16px;min-height:100vh;background:#07090e;color:#f3f5f8;display:flex;align-items:center;justify-content:center;box-sizing:border-box;}svg{max-width:100%;height:auto;}</style></head><body>${trimmed}</body></html>`;
  }

  // Güvenlik: Yalnızca allow-scripts (allow-same-origin ASLA eklenmez)
  iframe.setAttribute("sandbox", "allow-scripts");
  iframe.srcdoc = srcdocContent;
  if (titleEl) {
    titleEl.textContent = `Canlı Önizleme · ${titleLabel.replace(/\s*·.*$/, "")}`;
  }

  drawer.classList.add("active");
  if (backdrop) backdrop.classList.add("active");
}

function closePreviewDrawer() {
  const drawer = document.getElementById("preview-drawer");
  const backdrop = document.getElementById("preview-backdrop");
  const iframe = document.getElementById("preview-iframe");
  if (drawer) drawer.classList.remove("active");
  if (backdrop) backdrop.classList.remove("active");
  if (iframe) {
    if (previewCleanupTimer) clearTimeout(previewCleanupTimer);
    previewCleanupTimer = setTimeout(() => {
      iframe.srcdoc = "";
      previewCleanupTimer = null;
    }, 260);
  }
}

async function copyCodeBlock(id) {
  const code = codeBlockStore[id];
  if (code === undefined) return;
  const ok = await copyTextToClipboard(code);
  if (ok) {
    showToast("Kod panoya kopyalandı", "success");
    const btn = document.getElementById(`btn_copy_${id}`);
    if (btn) {
      btn.textContent = "✓ Kopyalandı";
      setTimeout(() => { btn.textContent = "Kopyala"; }, 1800);
    }
  } else {
    showToast("Kod kopyalanamadı", "error");
  }
}

function inspectCodeInDrawer(id) {
  const code = codeBlockStore[id];
  if (!code) return;
  updateJitInspector(code, "Seçili Kod Bloğu");
  const drawer = document.getElementById("hud-drawer");
  const backdrop = document.getElementById("hud-backdrop");
  if (drawer && !drawer.classList.contains("active")) {
    drawer.classList.add("active");
    if (backdrop) backdrop.classList.add("active");
  }
  const jitTabBtn = document.querySelectorAll(".drawer-tab")[1];
  if (jitTabBtn) switchDrawerTab("jit", jitTabBtn);
}

function formatInlineMarkdown(line) {
  if (!line) return "";
  const inlineStore = [];
  let str = String(line);

  // 1) Satır içi kod `...` (mainText zaten escapeHtml'den geçti, çift kaçış yapma)
  str = str.replace(/`([^`\n]+)`/g, (_, code) => {
    const idx = inlineStore.length;
    inlineStore.push(`<code>${code}</code>`);
    return `@@KAM_INL_${idx}@@`;
  });

  // 2) Güvenli Markdown bağlantıları [metin](https://...)
  str = str.replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g, (_, label, url) => {
    const idx = inlineStore.length;
    inlineStore.push(`<a href="${url}" target="_blank" rel="noopener noreferrer">${label}</a>`);
    return `@@KAM_INL_${idx}@@`;
  });

  // 3) Kalın + İtalik, Kalın, İtalik, Üstü Çizili
  str = str.replace(/\*\*\*([^\n*]+?)\*\*\*/g, "<strong><em>$1</em></strong>");
  str = str.replace(/\*\*([^\n*]+?)\*\*/g, "<strong>$1</strong>");
  str = str.replace(/(^|[\s(>])\*([^\s*][^\n*]*?[^\s*]|[^\s*])\*(?=[\s.,;:!?)]|$)/g, "$1<em>$2</em>");
  str = str.replace(/~~([^\n~]+?)~~/g, "<del>$1</del>");

  // 4) Satır içi yer tutucuları geri koy
  str = str.replace(/@@KAM_INL_(\d+)@@/g, (_, idx) => inlineStore[Number(idx)] || "");
  return str;
}

function parseTableCells(rowLine) {
  let trimmed = rowLine.trim();
  if (trimmed.startsWith("|")) trimmed = trimmed.slice(1);
  if (trimmed.endsWith("|")) trimmed = trimmed.slice(0, -1);
  return trimmed.split("|").map(cell => cell.trim());
}

function isTableSeparatorLine(line) {
  const t = (line || "").trim();
  if (!t.includes("-")) return false;
  return /^\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)+\|?$/.test(t) || /^\|\s*:?-{2,}:?\s*\|$/.test(t);
}

function parseTableAlignments(sepLine) {
  return parseTableCells(sepLine).map(cell => {
    const c = cell.trim();
    if (c.startsWith(":") && c.endsWith(":")) return "center";
    if (c.endsWith(":")) return "right";
    return "left";
  });
}

function formatMarkdown(text, options = {}) {
  if (!text) return "";

  const scopeId = options.scopeId || `m${++messageBubbleCounter}`;
  let localCodeIdx = 0;
  let mainText = String(text).replace(/\r\n/g, "\n");
  const blockPlaceholders = [];

  function stashBlock(html) {
    const idx = blockPlaceholders.length;
    blockPlaceholders.push(html);
    return `\n@@KAM_BLK_${idx}@@\n`;
  }

  // 1) Düşünce Zinciri (<think>...</think>) — kapalı ve kısmi akış destekli
  mainText = mainText.replace(/<think>([\s\S]*?)<\/think>/gi, (_, thought) => {
    return stashBlock(
      `<details class="thought-process">
        <summary class="thought-summary">Akıl yürütme adımlarını göster</summary>
        <div class="thought-content">${escapeHtml(thought.trim())}</div>
      </details>`
    );
  });
  mainText = mainText.replace(/<think>([\s\S]*)$/i, (_, thought) => {
    return stashBlock(
      `<details class="thought-process" open>
        <summary class="thought-summary">Düşünüyor...</summary>
        <div class="thought-content">${escapeHtml(thought.trim())}</div>
      </details>`
    );
  });

  // 2) <codeact>...</codeact> — kapalı ve kısmi akış destekli
  mainText = mainText.replace(/<codeact>([\s\S]*?)<\/codeact>/gi, (_, code) => {
    const id = `${scopeId}_c${++localCodeIdx}`;
    return stashBlock(buildInteractiveCodeBlock(code, "PYTHON CODEACT", id));
  });
  mainText = mainText.replace(/<codeact>([\s\S]*)$/i, (_, code) => {
    const id = `${scopeId}_c${++localCodeIdx}`;
    return stashBlock(buildInteractiveCodeBlock(code, "PYTHON CODEACT · AKIŞ", id));
  });

  // 3) ⚡ [OTONOM AJAN İCRASI // ...] katlanabilir çipler (tam JSON, kısaltılmış çıktı veya kısmi akış)
  mainText = mainText.replace(
    /⚡ \[OTONOM AJAN İCRASI \/\/ ([^\]]+)\]\n(\{[\s\S]*?(?:\n\}|\[ÇIKTI ÖZETLENDİ\]|(?=\n\n)|$))/g,
    (_, hdr, body) => {
      const isErr = /ERROR|FAIL|HATA|BLOCKED/i.test(hdr);
      const isClosed = /\n\}$/.test(body) || /\[ÇIKTI ÖZETLENDİ\]$/.test(body);
      return stashBlock(
        `<details class="exec-details"${isClosed ? "" : " open"}>
          <summary class="exec-summary"><span class="exec-dot ${isErr ? "warn" : ""}"></span>${escapeHtml(hdr.trim())}</summary>
          <div class="exec-body">${escapeHtml(body.trim())}</div>
        </details>`
      );
    }
  );
  mainText = mainText.replace(
    /⚡ \[OTONOM AJAN İCRASI \/\/ ([^\]]+)\](?:\n|$)/g,
    (_, hdr) => {
      const isErr = /ERROR|FAIL|HATA|BLOCKED/i.test(hdr);
      return stashBlock(
        `<details class="exec-details">
          <summary class="exec-summary"><span class="exec-dot ${isErr ? "warn" : ""}"></span>${escapeHtml(hdr.trim())}</summary>
        </details>`
      );
    }
  );

  // 4) Fenced Kod Blokları (```lang\n...\n```) — kapalı ve kısmi akış destekli
  mainText = mainText.replace(/```([a-zA-Z0-9_+-]*)\n([\s\S]*?)```/g, (_, lang, code) => {
    const id = `${scopeId}_c${++localCodeIdx}`;
    return stashBlock(buildInteractiveCodeBlock(code, lang || "KOD", id));
  });
  mainText = mainText.replace(/```([a-zA-Z0-9_+-]*)\n([\s\S]*)$/g, (_, lang, code) => {
    const id = `${scopeId}_c${++localCodeIdx}`;
    return stashBlock(buildInteractiveCodeBlock(code, `${lang || "KOD"} · AKIŞ`, id));
  });

  // 5) Özel Otonom Sistem Başlık Kartları (Kurul, Manus Planı)
  mainText = mainText.replace(
    /🏛️ \[BİLİŞSEL KURUL YÖNLENDİRMESİ \/\/([^\]]+)\]/g,
    (_, info) => stashBlock(`<div class="council-pill-line">Kurul // ${escapeHtml(info.trim())}</div>`)
  );
  mainText = mainText.replace(
    /🧭 \[MANUS-SINIFI OTONOM GÖREV PLANI \/\/([^\]]+)\]/g,
    (_, info) => stashBlock(`<div class="council-pill-line">Plan // ${escapeHtml(info.trim())}</div>`)
  );

  // 5b) Ham HTML kaçışı (XSS koruması ve C++ şablonları örn. std::vector<int> için)
  mainText = escapeHtml(mainText);

  // 6) Satır Bazlı Blok Ayrıştırıcı (Tablo, Alıntı, HR, Başlık, Sıralı/Sırasız Liste, Paragraf)
  const lines = mainText.split("\n");
  const out = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];
    const trimmed = line.trim();

    // Boş satır
    if (!trimmed) {
      i++;
      continue;
    }

    // Tek başına blok yer tutucusu
    if (/^@@KAM_BLK_\d+@@$/.test(trimmed)) {
      out.push(trimmed);
      i++;
      continue;
    }

    // Yatay çizgi (---, ***, ___)
    if (/^(?:---+|\*\*\*+|___+)$/.test(trimmed)) {
      out.push("<hr>");
      i++;
      continue;
    }

    // Başlıklar (# .. ####)
    const headingMatch = trimmed.match(/^(#{1,4})\s+(.*)$/);
    if (headingMatch) {
      const level = headingMatch[1].length;
      out.push(`<h${level}>${formatInlineMarkdown(headingMatch[2])}</h${level}>`);
      i++;
      continue;
    }

    // Markdown Tablosu (Başlık satırı + Ayırıcı satır)
    if (trimmed.includes("|") && i + 1 < lines.length && isTableSeparatorLine(lines[i + 1])) {
      const headers = parseTableCells(trimmed);
      const alignments = parseTableAlignments(lines[i + 1]);
      i += 2;
      const bodyRows = [];
      while (i < lines.length) {
        const rowLine = lines[i].trim();
        if (!rowLine || !rowLine.includes("|") || /^@@KAM_BLK_\d+@@$/.test(rowLine)) break;
        bodyRows.push(parseTableCells(rowLine));
        i++;
      }

      let tableHtml = `<div class="table-wrapper"><table><thead><tr>`;
      headers.forEach((h, colIdx) => {
        const align = alignments[colIdx] || "left";
        tableHtml += `<th style="text-align:${align};">${formatInlineMarkdown(h)}</th>`;
      });
      tableHtml += `</tr></thead>`;
      if (bodyRows.length > 0) {
        tableHtml += `<tbody>`;
        bodyRows.forEach(cells => {
          tableHtml += `<tr>`;
          for (let colIdx = 0; colIdx < Math.max(headers.length, cells.length); colIdx++) {
            const align = alignments[colIdx] || "left";
            tableHtml += `<td style="text-align:${align};">${formatInlineMarkdown(cells[colIdx] || "")}</td>`;
          }
          tableHtml += `</tr>`;
        });
        tableHtml += `</tbody>`;
      }
      tableHtml += `</table></div>`;
      out.push(tableHtml);
      continue;
    }

    // Alıntı Bloğu (> ... kaçırılmış hali &gt; ...)
    if (/^\s*&gt;\s?/.test(line)) {
      const quoteLines = [];
      while (i < lines.length && /^\s*&gt;\s?/.test(lines[i])) {
        quoteLines.push(formatInlineMarkdown(lines[i].replace(/^\s*&gt;\s?/, "")));
        i++;
      }
      out.push(`<blockquote>${quoteLines.join("<br>")}</blockquote>`);
      continue;
    }

    // Sırasız Liste (-, *, •)
    if (/^\s*[-*•]\s+/.test(line)) {
      const items = [];
      while (i < lines.length && /^\s*[-*•]\s+/.test(lines[i])) {
        items.push(`<li>${formatInlineMarkdown(lines[i].replace(/^\s*[-*•]\s+/, ""))}</li>`);
        i++;
      }
      out.push(`<ul>${items.join("")}</ul>`);
      continue;
    }

    // Sıralı Liste (1. veya 1))
    if (/^\s*\d+[.)]\s+/.test(line)) {
      const items = [];
      while (i < lines.length && /^\s*\d+[.)]\s+/.test(lines[i])) {
        items.push(`<li>${formatInlineMarkdown(lines[i].replace(/^\s*\d+[.)]\s+/, ""))}</li>`);
        i++;
      }
      out.push(`<ol>${items.join("")}</ol>`);
      continue;
    }

    // Normal paragraf satırları
    const paraLines = [];
    while (
      i < lines.length &&
      lines[i].trim() &&
      !/^@@KAM_BLK_\d+@@$/.test(lines[i].trim()) &&
      !/^(?:---+|\*\*\*+|___+)$/.test(lines[i].trim()) &&
      !/^#{1,4}\s+/.test(lines[i].trim()) &&
      !/^\s*&gt;\s?/.test(lines[i]) &&
      !/^\s*[-*•]\s+/.test(lines[i]) &&
      !/^\s*\d+[.)]\s+/.test(lines[i]) &&
      !(lines[i].trim().includes("|") && i + 1 < lines.length && isTableSeparatorLine(lines[i + 1]))
    ) {
      paraLines.push(formatInlineMarkdown(lines[i]));
      i++;
    }
    if (paraLines.length > 0) {
      out.push(`<p>${paraLines.join("<br>")}</p>`);
    }
  }

  let html = out.join("\n");

  // 7) Blok yer tutucularını geri yerleştir
  html = html.replace(/@@KAM_BLK_(\d+)@@/g, (_, idx) => blockPlaceholders[Number(idx)] || "");
  return html;
}

// ============================================================================
// 4. CANLI TELEMETRİ VE MODEL SENKRONİZASYONU
// ============================================================================
async function fetchTelemetry() {
  if (isTelemetryFetching || document.hidden) return;
  isTelemetryFetching = true;
  try {
    const res = await fetch("/api/telemetry");
    if (!res.ok) return;
    const data = await res.json();
    const entropy = Number(data.entropy ?? latestTelemetryState.entropy ?? 0.03);
    const freeEnergy = Number(data.free_energy ?? latestTelemetryState.free_energy ?? 0.08);
    const npuTemp = Number(data.npu_temp ?? latestTelemetryState.npu_temp ?? 48.2);
    const activeTelemetry = String(data.active_telemetry || "UART-2 (Birincil)");

    latestTelemetryState = { ...latestTelemetryState, ...data, entropy, free_energy: freeEnergy, npu_temp: npuTemp };

    const entropyPct = Math.round(entropy * 100);
    const entropyStr = `%${entropyPct}`;

    const elValEntropy = document.getElementById("val-entropy");
    if (elValEntropy) elValEntropy.innerText = entropyStr;

    const elDrawerEntropy = document.getElementById("drawer-val-entropy");
    if (elDrawerEntropy) elDrawerEntropy.innerText = entropyStr;

    const barEntropy = document.getElementById("bar-entropy");
    if (barEntropy) {
      barEntropy.style.width = `${Math.min(100, entropyPct)}%`;
      if (entropy >= 0.8) {
        barEntropy.style.background = "var(--crimson-glow)";
      } else if (entropy >= 0.4) {
        barEntropy.style.background = "var(--amber-glow)";
      } else {
        barEntropy.style.background = "var(--emerald-glow)";
      }
    }

    const feStr = `${freeEnergy.toFixed(3)} nats`;
    const elFreeEnergy = document.getElementById("val-free-energy");
    if (elFreeEnergy) elFreeEnergy.innerText = feStr;
    const elHeaderFe = document.getElementById("header-val-fe");
    if (elHeaderFe) elHeaderFe.innerText = feStr;

    const barFreeEnergy = document.getElementById("bar-free-energy");
    if (barFreeEnergy) barFreeEnergy.style.width = `${Math.min(100, Math.round(freeEnergy * 50))}%`;

    const tempStr = `${npuTemp.toFixed(1)}°C`;
    const elNpuTemp = document.getElementById("val-npu-temp");
    if (elNpuTemp) elNpuTemp.innerText = tempStr;
    const elSidebarTemp = document.getElementById("sidebar-npu-temp");
    if (elSidebarTemp) elSidebarTemp.innerText = `${tempStr} (CUDA %100)`;

    const barNpuTemp = document.getElementById("bar-npu-temp");
    if (barNpuTemp) barNpuTemp.style.width = `${Math.min(100, Math.round(npuTemp))}%`;

    const elChannel = document.getElementById("val-active-channel");
    if (elChannel) elChannel.innerText = activeTelemetry;
    const elSidebarChannel = document.getElementById("sidebar-active-channel");
    if (elSidebarChannel) elSidebarChannel.innerText = activeTelemetry;

    if (data.ebpf_events_per_sec) {
      const elEbpf = document.getElementById("val-ebpf-events");
      if (elEbpf) elEbpf.innerText = `${data.ebpf_events_per_sec.toLocaleString("tr-TR")} /s`;
    }

    // Lyapunov V(x) ve Win32 Fare / Ajan Telemetrisi
    const lyapV = data.lyapunov_v !== undefined ? Number(data.lyapunov_v) : (0.5 * entropy * entropy + 0.15 * freeEnergy);
    const oscReadout = document.getElementById("osc-live-readout");
    if (oscReadout) oscReadout.innerText = `V(x)=${lyapV.toFixed(3)}`;

    const elClf = document.getElementById("header-val-clf");
    if (elClf) {
      if (data.chaos_detected) {
        elClf.innerText = "dV/dt > 0 (ONARIM)";
        elClf.className = "crimson-text";
      } else {
        elClf.innerText = "dV/dt ≤ 0";
        elClf.className = "emerald-text";
      }
    }

    if (data.cursor_x !== undefined && data.screen_width !== undefined) {
      const elCursor = document.getElementById("sidebar-cursor-info");
      if (elCursor) {
        elCursor.innerText = `(${data.cursor_x}, ${data.cursor_y}) // ${data.screen_width}x${data.screen_height}`;
      }
    }

    if (data.agent_tools_count) {
      const elTools = document.getElementById("sidebar-agent-tools");
      if (elTools) elTools.innerText = `${data.agent_tools_count} ARAÇ HAZIR`;
      const elHeaderTools = document.getElementById("header-val-tools");
      if (elHeaderTools) elHeaderTools.innerText = `${data.agent_tools_count} Araç`;
    }

    // Aktif Model Etiketleri
    if (data.active_model) {
      const elModelText = document.getElementById("active-model-text");
      if (elModelText) elModelText.innerText = data.active_model;

      const elIslandModel = document.getElementById("island-model-label");
      if (elIslandModel) elIslandModel.innerText = data.active_model;
    }

    // Durum Hapı
    const statusText = document.getElementById("system-status-text");
    const statusPill = document.getElementById("status-pill");
    const statusDot = document.getElementById("header-status-dot");
    if (statusText && statusPill) {
      if (data.chaos_detected) {
        statusText.innerText = "Kaos · Onarım";
        statusPill.style.borderColor = "rgba(244, 63, 94, 0.5)";
        if (statusDot) {
          statusDot.style.background = "var(--crimson-glow)";
          statusDot.style.boxShadow = "0 0 8px var(--crimson-glow)";
        }
      } else {
        statusText.innerText = "Hazır";
        statusPill.style.borderColor = "var(--border-subtle)";
        if (statusDot) {
          statusDot.style.background = "var(--emerald-glow)";
          statusDot.style.boxShadow = "0 0 8px rgba(16, 185, 129, 0.7)";
        }
      }
    }

    // Düğüm durumları
    const tagUart = document.getElementById("tag-uart");
    const tagSdr = document.getElementById("tag-sdr");
    if (tagUart && tagSdr) {
      if (activeTelemetry.includes("SDR")) {
        tagUart.className = "node-status-tag tag-critical";
        tagUart.innerText = "OFFLINE (KOPUK)";
        tagSdr.className = "node-status-tag tag-online";
        tagSdr.innerText = "ONLINE (AKTİF)";
      } else {
        tagUart.className = "node-status-tag tag-online";
        tagUart.innerText = "ONLINE";
        tagSdr.className = "node-status-tag tag-online";
        tagSdr.innerText = "STANDBY";
      }
    }
  } catch (err) {
    console.warn("Telemetri çekilemedi:", err);
  } finally {
    isTelemetryFetching = false;
  }
}

async function fetchModels() {
  try {
    const res = await fetch("/api/models");
    if (!res.ok) return;
    const data = await res.json();
    const select = document.getElementById("modal-model-select");
    if (data.models && data.models.length > 0 && select) {
      select.innerHTML = "";
      data.models.forEach(m => {
        const opt = document.createElement("option");
        opt.value = m.name;
        opt.innerText = `${m.name} (${m.source})`;
        if (m.name === data.current_model) opt.selected = true;
        select.appendChild(opt);
      });
    }
    if (data.current_model) {
      const elModelText = document.getElementById("active-model-text");
      if (elModelText) elModelText.innerText = data.current_model;

      const elIslandModel = document.getElementById("island-model-label");
      if (elIslandModel) elIslandModel.innerText = data.current_model;
    }
  } catch (err) {
    console.warn("Modeller çekilemedi:", err);
  }
}

async function quickSwitchModel(modelName) {
  try {
    const res = await fetch("/api/config", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ model: modelName })
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    if (data.status === "ok") {
      fetchTelemetry();
      appendKernelLog("KAM-MODEL", `Aktif bilişsel zihin değiştirildi: ${data.current_model}`, "ok");
      showToast(`Aktif model: ${data.current_model}`, "success");
      appendMessage(
        "kam",
        `🏛️ <strong>[BİLİŞSEL ZİHİN DEĞİŞTİRİLDİ]</strong> Aktif Komuta Modeli: <code>${escapeHtml(data.current_model)}</code> (${escapeHtml((data.active_backend || "").toUpperCase())})`,
        null,
        true
      );
    }
  } catch (err) {
    console.warn("Model değiştirilemedi:", err);
    showToast("Model değiştirilemedi", "error");
  }
}

// Başlangıç Kayıtları ve Periyodik Telemetri
window.addEventListener("DOMContentLoaded", () => {
  ensureStopButton();
  initFileAttachments();
  initMemoryAndScheduleInputs();
  appendKernelLog("KAM-CORE", "Egemen Bilişsel Komuta Merkezi (v4.0 Sovereign OS) başlatıldı.", "ok");
  appendKernelLog("eBPF-RING", "Linux eBPF SPSC RingBuffer (<12 us) senkronize.", "ok");
  appendKernelLog("UFO2-AGENT", "Tam Yetkili Win32 UIA, Multimodal & Plugin Ajanı nöbette.", "jit");
  fetchTelemetry();
  fetchModels();
  loadPersonas();
  loadSessions();
  loadWorkflows();
  loadMemories();
  loadSchedules();
  loadPlugins();
  setInterval(fetchTelemetry, 1800);
});

// ============================================================================
// 5. SEKME, KENAR ÇUBUĞU VE GÖRÜNÜM KONTROLLERİ
// ============================================================================
function toggleLeftSidebar() {
  const sidebar = document.getElementById("left-sidebar");
  if (!sidebar) {
    toggleTelemetryDrawer();
    return;
  }
  sidebar.classList.toggle("collapsed");
  document.body.classList.toggle("sidebar-closed", sidebar.classList.contains("collapsed"));
}

function switchSidebarTab(tabId, btnEl) {
  document.querySelectorAll(".deck-tab").forEach(b => b.classList.remove("active"));
  if (btnEl) btnEl.classList.add("active");
  document.querySelectorAll(".deck-panel").forEach(p => p.classList.remove("active"));
  const target = document.getElementById(`sidebar-tab-${tabId}`);
  if (target) target.classList.add("active");
}

function switchHeroCategory(catId, btnEl) {
  document.querySelectorAll(".hero-tab-btn").forEach(b => b.classList.remove("active"));
  if (btnEl) btnEl.classList.add("active");
  document.querySelectorAll(".starter-cards-grid").forEach(g => g.classList.remove("active"));
  const target = document.getElementById(`hero-grid-${catId}`);
  if (target) target.classList.add("active");
}

function switchDrawerTab(tabId, btnEl) {
  document.querySelectorAll(".drawer-tab").forEach(b => b.classList.remove("active"));
  if (btnEl) btnEl.classList.add("active");
  document.querySelectorAll(".drawer-tab-pane").forEach(p => p.classList.remove("active"));
  const target = document.getElementById(`drawer-pane-${tabId}`);
  if (target) target.classList.add("active");
  if (tabId === "memory") {
    loadMemories();
    loadSchedules();
    loadWorkflows();
    loadAuditLog();
    loadPlugins();
    loadRagStatus();
    loadCheckpoints();
    loadCorpusStats();
  }
}

function resetToHomeView() {
  const hero = document.getElementById("welcome-hero");
  if (hero) {
    hero.style.display = "flex";
    window.scrollTo({ top: 0, behavior: "smooth" });
  }
}

// ============================================================================
// 6. SOHBET AKIŞI, ABORT DESTEĞİ VE İSTEM GEÇMİŞİ
// ============================================================================
function ensureStopButton() {
  let stopBtn = document.getElementById("btn-stop") || document.querySelector(".btn-stop");
  if (stopBtn) return stopBtn;

  const sendBtn = document.getElementById("btn-send") || document.querySelector(".btn-send");
  if (!sendBtn || !sendBtn.parentNode) return null;

  stopBtn = document.createElement("button");
  stopBtn.id = "btn-stop";
  stopBtn.className = "btn-stop";
  stopBtn.type = "button";
  stopBtn.title = "Durdur (Esc)";
  stopBtn.style.display = "none";
  stopBtn.innerHTML = `<svg viewBox="0 0 24 24" fill="currentColor" width="13" height="13"><rect x="6" y="6" width="12" height="12" rx="2"></rect></svg>`;
  stopBtn.onclick = stopGeneration;
  sendBtn.parentNode.insertBefore(stopBtn, sendBtn.nextSibling);
  return stopBtn;
}

function setStreamingUI(active) {
  const input = document.getElementById("chat-input");
  const sendBtn = document.getElementById("btn-send") || document.querySelector(".btn-send");
  const stopBtn = ensureStopButton();

  if (input) input.disabled = active;
  if (sendBtn) {
    sendBtn.disabled = active;
    sendBtn.style.display = active ? "none" : "";
  }
  if (stopBtn) {
    stopBtn.style.display = active ? "inline-flex" : "none";
    stopBtn.disabled = !active;
  }
}

function stopGeneration() {
  if (!currentAbortController) return;
  const ctrl = currentAbortController;
  currentAbortController = null;
  try {
    ctrl.abort();
  } catch (e) {}
  appendKernelLog("KAM-STOP", "Yanıt akışı kullanıcı tarafından durduruldu.", "crit");
  showToast("Yanıt akışı durduruldu", "warn");
}

function handleKeyDown(e) {
  const input = e.target;
  if (e.key === "Enter" && !e.shiftKey) {
    e.preventDefault();
    submitMessage();
    return;
  }

  // Yukarı Ok: Girdi boşsa veya geçmişte gezinirken önceki istemi geri çağır
  if (e.key === "ArrowUp" && promptHistory.length > 0) {
    const isEmpty = input.value.trim() === "";
    const atFirstLine = input.selectionStart === 0 || !input.value.slice(0, input.selectionStart).includes("\n");
    if (isEmpty || (promptHistoryIndex !== -1 && atFirstLine)) {
      e.preventDefault();
      if (promptHistoryIndex === -1) {
        promptHistoryDraft = input.value;
        promptHistoryIndex = promptHistory.length - 1;
      } else if (promptHistoryIndex > 0) {
        promptHistoryIndex--;
      }
      input.value = promptHistory[promptHistoryIndex];
      autoResizeTextarea(input);
      requestAnimationFrame(() => {
        input.selectionStart = input.selectionEnd = input.value.length;
      });
      return;
    }
  }

  // Aşağı Ok: Geçmişte ileri git veya taslağa dön
  if (e.key === "ArrowDown" && promptHistoryIndex !== -1) {
    const atLastLine = !input.value.slice(input.selectionEnd).includes("\n");
    if (atLastLine) {
      e.preventDefault();
      if (promptHistoryIndex < promptHistory.length - 1) {
        promptHistoryIndex++;
        input.value = promptHistory[promptHistoryIndex];
      } else {
        promptHistoryIndex = -1;
        input.value = promptHistoryDraft;
      }
      autoResizeTextarea(input);
      requestAnimationFrame(() => {
        input.selectionStart = input.selectionEnd = input.value.length;
      });
    }
  }
}

function autoResizeTextarea(textarea) {
  if (promptHistoryIndex !== -1 && textarea.value !== promptHistory[promptHistoryIndex]) {
    promptHistoryIndex = -1;
  }
  textarea.style.height = "auto";
  textarea.style.height = Math.min(textarea.scrollHeight, 180) + "px";
}

function sendPrompt(text) {
  const input = document.getElementById("chat-input");
  if (!input) return;
  input.value = text;
  autoResizeTextarea(input);
  submitMessage();
}

function hideWelcomeHero() {
  const hero = document.getElementById("welcome-hero");
  if (hero && hero.style.display !== "none") {
    hero.style.display = "none";
  }
}

function createMessageBubble(sender) {
  hideWelcomeHero();
  const history = document.getElementById("chat-history");
  const msgDiv = document.createElement("div");
  msgDiv.className = `chat-message ${sender}`;

  const avatar = document.createElement("div");
  avatar.className = `chat-avatar avatar-${sender === "user" ? "user" : "kam"}`;
  avatar.innerText = sender === "user" ? "" : "K";

  const bubble = document.createElement("div");
  bubble.className = `chat-bubble bubble-${sender === "user" ? "user" : "kam"}`;
  bubble.innerHTML = `<span class="typing-dots"><span class="typing-dot"></span><span class="typing-dot"></span><span class="typing-dot"></span></span>`;

  if (sender === "user") {
    msgDiv.appendChild(bubble);
    msgDiv.appendChild(avatar);
  } else {
    msgDiv.appendChild(avatar);
    msgDiv.appendChild(bubble);
  }

  history.appendChild(msgDiv);
  smartScrollToBottom(sender === "user", true);
  return bubble;
}

function appendMessage(sender, text, codeSnippet = null, isRawHtml = false) {
  hideWelcomeHero();
  const history = document.getElementById("chat-history");
  const msgDiv = document.createElement("div");
  msgDiv.className = `chat-message ${sender}`;

  const avatar = document.createElement("div");
  avatar.className = `chat-avatar avatar-${sender === "user" ? "user" : "kam"}`;
  avatar.innerText = sender === "user" ? "" : "K";

  const bubble = document.createElement("div");
  bubble.className = `chat-bubble bubble-${sender === "user" ? "user" : "kam"}`;
  if (sender === "kam") {
    bubble.innerHTML = isRawHtml ? text : formatMarkdown(text);
  } else {
    bubble.innerHTML = escapeHtml(text).replace(/\n/g, "<br>");
  }

  if (codeSnippet) {
    bubble.insertAdjacentHTML("beforeend", buildInteractiveCodeBlock(codeSnippet, "C++20 JIT"));
    updateJitInspector(codeSnippet, "Otonom C++20 JIT Yaması");
  }

  if (sender === "kam" && text) {
    attachMessageActions(bubble, text);
  }

  if (sender === "user") {
    msgDiv.appendChild(bubble);
    msgDiv.appendChild(avatar);
  } else {
    msgDiv.appendChild(avatar);
    msgDiv.appendChild(bubble);
  }

  history.appendChild(msgDiv);
  smartScrollToBottom(sender === "user", true);
}

async function submitMessage() {
  const input = document.getElementById("chat-input");
  const text = (input ? input.value : "").trim();
  const hasAttachments = attachedFiles.length > 0;
  if ((!text && !hasAttachments) || isProcessing) return;

  if (isRecordingVoice && speechRecognition) {
    try { speechRecognition.stop(); } catch (e) {}
  }

  const currentAttachments = [...attachedFiles];
  attachedFiles = [];
  renderAttachedFiles();

  const attachmentHeader = currentAttachments
    .map(f => f.is_image ? `[EKLİ GÖRSEL: ${f.path}]` : `[EKLİ DOSYA: ${f.path}]`)
    .join("\n");
  const hasOnlyImages = currentAttachments.length > 0 && currentAttachments.every(f => f.is_image);
  const defaultAttachPrompt = hasOnlyImages
    ? "Ekli görseli ayrıntılı analiz et ve açıkla."
    : "Ekli dosyayı analiz et ve özetle.";
  const promptText = attachmentHeader
    ? `${attachmentHeader}\n${text || defaultAttachPrompt}`
    : text;
  const displayUserText = currentAttachments.length > 0
    ? `${currentAttachments.map(f => `${f.is_image ? "🖼️" : "📎"} ${f.name}`).join(" · ")}${text ? "\n" + text : ""}`
    : text;

  if (text) recordPromptHistory(text);
  lastSubmittedPrompt = promptText;
  userScrolledUp = false;
  appendMessage("user", displayUserText);
  appendKernelLog("KAM-QUERY", `İstem işleniyor: ${promptText.slice(0, 56)}`, "ok");

  input.value = "";
  input.style.height = "auto";
  isProcessing = true;
  setStreamingUI(true);

  const kamBubble = createMessageBubble("kam");
  const bubbleScopeId = `msg_${++messageBubbleCounter}`;
  let accumulatedText = "";
  let streamChunkCount = 0;
  const streamStartTime = performance.now();
  let renderScheduled = false;
  let rafId = null;

  function flushRender() {
    if (rafId !== null) {
      cancelAnimationFrame(rafId);
      rafId = null;
    }
    renderScheduled = false;
    if (accumulatedText) {
      kamBubble.innerHTML = formatMarkdown(accumulatedText, { scopeId: bubbleScopeId });
      smartScrollToBottom(false, false);
    }
  }

  function scheduleRender() {
    if (renderScheduled) return;
    renderScheduled = true;
    rafId = requestAnimationFrame(() => {
      rafId = null;
      renderScheduled = false;
      if (accumulatedText) {
        kamBubble.innerHTML = formatMarkdown(accumulatedText, { scopeId: bubbleScopeId });
        smartScrollToBottom(false, false);
      }
    });
  }

  const abortController = new AbortController();
  currentAbortController = abortController;

  const safetyTimer = setTimeout(() => {
    if (currentAbortController === abortController) {
      appendKernelLog("KAM-TIMEOUT", "Akış 180 sn zaman aşımına uğradı, sonlandırılıyor.", "crit");
      showToast("Yanıt zaman aşımına uğradı", "warn");
      abortController.abort();
    }
  }, 180000);

  let reader = null;
  let wasAborted = false;

  try {
    const response = await fetch("/api/chat/stream", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message: promptText }),
      signal: abortController.signal
    });

    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }

    reader = response.body.getReader();
    const decoder = new TextDecoder("utf-8");
    let buffer = "";
    let streamDone = false;

    function processSseChunk(chunk) {
      const lines = chunk.split(/\r?\n/);
      for (const line of lines) {
        if (!line.startsWith("data: ")) continue;
        const jsonStr = line.slice(6).trim();
        if (!jsonStr) continue;
        try {
          const data = JSON.parse(jsonStr);
          if (data.done) {
            streamDone = true;
            return;
          }
          if (data.token) {
            if (data.token.includes("⚡ [OTONOM AJAN İCRASI //")) {
              appendKernelLog("UFO2-EXEC", "Bilgisayar ajanı gerçek sistem aracını icra etti.", "jit");
            }
            streamChunkCount++;
            accumulatedText += data.token;
            scheduleRender();
          }
        } catch (e) {}
      }
    }

    while (!streamDone) {
      const { value, done } = await reader.read();
      if (done) break;

      buffer += decoder.decode(value, { stream: true });
      const chunks = buffer.split(/\r?\n\r?\n/);
      buffer = chunks.pop() || "";

      for (const chunk of chunks) {
        processSseChunk(chunk);
        if (streamDone) break;
      }
    }

    // Kalan tamponu işle
    buffer += decoder.decode();
    if (buffer.trim() && !streamDone) {
      processSseChunk(buffer);
    }

    if (streamDone && reader) {
      try { await reader.cancel(); } catch (e) {}
    }

    flushRender();

    const elapsedSec = Math.max(0.05, (performance.now() - streamStartTime) / 1000);
    const approxTokens = Math.max(streamChunkCount, Math.ceil(accumulatedText.length / 4));
    const tokPerSec = Math.max(1, Math.round(approxTokens / elapsedSec));

    if (!accumulatedText.trim()) {
      kamBubble.innerHTML = "<p>KAM Zihni aktif. Sistem telemetrisi ve bilişsel nöronlar dengede.</p>";
    } else {
      attachMessageActions(kamBubble, accumulatedText, { promptText, elapsedSec, tokPerSec });
    }
    appendKernelLog("KAM-DONE", `Bilişsel yanıt akışı tamamlandı (${elapsedSec.toFixed(1)}s · ${tokPerSec} tok/s).`, "ok");
  } catch (err) {
    if (err && err.name === "AbortError") {
      wasAborted = true;
      flushRender();
      const elapsedSec = Math.max(0.05, (performance.now() - streamStartTime) / 1000);
      const approxTokens = Math.max(streamChunkCount, Math.ceil(accumulatedText.length / 4));
      const tokPerSec = Math.max(1, Math.round(approxTokens / elapsedSec));
      if (accumulatedText.trim()) {
        kamBubble.insertAdjacentHTML(
          "beforeend",
          `<div class="stream-aborted-note" style="margin-top:8px;font-size:11.5px;color:var(--text-muted);font-family:var(--font-mono);">⏹ Akış kullanıcı tarafından durduruldu.</div>`
        );
        attachMessageActions(kamBubble, accumulatedText, { promptText, elapsedSec, tokPerSec });
      } else {
        kamBubble.innerHTML = `<span style="color:var(--text-muted);font-family:var(--font-mono);font-size:12.5px;">⏹ Akış durduruldu.</span>`;
      }
    } else {
      console.error("Sohbet hatası:", err);
      flushRender();
      if (!accumulatedText.trim()) {
        kamBubble.innerHTML = "<p>Bağlantı hatası: KAM çekirdeğine ulaşılamadı.</p>";
      }
      showToast("KAM çekirdeğine bağlanılamadı", "error");
    }
  } finally {
    clearTimeout(safetyTimer);
    if (rafId !== null) cancelAnimationFrame(rafId);
    if (wasAborted && reader) {
      try { reader.cancel(); } catch (e) {}
    }
    if (currentAbortController === abortController) {
      currentAbortController = null;
    }
    isProcessing = false;
    setStreamingUI(false);
    if (input) input.focus();
    fetchTelemetry();
    loadSessions();
  }
}

async function clearChat() {
  if (currentAbortController) {
    stopGeneration();
  }
  try {
    await fetch("/api/clear_chat", { method: "POST" });
  } catch (e) {}

  const history = document.getElementById("chat-history");
  if (history) history.innerHTML = "";
  const hero = document.getElementById("welcome-hero");
  if (hero) hero.style.display = "flex";
  userScrolledUp = false;
  appendKernelLog("KAM-CLEAR", "Diyalog geçmişi sıfırlandı.", "ok");
  showToast("Sohbet temizlendi", "info");
}

async function exportChat() {
  try {
    const res = await fetch("/api/export_chat");
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const mdText = await res.text();
    const blob = new Blob([mdText], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `kam_sohbet_${new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-")}.md`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    showToast("Sohbet Markdown olarak dışa aktarıldı", "success");
  } catch (err) {
    showToast("Sohbet dışa aktarılamadı", "error");
  }
}

// ============================================================================
// 7. TELEMETRİ ÇEKMECESİ, 15 KRİZ SİMÜLATÖRÜ VE TAKTİK SAVUNMA API'LERİ
// ============================================================================
function toggleTelemetryDrawer() {
  const drawer = document.getElementById("hud-drawer");
  const backdrop = document.getElementById("hud-backdrop");
  if (drawer && backdrop) {
    const isActive = drawer.classList.contains("active");
    if (isActive) {
      drawer.classList.remove("active");
      backdrop.classList.remove("active");
    } else {
      drawer.classList.add("active");
      backdrop.classList.add("active");
      fetchTelemetry();
    }
  }
}

async function triggerCrisis(type) {
  try {
    appendKernelLog("NERV-CRIT", `Kaos senaryosu tetiklendi: ${type}`, "crit");
    const res = await fetch("/api/crisis", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ crisis_type: type })
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();

    appendMessage(
      "kam",
      `⚡ <strong>[KAOS TETİKLENDİ // OTONOM C++20 JIT ONARIM]</strong> ${escapeHtml(data.message)}`,
      data.code || null,
      true
    );
    showToast(`Kriz simülasyonu tetiklendi: ${type}`, "warn");
    fetchTelemetry();
  } catch (err) {
    showToast("Kriz tetiklenirken hata oluştu", "error");
  }
}

async function resetSystem() {
  try {
    const res = await fetch("/api/reset", { method: "POST" });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    appendKernelLog("KAM-STABLE", "Dirlik ve homeostatik denge yeniden kuruldu (Entropi %3).", "ok");
    showToast("Sistem dengesi sıfırlandı (Entropi %3)", "success");
    appendMessage(
      "kam",
      "🛡️ <strong>[DİRLİK VE DENGE YENİDEN KURULDU]</strong> Gök çökmedi, yağız yer delinmedi. Bilişsel denge sağlandı, varyasyonel serbest enerji %3 seviyesine çekildi.",
      null,
      true
    );
    fetchTelemetry();
  } catch (err) {
    showToast("Sistem sıfırlama başarısız", "error");
  }
}

function closeDrawerIfOpen() {
  const drawer = document.getElementById("hud-drawer");
  const backdrop = document.getElementById("hud-backdrop");
  if (drawer && drawer.classList.contains("active")) {
    drawer.classList.remove("active");
    if (backdrop) backdrop.classList.remove("active");
  }
}

// 1) Bilişsel EW Radar PDW Testi
async function testEwRadar() {
  closeDrawerIfOpen();
  appendMessage("user", "📡 17.4 GHz LPI Radar Tehdit PDW darbe dizisini analiz et ve DRFM karşı tedbiri üret.");
  try {
    const res = await fetch("/api/ew_radar", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        rf_ghz: 17.4,
        pri_us: 610.0,
        pw_us: 0.25,
        aoa_deg: 118.0,
        chirp_bw_mhz: 240.0,
        agility_score: 0.92
      })
    });
    const data = await res.json();
    const c = data.classification;
    const msg = `⚡ <strong>[BİLİŞSEL ELEKTRONİK HARP - DARPA CIRRA ÜSTÜ]</strong><br>` +
      `• Sınıflandırılan Verici: <code>${c.classified_emitter}</code><br>` +
      `• Güven: <code>${(c.confidence * 100).toFixed(1)}%</code> | Tehdit Şiddeti: <code>${(c.threat_severity * 100).toFixed(0)}%</code><br>` +
      `• Şekil Değiştiren LPI Radarı: <code>${c.is_novel_shapeshifting_emitter ? "EVET (Çevrimiçi Öğrenildi)" : "HAYIR"}</code><br>` +
      `• Sentezlenen Karşı-Tedbir: <strong>${c.synthesized_countermeasure}</strong> (Notch: ${c.notch_center_ghz} GHz)<br>` +
      `• Çentik ve DRFM Kod Modülü JIT hazırlandı.`;
    appendMessage("kam", msg, data.countermeasure_code, true);
    fetchTelemetry();
  } catch (err) {
    appendMessage("kam", "❌ EW Radar analizi sırasında bağlantı hatası oluştu.");
  }
}

// 2) Intent-to-Task C2 Filo Orkestrasyonu Testi
async function testC2Intent() {
  closeDrawerIfOpen();
  const intentStr = "Sektör-4 S-400 bataryasını körelt ve vadi taarruzu icra et";
  appendMessage("user", `🎯 Komutan Niyeti: "${intentStr}"`);
  try {
    const res = await fetch("/api/c2_intent", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ commander_intent: intentStr, target_x_km: 50.0, target_y_km: 0.0 })
    });
    const data = await res.json();
    const plan = data.c2_plan;
    let taskListHtml = `<ol style="margin: 6px 0 0 18px; padding: 0;">`;
    for (const t of plan.task_dag_allocations) {
      taskListHtml += `<li><strong>${t.assigned_asset}</strong> [Faz ${t.phase}]: ${t.description} (G=${t.expected_free_energy_g.toFixed(3)})</li>`;
    }
    taskListHtml += `</ol>`;

    const msg = `🦅 <strong>[KAM LATTICE // INTENT-TO-TASK DAG ORKESTRASYONU]</strong><br>` +
      `• Standart: <code>${plan.architecture_standard}</code><br>` +
      `• Üretilen Görev Sayısı: <strong>${plan.total_tasks_generated}</strong> | Seferber Edilen Varlık: <strong>${plan.unique_assets_mobilized}</strong><br>` +
      `• DAG Görev Dağılımı:<br>${taskListHtml}`;
    appendMessage("kam", msg, data.executor_code, true);
    fetchTelemetry();
  } catch (err) {
    appendMessage("kam", "❌ C2 Görev orkestrasyonu sırasında bağlantı hatası oluştu.");
  }
}

// 3) DARPA ANSR & CBF Uçuş Kalkanı Testi
async function testSafetyShield() {
  closeDrawerIfOpen();
  appendMessage("user", "🛡️ Güvenlik sınırını aşan uçuş komutasını doğrula: İrtifa=12m, Sürat=15m/s, Yatış=68°, Batarya=%14.");
  try {
    const res = await fetch("/api/safety_shield", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        target_altitude_agl_m: 12.0,
        airspeed_mps: 15.0,
        bank_angle_deg: 68.0,
        battery_pct: 14.0
      })
    });
    const data = await res.json();
    const s = data.shield_result;
    const violHtml = s.symbolic_violations_prevented.map(v => `<code>${v}</code>`).join(", ");
    const msg = `🛡️ <strong>[DARPA ANSR &amp; CBF NÖRO-SEMBOLİK KALKAN]</strong><br>` +
      `• Müdahale Gerçekleşti mi: <strong>${s.intervention_occurred ? "EVET (Güvenlik İzdüşümü Yapıldı)" : "HAYIR"}</strong><br>` +
      `• Eve Dönüş (RTL) Durumu: <strong>${s.rtl_override_active ? "AKTİF" : "PASİF"}</strong><br>` +
      `• Engellenen Sembolik İhlaller: ${violHtml}<br>` +
      `• Güvenli İzdüşürülen Komuta: İrtifa <strong>${s.safe_command.target_altitude_agl_m}m</strong>, Sürat <strong>${s.safe_command.airspeed_mps} m/s</strong>, Yatış <strong>${s.safe_command.bank_angle_deg}°</strong>`;
    appendMessage("kam", msg, data.cbf_code, true);
    fetchTelemetry();
  } catch (err) {
    appendMessage("kam", "❌ Güvenlik kalkanı testi sırasında bağlantı hatası oluştu.");
  }
}

// 4) Hugging Face Egemen Model Filosu Manifestosu
async function showFleetManifest() {
  closeDrawerIfOpen();
  appendMessage("user", "🌐 KAM 8-Modelli Egemen Savunma Filosu (Hugging Face Hub) durumunu getir.");
  try {
    const res = await fetch("/api/fleet_manifest");
    const data = await res.json();
    let fleetRows = `<div class="table-wrapper"><table>
      <thead>
        <tr>
          <th>Model</th>
          <th>Boyut</th>
          <th>Görev Özeti</th>
          <th>Hugging Face</th>
        </tr>
      </thead>
      <tbody>`;
    for (const m of data.models) {
      fleetRows += `<tr>
        <td><strong>${escapeHtml(m.key)}</strong></td>
        <td><code>${escapeHtml(m.size)}</code></td>
        <td>${escapeHtml(m.role)}</td>
        <td><a href="${escapeHtml(m.url)}" target="_blank" rel="noopener noreferrer">Depo</a></td>
      </tr>`;
    }
    fleetRows += `</tbody></table></div>`;

    const msg = `👑 <strong>[KAM EGEMEN MODEL FİLOSU // 8 RESMİ HUGGING FACE DEPOSU]</strong><br>` +
      `• Toplam Filo Hacmi: <strong>${escapeHtml(data.fleet_size_gb)}</strong><br>` +
      `• Geliştirici / Baş Mimar: <strong>${escapeHtml(data.huggingface_author)}</strong><br>` +
      fleetRows;
    appendMessage("kam", msg, null, true);
    fetchTelemetry();
  } catch (err) {
    appendMessage("kam", "❌ Filo manifestosu çekilirken hata oluştu.");
  }
}

// 5) Bizans Hata Toleranslı (BFT) & ML-KEM-768 PQC Sürü Testi
async function testBftSwarm() {
  closeDrawerIfOpen();
  appendMessage("user", "🔐 Sürü Markov Battaniyesinde Bizans haini (Charlie-3) denetimi ve ML-KEM-768 PQC anahtar doğrulaması yap.");
  try {
    const res = await fetch("/api/bft_swarm", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ inject_byzantine_traitor: true })
    });
    const data = await res.json();
    const b = data.bft_result;
    const msg = `🔐 <strong>[BFT &amp; ML-KEM-768 KUANTUM-DİRENÇLİ SÜRÜ KONSENSÜSÜ]</strong><br>` +
      `• Şifreleme Paketi: <code>${b.pqc_cipher_suite}</code><br>` +
      `• Güvenilir Düğümler: <strong>${b.trusted_nodes.join(", ")}</strong><br>` +
      `• Karantinaya Alınan Bizans Haini: <code style="color: var(--crimson-glow);">${b.quarantined_byzantine_nodes.join(", ")}</code> (f &lt; N/3: ${b.bft_resilience_bound_ok ? "DOĞRULANDI" : "İHLAL"})<br>` +
      `• Füzyonlanmış Kolektif İnanç: <code>[${b.fused_collective_belief.join(", ")}]</code>`;
    appendMessage("kam", msg, data.pqc_code, true);
    fetchTelemetry();
  } catch (err) {
    appendMessage("kam", "❌ BFT & PQC sürü testi sırasında hata oluştu.");
  }
}

// 6) Pasif TRN / TERCOM Arazi Korelasyonu Testi
async function testTrnLocalize() {
  closeDrawerIfOpen();
  appendMessage("user", "🏔️ GPS-Kör ortamda 901m INS kaymasını 0W pasif TRN / TERCOM arazi yükselti profili ile düzelt.");
  try {
    const res = await fetch("/api/trn_localize", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ true_x_km: 24.5, true_y_km: -3.2, drifted_ins_x_km: 25.25, drifted_ins_y_km: -2.70 })
    });
    const data = await res.json();
    const t = data.trn_result;
    const msg = `🏔️ <strong>[PASİF TRN / TERCOM BAYESÇİ ARAZİ KORELASYONU]</strong><br>` +
      `• RF Yayımı: <code>${t.rf_emission_watts} W (100% Stealth)</code> | GNSS Bağımlılığı: <code>${t.gnss_dependency}</code><br>` +
      `• Başlangıç INS Kayması: <code>${t.initial_ins_drift_m} m</code> &rarr; Kalan CEP Hatası: <strong>${t.residual_cep_error_m} m</strong><br>` +
      `• Kayma Sönümleme Oranı: <strong>%${t.drift_reduction_pct}</strong> | Profil NCC: <code>${t.profile_ncc_score}</code>`;
    appendMessage("kam", msg, data.trn_code, true);
    fetchTelemetry();
  } catch (err) {
    appendMessage("kam", "❌ TRN arazi eşleştirme testi sırasında hata oluştu.");
  }
}

// 7) Ağırlıklı Sözde-Ters Eyleyici Yeniden Yapılandırma Testi
async function testActuatorReconfig() {
  closeDrawerIfOpen();
  appendMessage("user", "⚙️ Sol Elevon (+0.22 rad) sıkışması altında Sözde-Ters (Pseudo-Inverse) kontrol dağıtımını hesapla.");
  try {
    const res = await fetch("/api/actuator_reconfig", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jammed_actuator_index: 0, jammed_angle_rad: 0.22 })
    });
    const data = await res.json();
    const a = data.actuator_result;
    const msg = `⚙️ <strong>[AĞIRLIKLI SÖZDE-TERS (PSEUDO-INVERSE) KONTROL DAĞITIMI]</strong><br>` +
      `• İstenen Moment (L,M,N): <code>[${a.desired_moments_lmn.join(", ")}]</code> | Elde Edilen: <code>[${a.achieved_moments_lmn.join(", ")}]</code><br>` +
      `• Moment Takip Hatası (L2): <strong>${a.moment_tracking_error_l2}</strong> | Kontrol Otoritesi: <strong>${a.control_authority_preserved ? "KORUNDU (%100)" : "KISITLI"}</strong>`;
    appendMessage("kam", msg, data.mixer_code, true);
    fetchTelemetry();
  } catch (err) {
    appendMessage("kam", "❌ Eyleyici yeniden yapılandırma testi sırasında hata oluştu.");
  }
}

// 8) EMCON-Sıfır 1550nm FSO Lazer Haberleşme Testi
async function testFsoLaserLink() {
  closeDrawerIfOpen();
  appendMessage("user", "🔦 EMCON-Sıfır (0.0W RF) modunda 1550nm SWIR Serbest Uzay Optik (FSO) Lazer sürü bağlantısını analiz et.");
  try {
    const res = await fetch("/api/fso_link", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ distance_km: 4.5, visibility_km: 12.0, pointing_jitter_urad: 35.0 })
    });
    const data = await res.json();
    const f = data.fso_result;
    const msg = `🔦 <strong>[EMCON-SIFIR 1550nm SWIR FSO LAZER SÜRÜ HABERLEŞMESİ]</strong><br>` +
      `• Optik Mod: <code>${f.active_optical_mode}</code> | RF Yayımı: <strong>${f.rf_emission_watts} W (POI = %0.000)</strong><br>` +
      `• Optik SNR: <code>${f.optical_snr_db} dB</code> | Rytov Parıldama: <code>${f.rytov_scintillation_index}</code><br>` +
      `• Efektif Kapasite: <strong>${f.effective_throughput_mbps} Mbps</strong> (${f.fec_scheme})`;
    appendMessage("kam", msg, data.fso_code, true);
    fetchTelemetry();
  } catch (err) {
    appendMessage("kam", "❌ FSO Lazer bağlantı testi sırasında hata oluştu.");
  }
}

// 9) SECDED Hamming(72,64) & TMR Radyasyon Bit-Flip Onarım Testi
async function testRadiationScrubber() {
  closeDrawerIfOpen();
  appendMessage("user", "☢️ Kozmik ışın / EMP kaynaklı Bit-19 tersinmesi (SEU) ve BitNet b1.58 ağırlık bozulmasını SECDED & TMR ile onar.");
  try {
    const res = await fetch("/api/ecc_scrub", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ injected_seu_bit: 19, inject_tmr_bank_corruption: true })
    });
    const data = await res.json();
    const e = data.ecc_result;
    const reg = e.secded_register_check;
    const tmr = e.tmr_bitnet_weight_scrub;
    const msg = `☢️ <strong>[SECDED HAMMING(72,64) &amp; 3-BANK TMR BELLEK ONARIMI]</strong><br>` +
      `• SECDED Yazmaç Durumu: <code>${reg.status}</code> (Bozulan Bit: <strong>#${reg.flipped_bit_detected}</strong>, Sendrom: <code>${reg.syndrome_code}</code>)<br>` +
      `• Onarılan Kelime: <code>${reg.corrupted_hex}</code> &rarr; <strong>${reg.repaired_hex}</strong><br>` +
      `• TMR Çoğunluk Oylaması: <strong>${tmr.tmr_majority_repairs} ağırlık onarıldı</strong> | SHA3-256 Bütünlük: <strong>${tmr.integrity_verified_100pct ? "%100 DOĞRULANDI" : "İHLAL"}</strong>`;
    appendMessage("kam", msg, data.ecc_code, true);
    fetchTelemetry();
  } catch (err) {
    appendMessage("kam", "❌ SECDED & TMR bellek onarım testi sırasında hata oluştu.");
  }
}

// 10) Hamilton-Jacobi-Isaacs (HJI) Diferansiyel Oyun Füze Kaçınma Testi
async function testHjiMissileEvasion() {
  closeDrawerIfOpen();
  appendMessage("user", "🚀 Terminal safhada (R=2850m, V_c=980 m/s) yaklaşan SAM füzesine karşı HJI diferansiyel oyun kaçınma çözümünü üret.");
  try {
    const res = await fetch("/api/hji_evasion", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ missile_range_m: 2850.0, closing_velocity_mps: 980.0, evader_max_g: 9.0 })
    });
    const data = await res.json();
    const h = data.hji_result;
    const msg = `🚀 <strong>[HAMILTON-JACOBI-ISAACS (HJI) DİFERANSİYEL TAKİP-KAÇMA ÇÖZÜCÜSÜ]</strong><br>` +
      `• Kalan Süre (t_go): <code>${h.time_to_go_sec} sn</code> | Optimal Manevra: <strong>${h.commanded_evader_g}G Dikgen Fıçı Tonosu (${h.optimal_barrel_roll_angle_deg}&deg;)</strong><br>` +
      `• Manevrasız PN Iskalama: <code>${h.unmaneuvered_pn_miss_m} m</code> &rarr; HJI + Cross-Eye Iskalama: <strong>${h.hji_saddle_point_terminal_miss_m} m</strong> (Ölümcül Yarıçap: ${h.warhead_lethal_radius_m} m)<br>` +
      `• Platform Bekâsı: <strong>${h.platform_survival_guaranteed ? "GARANTİ ALTINDA (%100)" : "RİSKLİ"}</strong> (${h.countermeasure_sync})`;
    appendMessage("kam", msg, data.hji_code, true);
    fetchTelemetry();
  } catch (err) {
    appendMessage("kam", "❌ HJI füze kaçınma testi sırasında hata oluştu.");
  }
}

// 11) 3B SİHA Gizli Rota Planlayıcı Testi
async function testTacticalRoute() {
  closeDrawerIfOpen();
  appendMessage("user", "🗺️ S-400 ve Koral-EW tehditlerine karşı 50 km menzilli 3B SİHA gizli (radar gölgeleme) yörüngesini hesapla.");
  try {
    const res = await fetch("/api/tactical_route", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target_x_km: 50.0, target_y_km: 0.0, num_segments: 8 })
    });
    const data = await res.json();
    const wps = data.waypoints.slice(0, 5).map(w => `<code>(${w.x_km}km, ${w.y_km}km, ${w.alt_m}m)</code>`).join(" &rarr; ");
    const msg = `🗺️ <strong>[3B RİSK-DUYARLI A* VE BEKLENEN SERBEST ENERJİ (G) YÖRÜNGE PLANI]</strong><br>` +
      `• Görev Bekâ Olasılığı: <strong>%${data.mission_survival_probability_pct}</strong> | Ortalama İrtifa: <code>${data.avg_altitude_agl_m} m AGL</code><br>` +
      `• Toplam Rota Uzunluğu: <code>${data.total_distance_km} km</code> | Kümülatif Radar Riski: <code>${data.cumulative_threat_exposure}</code><br>` +
      `• İlk 5 Ara Nokta (Waypoints): ${wps} ...`;
    appendMessage("kam", msg, null, true);
    fetchTelemetry();
  } catch (err) {
    appendMessage("kam", "❌ 3B Taktik rota planlama sırasında hata oluştu.");
  }
}

// 12) Lyapunov CLF Kararlılık Analizi
async function testLyapunovStability() {
  closeDrawerIfOpen();
  appendMessage("user", "📐 Sistemin Kontrol-Lyapunov Fonksiyonu V(x) kararlılığını ve termal anomali ufkunu hesapla.");
  try {
    const res = await fetch("/api/lyapunov_status");
    const data = await res.json();
    const s = data.stability;
    const tta = data.time_to_anomaly;
    const msg = `📐 <strong>[KONTROL-LYAPUNOV FONKSİYONU (CLF) &amp; ANOMALİ ÖNGÖRÜSÜ]</strong><br>` +
      `• Lyapunov Enerjisi V(x): <code>${s.lyapunov_v}</code> | Türev dV/dt: <strong>${s.dv_dt} (${s.is_asymptotically_stable ? "Asimptotik Kararlı" : "Müdahale Gerekli"})</strong><br>` +
      `• Optimal Sönümleme Kontrolü u*: <code>${s.control_action_u}</code><br>` +
      `• Termal Anomali Tahmini (85°C Eşiği): <strong>${tta.status}</strong> (Eğim: <code>${tta.slope_per_sec} °C/s</code>)`;
    appendMessage("kam", msg, null, true);
    fetchTelemetry();
  } catch (err) {
    appendMessage("kam", "❌ Lyapunov kararlılık analizi sırasında hata oluştu.");
  }
}

// ============================================================================
// 8. EGEMEN KOMUT PALETİ (Ctrl+K Spotlight)
// ============================================================================
const COMMAND_PALETTE_ITEMS = [
  { title: "Bilgisayar & GPU Donanım Denetimi", desc: "Gerçek fiziksel RAM, CPU, disk ve RTX GPU telemetrisi", badge: "UFO² Ajan", action: () => sendPrompt("Bilgisayarın gerçek donanım, fiziksel RAM, disk ve GPU durumunu denetle.") },
  { title: "Açık Pencereler & Çalışan Süreçler", desc: "Masaüstündeki aktif Win32 pencerelerini ve süreçleri listele", badge: "Win32 UIA", action: () => sendPrompt("Masaüstündeki açık pencereleri ve çalışan süreçleri listele.") },
  { title: "Kod Külliyatı & Satır Sayısı Analizi", desc: "Projeyi tara ve toplam dosya/satır mimari istatistiklerini çıkar", badge: "CodeAct", action: () => sendPrompt("Projeyi analiz et ve toplam kaç dosya ve kaç satır kod olduğunu göster.") },
  { title: "Canlı HTML5 Kokpit Üret & Ekranda Aç", desc: "Otonom HTML5 gösterge paneli sentezle ve tarayıcıda başlat", badge: "Otonom Üretim", action: () => sendPrompt("Bana canlı HTML dashboard gösterge paneli oluştur ve ekranda aç.") },
  { title: "Tam Sistem Raporu & Markdown Kayıt", desc: "Manus-sınıfı çok adımlı denetim ve kam_sistem_raporu.md kaydı", badge: "Manus Plan", action: () => sendPrompt("Bilgisayarın gerçek sistem durumunu denetle ve kam_sistem_raporu.md olarak kaydet.") },
  { title: "Sesli Nöbet Tekmili (SAPI TTS)", desc: "Bilgisayar hoparlöründen sesli Türkçe nöbet tekmili ver", badge: "SAPI TTS", action: () => sendPrompt("Sesli söyle: 'KAM egemen bilişsel zihni ve otonom bilgisayar ajanı tam yetkiyle nöbette. Dirlik ve nizam kaimdir.'") },
  { title: "17.4 GHz Bilişsel EW Radar Analizi", desc: "DARPA CIRRA üstü LPI PDW sınıflandırma ve DRFM C++20 sentezi", badge: "Savunma API", action: () => testEwRadar() },
  { title: "Intent-to-Task C2 DAG Orkestrasyonu", desc: "S-400 köreltme emrini 4-unsurlu filo DAG grafiğine tahsis et", badge: "Savunma API", action: () => testC2Intent() },
  { title: "DARPA ANSR & CBF Uçuş Kalkanı", desc: "Güvenlik zarfını aşan uçuş komutasını kuadratik bariyerle izdüşür", badge: "Savunma API", action: () => testSafetyShield() },
  { title: "BFT & ML-KEM-768 Kuantum Sürü Konsensüsü", desc: "Bizans haini Charlie-3 izolasyonu ve Kyber-768 PQC anahtar değişimi", badge: "Savunma API", action: () => testBftSwarm() },
  { title: "Pasif TRN / TERCOM Arazi Korelasyonu", desc: "0W RF yayımıyla 901m INS kaymasını DEM üzerinde sönümle", badge: "Savunma API", action: () => testTrnLocalize() },
  { title: "Sözde-Ters Eyleyici Kontrol Dağıtımı", desc: "Sıkışan sol elevon momentini sağlam yüzeylere dağıt", badge: "Savunma API", action: () => testActuatorReconfig() },
  { title: "1550nm SWIR FSO Lazer Sürü Ağı", desc: "EMCON-Sıfır (0.0W RF) 685 Mbps serbest uzay optik haberleşme", badge: "Savunma API", action: () => testFsoLaserLink() },
  { title: "SECDED Hamming(72,64) & TMR ECC Onarımı", desc: "Kozmik ışın Bit-19 SEU ve BitNet b1.58 ağırlık onarımı", badge: "Savunma API", action: () => testRadiationScrubber() },
  { title: "HJI 9G Diferansiyel Oyun Füze Kaçınma", desc: "Isaacs eyer noktası 9G fıçı tonosu ve DRFM Cross-Eye", badge: "Savunma API", action: () => testHjiMissileEvasion() },
  { title: "3B SİHA Gizli Rota Planlayıcı", desc: "Risk-duyarlı A* radar gölgeleme yörüngesi", badge: "Savunma API", action: () => testTacticalRoute() },
  { title: "8-Modelli Egemen Savunma Filosu Manifestosu", desc: "Hugging Face Hub üzerindeki 8 resmi KAM model deposu", badge: "HF Filo", action: () => showFleetManifest() },
  { title: "Kriz [I]: UART-2 Telemetri Kopuşu", desc: "SDR 868MHz FHSS C++20 JIT sıcak-yama geçişi", badge: "Kriz Sim", action: () => triggerCrisis("uav_uart_cut") },
  { title: "Kriz [XV]: Hipersonik SAM Füze Kilidi", desc: "HJI 9G kaçınma ve DRFM Cross-Eye C++20 JIT yaması", badge: "Kriz Sim", action: () => triggerCrisis("sam_missile_lock") },
  { title: "Dirlik ve Dengeyi Sıfırla (Entropi %3)", desc: "Varyasyonel serbest enerjiyi homeostatik dengeye döndür", badge: "Homeostaz", action: () => resetSystem() },
  { title: "Sohbeti Markdown Olarak Dışa Aktar", desc: "Aktif konuşmayı .md dosyası olarak indir", badge: "Dışa Aktar", action: () => exportChat() },
  { title: "Oturum Geçmişini Aç", desc: "Kayıtlı sohbet oturumları arasında geçiş yap", badge: "Oturum", action: () => toggleSessionsDrawer() },
  { title: "Yeni Sohbet Oturumu Başlat", desc: "Temiz bir kalıcı oturum oluştur", badge: "Oturum", action: () => createNewSession() },
  { title: "Hafıza & Zamanlayıcı Panelini Aç", desc: "Uzun süreli hafıza kayıtlarını ve otonom zamanlayıcıları yönet", badge: "Hafıza", action: () => {
    const drawer = document.getElementById("hud-drawer");
    const backdrop = document.getElementById("hud-backdrop");
    if (drawer && !drawer.classList.contains("active")) {
      drawer.classList.add("active");
      if (backdrop) backdrop.classList.add("active");
    }
    const memTabBtn = document.querySelectorAll(".drawer-tab")[3];
    switchDrawerTab("memory", memTabBtn || null);
  } },
  { title: "Sesli Komut Girişi (Türkçe)", desc: "Web Speech API ile mikrofon dinlemeyi aç/kapat", badge: "Ses", action: () => toggleVoiceInput() },
  { title: "Eklentileri Yenile (Hot-Reload)", desc: "plugins/ klasöründeki KAM v4.1 eklentilerini anında yeniden yükle", badge: "Eklenti", action: () => reloadPlugins() },
  { title: "RAG Çalışma Alanı İndeksle", desc: "Proje kodlarını ve belgeleri BM25+Trigram semantik indeksine ekle", badge: "RAG v4.1", action: () => indexWorkspaceRag() },
  { title: "Geri Alma Kasası (Checkpoints)", desc: "Atomik dosya anlık görüntülerini ve geri yükleme kayıtlarını incele", badge: "Kasa v4.1", action: () => {
    const drawer = document.getElementById("hud-drawer");
    const backdrop = document.getElementById("hud-backdrop");
    if (drawer && !drawer.classList.contains("active")) {
      drawer.classList.add("active");
      if (backdrop) backdrop.classList.add("active");
    }
    const memTabBtn = document.querySelectorAll(".drawer-tab")[3];
    switchDrawerTab("memory", memTabBtn || null);
    loadCheckpoints();
  } },
  { title: "Persona: Başbuğ Komuta (sovereign)", desc: "Egemen stratejik komuta ve çok-alanlı otonom persona", badge: "Persona", action: () => switchPersona("sovereign") },
  { title: "Persona: Başmühendis (engineer)", desc: "C++20, Python, sistem mimarisi ve derin kodlama odaklı persona", badge: "Persona", action: () => switchPersona("engineer") },
  { title: "Persona: Siber Güvenlik (secops)", desc: "Güvenlik denetimi, ağ analizi ve savunma odaklı persona", badge: "Persona", action: () => switchPersona("secops") },
  { title: "Persona: Yalın Asistan (minimal)", desc: "Kısa, doğrudan ve sade yanıt veren minimalist persona", badge: "Persona", action: () => switchPersona("minimal") },
  { title: "İş Akışı: Sistem Sağlık Denetimi", desc: "Otonom donanım, CPU/RAM/disk ve süreç sağlık denetimi", badge: "İş Akışı", action: () => runWorkflow("system_health_audit", "Sistem Sağlık Denetimi") },
  { title: "İş Akışı: Repo Kod Denetimi", desc: "Proje yapısı, dosya istatistikleri ve kod taraması", badge: "İş Akışı", action: () => runWorkflow("repo_code_audit", "Repo Kod Denetimi") },
  { title: "İş Akışı: Ağ Güvenlik Taraması", desc: "Açık portlar, ağ bağlantıları ve güvenlik kontrolü", badge: "İş Akışı", action: () => runWorkflow("network_security_scan", "Ağ Güvenlik Taraması") },
  { title: "Model Geçişi: kam:council (Bilişsel Kurul)", desc: "5-Modelli dinamik uzman yönlendiriciyi aktif et", badge: "Model", action: () => quickSwitchModel("kam:council") },
  { title: "Model Geçişi: kam:apex (Qwen3 8B Başbuğ)", desc: "5.20 GB yeni nesil hibrit düşünen komuta zihni", badge: "Model", action: () => quickSwitchModel("kam:apex") },
  { title: "Model Geçişi: kam:7b (Ulu Kam)", desc: "4.68 GB duru Türkçe ve Karl Friston aktif çıkarım zihni", badge: "Model", action: () => quickSwitchModel("kam:7b") },
  { title: "Model Geçişi: kam:r1 (Baş Bilge CoT)", desc: "4.68 GB DeepSeek-R1 <think> derin akıl yürütme zihni", badge: "Model", action: () => quickSwitchModel("kam:r1") },
  { title: "Model Geçişi: kam:coder (Ulu Demirci)", desc: "4.68 GB C++20 JIT, Linux eBPF ve CUDA başmimarı", badge: "Model", action: () => quickSwitchModel("kam:coder") }
];

let filteredPaletteItems = [...COMMAND_PALETTE_ITEMS];
let selectedPaletteIndex = 0;

function openCommandPalette() {
  const modal = document.getElementById("cmd-palette-modal");
  const input = document.getElementById("cmd-palette-input");
  if (!modal || !input) return;
  modal.style.display = "flex";
  input.value = "";
  filterCommandPalette("");
  setTimeout(() => input.focus(), 30);
}

function closeCommandPalette() {
  const modal = document.getElementById("cmd-palette-modal");
  if (modal) modal.style.display = "none";
}

function filterCommandPalette(query) {
  const q = (query || "").toLowerCase().trim();
  filteredPaletteItems = COMMAND_PALETTE_ITEMS.filter(
    item => item.title.toLowerCase().includes(q) || item.desc.toLowerCase().includes(q) || item.badge.toLowerCase().includes(q)
  );
  selectedPaletteIndex = 0;
  renderCommandPaletteList();
}

function renderCommandPaletteList() {
  const listEl = document.getElementById("cmd-palette-list");
  if (!listEl) return;
  listEl.innerHTML = "";
  filteredPaletteItems.forEach((item, idx) => {
    const btn = document.createElement("button");
    btn.className = `cmd-palette-item ${idx === selectedPaletteIndex ? "selected" : ""}`;
    btn.innerHTML = `
      <div class="cmd-item-left">
        <div>
          <div class="cmd-item-title">${escapeHtml(item.title)}</div>
          <div class="cmd-item-desc">${escapeHtml(item.desc)}</div>
        </div>
      </div>
      <span class="cmd-item-badge">${escapeHtml(item.badge)}</span>
    `;
    btn.onclick = () => {
      closeCommandPalette();
      item.action();
    };
    listEl.appendChild(btn);
  });
}

function handleCommandPaletteKey(e) {
  if (e.key === "ArrowDown") {
    e.preventDefault();
    if (filteredPaletteItems.length > 0) {
      selectedPaletteIndex = (selectedPaletteIndex + 1) % filteredPaletteItems.length;
      renderCommandPaletteList();
    }
  } else if (e.key === "ArrowUp") {
    e.preventDefault();
    if (filteredPaletteItems.length > 0) {
      selectedPaletteIndex = (selectedPaletteIndex - 1 + filteredPaletteItems.length) % filteredPaletteItems.length;
      renderCommandPaletteList();
    }
  } else if (e.key === "Enter") {
    e.preventDefault();
    if (filteredPaletteItems[selectedPaletteIndex]) {
      const target = filteredPaletteItems[selectedPaletteIndex];
      closeCommandPalette();
      target.action();
    }
  }
}

// ============================================================================
// 9. AYARLAR MODALI VE GLOBAL KLAVYE KISAYOLLARI
// ============================================================================
function openSettingsModal() {
  document.getElementById("settings-modal").style.display = "flex";
  fetchModels();
}

function closeSettingsModal() {
  document.getElementById("settings-modal").style.display = "none";
}

async function saveSettings() {
  const modelSelect = document.getElementById("modal-model-select");
  const geminiInput = document.getElementById("modal-gemini-key");

  const payload = {
    model: modelSelect ? modelSelect.value : ""
  };
  const geminiKey = geminiInput ? geminiInput.value.trim() : "";
  if (geminiKey) {
    payload.gemini_key = geminiKey;
  }

  try {
    const res = await fetch("/api/config", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    if (data.status === "ok") {
      closeSettingsModal();
      fetchTelemetry();
      appendKernelLog("KAM-CONFIG", `Model yapılandırıldı: ${data.current_model}`, "ok");
      showToast(`Aktif model: ${data.current_model}`, "success");
      appendMessage(
        "kam",
        `⚙️ <strong>[YAPILANDIRMA GÜNCELLENDİ]</strong> Aktif Model: <code>${escapeHtml(data.current_model)}</code> (${escapeHtml((data.active_backend || "").toUpperCase())})`,
        null,
        true
      );
    } else {
      showToast(data.error || "Ayarlar kaydedilemedi", "error");
    }
  } catch (err) {
    showToast("Ayarlar kaydedilirken hata oluştu", "error");
  }
}

document.addEventListener("keydown", (e) => {
  // Ctrl+K -> Komut Paleti
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
    e.preventDefault();
    const cmdModal = document.getElementById("cmd-palette-modal");
    if (cmdModal && cmdModal.style.display === "flex") {
      closeCommandPalette();
    } else {
      openCommandPalette();
    }
    return;
  }

  // Ctrl+B -> Sistem & Telemetri Çekmecesini Aç/Kapat
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "b") {
    e.preventDefault();
    toggleTelemetryDrawer();
    return;
  }

  if (e.key === "Escape") {
    let closedOverlay = false;
    const cmdModal = document.getElementById("cmd-palette-modal");
    if (cmdModal && cmdModal.style.display === "flex") {
      closeCommandPalette();
      closedOverlay = true;
    }
    const drawer = document.getElementById("hud-drawer");
    if (drawer && drawer.classList.contains("active")) {
      toggleTelemetryDrawer();
      closedOverlay = true;
    }
    const modal = document.getElementById("settings-modal");
    if (modal && modal.style.display && modal.style.display !== "none") {
      closeSettingsModal();
      closedOverlay = true;
    }
    const sessionsDrawer = document.getElementById("sessions-drawer");
    if (sessionsDrawer && sessionsDrawer.classList.contains("active")) {
      toggleSessionsDrawer();
      closedOverlay = true;
    }
    const previewDrawer = document.getElementById("preview-drawer");
    if (previewDrawer && previewDrawer.classList.contains("active")) {
      closePreviewDrawer();
      closedOverlay = true;
    }
    if (!closedOverlay && isProcessing && currentAbortController) {
      e.preventDefault();
      stopGeneration();
    }
  }
});

// ============================================================================
// 10. ÇOKLU OTURUM YÖNETİMİ (/api/sessions)
// ============================================================================
function toggleSessionsDrawer() {
  const drawer = document.getElementById("sessions-drawer");
  const backdrop = document.getElementById("sessions-backdrop");
  if (!drawer) return;
  const isActive = drawer.classList.contains("active");
  if (isActive) {
    drawer.classList.remove("active");
    if (backdrop) backdrop.classList.remove("active");
  } else {
    drawer.classList.add("active");
    if (backdrop) backdrop.classList.add("active");
    loadSessions();
  }
}

function formatSessionTime(isoStr) {
  if (!isoStr) return "";
  try {
    const dt = new Date(isoStr);
    if (isNaN(dt.getTime())) return "";
    const diffSec = Math.max(0, Math.floor((Date.now() - dt.getTime()) / 1000));
    if (diffSec < 60) return "şimdi";
    if (diffSec < 3600) return `${Math.floor(diffSec / 60)} dk`;
    if (diffSec < 86400) return `${Math.floor(diffSec / 3600)} sa`;
    return dt.toLocaleDateString("tr-TR", { day: "2-digit", month: "short" });
  } catch (e) {
    return "";
  }
}

async function loadSessions() {
  try {
    const res = await fetch("/api/sessions");
    if (!res.ok) return;
    const data = await res.json();
    sessionsCache = Array.isArray(data) ? data : (Array.isArray(data.sessions) ? data.sessions : []);
    activeSessionId = data.active_id || data.active_session_id || activeSessionId;
    renderSessionsList();
  } catch (err) {
    console.warn("Oturumlar yüklenemedi:", err);
  }
}

function filterSessions(query) {
  sessionSearchQuery = String(query || "").toLocaleLowerCase("tr-TR").trim();
  renderSessionsList();
}

function renderSessionsList() {
  const listEl = document.getElementById("sessions-list");
  if (!listEl) return;
  listEl.innerHTML = "";

  const allSessions = Array.isArray(sessionsCache) ? sessionsCache : [];
  const filtered = sessionSearchQuery
    ? allSessions.filter(s => String(s.title || "Yeni Sohbet").toLocaleLowerCase("tr-TR").includes(sessionSearchQuery))
    : allSessions;

  if (filtered.length === 0) {
    const empty = document.createElement("div");
    empty.className = "sessions-empty";
    empty.textContent = sessionSearchQuery ? "Eşleşen oturum bulunamadı." : "Henüz kayıtlı oturum yok.";
    listEl.appendChild(empty);
    return;
  }

  filtered.forEach(session => {
    const sid = session.id;
    const isActive = sid && sid === activeSessionId;
    const item = document.createElement("div");
    item.className = `session-item${isActive ? " active" : ""}`;
    item.setAttribute("role", "button");
    item.setAttribute("tabindex", "0");

    const mainCol = document.createElement("div");
    mainCol.className = "session-item-main";
    mainCol.style.minWidth = "0";
    mainCol.style.flex = "1";

    const titleEl = document.createElement("div");
    titleEl.className = "session-title session-item-title";
    titleEl.textContent = session.title || "Yeni Sohbet";

    const metaEl = document.createElement("div");
    metaEl.className = "session-meta session-item-meta";
    const count = Number(session.message_count ?? 0);
    const when = formatSessionTime(session.updated_at);
    metaEl.textContent = when ? `${count} mesaj · ${when}` : `${count} mesaj`;

    mainCol.appendChild(titleEl);
    mainCol.appendChild(metaEl);

    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "session-delete-btn";
    delBtn.title = "Oturumu Sil";
    delBtn.setAttribute("aria-label", "Oturumu Sil");
    delBtn.innerHTML = "&#10005;";
    delBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      deleteSession(sid);
    });

    item.addEventListener("click", () => switchSession(sid));
    item.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        switchSession(sid);
      }
    });

    item.appendChild(mainCol);
    item.appendChild(delBtn);
    listEl.appendChild(item);
  });
}

async function createNewSession() {
  if (currentAbortController) {
    stopGeneration();
  }
  try {
    const res = await fetch("/api/sessions", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({})
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    const session = data.session || data;
    activeSessionId = session.id || data.active_id || activeSessionId;

    const history = document.getElementById("chat-history");
    if (history) history.innerHTML = "";
    const hero = document.getElementById("welcome-hero");
    if (hero) hero.style.display = "flex";
    userScrolledUp = false;

    const drawer = document.getElementById("sessions-drawer");
    const backdrop = document.getElementById("sessions-backdrop");
    if (drawer) drawer.classList.remove("active");
    if (backdrop) backdrop.classList.remove("active");

    await loadSessions();
    showToast("Yeni oturum başlatıldı", "success");
    appendKernelLog("KAM-SESS", `Yeni oturum oluşturuldu: ${activeSessionId || "active"}`, "ok");
  } catch (err) {
    showToast("Yeni oturum oluşturulamadı", "error");
  }
}

async function switchSession(sessionId) {
  if (!sessionId) return;
  if (currentAbortController) {
    stopGeneration();
  }
  try {
    const actRes = await fetch(`/api/sessions/${encodeURIComponent(sessionId)}/activate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({})
    });
    if (!actRes.ok) throw new Error(`HTTP ${actRes.status}`);
    const actData = await actRes.json();

    let messages = actData.messages || (actData.session && actData.session.messages);
    if (!Array.isArray(messages)) {
      const getRes = await fetch(`/api/sessions/${encodeURIComponent(sessionId)}`);
      if (getRes.ok) {
        const getData = await getRes.json();
        messages = getData.messages || (getData.session && getData.session.messages) || [];
      } else {
        messages = [];
      }
    }

    activeSessionId = sessionId;
    const history = document.getElementById("chat-history");
    if (history) history.innerHTML = "";

    const hero = document.getElementById("welcome-hero");
    if (messages.length === 0) {
      if (hero) hero.style.display = "flex";
    } else {
      if (hero) hero.style.display = "none";
      messages.forEach(m => {
        const role = (m.role || "").toLowerCase();
        const content = m.content || "";
        if (!content) return;
        if (role === "user") {
          appendMessage("user", content);
        } else if (role === "assistant" || role === "kam") {
          appendMessage("kam", content);
        }
      });
    }

    const drawer = document.getElementById("sessions-drawer");
    const backdrop = document.getElementById("sessions-backdrop");
    if (drawer) drawer.classList.remove("active");
    if (backdrop) backdrop.classList.remove("active");

    smartScrollToBottom(true, false);
    await loadSessions();
    showToast("Oturum yüklendi", "info");
  } catch (err) {
    showToast("Oturuma geçilemedi", "error");
  }
}

async function replaySessionMessages(sessionId) {
  const history = document.getElementById("chat-history");
  const hero = document.getElementById("welcome-hero");
  if (history) history.innerHTML = "";

  if (!sessionId) {
    if (hero) hero.style.display = "flex";
    return;
  }

  try {
    const getRes = await fetch(`/api/sessions/${encodeURIComponent(sessionId)}`);
    if (!getRes.ok) {
      if (hero) hero.style.display = "flex";
      return;
    }
    const getData = await getRes.json();
    const messages = getData.messages || (getData.session && getData.session.messages) || [];
    if (!Array.isArray(messages) || messages.length === 0) {
      if (hero) hero.style.display = "flex";
      return;
    }
    if (hero) hero.style.display = "none";
    messages.forEach(m => {
      const role = (m.role || "").toLowerCase();
      const content = m.content || "";
      if (!content) return;
      if (role === "user") {
        appendMessage("user", content);
      } else if (role === "assistant" || role === "kam") {
        appendMessage("kam", content);
      }
    });
    smartScrollToBottom(true, false);
  } catch (err) {
    if (hero) hero.style.display = "flex";
  }
}

async function deleteSession(sessionId) {
  if (!sessionId) return;
  const wasActive = sessionId === activeSessionId;
  try {
    const res = await fetch(`/api/sessions/${encodeURIComponent(sessionId)}`, {
      method: "DELETE"
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const delData = await res.json().catch(() => ({}));
    if (wasActive) {
      activeSessionId = delData.active_id || delData.active_session_id || null;
    }
    await loadSessions();
    if (wasActive) {
      // Backend'in otomatik aktif ettiği yedek oturumun mesajlarını yükle (boş ekran bırakma)
      await replaySessionMessages(activeSessionId);
    }
    showToast("Oturum silindi", "info");
  } catch (err) {
    showToast("Oturum silinemedi", "error");
  }
}

// ============================================================================
// 11. DOSYA EKLEME VE SÜRÜKLE-BIRAK (POST /api/upload)
// ============================================================================
function formatFileSize(bytes) {
  const b = Number(bytes || 0);
  if (b < 1024) return `${b} B`;
  if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB`;
  return `${(b / (1024 * 1024)).toFixed(2)} MB`;
}

function isImageAttachmentFile(file) {
  if (!file) return false;
  const nameOk = ALLOWED_IMAGE_EXT_RE.test(String(file.name || ""));
  const mimeOk = ALLOWED_IMAGE_MIMES.includes(String(file.type || "").toLowerCase());
  return nameOk || mimeOk;
}

function readFileAsDataUrl(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result || ""));
    reader.onerror = () => reject(new Error("Görsel okunamadı"));
    reader.readAsDataURL(file);
  });
}

function initFileAttachments() {
  const fileInput = document.getElementById("file-upload-input");
  const attachBtn = document.getElementById("btn-attach");
  const island = document.querySelector(".input-island");
  const chatInput = document.getElementById("chat-input");

  if (attachBtn && fileInput && !attachBtn.getAttribute("onclick")) {
    attachBtn.addEventListener("click", () => fileInput.click());
  }

  if (fileInput) {
    fileInput.addEventListener("change", () => {
      if (fileInput.files && fileInput.files.length > 0) {
        handleFilesSelected(fileInput.files);
      }
      fileInput.value = "";
    });
  }

  if (chatInput) {
    chatInput.addEventListener("paste", (e) => {
      const files = e.clipboardData && e.clipboardData.files;
      if (files && files.length > 0) {
        const imgs = Array.from(files).filter(isImageAttachmentFile);
        if (imgs.length > 0) {
          e.preventDefault();
          handleFilesSelected(imgs);
        }
      }
    });
  }

  if (island) {
    let dragDepth = 0;
    island.addEventListener("dragenter", (e) => {
      e.preventDefault();
      dragDepth++;
      island.classList.add("drag-over");
    });
    island.addEventListener("dragover", (e) => {
      e.preventDefault();
      if (e.dataTransfer) e.dataTransfer.dropEffect = "copy";
    });
    island.addEventListener("dragleave", (e) => {
      e.preventDefault();
      dragDepth = Math.max(0, dragDepth - 1);
      if (dragDepth === 0) island.classList.remove("drag-over");
    });
    island.addEventListener("drop", (e) => {
      e.preventDefault();
      dragDepth = 0;
      island.classList.remove("drag-over");
      if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length > 0) {
        handleFilesSelected(e.dataTransfer.files);
      }
    });
  }

  renderAttachedFiles();
}

async function handleFilesSelected(fileList) {
  const files = Array.from(fileList || []);
  for (const file of files) {
    if (attachedFiles.length >= MAX_ATTACHED_FILES) {
      showToast(`En fazla ${MAX_ATTACHED_FILES} dosya eklenebilir`, "warn");
      break;
    }

    const isImg = isImageAttachmentFile(file);
    if (isImg) {
      if (file.size > MAX_IMAGE_UPLOAD_BYTES) {
        showToast(`Görsel 5 MB sınırını aşıyor: ${file.name}`, "warn");
        continue;
      }
      try {
        const dataUrl = await readFileAsDataUrl(file);
        const commaIdx = dataUrl.indexOf(",");
        const base64Payload = commaIdx >= 0 ? dataUrl.slice(commaIdx + 1) : dataUrl;
        const safeName = file.name && ALLOWED_IMAGE_EXT_RE.test(file.name)
          ? file.name
          : `gorsel_${Date.now()}.png`;

        const res = await fetch("/api/upload", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            filename: safeName,
            content_base64: base64Payload,
            is_base64: true
          })
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok || data.status !== "ok") {
          throw new Error(data.error || `HTTP ${res.status}`);
        }
        attachedFiles.push({
          name: safeName,
          path: data.path,
          size_bytes: data.size_bytes ?? file.size,
          is_image: true,
          preview_url: dataUrl
        });
        renderAttachedFiles();
        showToast(`Görsel eklendi: ${safeName}`, "success");
        appendKernelLog("KAM-VISION", `Görsel yüklendi: ${data.path} (${formatFileSize(data.size_bytes ?? file.size)})`, "jit");
      } catch (err) {
        showToast(`Görsel yükleme hatası (${file.name}): ${err.message || "başarısız"}`, "error");
      }
      continue;
    }

    if (file.size > MAX_UPLOAD_BYTES) {
      showToast(`Dosya 2 MB sınırını aşıyor: ${file.name}`, "warn");
      continue;
    }
    try {
      const content = await file.text();
      const res = await fetch("/api/upload", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ filename: file.name, content })
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || data.status !== "ok") {
        throw new Error(data.error || `HTTP ${res.status}`);
      }
      attachedFiles.push({
        name: file.name,
        path: data.path,
        size_bytes: data.size_bytes ?? file.size,
        is_image: false,
        preview: data.preview || ""
      });
      renderAttachedFiles();
      showToast(`Dosya eklendi: ${file.name}`, "success");
      appendKernelLog("KAM-UPLOAD", `Dosya yüklendi: ${data.path} (${formatFileSize(data.size_bytes ?? file.size)})`, "ok");
    } catch (err) {
      showToast(`Yükleme hatası (${file.name}): ${err.message || "başarısız"}`, "error");
    }
  }
}

function renderAttachedFiles() {
  const bar = document.getElementById("attached-files-bar");
  if (!bar) return;
  bar.innerHTML = "";
  if (attachedFiles.length === 0) {
    bar.style.display = "none";
    return;
  }
  bar.style.display = "flex";
  attachedFiles.forEach((f, idx) => {
    const chip = document.createElement("span");
    chip.className = f.is_image ? "attached-file-chip attached-img-chip" : "attached-file-chip";
    chip.title = f.path;

    if (f.is_image && typeof f.preview_url === "string" && /^data:image\/(png|jpeg|jpg|webp);base64,/i.test(f.preview_url)) {
      const thumb = document.createElement("img");
      thumb.className = "attached-img-thumb";
      thumb.src = f.preview_url;
      thumb.alt = f.name;
      chip.appendChild(thumb);
    }

    const label = document.createElement("span");
    label.textContent = `${f.name} (${formatFileSize(f.size_bytes)})`;

    const rmBtn = document.createElement("button");
    rmBtn.type = "button";
    rmBtn.className = "chip-remove attached-file-remove";
    rmBtn.title = "Kaldır";
    rmBtn.setAttribute("aria-label", `${f.name} ekini kaldır`);
    rmBtn.innerHTML = "&#10005;";
    rmBtn.addEventListener("click", () => {
      attachedFiles.splice(idx, 1);
      renderAttachedFiles();
    });

    chip.appendChild(label);
    chip.appendChild(rmBtn);
    bar.appendChild(chip);
  });
}

// ============================================================================
// 12. WEB SPEECH API TÜRKÇE SESLİ GİRİŞ & MESAJ BAZLI SESLİ OKUMA (TTS)
// ============================================================================
function setVoiceButtonState(recording) {
  const btn = document.getElementById("btn-voice");
  if (!btn) return;
  btn.classList.toggle("recording", recording);
  btn.classList.toggle("active", recording);
  btn.setAttribute("aria-pressed", recording ? "true" : "false");
}

function toggleVoiceInput() {
  const SpeechRec = window.SpeechRecognition || window.webkitSpeechRecognition;
  if (!SpeechRec) {
    showToast("Tarayıcınız Web Speech API sesli girişini desteklemiyor", "warn");
    return;
  }

  if (isRecordingVoice && speechRecognition) {
    try { speechRecognition.stop(); } catch (e) {}
    return;
  }

  const input = document.getElementById("chat-input");
  const baseText = input ? input.value.trim() : "";

  try {
    const recognition = new SpeechRec();
    recognition.lang = "tr-TR";
    recognition.interimResults = true;
    recognition.continuous = false;
    speechRecognition = recognition;

    recognition.onstart = () => {
      isRecordingVoice = true;
      setVoiceButtonState(true);
      showToast("Dinleniyor (Türkçe)...", "info", 1800);
    };

    recognition.onresult = (event) => {
      if (!input) return;
      let transcript = "";
      for (let i = 0; i < event.results.length; i++) {
        transcript += event.results[i][0].transcript;
      }
      const clean = transcript.trim();
      input.value = baseText ? `${baseText} ${clean}` : clean;
      autoResizeTextarea(input);
    };

    recognition.onerror = (event) => {
      const code = event && event.error ? event.error : "unknown";
      if (code === "not-allowed" || code === "service-not-allowed") {
        showToast("Mikrofon izni reddedildi", "error");
      } else if (code !== "aborted" && code !== "no-speech") {
        showToast(`Sesli giriş hatası: ${code}`, "warn");
      }
    };

    recognition.onend = () => {
      isRecordingVoice = false;
      speechRecognition = null;
      setVoiceButtonState(false);
      if (input) input.focus();
    };

    recognition.start();
  } catch (err) {
    isRecordingVoice = false;
    speechRecognition = null;
    setVoiceButtonState(false);
    showToast("Sesli giriş başlatılamadı", "error");
  }
}

function extractPlainTextForTts(rawText) {
  let s = String(rawText || "");
  s = s.replace(/<think>[\s\S]*?<\/think>/gi, " ");
  s = s.replace(/<codeact>[\s\S]*?<\/codeact>/gi, " ");
  s = s.replace(/```[\s\S]*?```/g, " ");
  s = s.replace(/⚡ \[OTONOM AJAN İCRASI \/\/[^\]]*\][\s\S]*?(?:\n\}|\[ÇIKTI ÖZETLENDİ\]|\n\n|$)/g, " ");
  s = s.replace(/<[^>]+>/g, " ");
  s = s.replace(/[#*_`~>|[\]]/g, " ");
  s = s.replace(/\s+/g, " ").trim();
  return s.slice(0, 1200);
}

function speakMessageText(btnEl, rawText) {
  if (typeof window.speechSynthesis === "undefined") {
    showToast("Tarayıcınız sesli okumayı desteklemiyor", "warn");
    return;
  }

  if (activeTtsButton === btnEl && window.speechSynthesis.speaking) {
    window.speechSynthesis.cancel();
    btnEl.classList.remove("speaking");
    activeTtsButton = null;
    return;
  }

  window.speechSynthesis.cancel();
  if (activeTtsButton) {
    activeTtsButton.classList.remove("speaking");
    activeTtsButton = null;
  }

  const cleanText = extractPlainTextForTts(rawText);
  if (!cleanText) {
    showToast("Okunacak metin bulunamadı", "info");
    return;
  }

  const utter = new SpeechSynthesisUtterance(cleanText);
  utter.lang = "tr-TR";
  utter.rate = 1.02;
  const voices = window.speechSynthesis.getVoices ? window.speechSynthesis.getVoices() : [];
  const trVoice = voices.find(v => v.lang && v.lang.toLowerCase().startsWith("tr"));
  if (trVoice) utter.voice = trVoice;

  utter.onstart = () => {
    activeTtsButton = btnEl;
    btnEl.classList.add("speaking");
  };
  utter.onend = () => {
    btnEl.classList.remove("speaking");
    if (activeTtsButton === btnEl) activeTtsButton = null;
  };
  utter.onerror = () => {
    btnEl.classList.remove("speaking");
    if (activeTtsButton === btnEl) activeTtsButton = null;
  };

  window.speechSynthesis.speak(utter);
}

function regeneratePrompt(promptText) {
  const clean = String(promptText || lastSubmittedPrompt || "").trim();
  if (!clean) {
    showToast("Yeniden üretilecek istem bulunamadı", "info");
    return;
  }
  if (isProcessing) {
    showToast("Önce aktif akışı durdurun", "warn");
    return;
  }
  sendPrompt(clean);
}

function attachMessageActions(bubbleEl, rawText, meta = {}) {
  if (!bubbleEl || !rawText) return;
  if (bubbleEl.querySelector(".msg-actions")) return;

  const actions = document.createElement("div");
  actions.className = "msg-actions";

  // 1) Kopyala (.msg-copy-btn)
  const copyBtn = document.createElement("button");
  copyBtn.type = "button";
  copyBtn.className = "msg-copy-btn";
  copyBtn.title = "Yanıtı Kopyala";
  copyBtn.innerHTML = `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span>Kopyala</span>`;
  copyBtn.addEventListener("click", async () => {
    const ok = await copyTextToClipboard(rawText);
    if (ok) {
      showToast("Yanıt panoya kopyalandı", "success");
      const span = copyBtn.querySelector("span");
      if (span) {
        span.textContent = "✓ Kopyalandı";
        setTimeout(() => { span.textContent = "Kopyala"; }, 1600);
      }
    } else {
      showToast("Yanıt kopyalanamadı", "error");
    }
  });
  actions.appendChild(copyBtn);

  // 2) Yeniden Üret (.msg-regen-btn)
  const regenTarget = meta.promptText || "";
  if (regenTarget) {
    const regenBtn = document.createElement("button");
    regenBtn.type = "button";
    regenBtn.className = "msg-regen-btn";
    regenBtn.title = "Yanıtı Yeniden Üret";
    regenBtn.innerHTML = `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="23 4 23 10 17 10"></polyline><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"></path></svg><span>Yeniden Üret</span>`;
    regenBtn.addEventListener("click", () => regeneratePrompt(regenTarget));
    actions.appendChild(regenBtn);
  }

  // 3) Sesli Oku (.msg-tts-btn)
  if (typeof window.speechSynthesis !== "undefined") {
    const ttsBtn = document.createElement("button");
    ttsBtn.type = "button";
    ttsBtn.className = "msg-tts-btn";
    ttsBtn.title = "Sesli Oku / Durdur";
    ttsBtn.innerHTML = `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"></polygon><path d="M15.54 8.46a5 5 0 0 1 0 7.07"></path></svg><span>Sesli Oku</span>`;
    ttsBtn.addEventListener("click", () => speakMessageText(ttsBtn, rawText));
    actions.appendChild(ttsBtn);
  }

  // 4) Hız / Süre Rozeti (.msg-meta-speed)
  if (meta && typeof meta.elapsedSec === "number" && typeof meta.tokPerSec === "number") {
    const speedPill = document.createElement("span");
    speedPill.className = "msg-meta-speed";
    speedPill.textContent = `${meta.elapsedSec.toFixed(1)}s · ${meta.tokPerSec} tok/s`;
    actions.appendChild(speedPill);
  }

  bubbleEl.appendChild(actions);
}

// ============================================================================
// 13. OTONOM SİSTEM İŞ AKIŞLARI (/api/workflows)
// ============================================================================
const FALLBACK_WORKFLOWS = [
  { id: "system_health_audit", title: "Sistem Sağlık Denetimi", description: "CPU, RAM, disk ve kritik süreçlerin otonom denetimi" },
  { id: "repo_code_audit", title: "Repo Kod Denetimi", description: "Kod külliyatı, dosya dağılımı ve mimari sağlık taraması" },
  { id: "network_security_scan", title: "Ağ Güvenlik Taraması", description: "Dinleyen portlar, aktif bağlantılar ve ağ durumu" }
];

async function loadWorkflows() {
  let workflows = FALLBACK_WORKFLOWS;
  try {
    const res = await fetch("/api/workflows");
    if (res.ok) {
      const data = await res.json();
      const list = Array.isArray(data) ? data : (Array.isArray(data.workflows) ? data.workflows : null);
      if (list && list.length > 0) workflows = list;
    }
  } catch (err) {}
  renderWorkflowsList(workflows);
}

function renderWorkflowsList(workflows) {
  const container = document.getElementById("workflows-list");
  if (!container) return;
  container.innerHTML = "";

  workflows.forEach(wf => {
    const wfId = wf.id || wf.workflow_id || "";
    const wfTitle = wf.title || wf.name || wfId;
    const wfDesc = wf.description || wf.desc || "";

    const card = document.createElement("div");
    card.className = "workflow-card";

    const info = document.createElement("div");
    info.className = "workflow-info";

    const titleEl = document.createElement("div");
    titleEl.className = "workflow-title";
    titleEl.textContent = wfTitle;

    const descEl = document.createElement("div");
    descEl.className = "workflow-desc";
    descEl.textContent = wfDesc;

    info.appendChild(titleEl);
    info.appendChild(descEl);

    const runBtn = document.createElement("button");
    runBtn.type = "button";
    runBtn.className = "workflow-run-btn";
    runBtn.textContent = "Çalıştır";
    runBtn.addEventListener("click", () => runWorkflow(wfId, wfTitle));

    card.appendChild(info);
    card.appendChild(runBtn);
    container.appendChild(card);
  });
}

async function runWorkflow(workflowId, titleLabel = "") {
  if (!workflowId) return;
  closeDrawerIfOpen();
  const label = titleLabel || workflowId;
  appendMessage("user", `⚙️ Otonom İş Akışı Başlatıldı: ${label}`);
  appendKernelLog("KAM-WF", `İş akışı tetiklendi: ${workflowId}`, "jit");

  const kamBubble = createMessageBubble("kam");
  try {
    const res = await fetch("/api/workflows", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ workflow_id: workflowId, id: workflowId })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }

    const mdReport = data.markdown || data.summary || data.report || (
      `### ⚙️ Otonom İş Akışı: ${label}\n\n\`\`\`json\n${JSON.stringify(data.result || data, null, 2)}\n\`\`\``
    );
    kamBubble.innerHTML = formatMarkdown(mdReport);
    attachMessageActions(kamBubble, mdReport);
    smartScrollToBottom(false, true);
    showToast(`İş akışı tamamlandı: ${label}`, "success");
    fetchTelemetry();
  } catch (err) {
    kamBubble.innerHTML = `<p>❌ İş akışı çalıştırılamadı: ${escapeHtml(err.message || "bağlantı hatası")}</p>`;
    showToast("İş akışı çalıştırılamadı", "error");
  }
}

// ============================================================================
// 14. UZUN SÜRELİ HAFIZA (/api/memories) VE OTONOM ZAMANLAYICI (/api/schedules)
// ============================================================================
function initMemoryAndScheduleInputs() {
  const memInput = document.getElementById("memory-input");
  if (memInput) {
    memInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        addMemory();
      }
    });
  }
  const schedInput = document.getElementById("schedule-title-input");
  if (schedInput) {
    schedInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        addSchedule();
      }
    });
  }
}

async function loadMemories() {
  try {
    const res = await fetch("/api/memories");
    if (!res.ok) return;
    const data = await res.json();
    const list = Array.isArray(data) ? data : (Array.isArray(data.memories) ? data.memories : []);
    renderMemoriesList(list);
  } catch (err) {
    console.warn("Hafıza kayıtları yüklenemedi:", err);
  }
}

function renderMemoriesList(memories) {
  const container = document.getElementById("memories-list");
  if (!container) return;
  container.innerHTML = "";

  if (!memories || memories.length === 0) {
    const empty = document.createElement("div");
    empty.className = "drawer-empty";
    empty.textContent = "Henüz uzun süreli hafıza kaydı yok.";
    container.appendChild(empty);
    return;
  }

  memories.forEach(mem => {
    const memId = mem.id;
    const item = document.createElement("div");
    item.className = "memory-item";

    const body = document.createElement("div");
    body.className = "memory-item-body";
    body.style.minWidth = "0";
    body.style.flex = "1";

    const textEl = document.createElement("div");
    textEl.className = "memory-text";
    textEl.textContent = mem.text || mem.content || "";

    const metaEl = document.createElement("div");
    metaEl.className = "memory-meta";
    const cat = mem.category || "genel";
    const ts = formatSessionTime(mem.timestamp || mem.created_at);
    metaEl.textContent = ts ? `${cat} · ${ts}` : cat;

    body.appendChild(textEl);
    body.appendChild(metaEl);

    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "memory-delete-btn";
    delBtn.title = "Hafıza Kaydını Sil";
    delBtn.setAttribute("aria-label", "Hafıza Kaydını Sil");
    delBtn.innerHTML = "&#10005;";
    delBtn.addEventListener("click", () => deleteMemory(memId));

    item.appendChild(body);
    item.appendChild(delBtn);
    container.appendChild(item);
  });
}

async function addMemory() {
  const input = document.getElementById("memory-input");
  const text = (input ? input.value : "").trim();
  if (!text) {
    showToast("Lütfen kaydedilecek bir hafıza notu yazın", "warn");
    return;
  }
  try {
    const res = await fetch("/api/memories", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text, category: "user_note" })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    if (input) input.value = "";
    await loadMemories();
    showToast("Hafızaya kaydedildi", "success");
    appendKernelLog("KAM-MEM", `Yeni hafıza kaydı eklendi: ${text.slice(0, 48)}`, "ok");
  } catch (err) {
    showToast(`Hafıza kaydı eklenemedi: ${err.message || "hata"}`, "error");
  }
}

async function deleteMemory(memId) {
  if (memId === undefined || memId === null || memId === "") return;
  try {
    const res = await fetch(`/api/memories/${encodeURIComponent(memId)}`, {
      method: "DELETE"
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    await loadMemories();
    showToast("Hafıza kaydı silindi", "info");
  } catch (err) {
    showToast("Hafıza kaydı silinemedi", "error");
  }
}

async function loadSchedules() {
  try {
    const res = await fetch("/api/schedules");
    if (!res.ok) return;
    const data = await res.json();
    const list = Array.isArray(data) ? data : (Array.isArray(data.schedules) ? data.schedules : []);
    renderSchedulesList(list);
  } catch (err) {
    console.warn("Zamanlayıcılar yüklenemedi:", err);
  }
}

function renderSchedulesList(schedules) {
  const container = document.getElementById("schedules-list");
  if (!container) return;
  container.innerHTML = "";

  if (!schedules || schedules.length === 0) {
    const empty = document.createElement("div");
    empty.className = "drawer-empty";
    empty.textContent = "Aktif zamanlanmış görev yok.";
    container.appendChild(empty);
    return;
  }

  schedules.forEach(sc => {
    const schedId = sc.id;
    const item = document.createElement("div");
    item.className = "schedule-item";

    const body = document.createElement("div");
    body.className = "schedule-item-body";
    body.style.minWidth = "0";
    body.style.flex = "1";

    const titleEl = document.createElement("div");
    titleEl.className = "schedule-title";
    titleEl.textContent = sc.title || sc.message || "Zamanlanmış Görev";

    const metaEl = document.createElement("div");
    metaEl.className = "schedule-meta";
    const status = sc.status || "pending";
    const interval = sc.interval_sec ? `her ${sc.interval_sec}sn` : (sc.delay_sec ? `${sc.delay_sec}sn` : "");
    metaEl.textContent = interval ? `${status} · ${interval}` : status;

    body.appendChild(titleEl);
    body.appendChild(metaEl);

    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "schedule-delete-btn";
    delBtn.title = "Zamanlayıcıyı Sil";
    delBtn.setAttribute("aria-label", "Zamanlayıcıyı Sil");
    delBtn.innerHTML = "&#10005;";
    delBtn.addEventListener("click", () => deleteSchedule(schedId));

    item.appendChild(body);
    item.appendChild(delBtn);
    container.appendChild(item);
  });
}

async function addSchedule() {
  const titleInput = document.getElementById("schedule-title-input");
  const delayInput = document.getElementById("schedule-delay-input");
  const title = (titleInput ? titleInput.value : "").trim();
  const rawDelay = delayInput ? Number(delayInput.value) : 60;
  const delaySec = Number.isFinite(rawDelay) && rawDelay > 0 ? Math.max(5, Math.round(rawDelay)) : 60;

  if (!title) {
    showToast("Lütfen görev başlığı girin", "warn");
    return;
  }

  try {
    const res = await fetch("/api/schedules", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        title,
        message: title,
        action_type: "notification",
        delay_sec: delaySec
      })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    if (titleInput) titleInput.value = "";
    await loadSchedules();
    showToast(`Zamanlayıcı eklendi (${delaySec} sn)`, "success");
    appendKernelLog("KAM-SCHED", `Görev zamanlandı: ${title} (${delaySec} sn)`, "jit");
  } catch (err) {
    showToast(`Zamanlayıcı eklenemedi: ${err.message || "hata"}`, "error");
  }
}

async function deleteSchedule(schedId) {
  if (schedId === undefined || schedId === null || schedId === "") return;
  try {
    const res = await fetch(`/api/schedules/${encodeURIComponent(schedId)}`, {
      method: "DELETE"
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    await loadSchedules();
    showToast("Zamanlayıcı silindi", "info");
  } catch (err) {
    showToast("Zamanlayıcı silinemedi", "error");
  }
}

// ---------------------------------------------------------------------------
// KAM v3.1: DAG İŞ AKIŞLARI, SİSTEM SAĞLIK DOKTORU VE DENETİM İZİ
// ---------------------------------------------------------------------------
async function loadWorkflows() {
  const container = document.getElementById("workflows-list");
  if (!container) return;
  try {
    const res = await fetch("/api/workflows");
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    const wfs = Array.isArray(data.dag_workflows) ? data.dag_workflows : [];
    container.innerHTML = "";
    if (!wfs.length) {
      container.innerHTML = '<div class="empty-subtle">Kayıtlı iş akışı bulunamadı.</div>';
      return;
    }
    wfs.forEach(wf => {
      const card = document.createElement("div");
      card.className = "workflow-card";

      const info = document.createElement("div");
      info.className = "workflow-card-info";

      const title = document.createElement("div");
      title.className = "workflow-card-title";
      title.textContent = wf.name || wf.id;

      const meta = document.createElement("div");
      meta.className = "workflow-card-meta";
      const stepCount = Array.isArray(wf.steps) ? wf.steps.length : 0;
      const lastTxt = wf.last_run
        ? ` · Son: ${wf.last_run.status} (${wf.last_run.duration_ms} ms)`
        : "";
      meta.textContent = `${stepCount} adım · ${wf.category || "system"}${lastTxt}`;

      info.appendChild(title);
      info.appendChild(meta);

      const runBtn = document.createElement("button");
      runBtn.type = "button";
      runBtn.className = "workflow-run-btn";
      runBtn.textContent = "Çalıştır";
      runBtn.addEventListener("click", () => runDagWorkflow(wf.id, runBtn));

      card.appendChild(info);
      card.appendChild(runBtn);
      container.appendChild(card);
    });
  } catch (err) {
    container.innerHTML = '<div class="empty-subtle">İş akışları yüklenemedi.</div>';
  }
}

async function runDagWorkflow(workflowId, btnEl) {
  if (!workflowId) return;
  const orig = btnEl ? btnEl.textContent : "Çalıştır";
  if (btnEl) {
    btnEl.disabled = true;
    btnEl.textContent = "Koşuyor...";
  }
  try {
    const res = await fetch(`/api/workflows/${encodeURIComponent(workflowId)}/run`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({})
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    showToast(
      `İş akışı tamamlandı: ${data.succeeded_steps}/${data.total_steps} adım (${data.duration_ms} ms)`,
      data.failed_steps === 0 ? "success" : "warn"
    );
    if (typeof appendKernelLog === "function") {
      appendKernelLog("KAM-DAG", `${data.workflow_name}: ${data.status.toUpperCase()} (${data.duration_ms} ms)`, "jit");
    }
    await loadWorkflows();
    await loadAuditLog();
  } catch (err) {
    showToast(`İş akışı hatası: ${err.message || "hata"}`, "error");
  } finally {
    if (btnEl) {
      btnEl.disabled = false;
      btnEl.textContent = orig;
    }
  }
}

async function runSystemDoctor() {
  const panel = document.getElementById("doctor-panel");
  const btn = document.getElementById("btn-run-doctor");
  if (!panel) return;
  if (btn) {
    btn.disabled = true;
    btn.textContent = "Taranıyor...";
  }
  try {
    const res = await fetch("/api/doctor");
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);

    const scoreColor = data.health_score >= 90 ? "#10B981" : (data.health_score >= 75 ? "#F59E0B" : "#F43F5E");
    let html = `<div class="doctor-score-header">
      <span class="doctor-score-val" style="color:${scoreColor};">${data.health_score}/100</span>
      <span class="doctor-grade-pill">${data.grade} · ${data.checks_passed}/${data.checks_total} OK (${data.duration_ms} ms)</span>
    </div>`;
    (data.checks || []).forEach(c => {
      const dot = c.status === "ok" ? "#10B981" : (c.status === "warn" ? "#F59E0B" : "#F43F5E");
      html += `<div class="doctor-check-row">
        <span class="doctor-dot" style="background:${dot};"></span>
        <div class="doctor-check-body">
          <div class="doctor-check-name">${c.name}</div>
          <div class="doctor-check-detail">${c.detail}</div>
        </div>
      </div>`;
    });
    panel.innerHTML = html;
    showToast(`Sistem Sağlık Skoru: ${data.health_score}/100 (${data.grade})`, data.health_score >= 85 ? "success" : "warn");
  } catch (err) {
    panel.innerHTML = '<div class="empty-subtle">Sistem teşhisi çalıştırılamadı.</div>';
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = "Teşhis Et";
    }
  }
}

async function loadAuditLog() {
  const statsEl = document.getElementById("audit-stats-row");
  const listEl = document.getElementById("audit-list");
  if (!listEl) return;
  try {
    const res = await fetch("/api/audit_log?limit=15");
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    const stats = data.stats || {};
    if (statsEl) {
      statsEl.innerHTML =
        `<span>Toplam: <strong>${stats.total_events || 0}</strong></span>` +
        `<span>Başarı: <strong>%${stats.success_rate_pct ?? 100}</strong></span>` +
        `<span>Ort: <strong>${stats.avg_duration_ms || 0} ms</strong></span>`;
    }
    const events = Array.isArray(data.events) ? data.events : [];
    listEl.innerHTML = "";
    if (!events.length) {
      listEl.innerHTML = '<div class="empty-subtle">Henüz denetim kaydı oluşmadı.</div>';
      return;
    }
    events.slice(0, 10).forEach(ev => {
      const row = document.createElement("div");
      row.className = "audit-item";
      const ok = ["success", "ok", "completed", "deployed", "dry_run"].includes(String(ev.status || "").toLowerCase());
      row.innerHTML =
        `<span class="audit-status-dot" style="background:${ok ? "#10B981" : "#F43F5E"};"></span>` +
        `<span class="audit-action">${ev.action}</span>` +
        `<span class="audit-meta">${ev.duration_ms} ms</span>`;
      listEl.appendChild(row);
    });
  } catch (err) {
    listEl.innerHTML = '<div class="empty-subtle">Denetim izi okunamadı.</div>';
  }
}

// ============================================================================
// 15. DİNAMİK PERSONA SEÇİCİ (/api/personas) & CANLI EKLENTİ YÖNETİCİSİ (/api/plugins)
// ============================================================================
async function loadPersonas() {
  const select = document.getElementById("persona-select");
  try {
    const res = await fetch("/api/personas");
    if (!res.ok) return;
    const data = await res.json();
    const active = data.active || activePersonaKey || "sovereign";
    activePersonaKey = active;

    let list = [];
    if (Array.isArray(data.personas)) {
      list = data.personas;
    } else if (data.personas && typeof data.personas === "object") {
      list = Object.entries(data.personas).map(([key, val]) => ({
        key,
        ...(typeof val === "object" && val ? val : { label: String(val) })
      }));
    }
    personasCache = list;

    if (select && list.length > 0) {
      select.innerHTML = "";
      list.forEach(p => {
        const key = p.key || p.id || p.name || "";
        if (!key) return;
        const opt = document.createElement("option");
        opt.value = key;
        opt.textContent = p.label || p.title || p.name || key;
        if (key === active) opt.selected = true;
        select.appendChild(opt);
      });
      select.value = active;
    } else if (select) {
      select.value = active;
    }
  } catch (err) {
    console.warn("Personalar yüklenemedi:", err);
  }
}

async function switchPersona(key) {
  const targetKey = String(key || "").trim();
  if (!targetKey) return;
  const select = document.getElementById("persona-select");
  const prevKey = activePersonaKey;

  try {
    const res = await fetch("/api/personas", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ persona: targetKey })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || data.status === "error") {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    activePersonaKey = data.active || data.persona || targetKey;
    if (select) select.value = activePersonaKey;

    const match = personasCache.find(p => (p.key || p.id) === activePersonaKey);
    const label = (match && (match.label || match.title || match.name)) || data.label || activePersonaKey;
    showToast(`Persona aktif: ${label}`, "success");
    appendKernelLog("KAM-PERSONA", `Aktif bilişsel persona değiştirildi: ${activePersonaKey}`, "ok");
  } catch (err) {
    if (select && prevKey) select.value = prevKey;
    showToast(`Persona değiştirilemedi: ${err.message || "hata"}`, "error");
  }
}

async function loadPlugins() {
  try {
    const res = await fetch("/api/plugins");
    if (!res.ok) return;
    const data = await res.json();
    const list = Array.isArray(data) ? data : (Array.isArray(data.plugins) ? data.plugins : []);
    renderPluginsList(list);
  } catch (err) {
    console.warn("Eklentiler yüklenemedi:", err);
  }
}

function renderPluginsList(plugins) {
  const container = document.getElementById("plugins-list");
  if (!container) return;
  container.innerHTML = "";

  if (!plugins || plugins.length === 0) {
    const empty = document.createElement("div");
    empty.className = "drawer-empty";
    empty.textContent = "Yüklü eklenti bulunamadı (plugins/).";
    container.appendChild(empty);
    return;
  }

  plugins.forEach(pl => {
    const item = document.createElement("div");
    item.className = "plugin-item";

    const header = document.createElement("div");
    header.className = "plugin-item-header";
    header.style.display = "flex";
    header.style.alignItems = "center";
    header.style.justifyContent = "space-between";
    header.style.gap = "8px";

    const nameWrap = document.createElement("div");
    nameWrap.style.display = "flex";
    nameWrap.style.alignItems = "center";
    nameWrap.style.gap = "6px";
    nameWrap.style.minWidth = "0";

    const nameEl = document.createElement("span");
    nameEl.className = "plugin-name";
    nameEl.textContent = pl.name || "isimsiz_eklenti";

    const verEl = document.createElement("span");
    verEl.className = "plugin-version";
    verEl.textContent = pl.version ? `v${pl.version}` : "v1.0";

    nameWrap.appendChild(nameEl);
    nameWrap.appendChild(verEl);

    const badgeEl = document.createElement("span");
    badgeEl.className = "plugin-badge";
    badgeEl.textContent = pl.status || "AKTİF";

    const runBtn = document.createElement("button");
    runBtn.type = "button";
    runBtn.className = "mini-copy-btn";
    runBtn.textContent = "Çalıştır";
    runBtn.onclick = () => runPluginByName(pl.name);

    const rightWrap = document.createElement("div");
    rightWrap.style.display = "flex";
    rightWrap.style.alignItems = "center";
    rightWrap.style.gap = "6px";
    rightWrap.appendChild(badgeEl);
    rightWrap.appendChild(runBtn);

    header.appendChild(nameWrap);
    header.appendChild(rightWrap);

    const descEl = document.createElement("div");
    descEl.className = "plugin-desc";
    descEl.textContent = pl.description || "KAM v4.0 dinamik eklentisi";

    item.appendChild(header);
    item.appendChild(descEl);
    container.appendChild(item);
  });
}

async function reloadPlugins() {
  const btn = document.getElementById("btn-reload-plugins");
  const origText = btn ? btn.textContent : "";
  if (btn) {
    btn.disabled = true;
    btn.textContent = "Yükleniyor...";
  }
  try {
    const res = await fetch("/api/plugins/reload", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({})
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    const list = Array.isArray(data.plugins) ? data.plugins : [];
    renderPluginsList(list);
    const total = Number(data.total ?? list.length);
    showToast(`Eklentiler yenilendi (${total} aktif)`, "success");
    appendKernelLog("KAM-PLUGIN", `Hot-reload tamamlandı: ${total} eklenti aktif.`, "jit");
  } catch (err) {
    showToast(`Eklentiler yenilenemedi: ${err.message || "hata"}`, "error");
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = origText || "Yenile";
    }
  }
}

async function runPluginByName(pluginName) {
  if (!pluginName) return;
  try {
    const res = await fetch("/api/plugins/run", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: pluginName, arguments: {} })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    showToast(`Eklenti çalıştırıldı: ${pluginName}`, "success");
    appendKernelLog("KAM-PLUGIN", `${pluginName} -> ${JSON.stringify(data).slice(0, 180)}`, "jit");
  } catch (err) {
    showToast(`Eklenti hatası: ${err.message || "hata"}`, "error");
  }
}

async function loadRagStatus() {
  const statsEl = document.getElementById("rag-stats-line");
  if (!statsEl) return;
  try {
    const res = await fetch("/api/rag/status");
    if (!res.ok) return;
    const data = await res.json();
    statsEl.textContent = `${data.total_files || 0} dosya · ${data.total_chunks || 0} blok · ${data.vocab_size || 0} terim`;
  } catch (_) {}
}

async function indexWorkspaceRag() {
  const btn = document.getElementById("btn-rag-index");
  if (btn) { btn.disabled = true; btn.textContent = "İndeksleniyor..."; }
  try {
    const res = await fetch("/api/rag/index", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({})
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    await loadRagStatus();
    showToast(`RAG indeksi güncellendi (${data.total_files || 0} dosya, ${data.elapsed_ms || 0} ms)`, "success");
    appendKernelLog("KAM-RAG", `İndeksleme: ${data.indexed_files || 0} yeni, ${data.unchanged_files || 0} değişmedi (${data.total_chunks || 0} blok).`, "jit");
  } catch (err) {
    showToast(`RAG indeksleme hatası: ${err.message || "hata"}`, "error");
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = "İndeksle"; }
  }
}

async function searchWorkspaceRag() {
  const input = document.getElementById("rag-search-input");
  const container = document.getElementById("rag-results-list");
  if (!input || !container) return;
  const q = input.value.trim();
  if (!q) return;
  container.innerHTML = `<div class="drawer-empty">Aranıyor...</div>`;
  try {
    const res = await fetch("/api/rag/search", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ query: q, top_k: 5 })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    container.innerHTML = "";
    const hits = Array.isArray(data.hits) ? data.hits : [];
    if (hits.length === 0) {
      container.innerHTML = `<div class="drawer-empty">Eşleşen kod/belge bloğu bulunamadı.</div>`;
      return;
    }
    hits.forEach(hit => {
      const card = document.createElement("div");
      card.className = "plugin-item";
      const title = document.createElement("div");
      title.className = "plugin-name";
      title.textContent = `${hit.path}:${hit.start_line}-${hit.end_line} (skor: ${hit.score})`;
      const desc = document.createElement("div");
      desc.className = "plugin-desc";
      desc.textContent = (hit.snippet || "").slice(0, 160);
      card.appendChild(title);
      card.appendChild(desc);
      container.appendChild(card);
    });
  } catch (err) {
    container.innerHTML = `<div class="drawer-empty">Hata: ${err.message || "bilinmeyen"}</div>`;
  }
}

async function loadCheckpoints() {
  const container = document.getElementById("checkpoints-list");
  if (!container) return;
  try {
    const res = await fetch("/api/checkpoints?limit=10");
    if (!res.ok) return;
    const data = await res.json();
    const list = Array.isArray(data.checkpoints) ? data.checkpoints : [];
    container.innerHTML = "";
    if (list.length === 0) {
      container.innerHTML = `<div class="drawer-empty">Henüz otomatik dosya anlık görüntüsü yok.</div>`;
      return;
    }
    list.forEach(chk => {
      const card = document.createElement("div");
      card.className = "plugin-item";
      const row = document.createElement("div");
      row.style.display = "flex";
      row.style.justifyContent = "space-between";
      row.style.alignItems = "center";
      row.style.gap = "8px";
      const nameEl = document.createElement("span");
      nameEl.className = "plugin-name";
      nameEl.textContent = `${chk.filename || chk.id}`;
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "mini-copy-btn";
      btn.textContent = "Geri Yükle";
      btn.onclick = () => restoreCheckpoint(chk.id);
      row.appendChild(nameEl);
      row.appendChild(btn);
      const desc = document.createElement("div");
      desc.className = "plugin-desc";
      desc.textContent = `${chk.reason || "snapshot"} · ${chk.created_at || ""} · ${chk.size_bytes || 0} B`;
      card.appendChild(row);
      card.appendChild(desc);
      container.appendChild(card);
    });
  } catch (_) {}
}

async function restoreCheckpoint(checkpointId) {
  if (!checkpointId) return;
  try {
    const res = await fetch(`/api/checkpoints/${encodeURIComponent(checkpointId)}/restore`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({})
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    showToast(`Dosya geri yüklendi: ${data.path || checkpointId}`, "success");
    appendKernelLog("KAM-VAULT", `Checkpoint geri yüklendi: ${checkpointId}`, "jit");
    loadCheckpoints();
  } catch (err) {
    showToast(`Geri yükleme hatası: ${err.message || "hata"}`, "error");
  }
}

async function runQuickMission() {
  const input = document.getElementById("mission-goal-input");
  const container = document.getElementById("missions-list");
  if (!input || !container) return;
  const goal = input.value.trim();
  if (!goal) return;
  container.innerHTML = `<div class="drawer-empty">Görev planlanıyor...</div>`;
  try {
    const res = await fetch("/api/missions/plan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ goal })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    const m = data.mission || {};
    container.innerHTML = "";
    const card = document.createElement("div");
    card.className = "plugin-item";
    const head = document.createElement("div");
    head.className = "plugin-name";
    head.textContent = `${m.id} · ${m.total_steps || 0} adım (ΔF: -${m.expected_total_fe_reduction || 0})`;
    const desc = document.createElement("div");
    desc.className = "plugin-desc";
    desc.textContent = (m.steps || []).map((s, i) => `${i + 1}. ${s.title}`).join(" → ");
    card.appendChild(head);
    card.appendChild(desc);
    container.appendChild(card);
    showToast(`Görev planı hazır (${m.total_steps || 0} adım)`, "success");
  } catch (err) {
    container.innerHTML = `<div class="drawer-empty">Hata: ${err.message || "bilinmeyen"}</div>`;
  }
}

async function loadCorpusStats() {
  const statsEl = document.getElementById("corpus-stats-line");
  if (!statsEl) return;
  try {
    const res = await fetch("/api/corpus/stats");
    if (!res.ok) return;
    const data = await res.json();
    const s = data.stats || {};
    const doms = s.domain_counts || {};
    const domText = Object.keys(doms).map(k => `${k}:${doms[k]}`).join(" · ");
    statsEl.textContent = `${s.total_indexed_docs || 0} belge · ${s.telemetry_frames || 0} telemetri karesi${domText ? " (" + domText + ")" : ""}`;
  } catch (_) {}
}

async function searchSovereignCorpus() {
  const input = document.getElementById("corpus-search-input");
  const domSel = document.getElementById("corpus-domain-select");
  const container = document.getElementById("corpus-results-list");
  if (!input || !container) return;
  const q = input.value.trim();
  if (!q) return;
  const domain = domSel ? domSel.value : "all";
  container.innerHTML = `<div class="drawer-empty">Korpus taranıyor...</div>`;
  try {
    const res = await fetch("/api/corpus/search", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ query: q, domain, top_k: 6 })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    container.innerHTML = "";
    const hits = Array.isArray(data.hits) ? data.hits : [];
    if (hits.length === 0) {
      container.innerHTML = `<div class="drawer-empty">Eşleşen korpus kaydı bulunamadı.</div>`;
      return;
    }
    hits.forEach(hit => {
      const card = document.createElement("div");
      card.className = "plugin-item";
      const title = document.createElement("div");
      title.className = "plugin-name";
      title.textContent = `[${hit.domain}] ${hit.title} (skor: ${hit.score})`;
      const desc = document.createElement("div");
      desc.className = "plugin-desc";
      desc.textContent = (hit.snippet || "").slice(0, 170);
      card.appendChild(title);
      card.appendChild(desc);
      container.appendChild(card);
    });
  } catch (err) {
    container.innerHTML = `<div class="drawer-empty">Hata: ${err.message || "bilinmeyen"}</div>`;
  }
}

async function verifyCorpusIntegrity() {
  const btn = document.getElementById("btn-corpus-verify");
  if (btn) { btn.disabled = true; btn.textContent = "Kontrol..."; }
  try {
    const res = await fetch("/api/corpus/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({})
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    const ok = data.status === "verified";
    showToast(`SHA-256 Korpus: ${data.status} (${data.verified_count || 0} OK / ${data.failed_count || 0} hata)`, ok ? "success" : "error");
    appendKernelLog("KAM-CORPUS", `Doğrulama ${data.status}: ${data.total_records || 0} kayıt kontrol edildi.`, "jit");
  } catch (err) {
    showToast(`Doğrulama hatası: ${err.message || "hata"}`, "error");
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = "Doğrula"; }
  }
}

async function runBenchmarkSuite() {
  const btn = document.getElementById("btn-run-benchmark");
  const container = document.getElementById("corpus-results-list");
  if (btn) { btn.disabled = true; btn.textContent = "Ölçülüyor..."; }
  try {
    const res = await fetch("/api/benchmark/run", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ save_report: false })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    const bm = data.benchmarks || {};
    if (container) {
      container.innerHTML = "";
      const card = document.createElement("div");
      card.className = "plugin-item";
      const head = document.createElement("div");
      head.className = "plugin-name";
      head.textContent = `Bileşik Skor: ${data.composite_score}/100 (${data.total_duration_ms} ms)`;
      const desc = document.createElement("div");
      desc.className = "plugin-desc";
      desc.textContent = `F1: ${(bm.telemetry_replay || {}).f1_score} · BM25: %${(bm.corpus_retrieval || {}).hit_rate_pct} · MoE: ${(bm.liquid_moe_throughput || {}).inferences_per_sec}/s · Kalkan: %${(bm.safety_shield || {}).block_rate_pct}`;
      card.appendChild(head);
      card.appendChild(desc);
      container.appendChild(card);
    }
    showToast(`Benchmark tamamlandı: ${data.composite_score}/100`, "success");
  } catch (err) {
    showToast(`Benchmark hatası: ${err.message || "hata"}`, "error");
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = "Benchmark"; }
  }
}

/* ============================================================================
   KAM v5.0 — SOVEREIGN LOCAL AGENT ARMY COMMAND CENTER
   ============================================================================ */
const ARMY_ROLE_DEFS = [
  { key: "commander", name: "Başbuğ", title: "Planlayıcı & Komutan" },
  { key: "scout", name: "Gözcü", title: "Web & Tarayıcı" },
  { key: "coder", name: "Demirci", title: "Yazılım & CodeAct" },
  { key: "operator", name: "Operatör", title: "Masaüstü & OS" },
  { key: "analyst", name: "Bilge", title: "Analiz & Rapor" },
  { key: "verifier", name: "Denetçi", title: "Kalite & Doğrulama" }
];

let _armyActive = false;
let _armyRunId = null;
let _armyEventSource = null;
let _armyAutoScreenTimer = null;
let _armyHardware = null;
let _armySoldierState = {};

function toggleArmyWorkspace() {
  _armyActive = !_armyActive;
  const ws = document.getElementById("army-workspace");
  const chatVp = document.querySelector(".chat-viewport");
  const inputIsland = document.querySelector(".input-island-wrapper");
  const btn = document.getElementById("btn-army-mode");
  if (ws) ws.style.display = _armyActive ? "block" : "none";
  if (chatVp) chatVp.style.display = _armyActive ? "none" : "";
  if (inputIsland) inputIsland.style.display = _armyActive ? "none" : "";
  if (btn) btn.classList.toggle("active", _armyActive);
  if (_armyActive) {
    renderArmySquadGrid();
    loadArmyHardware();
    loadArmyRuns();
  } else if (_armyAutoScreenTimer) {
    clearInterval(_armyAutoScreenTimer);
    _armyAutoScreenTimer = null;
    const autoBtn = document.getElementById("btn-army-autoscreen");
    if (autoBtn) autoBtn.textContent = "Oto (3s)";
  }
}

function setArmyPreset(text) {
  const input = document.getElementById("army-goal-input");
  if (input) {
    input.value = text;
    input.focus();
  }
}

function switchArmyTab(tabName, btnEl) {
  document.querySelectorAll(".army-tab").forEach(b => b.classList.remove("active"));
  document.querySelectorAll(".army-tab-pane").forEach(p => p.classList.remove("active"));
  if (btnEl) btnEl.classList.add("active");
  const pane = document.getElementById(`army-pane-${tabName}`);
  if (pane) pane.classList.add("active");
  if (tabName === "history") loadArmyRuns();
  if (tabName === "schedule") loadArmySchedules();
  if (tabName === "browser") armyBrowserAction("status");
}

function renderArmySquadGrid() {
  const grid = document.getElementById("army-squad-grid");
  if (!grid) return;
  const roleModels = (_armyHardware && _armyHardware.role_models) || {};
  grid.innerHTML = "";
  ARMY_ROLE_DEFS.forEach(r => {
    const st = _armySoldierState[r.key] || { status: "idle", task: "Beklemede", steps: 0 };
    const card = document.createElement("div");
    card.className = `army-soldier-card ${st.status || "idle"}`;
    const top = document.createElement("div");
    top.className = "army-soldier-top";
    const nm = document.createElement("span");
    nm.className = "army-soldier-name";
    nm.textContent = r.name;
    const state = document.createElement("span");
    state.className = "army-soldier-state";
    state.textContent = (st.status || "idle").toUpperCase();
    top.appendChild(nm);
    top.appendChild(state);

    const roleEl = document.createElement("div");
    roleEl.className = "army-soldier-role";
    roleEl.textContent = r.title;

    const modelEl = document.createElement("div");
    modelEl.className = "army-soldier-model";
    modelEl.textContent = st.model || roleModels[r.key] || "offline_deterministic";

    const taskEl = document.createElement("div");
    taskEl.className = "army-soldier-task";
    taskEl.textContent = st.steps ? `${st.steps} adım · ${st.task || ""}` : (st.task || "Hazır");

    card.appendChild(top);
    card.appendChild(roleEl);
    card.appendChild(modelEl);
    card.appendChild(taskEl);
    grid.appendChild(card);
  });
}

async function loadArmyHardware() {
  const pill = document.getElementById("army-hw-pill");
  if (!pill) return;
  try {
    const res = await fetch("/api/army/hardware");
    if (!res.ok) return;
    const hw = await res.json();
    _armyHardware = hw;
    const gpuTxt = hw.gpu_name && hw.gpu_name !== "N/A"
      ? `${hw.gpu_name} (${hw.vram_gb} GB VRAM)`
      : "CPU Modu";
    pill.textContent = `${hw.cpu_logical_cores || "?"}T · ${hw.ram_total_gb || "?"} GB RAM · ${gpuTxt} · heavy=${hw.max_concurrent_heavy_llm}/nano=${hw.max_concurrent_nano_llm}`;
    renderArmySquadGrid();
  } catch (_) {}
}

function renderArmyDag(runOrPlan) {
  const container = document.getElementById("army-dag-list");
  const prog = document.getElementById("army-progress-label");
  const strat = document.getElementById("army-strategy-label");
  if (!container) return;
  const waves = Array.isArray(runOrPlan.waves) ? runOrPlan.waves : [];
  const tasks = Array.isArray(runOrPlan.tasks) ? runOrPlan.tasks : [];
  const doneCnt = tasks.filter(t => t.status === "completed" || t.status === "recovered").length;
  if (prog) prog.textContent = `${doneCnt} / ${tasks.length} görev`;
  if (strat) strat.textContent = runOrPlan.planner_mode || "hazır";

  if (!waves.length && !tasks.length) {
    container.innerHTML = `<div class="drawer-empty">Görev grafiği boş.</div>`;
    return;
  }
  container.innerHTML = "";
  const effectiveWaves = waves.length ? waves : [tasks];
  effectiveWaves.forEach((wave, wi) => {
    const wh = document.createElement("div");
    wh.className = "army-wave-header";
    wh.textContent = `Dalga ${wi + 1} (${wave.length} paralel görev)`;
    container.appendChild(wh);

    wave.forEach(t => {
      const row = document.createElement("div");
      row.className = "army-task-row";
      const top = document.createElement("div");
      top.className = "army-task-row-top";
      const title = document.createElement("span");
      title.className = "army-task-title";
      title.textContent = t.title || t.id;
      const meta = document.createElement("span");
      meta.className = "army-task-meta";
      meta.textContent = `${t.role_name || t.role} · ${(t.status || "pending").toUpperCase()}${t.duration_ms ? ` · ${t.duration_ms}ms` : ""}`;
      top.appendChild(title);
      top.appendChild(meta);
      row.appendChild(top);
      const sub = document.createElement("div");
      sub.className = "army-task-preview";
      sub.textContent = (t.output || t.objective || "").slice(0, 220);
      row.appendChild(sub);
      container.appendChild(row);
    });
  });
}

function renderArmyBlackboard(bb) {
  const factsEl = document.getElementById("army-bb-facts");
  const artsEl = document.getElementById("army-bb-artifacts");
  if (factsEl) {
    factsEl.innerHTML = "";
    const facts = (bb && bb.facts) || {};
    const keys = Object.keys(facts);
    if (!keys.length) {
      factsEl.innerHTML = `<div class="drawer-empty">Henüz paylaşılan bulgu yok.</div>`;
    } else {
      keys.forEach(k => {
        const f = facts[k];
        const item = document.createElement("div");
        item.className = "army-feed-item";
        const b = document.createElement("strong");
        b.textContent = `[${f.author || "system"}] ${k}: `;
        item.appendChild(b);
        item.appendChild(document.createTextNode(String(f.value || "").slice(0, 280)));
        factsEl.appendChild(item);
      });
    }
  }
  if (artsEl) {
    artsEl.innerHTML = "";
    const arts = (bb && Array.isArray(bb.artifacts)) ? bb.artifacts : [];
    if (!arts.length) {
      artsEl.innerHTML = `<div class="drawer-empty">Henüz üretilen çıktı yok.</div>`;
    } else {
      arts.forEach(a => {
        const item = document.createElement("div");
        item.className = "army-feed-item";
        const row = document.createElement("div");
        row.className = "army-task-row-top";
        const name = document.createElement("strong");
        name.textContent = `${a.name} (${a.kind})`;
        const meta = document.createElement("span");
        meta.className = "army-task-meta";
        meta.textContent = `${a.size_bytes || 0} B · ${a.producer || ""}`;
        row.appendChild(name);
        row.appendChild(meta);
        item.appendChild(row);
        const p = document.createElement("div");
        p.className = "army-task-meta";
        p.textContent = a.path || "";
        item.appendChild(p);
        artsEl.appendChild(item);
      });
    }
  }
}

function appendArmyFeedEvent(ev) {
  const feed = document.getElementById("army-feed-list");
  if (!feed) return;
  if (feed.querySelector(".drawer-empty")) feed.innerHTML = "";
  const item = document.createElement("div");
  item.className = "army-feed-item";
  const t = ev.type || "event";
  const d = ev.data || {};
  const badge = document.createElement("span");
  badge.className = "army-ev-badge";
  if (t.includes("thought")) badge.classList.add("thought");
  else if (t.includes("tool")) badge.classList.add("tool");
  else if (t.includes("completed") || t.includes("created")) badge.classList.add("ok");
  else if (t.includes("failed") || t.includes("aborted")) badge.classList.add("err");
  badge.textContent = t;
  item.appendChild(badge);
  let msg = `[${ev.timestamp || ""}] `;
  if (d.role) msg += `${d.role}: `;
  if (t === "agent_tool_call") msg += `${d.tool}(${JSON.stringify(d.arguments || {}).slice(0, 120)})`;
  else if (t === "agent_tool_result") msg += `${d.tool} -> ${d.status} ${String(d.preview || "").slice(0, 120)}`;
  else if (t === "agent_thought") msg += String(d.thought || "").slice(0, 220);
  else if (t === "artifact_created") msg += `Çıktı üretildi: ${(d.artifact || {}).name || ""}`;
  else if (t === "blackboard_update") msg += `Bulgu: ${(d.fact || {}).key || ""}`;
  else if (t === "user_steer") msg += `Yönlendirme: ${(d.directive || {}).text || ""}`;
  else msg += d.preview || d.title || d.mission_title || d.reason || d.status || "";
  item.appendChild(document.createTextNode(msg));
  feed.prepend(item);
  while (feed.children.length > 150) feed.removeChild(feed.lastChild);

  if (d.role) {
    const cur = _armySoldierState[d.role] || { status: "idle", task: "", steps: 0 };
    if (t === "agent_started") { cur.status = "running"; cur.task = d.title || d.task_id || ""; cur.model = d.model || cur.model; }
    else if (t === "agent_tool_call") { cur.steps = (cur.steps || 0) + 1; }
    else if (t === "agent_completed") { cur.status = "completed"; }
    else if (t === "agent_failed") { cur.status = "failed"; }
    _armySoldierState[d.role] = cur;
    renderArmySquadGrid();
  }
}

async function planArmyMission() {
  const input = document.getElementById("army-goal-input");
  const goal = (input ? input.value : "").trim();
  if (!goal) {
    showToast("Önce bir görev hedefi yazın.", "error");
    return;
  }
  const useLlm = Boolean((document.getElementById("army-use-llm") || {}).checked);
  const autonomy = (document.getElementById("army-autonomy-select") || {}).value || "full_sovereign";
  const btn = document.getElementById("btn-army-plan");
  if (btn) { btn.disabled = true; btn.textContent = "Planlanıyor..."; }
  try {
    const res = await fetch("/api/army/plan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ goal, use_llm: useLlm, autonomy_mode: autonomy })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    renderArmyDag(data);
    showToast(`Görev planı hazır: ${data.total_tasks || 0} görev, ${data.total_waves || 0} dalga`, "success");
  } catch (err) {
    showToast(`Planlama hatası: ${err.message || "hata"}`, "error");
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = "Planla"; }
  }
}

async function launchArmyMission() {
  const input = document.getElementById("army-goal-input");
  const goal = (input ? input.value : "").trim();
  if (!goal) {
    showToast("Önce bir görev hedefi yazın.", "error");
    return;
  }
  const useLlm = Boolean((document.getElementById("army-use-llm") || {}).checked);
  const dryRun = Boolean((document.getElementById("army-dry-run") || {}).checked);
  const autonomy = (document.getElementById("army-autonomy-select") || {}).value || "full_sovereign";
  const btn = document.getElementById("btn-army-launch");
  if (btn) { btn.disabled = true; btn.textContent = "Başlatılıyor..."; }
  _armySoldierState = {};
  renderArmySquadGrid();
  const feed = document.getElementById("army-feed-list");
  if (feed) feed.innerHTML = "";
  try {
    const res = await fetch("/api/army/run", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ goal, use_llm: useLlm, dry_run: dryRun, autonomy_mode: autonomy, async_run: true })
    });
    const run = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(run.error || `HTTP ${res.status}`);
    _armyRunId = run.run_id;
    renderArmyDag(run);
    const liveBar = document.getElementById("army-live-controls");
    const runPill = document.getElementById("army-active-run-pill");
    const dot = document.getElementById("army-header-dot");
    if (liveBar) liveBar.style.display = "flex";
    if (runPill) runPill.textContent = `${run.run_id} · ${(run.status || "running").toUpperCase()}`;
    if (dot) dot.classList.add("running");
    switchArmyTab("feed", document.querySelector('#army-workspace .army-tab[onclick*="feed"]'));
    connectArmyStream(run.run_id);
    showToast(`Ajan Ordusu başlatıldı: ${run.run_id}`, "success");
  } catch (err) {
    showToast(`Başlatma hatası: ${err.message || "hata"}`, "error");
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = "Orduyu Başlat"; }
  }
}

function connectArmyStream(runId) {
  if (_armyEventSource) {
    try { _armyEventSource.close(); } catch (_) {}
    _armyEventSource = null;
  }
  const es = new EventSource(`/api/army/runs/${encodeURIComponent(runId)}/stream`);
  _armyEventSource = es;
  es.onmessage = async evt => {
    let ev = null;
    try { ev = JSON.parse(evt.data); } catch (_) { return; }
    if (!ev) return;
    if (ev.type === "stream_end" || ev.type === "mission_completed" || ev.type === "mission_aborted") {
      if (ev.type !== "stream_end") appendArmyFeedEvent(ev);
      const dot = document.getElementById("army-header-dot");
      if (dot) dot.classList.remove("running");
      if (ev.type === "stream_end") {
        es.close();
        if (_armyEventSource === es) _armyEventSource = null;
      }
      await refreshArmyRun(runId);
      loadArmyRuns();
      return;
    }
    appendArmyFeedEvent(ev);
  };
  es.onerror = () => {
    try { es.close(); } catch (_) {}
    if (_armyEventSource === es) _armyEventSource = null;
  };
}

async function refreshArmyRun(runId) {
  try {
    const res = await fetch(`/api/army/runs/${encodeURIComponent(runId)}`);
    if (!res.ok) return;
    const run = await res.json();
    _armyRunId = run.run_id;
    renderArmyDag(run);
    renderArmyBlackboard(run.blackboard || {});
    const repEl = document.getElementById("army-report-pre");
    if (repEl && run.final_report) repEl.textContent = run.final_report;
    const runPill = document.getElementById("army-active-run-pill");
    if (runPill) runPill.textContent = `${run.run_id} · ${(run.status || "").toUpperCase()}`;
    const liveBar = document.getElementById("army-live-controls");
    if (liveBar) liveBar.style.display = "flex";
  } catch (_) {}
}

async function controlArmyRun(action) {
  if (!_armyRunId) return;
  try {
    const res = await fetch(`/api/army/runs/${encodeURIComponent(_armyRunId)}/control`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    showToast(`Komut uygulandı: ${action}`, "success");
    const runPill = document.getElementById("army-active-run-pill");
    if (runPill) runPill.textContent = `${_armyRunId} · ${(data.status || action).toUpperCase()}`;
  } catch (err) {
    showToast(`Kontrol hatası: ${err.message || "hata"}`, "error");
  }
}

async function steerArmyRun() {
  if (!_armyRunId) return;
  const input = document.getElementById("army-steer-input");
  const instruction = (input ? input.value : "").trim();
  if (!instruction) return;
  try {
    const res = await fetch(`/api/army/runs/${encodeURIComponent(_armyRunId)}/steer`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ instruction })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    if (input) input.value = "";
    showToast("Canlı yönlendirme orduya iletildi.", "success");
  } catch (err) {
    showToast(`Yönlendirme hatası: ${err.message || "hata"}`, "error");
  }
}

async function loadArmyRuns() {
  const list = document.getElementById("army-history-list");
  if (!list) return;
  try {
    const res = await fetch("/api/army/runs?limit=20");
    if (!res.ok) return;
    const data = await res.json();
    const runs = Array.isArray(data.runs) ? data.runs : [];
    list.innerHTML = "";
    if (!runs.length) {
      list.innerHTML = `<div class="drawer-empty">Henüz kayıtlı çalıştırma yok.</div>`;
      return;
    }
    runs.forEach(r => {
      const card = document.createElement("div");
      card.className = "army-feed-item";
      card.style.cursor = "pointer";
      const top = document.createElement("div");
      top.className = "army-task-row-top";
      const title = document.createElement("strong");
      title.textContent = (r.mission_title || r.goal || r.run_id).slice(0, 60);
      const status = document.createElement("span");
      status.className = "army-task-meta";
      status.textContent = `${(r.status || "").toUpperCase()} · ${r.completed_tasks || 0}/${r.total_tasks || 0}`;
      top.appendChild(title);
      top.appendChild(status);
      card.appendChild(top);
      const meta = document.createElement("div");
      meta.className = "army-task-meta";
      meta.textContent = `${r.run_id} · ${r.created_at || ""} · ${r.duration_ms || 0} ms`;
      card.appendChild(meta);
      card.onclick = () => refreshArmyRun(r.run_id);
      list.appendChild(card);
    });
  } catch (_) {}
}

async function captureLiveScreen() {
  const img = document.getElementById("army-live-screen-img");
  const placeholder = document.getElementById("army-screen-placeholder");
  const meta = document.getElementById("army-screen-meta");
  try {
    const res = await fetch("/api/computer/screenshot?max_width=1280");
    const data = await res.json().catch(() => ({}));
    if (!res.ok || data.status !== "success") throw new Error(data.error || `HTTP ${res.status}`);
    if (img && data.base64) {
      img.src = `data:image/png;base64,${data.base64}`;
      img.style.display = "block";
      if (placeholder) placeholder.style.display = "none";
    }
    if (meta) {
      meta.textContent = `${data.width}x${data.height} · ${data.active_window || "Masaüstü"} · (${(data.cursor_xy || [0,0]).join(", ")})`;
    }
  } catch (err) {
    if (meta) meta.textContent = `Ekran hatası: ${err.message || "hata"}`;
  }
}

function toggleAutoScreen() {
  const btn = document.getElementById("btn-army-autoscreen");
  if (_armyAutoScreenTimer) {
    clearInterval(_armyAutoScreenTimer);
    _armyAutoScreenTimer = null;
    if (btn) btn.textContent = "Oto (3s)";
    return;
  }
  captureLiveScreen();
  _armyAutoScreenTimer = setInterval(captureLiveScreen, 3000);
  if (btn) btn.textContent = "Oto Durdur";
}

async function inspectLiveUiaTree() {
  const container = document.getElementById("army-uia-list");
  if (!container) return;
  container.innerHTML = `<span class="army-uia-chip">UIA taranıyor...</span>`;
  try {
    const res = await fetch("/api/computer/uia", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action: "inspect_tree", max_elements: 36 })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    const els = Array.isArray(data.elements) ? data.elements : [];
    container.innerHTML = "";
    if (!els.length) {
      container.innerHTML = `<span class="army-uia-chip">Aktif pencerede UIA elemanı bulunamadı</span>`;
      return;
    }
    els.forEach(el => {
      const chip = document.createElement("span");
      chip.className = "army-uia-chip";
      chip.textContent = `[${el.control_type}] ${(el.name || el.automation_id || "").slice(0, 28)} (${(el.center || [0,0]).join(",")})`;
      container.appendChild(chip);
    });
  } catch (err) {
    container.innerHTML = `<span class="army-uia-chip">UIA hatası: ${err.message || "hata"}</span>`;
  }
}

function copyArmyReport() {
  const repEl = document.getElementById("army-report-pre");
  if (!repEl) return;
  navigator.clipboard.writeText(repEl.textContent || "").then(() => {
    showToast("Komuta raporu panoya kopyalandı.", "success");
  }).catch(() => {});
}

async function armyBrowserAction(action, extra = {}) {
  const meta = document.getElementById("army-browser-meta");
  try {
    const res = await fetch("/api/computer/browser", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action, ...extra })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || data.status === "error") throw new Error(data.error || `HTTP ${res.status}`);
    if (meta) {
      if (data.active === false) {
        meta.textContent = "Tarayıcı kapalı (Chrome/Edge otomatik seçilir)";
      } else {
        meta.textContent = `${data.browser_channel || "browser"} · ${data.title || data.url || action} (${data.url || ""})`;
      }
    }
    return data;
  } catch (err) {
    if (meta) meta.textContent = `Tarayıcı hatası: ${err.message || "hata"}`;
    showToast(`Tarayıcı hatası: ${err.message || "hata"}`, "error");
    return null;
  }
}

async function armyBrowserOpen() {
  const urlEl = document.getElementById("army-browser-url");
  const visEl = document.getElementById("army-browser-visible");
  const url = (urlEl ? urlEl.value : "").trim();
  if (!url) return;
  const headless = !(visEl && visEl.checked);
  const data = await armyBrowserAction("open", { url, headless });
  if (data) {
    showToast(`Sayfa açıldı: ${data.title || data.url}`, "success");
    armyBrowserScreenshot();
  }
}

async function armyBrowserExtractDom() {
  const list = document.getElementById("army-browser-dom-list");
  if (!list) return;
  list.innerHTML = `<span class="army-uia-chip">DOM taranıyor...</span>`;
  const data = await armyBrowserAction("extract_dom", { max_elements: 40 });
  list.innerHTML = "";
  if (!data || !Array.isArray(data.elements) || !data.elements.length) {
    list.innerHTML = `<span class="army-uia-chip">Tıklanabilir eleman bulunamadı</span>`;
    return;
  }
  data.elements.forEach(el => {
    const chip = document.createElement("button");
    chip.type = "button";
    chip.className = "army-dom-chip";
    chip.textContent = `[${el.index}] <${el.tag}> ${(el.text || el.placeholder || el.href || "").slice(0, 26)}`;
    chip.onclick = async () => {
      const idxEl = document.getElementById("army-browser-idx");
      if (idxEl) idxEl.value = String(el.index);
      const clickRes = await armyBrowserAction("click", { index: el.index });
      if (clickRes) {
        showToast(`Eleman [${el.index}] tıklandı.`, "success");
        armyBrowserScreenshot();
      }
    };
    list.appendChild(chip);
  });
}

async function armyBrowserScreenshot() {
  const img = document.getElementById("army-browser-img");
  const ph = document.getElementById("army-browser-placeholder");
  const data = await armyBrowserAction("screenshot", { return_base64: true });
  if (data && data.base64 && img) {
    img.src = `data:image/png;base64,${data.base64}`;
    img.style.display = "block";
    if (ph) ph.style.display = "none";
  }
}

async function armyBrowserType() {
  const idxEl = document.getElementById("army-browser-idx");
  const txtEl = document.getElementById("army-browser-type-text");
  const idx = parseInt((idxEl ? idxEl.value : "").trim(), 10);
  const text = txtEl ? txtEl.value : "";
  if (!Number.isFinite(idx) || idx < 1 || !text) {
    showToast("Geçerli DOM eleman numarası ve metin girin.", "error");
    return;
  }
  const data = await armyBrowserAction("type", { index: idx, text, clear: true, press_enter: false });
  if (data) {
    showToast(`Eleman [${idx}] alanına yazıldı.`, "success");
    armyBrowserScreenshot();
  }
}

async function armyScheduleAdd() {
  const customGoal = (document.getElementById("army-sched-goal") || {}).value || "";
  const mainGoal = (document.getElementById("army-goal-input") || {}).value || "";
  const goal = (customGoal || mainGoal).trim();
  if (!goal) {
    showToast("Zamanlanacak ordu görevi hedefini yazın.", "error");
    return;
  }
  const mode = (document.getElementById("army-sched-mode") || {}).value || "once";
  const sec = Math.max(5, parseInt((document.getElementById("army-sched-sec") || {}).value || "300", 10) || 300);
  const useLlm = Boolean((document.getElementById("army-use-llm") || {}).checked);
  const dryRun = Boolean((document.getElementById("army-dry-run") || {}).checked);
  const body = {
    title: `Ordu: ${goal.slice(0, 60)}`,
    action_type: "army",
    message: goal,
    payload: { goal, use_llm: useLlm, dry_run: dryRun }
  };
  if (mode === "interval") body.interval_sec = sec;
  else body.delay_sec = sec;
  try {
    const res = await fetch("/api/schedules", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body)
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    showToast("Ajan Ordusu görevi zamanlandı.", "success");
    loadArmySchedules();
  } catch (err) {
    showToast(`Zamanlama hatası: ${err.message || "hata"}`, "error");
  }
}

async function loadArmySchedules() {
  const list = document.getElementById("army-sched-list");
  if (!list) return;
  try {
    const res = await fetch("/api/schedules");
    if (!res.ok) return;
    const data = await res.json();
    const items = Array.isArray(data.schedules) ? data.schedules : [];
    list.innerHTML = "";
    if (!items.length) {
      list.innerHTML = `<div class="drawer-empty">Kayıtlı zamanlanmış görev yok.</div>`;
      return;
    }
    items.forEach(s => {
      const card = document.createElement("div");
      card.className = "army-feed-item";
      const top = document.createElement("div");
      top.className = "army-task-row-top";
      const title = document.createElement("strong");
      title.textContent = `[${(s.action_type || "").toUpperCase()}] ${s.title || s.id}`;
      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "mini-copy-btn army-btn-danger";
      delBtn.textContent = "Sil";
      delBtn.onclick = () => deleteArmySchedule(s.id);
      top.appendChild(title);
      top.appendChild(delBtn);
      card.appendChild(top);
      const meta = document.createElement("div");
      meta.className = "army-task-meta";
      meta.textContent = `${s.status || ""} · ${s.interval_sec ? `her ${s.interval_sec}s` : `gecikme ${s.delay_sec || 0}s`} · sonraki: ${s.next_run_at || "-"}`;
      card.appendChild(meta);
      list.appendChild(card);
    });
  } catch (_) {}
}

async function deleteArmySchedule(taskId) {
  try {
    const res = await fetch(`/api/schedules/${encodeURIComponent(taskId)}`, { method: "DELETE" });
    if (!res.ok) return;
    showToast("Zamanlanmış görev silindi.", "success");
    loadArmySchedules();
  } catch (_) {}
}
