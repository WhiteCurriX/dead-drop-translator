/* =====================================================================
   DEAD-DROP TRANSLATOR — app.js
   AES-256-GCM (PBKDF2-SHA256, 100k) + esteganografía LSB RGB en PNG.
   100% client-side. Ningún dato sale del dispositivo (salvo la petición
   opcional de 16 bytes de semilla artística a random.org).
   ===================================================================== */
(function (root) {
  'use strict';

  /* ------------------------------------------------------------------ */
  /* 1. CONSTANTES DEL PROTOCOLO                                         */
  /* ------------------------------------------------------------------ */
  const MAGIC = 'DD01';
  const MAGIC_LEN = 4;
  const SALT_LEN = 16;
  const IV_LEN = 12;
  const LENGTH_LEN = 4;
  const HEADER_LEN = MAGIC_LEN + SALT_LEN + IV_LEN + LENGTH_LEN; // 36 bytes
  const PBKDF2_ITERATIONS = 100000;
  const GCM_TAG_LEN = 16;
  const CARRIER_SIZE = 600;
  const MAX_UPLOAD_SIDE = 2048;
  const RANDOM_ORG_URL = 'https://www.random.org/integers/?num=16&min=0&max=255&col=1&base=10&format=plain&rnd=new';
  const ENTROPY_TIMEOUT_MS = 1500;

  const enc = new TextEncoder();
  const dec = new TextDecoder('utf-8', { fatal: true });

  /* ------------------------------------------------------------------ */
  /* 2. CRIPTOGRAFÍA (Web Crypto API)                                    */
  /* ------------------------------------------------------------------ */
  function getSubtle() {
    const c = root.crypto;
    if (!c || !c.subtle) {
      throw new Error('Web Crypto no disponible: abre la página por HTTPS o localhost.');
    }
    return c.subtle;
  }

  function randomBytes(n) {
    const out = new Uint8Array(n);
    root.crypto.getRandomValues(out);
    return out;
  }

  /** Deriva una clave AES-GCM de 256 bits con PBKDF2-SHA256 (100.000 iteraciones). */
  async function deriveKey(password, salt) {
    const subtle = getSubtle();
    const baseKey = await subtle.importKey('raw', enc.encode(password), { name: 'PBKDF2' }, false, ['deriveKey']);
    return subtle.deriveKey(
      { name: 'PBKDF2', salt: salt, iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  /**
   * Cifra y empaqueta:
   * [MAGIC "DD01" (4)] + [SALT (16)] + [IV (12)] + [PAYLOAD_LENGTH (4, Uint32 BE)] + [CIPHERTEXT]
   */
  async function encryptAndPack(plaintext, password) {
    const salt = randomBytes(SALT_LEN);
    const iv = randomBytes(IV_LEN);
    const key = await deriveKey(password, salt);
    const cipherBuf = await getSubtle().encrypt({ name: 'AES-GCM', iv: iv }, key, enc.encode(plaintext));
    const ciphertext = new Uint8Array(cipherBuf);

    const packet = new Uint8Array(HEADER_LEN + ciphertext.length);
    packet.set(enc.encode(MAGIC), 0);
    packet.set(salt, MAGIC_LEN);
    packet.set(iv, MAGIC_LEN + SALT_LEN);
    new DataView(packet.buffer).setUint32(MAGIC_LEN + SALT_LEN + IV_LEN, ciphertext.length, false);
    packet.set(ciphertext, HEADER_LEN);
    return packet;
  }

  /** Lee la cabecera de 36 bytes. Devuelve null si el MAGIC no coincide. */
  function parseHeader(header) {
    if (!header || header.length < HEADER_LEN) return null;
    const magic = String.fromCharCode(header[0], header[1], header[2], header[3]);
    if (magic !== MAGIC) return null;
    const dv = new DataView(header.buffer, header.byteOffset, header.byteLength);
    return {
      salt: header.slice(MAGIC_LEN, MAGIC_LEN + SALT_LEN),
      iv: header.slice(MAGIC_LEN + SALT_LEN, MAGIC_LEN + SALT_LEN + IV_LEN),
      length: dv.getUint32(MAGIC_LEN + SALT_LEN + IV_LEN, false)
    };
  }

  /** Descifra. Lanza un Error con name 'OperationError' si la clave es incorrecta. */
  async function decryptPayload(ciphertext, password, salt, iv) {
    const key = await deriveKey(password, salt);
    const plainBuf = await getSubtle().decrypt({ name: 'AES-GCM', iv: iv }, key, ciphertext);
    return dec.decode(plainBuf);
  }

  function estimatePacketBytes(text) {
    return HEADER_LEN + enc.encode(text).length + GCM_TAG_LEN;
  }

  /* ------------------------------------------------------------------ */
  /* 3. ESTEGANOGRAFÍA LSB (canales R, G, B — Alpha forzado a 255)       */
  /* ------------------------------------------------------------------ */
  function capacityBits(width, height) {
    return width * height * 3;
  }

  /**
   * Inyecta los bytes (MSB primero) en el LSB de R, G y B.
   * Fuerza data[i + 3] = 255 en TODOS los píxeles para evitar la
   * premultiplicación de alpha del navegador, que corrompería los LSB.
   */
  function embedBytes(data, width, height, bytes) {
    const totalBits = bytes.length * 8;
    if (capacityBits(width, height) < totalBits) {
      const err = new Error('CAPACITY');
      err.code = 'CAPACITY';
      err.needed = totalBits;
      err.available = capacityBits(width, height);
      throw err;
    }
    let bitIndex = 0;
    for (let i = 0; i < data.length; i += 4) {
      data[i + 3] = 255;
      for (let c = 0; c < 3; c++) {
        if (bitIndex < totalBits) {
          const bit = (bytes[bitIndex >> 3] >> (7 - (bitIndex & 7))) & 1;
          data[i + c] = (data[i + c] & 0xFE) | bit;
          bitIndex++;
        }
      }
    }
    return data;
  }

  /** Extrae `byteCount` bytes empezando en el byte `byteOffset` del flujo oculto. */
  function extractBytes(data, byteOffset, byteCount) {
    const out = new Uint8Array(byteCount);
    const startBit = byteOffset * 8;
    const endBit = startBit + byteCount * 8;
    for (let bit = startBit; bit < endBit; bit++) {
      const pixel = Math.floor(bit / 3);
      const channel = bit % 3;
      const idx = pixel * 4 + channel; // salta el canal Alpha (i + 3)
      if (idx >= data.length) throw new Error('OUT_OF_RANGE');
      const local = bit - startBit;
      out[local >> 3] |= (data[idx] & 1) << (7 - (local & 7));
    }
    return out;
  }

  /* ------------------------------------------------------------------ */
  /* 4. ENTROPÍA + ARTE GENERATIVO                                       */
  /* ------------------------------------------------------------------ */
  async function fetchEntropy() {
    const local = randomBytes(16);
    if (typeof fetch !== 'function' || typeof AbortController === 'undefined') {
      return { seed: local, source: 'crypto.getRandomValues()' };
    }
    const ctrl = new AbortController();
    const timer = setTimeout(function () { ctrl.abort(); }, ENTROPY_TIMEOUT_MS);
    try {
      const res = await fetch(RANDOM_ORG_URL, { signal: ctrl.signal, cache: 'no-store', credentials: 'omit' });
      if (!res.ok) throw new Error('HTTP ' + res.status);
      const nums = (await res.text()).trim().split(/\s+/).map(Number);
      if (nums.length !== 16 || nums.some(function (n) { return !Number.isInteger(n) || n < 0 || n > 255; })) {
        throw new Error('Respuesta inválida');
      }
      // Mezcla con entropía local: la portadora es única aunque random.org repitiera.
      const seed = new Uint8Array(16);
      for (let i = 0; i < 16; i++) seed[i] = nums[i] ^ local[i];
      return { seed: seed, source: 'random.org ⊕ crypto' };
    } catch (_) {
      return { seed: local, source: 'crypto.getRandomValues() (fallback)' };
    } finally {
      clearTimeout(timer);
    }
  }

  /** PRNG sfc32 sembrado con 16 bytes (determinista para la semilla). */
  function makeRng(seed) {
    const dv = new DataView(seed.buffer, seed.byteOffset, 16);
    let a = dv.getUint32(0), b = dv.getUint32(4), c = dv.getUint32(8), d = dv.getUint32(12);
    return function () {
      a >>>= 0; b >>>= 0; c >>>= 0; d >>>= 0;
      let t = (a + b) | 0;
      a = b ^ (b >>> 9);
      b = (c + (c << 3)) | 0;
      c = (c << 21) | (c >>> 11);
      d = (d + 1) | 0;
      t = (t + d) | 0;
      c = (c + t) | 0;
      return (t >>> 0) / 4294967296;
    };
  }

  function drawGenerativeArt(ctx, seed) {
    const S = CARRIER_SIZE;
    const rnd = makeRng(seed);
    const pick = function (arr) { return arr[Math.floor(rnd() * arr.length)]; };
    const palettes = [
      ['#00ff66', '#ffb000', '#00e5ff'],
      ['#ff3b30', '#ffb000', '#f2f2f2'],
      ['#00ff66', '#8a5cff', '#ff2d95'],
      ['#00e5ff', '#ffb000', '#ff3b30'],
      ['#b6ff00', '#00ff66', '#ffffff']
    ];
    const pal = pick(palettes);
    const hue = Math.floor(rnd() * 360);

    // Fondo oscuro con degradado radial
    const bg = ctx.createRadialGradient(S * (0.3 + rnd() * 0.4), S * (0.3 + rnd() * 0.4), 20, S / 2, S / 2, S * 0.8);
    bg.addColorStop(0, 'hsl(' + hue + ', 30%, 11%)');
    bg.addColorStop(1, 'hsl(' + ((hue + 40) % 360) + ', 25%, 4%)');
    ctx.fillStyle = bg;
    ctx.fillRect(0, 0, S, S);

    // Campo de ruido suave (suma de senos) → curvas topográficas
    const waves = [];
    for (let k = 0; k < 5; k++) {
      waves.push({ fx: 0.004 + rnd() * 0.012, fy: 0.004 + rnd() * 0.012, p: rnd() * Math.PI * 2, a: 0.4 + rnd() });
    }
    const field = function (x, y) {
      let v = 0;
      for (let k = 0; k < waves.length; k++) {
        const w = waves[k];
        v += Math.sin(x * w.fx + w.p) * Math.cos(y * w.fy - w.p * 0.7) * w.a;
      }
      return v;
    };
    const lines = 26 + Math.floor(rnd() * 14);
    ctx.lineWidth = 1;
    for (let l = 0; l < lines; l++) {
      const baseY = (l / lines) * S * 1.2 - S * 0.1;
      ctx.beginPath();
      for (let x = 0; x <= S; x += 4) {
        const y = baseY + field(x, baseY) * 38;
        if (x === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
      }
      ctx.strokeStyle = l % 6 === 0 ? hexA(pal[0], 0.55) : hexA(pal[0], 0.13);
      ctx.stroke();
    }

    // Retícula de radar
    const cx = S * (0.35 + rnd() * 0.3);
    const cy = S * (0.35 + rnd() * 0.3);
    const rMax = S * (0.28 + rnd() * 0.12);
    ctx.strokeStyle = hexA(pal[1], 0.45);
    for (let r = 1; r <= 4; r++) {
      ctx.beginPath();
      ctx.arc(cx, cy, (rMax * r) / 4, 0, Math.PI * 2);
      ctx.setLineDash(r % 2 ? [] : [4, 6]);
      ctx.stroke();
    }
    ctx.setLineDash([]);
    for (let a = 0; a < 12; a++) {
      const ang = (a / 12) * Math.PI * 2;
      ctx.beginPath();
      ctx.moveTo(cx + Math.cos(ang) * rMax * 0.95, cy + Math.sin(ang) * rMax * 0.95);
      ctx.lineTo(cx + Math.cos(ang) * rMax * 1.05, cy + Math.sin(ang) * rMax * 1.05);
      ctx.stroke();
    }
    ctx.beginPath();
    ctx.moveTo(cx - rMax, cy); ctx.lineTo(cx + rMax, cy);
    ctx.moveTo(cx, cy - rMax); ctx.lineTo(cx, cy + rMax);
    ctx.strokeStyle = hexA(pal[1], 0.25);
    ctx.stroke();

    // Barrido del radar
    const sweep = rnd() * Math.PI * 2;
    const grad = ctx.createRadialGradient(cx, cy, 0, cx, cy, rMax);
    grad.addColorStop(0, hexA(pal[1], 0.35));
    grad.addColorStop(1, hexA(pal[1], 0));
    ctx.fillStyle = grad;
    ctx.beginPath();
    ctx.moveTo(cx, cy);
    ctx.arc(cx, cy, rMax, sweep, sweep + 0.6);
    ctx.closePath();
    ctx.fill();

    // Contactos (blips)
    const blips = 3 + Math.floor(rnd() * 5);
    for (let i = 0; i < blips; i++) {
      const ang = rnd() * Math.PI * 2;
      const dist = rnd() * rMax * 0.9;
      const bx = cx + Math.cos(ang) * dist;
      const by = cy + Math.sin(ang) * dist;
      ctx.fillStyle = pal[1];
      ctx.shadowColor = pal[1];
      ctx.shadowBlur = 10;
      ctx.beginPath();
      ctx.arc(bx, by, 2 + rnd() * 2, 0, Math.PI * 2);
      ctx.fill();
    }
    ctx.shadowBlur = 0;

    // Geometría minimalista
    const shapes = 4 + Math.floor(rnd() * 5);
    for (let i = 0; i < shapes; i++) {
      const x = rnd() * S;
      const y = rnd() * S;
      const size = 14 + rnd() * 70;
      ctx.save();
      ctx.translate(x, y);
      ctx.rotate(rnd() * Math.PI);
      ctx.strokeStyle = hexA(pal[2], 0.6);
      ctx.lineWidth = 1.2;
      const kind = Math.floor(rnd() * 3);
      ctx.beginPath();
      if (kind === 0) {
        ctx.rect(-size / 2, -size / 2, size, size);
      } else if (kind === 1) {
        ctx.moveTo(0, -size / 2); ctx.lineTo(size / 2, size / 2); ctx.lineTo(-size / 2, size / 2); ctx.closePath();
      } else {
        ctx.moveTo(-size / 2, 0); ctx.lineTo(size / 2, 0);
        ctx.moveTo(0, -size / 2); ctx.lineTo(0, size / 2);
      }
      ctx.stroke();
      ctx.restore();
    }

    // Marco técnico y rótulos
    ctx.strokeStyle = 'rgba(255,255,255,0.12)';
    ctx.strokeRect(14.5, 14.5, S - 29, S - 29);
    ctx.fillStyle = hexA(pal[0], 0.7);
    ctx.font = '11px "JetBrains Mono", "Courier New", monospace';
    const hex = Array.prototype.map.call(seed.slice(0, 4), function (b) { return b.toString(16).padStart(2, '0'); }).join('').toUpperCase();
    ctx.fillText('DD-01 // SEED ' + hex, 24, S - 24);
    ctx.fillText('LAT ' + (rnd() * 90).toFixed(4) + '  LON ' + (rnd() * 180).toFixed(4), 24, 34);
    ctx.textAlign = 'right';
    ctx.fillText('FREQ ' + (3000 + rnd() * 27000).toFixed(1) + ' kHz', S - 24, 34);
    ctx.textAlign = 'left';

    // Grano: textura natural que además disimula los LSB modificados
    const img = ctx.getImageData(0, 0, S, S);
    const d = img.data;
    for (let i = 0; i < d.length; i += 4) {
      const n = (rnd() - 0.5) * 14;
      d[i] = clamp255(d[i] + n);
      d[i + 1] = clamp255(d[i + 1] + n);
      d[i + 2] = clamp255(d[i + 2] + n);
      d[i + 3] = 255;
    }
    ctx.putImageData(img, 0, 0);
  }

  function hexA(hex, alpha) {
    const n = parseInt(hex.slice(1), 16);
    return 'rgba(' + ((n >> 16) & 255) + ',' + ((n >> 8) & 255) + ',' + (n & 255) + ',' + alpha + ')';
  }
  function clamp255(v) { return v < 0 ? 0 : v > 255 ? 255 : v | 0; }

  /* ------------------------------------------------------------------ */
  /* 5. SÍNTESIS DE SONIDO (Web Audio API, sin archivos externos)        */
  /* ------------------------------------------------------------------ */
  const Sound = {
    enabled: true,
    ctx: null,
    ensure: function () {
      if (!this.enabled) return null;
      const AC = root.AudioContext || root.webkitAudioContext;
      if (!AC) return null;
      if (!this.ctx) this.ctx = new AC();
      if (this.ctx.state === 'suspended') this.ctx.resume();
      return this.ctx;
    },
    /** Clic mecánico: ráfaga de ruido filtrada + golpe de onda cuadrada. */
    click: function () {
      const ac = this.ensure(); if (!ac) return;
      const t = ac.currentTime;
      const len = Math.floor(ac.sampleRate * 0.03);
      const buf = ac.createBuffer(1, len, ac.sampleRate);
      const ch = buf.getChannelData(0);
      for (let i = 0; i < len; i++) ch[i] = (Math.random() * 2 - 1) * Math.pow(1 - i / len, 4);
      const noise = ac.createBufferSource(); noise.buffer = buf;
      const bp = ac.createBiquadFilter(); bp.type = 'bandpass'; bp.frequency.value = 2400; bp.Q.value = 1.2;
      const g1 = ac.createGain(); g1.gain.value = 0.5;
      noise.connect(bp).connect(g1).connect(ac.destination);
      noise.start(t);

      const osc = ac.createOscillator(); osc.type = 'square';
      osc.frequency.setValueAtTime(180, t);
      osc.frequency.exponentialRampToValueAtTime(60, t + 0.05);
      const g2 = ac.createGain();
      g2.gain.setValueAtTime(0.12, t);
      g2.gain.exponentialRampToValueAtTime(0.0001, t + 0.06);
      osc.connect(g2).connect(ac.destination);
      osc.start(t); osc.stop(t + 0.07);
    },
    /** Pulso agudo de confirmación (doble tono). */
    confirm: function () {
      const ac = this.ensure(); if (!ac) return;
      const t = ac.currentTime;
      [[1320, 0], [1760, 0.09]].forEach(function (p) {
        const osc = ac.createOscillator(); osc.type = 'sine'; osc.frequency.value = p[0];
        const g = ac.createGain();
        g.gain.setValueAtTime(0.0001, t + p[1]);
        g.gain.exponentialRampToValueAtTime(0.22, t + p[1] + 0.01);
        g.gain.exponentialRampToValueAtTime(0.0001, t + p[1] + 0.12);
        osc.connect(g).connect(ac.destination);
        osc.start(t + p[1]); osc.stop(t + p[1] + 0.14);
      });
    },
    /** Zumbido grave de error. */
    error: function () {
      const ac = this.ensure(); if (!ac) return;
      const t = ac.currentTime;
      const osc = ac.createOscillator(); osc.type = 'sawtooth';
      osc.frequency.setValueAtTime(95, t);
      osc.frequency.linearRampToValueAtTime(70, t + 0.45);
      const lfo = ac.createOscillator(); lfo.frequency.value = 18;
      const lfoGain = ac.createGain(); lfoGain.gain.value = 0.08;
      const lp = ac.createBiquadFilter(); lp.type = 'lowpass'; lp.frequency.value = 600;
      const g = ac.createGain();
      g.gain.setValueAtTime(0.0001, t);
      g.gain.exponentialRampToValueAtTime(0.25, t + 0.02);
      g.gain.setValueAtTime(0.25, t + 0.35);
      g.gain.exponentialRampToValueAtTime(0.0001, t + 0.5);
      lfo.connect(lfoGain).connect(g.gain);
      osc.connect(lp).connect(g).connect(ac.destination);
      osc.start(t); lfo.start(t); osc.stop(t + 0.52); lfo.stop(t + 0.52);
    },
    /** Tick muy suave al teclear (telégrafo). */
    tick: function (freq) {
      const ac = this.ensure(); if (!ac) return;
      const t = ac.currentTime;
      const osc = ac.createOscillator(); osc.type = 'triangle'; osc.frequency.value = freq;
      const g = ac.createGain();
      g.gain.setValueAtTime(0.04, t);
      g.gain.exponentialRampToValueAtTime(0.0001, t + 0.04);
      osc.connect(g).connect(ac.destination);
      osc.start(t); osc.stop(t + 0.05);
    }
  };

  /* ------------------------------------------------------------------ */
  /* API pura exportable (para tests en Node)                            */
  /* ------------------------------------------------------------------ */
  const DD = {
    MAGIC: MAGIC, HEADER_LEN: HEADER_LEN, PBKDF2_ITERATIONS: PBKDF2_ITERATIONS,
    deriveKey: deriveKey, encryptAndPack: encryptAndPack, parseHeader: parseHeader,
    decryptPayload: decryptPayload, estimatePacketBytes: estimatePacketBytes,
    capacityBits: capacityBits, embedBytes: embedBytes, extractBytes: extractBytes,
    makeRng: makeRng
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = DD;
  }
  if (typeof document === 'undefined') return; // Entorno sin DOM (tests)

  /* ------------------------------------------------------------------ */
  /* 6. INTERFAZ                                                         */
  /* ------------------------------------------------------------------ */
  const $ = function (id) { return document.getElementById(id); };
  const reducedMotion = root.matchMedia('(prefers-reduced-motion: reduce)');

  const ui = {
    body: document.body,
    modeSwitch: $('modeSwitch'), labelTx: $('labelTx'), labelRx: $('labelRx'),
    btnAudio: $('btnAudio'), audioLed: $('audioLed'), audioLabel: $('audioLabel'),
    scope: $('scope'), scopeWrap: $('scopeWrap'), dropZone: $('dropZone'), dropText: $('dropText'),
    rxFile: $('rxFile'), readFreq: $('readFreq'), readAmp: $('readAmp'), readBytes: $('readBytes'),
    panelTx: $('panelTx'), panelRx: $('panelRx'),
    txMessage: $('txMessage'), txPassword: $('txPassword'),
    carrierCanvas: $('carrierCanvas'), carrierEmpty: $('carrierEmpty'),
    btnGenerate: $('btnGenerate'), genLed: $('genLed'), carrierUpload: $('carrierUpload'),
    entropySource: $('entropySource'), capacityFill: $('capacityFill'), capacityReadout: $('capacityReadout'),
    btnEncode: $('btnEncode'), txLed: $('txLed'),
    rxFileInfo: $('rxFileInfo'), rxPassword: $('rxPassword'), btnDecode: $('btnDecode'), rxLed: $('rxLed'),
    rxOutput: $('rxOutput'), btnCopy: $('btnCopy'),
    statusLed: $('statusLed'), statusLine: $('statusLine')
  };

  const state = {
    mode: 'tx',
    hasCarrier: false,
    rxImageData: null,
    rxBitmap: null,
    busy: false,
    lastPlaintext: '',
    typingTimer: null
  };

  const carrierCtx = ui.carrierCanvas.getContext('2d', { willReadFrequently: true });

  /* ---------- Estado / feedback ---------- */
  function setStatus(msg, kind) {
    ui.statusLine.textContent = msg;
    const footer = ui.statusLine.parentElement;
    footer.classList.toggle('is-error', kind === 'error');
    footer.classList.toggle('is-ok', kind === 'ok');
    ui.statusLed.className = 'led is-on ' + (kind === 'error' ? 'led--red' : kind === 'busy' ? 'led--amber is-blink' : 'led--green');
  }

  function setLed(el, on, blink) {
    el.classList.toggle('is-on', !!on);
    el.classList.toggle('is-blink', !!blink);
  }

  function flashPress(btn) {
    btn.classList.add('is-pressed');
    setTimeout(function () { btn.classList.remove('is-pressed'); }, 120);
  }

  /* ---------- Cambio de modo ---------- */
  function setMode(mode) {
    if (mode === state.mode) return;
    state.mode = mode;
    ui.body.dataset.mode = mode;
    ui.modeSwitch.setAttribute('aria-checked', String(mode === 'rx'));
    ui.panelTx.hidden = mode !== 'tx';
    ui.panelRx.hidden = mode !== 'rx';
    Scope.reset();
    Sound.click();
    setStatus(mode === 'tx'
      ? 'MODO TX · ESCRIBE, CIFRA E INYECTA EN UNA PORTADORA'
      : 'MODO RX · SUELTA UN PNG INTERCEPTADO EN EL OSCILOSCOPIO');
  }

  ui.modeSwitch.addEventListener('click', function () { setMode(state.mode === 'tx' ? 'rx' : 'tx'); });
  ui.labelTx.addEventListener('click', function () { setMode('tx'); });
  ui.labelRx.addEventListener('click', function () { setMode('rx'); });

  /* ---------- Audio ---------- */
  ui.btnAudio.addEventListener('click', function () {
    Sound.enabled = !Sound.enabled;
    ui.btnAudio.setAttribute('aria-pressed', String(Sound.enabled));
    ui.audioLabel.textContent = 'AUDIO: ' + (Sound.enabled ? 'ON' : 'OFF');
    setLed(ui.audioLed, Sound.enabled);
    if (Sound.enabled) Sound.click();
  });

  /* ---------- Mostrar/ocultar clave ---------- */
  document.querySelectorAll('[data-reveal]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      const input = $(btn.getAttribute('data-reveal'));
      input.type = input.type === 'password' ? 'text' : 'password';
      btn.textContent = input.type === 'password' ? '◉' : '◎';
      Sound.click();
    });
  });

  /* ------------------------------------------------------------------ */
  /* 7. OSCILOSCOPIO                                                     */
  /* ------------------------------------------------------------------ */
  const Scope = (function () {
    const canvas = ui.scope;
    const ctx = canvas.getContext('2d');
    let w = 0, h = 0, dpr = 1;
    let phase = 0;
    let amp = 0.08, ampTarget = 0.08;
    let freq = 2, freqTarget = 2;
    let running = false, visible = true, rafId = 0, lastT = 0;
    let scan = null; // { start, duration, bitmap }

    function resize() {
      const rect = canvas.getBoundingClientRect();
      dpr = Math.min(root.devicePixelRatio || 1, 2);
      w = Math.max(1, Math.round(rect.width));
      h = Math.max(1, Math.round(rect.height));
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      if (!running) draw(performance.now());
    }

    function grid() {
      ctx.strokeStyle = 'rgba(0,255,102,0.09)';
      ctx.lineWidth = 1;
      const cols = 10, rows = 6;
      ctx.beginPath();
      for (let i = 1; i < cols; i++) { const x = Math.round((w / cols) * i) + 0.5; ctx.moveTo(x, 0); ctx.lineTo(x, h); }
      for (let j = 1; j < rows; j++) { const y = Math.round((h / rows) * j) + 0.5; ctx.moveTo(0, y); ctx.lineTo(w, y); }
      ctx.stroke();
      ctx.strokeStyle = 'rgba(0,255,102,0.2)';
      ctx.beginPath();
      ctx.moveTo(0, Math.round(h / 2) + 0.5); ctx.lineTo(w, Math.round(h / 2) + 0.5);
      ctx.moveTo(Math.round(w / 2) + 0.5, 0); ctx.lineTo(Math.round(w / 2) + 0.5, h);
      ctx.stroke();
    }

    function wave(t) {
      const mid = h / 2;
      const A = amp * h * 0.42;
      ctx.lineWidth = 2;
      ctx.strokeStyle = state.mode === 'tx' ? '#00ff66' : 'rgba(0,255,102,0.85)';
      ctx.shadowColor = '#00ff66';
      ctx.shadowBlur = 10;
      ctx.beginPath();
      for (let x = 0; x <= w; x += 2) {
        const u = x / w;
        let y = Math.sin(u * Math.PI * 2 * freq + phase) * A;
        y += Math.sin(u * Math.PI * 2 * freq * 2.7 + phase * 1.3) * A * 0.18;
        if (state.mode === 'rx' && !scan) y += (Math.random() - 0.5) * 3; // estática
        if (x === 0) ctx.moveTo(x, mid + y); else ctx.lineTo(x, mid + y);
      }
      ctx.stroke();
      ctx.shadowBlur = 0;
    }

    function drawScan(t) {
      const p = Math.min(1, (t - scan.start) / scan.duration);
      const bmp = scan.bitmap;
      if (bmp) {
        const ratio = Math.min(w / bmp.width, h / bmp.height) * 0.9;
        const bw = bmp.width * ratio, bh = bmp.height * ratio;
        const bx = (w - bw) / 2, by = (h - bh) / 2;
        const lineY = by + bh * p;
        ctx.save();
        ctx.beginPath(); ctx.rect(bx, by, bw, lineY - by); ctx.clip();
        ctx.globalAlpha = 0.55;
        ctx.drawImage(bmp, bx, by, bw, bh);
        ctx.globalCompositeOperation = 'multiply';
        ctx.fillStyle = '#00ff66';
        ctx.fillRect(bx, by, bw, bh);
        ctx.restore();
        ctx.fillStyle = 'rgba(0,255,102,0.9)';
        ctx.shadowColor = '#00ff66'; ctx.shadowBlur = 16;
        ctx.fillRect(bx, lineY - 1, bw, 2);
        ctx.shadowBlur = 0;
        ctx.fillStyle = 'rgba(0,255,102,0.8)';
        ctx.font = '11px "JetBrains Mono", "Courier New", monospace';
        ctx.fillText('ANALIZANDO LSB… ' + Math.round(p * 100) + '%', 12, 20);
      }
      if (p >= 1) {
        const done = scan.onDone;
        scan = null;
        if (done) done();
      }
    }

    function draw(t) {
      ctx.clearRect(0, 0, w, h);
      grid();
      if (scan) drawScan(t); else wave(t);
    }

    function loop(t) {
      if (!running) return;
      const dt = Math.min(64, t - (lastT || t));
      lastT = t;
      amp += (ampTarget - amp) * 0.12;
      freq += (freqTarget - freq) * 0.08;
      ampTarget += (0.08 - ampTarget) * 0.02; // decae al reposo
      freqTarget += (2 - freqTarget) * 0.01;
      phase += dt * 0.004 * (1 + freq * 0.3);
      draw(t);
      ui.readFreq.textContent = (freq * 57.3).toFixed(1).padStart(5, '0') + ' Hz';
      ui.readAmp.textContent = (amp * 5).toFixed(2) + ' V';
      rafId = requestAnimationFrame(loop);
    }

    function start() {
      if (running || !visible || document.hidden) return;
      running = true; lastT = 0;
      rafId = requestAnimationFrame(loop);
    }
    function stop() { running = false; cancelAnimationFrame(rafId); }

    // Pausar fuera de viewport o pestaña oculta (rendimiento)
    if ('IntersectionObserver' in root) {
      new IntersectionObserver(function (entries) {
        visible = entries[0].isIntersecting;
        if (visible) start(); else stop();
      }).observe(canvas);
    }
    document.addEventListener('visibilitychange', function () { if (document.hidden) stop(); else start(); });
    if ('ResizeObserver' in root) new ResizeObserver(resize).observe(canvas);
    else root.addEventListener('resize', resize);

    return {
      init: function () { resize(); start(); },
      /** Reacciona a una pulsación: el código del carácter modula la frecuencia. */
      pulse: function (charCode, length) {
        const reduced = reducedMotion.matches;
        ampTarget = Math.min(1, ampTarget + (reduced ? 0.15 : 0.45));
        freqTarget = 1.5 + ((charCode || 32) % 64) / 6 + Math.min(4, length / 120);
      },
      reset: function () { scan = null; ampTarget = 0.08; freqTarget = 2; },
      scanImage: function (bitmap, onDone) {
        const duration = reducedMotion.matches ? 1 : 1100;
        scan = { start: performance.now(), duration: duration, bitmap: bitmap, onDone: onDone };
        start();
        if (!running) { draw(performance.now() + duration); }
      }
    };
  })();

  /* ------------------------------------------------------------------ */
  /* 8. FLUJO TX                                                         */
  /* ------------------------------------------------------------------ */
  function updateCapacity() {
    const bytes = estimatePacketBytes(ui.txMessage.value);
    ui.readBytes.textContent = bytes + ' B';
    if (!state.hasCarrier) {
      ui.capacityReadout.textContent = 'CAPACIDAD: genera o carga una portadora · paquete ≈ ' + bytes + ' B';
      ui.capacityReadout.className = 'meta';
      ui.capacityFill.style.transform = 'scaleX(0)';
      return;
    }
    const capBytes = Math.floor(capacityBits(ui.carrierCanvas.width, ui.carrierCanvas.height) / 8);
    const ratio = bytes / capBytes;
    ui.capacityFill.style.transform = 'scaleX(' + Math.min(1, ratio).toFixed(4) + ')';
    ui.capacityReadout.textContent = 'CAPACIDAD: ' + bytes.toLocaleString('es-ES') + ' / ' +
      capBytes.toLocaleString('es-ES') + ' B (' + (ratio * 100).toFixed(2) + '%)';
    ui.capacityReadout.className = 'meta ' + (ratio > 1 ? 'is-bad' : ratio > 0.8 ? 'is-warn' : 'is-ok');
  }

  let lastTick = 0;
  ui.txMessage.addEventListener('input', function (e) {
    const v = ui.txMessage.value;
    const ch = e.data ? e.data.charCodeAt(e.data.length - 1) : v.charCodeAt(v.length - 1);
    Scope.pulse(ch, v.length);
    const now = performance.now();
    if (now - lastTick > 45) { Sound.tick(600 + ((ch || 0) % 32) * 25); lastTick = now; }
    updateCapacity();
  });

  function markCarrierReady() {
    state.hasCarrier = true;
    ui.carrierCanvas.parentElement.classList.add('has-image');
    updateCapacity();
  }

  ui.btnGenerate.addEventListener('click', async function () {
    if (state.busy) return;
    state.busy = true;
    ui.btnGenerate.disabled = true;
    setLed(ui.genLed, true, true);
    setStatus('SINTONIZANDO FUENTE DE ENTROPÍA…', 'busy');
    try {
      const ent = await fetchEntropy();
      ui.carrierCanvas.width = CARRIER_SIZE;
      ui.carrierCanvas.height = CARRIER_SIZE;
      drawGenerativeArt(carrierCtx, ent.seed);
      ui.entropySource.textContent = 'FUENTE DE ENTROPÍA: ' + ent.source;
      markCarrierReady();
      Sound.confirm();
      setStatus('PORTADORA GENERADA · 600×600 PX', 'ok');
    } catch (err) {
      Sound.error();
      setStatus('[ ERROR AL GENERAR PORTADORA ] ' + err.message, 'error');
    } finally {
      setLed(ui.genLed, state.hasCarrier, false);
      ui.btnGenerate.disabled = false;
      state.busy = false;
    }
  });

  /** Decodifica un archivo de imagen sin conversión de color ni premultiplicación. */
  async function loadBitmap(file) {
    if ('createImageBitmap' in root) {
      try {
        return await createImageBitmap(file, { colorSpaceConversion: 'none', premultiplyAlpha: 'none' });
      } catch (_) { /* fallback a <img> */ }
    }
    return new Promise(function (resolve, reject) {
      const url = URL.createObjectURL(file);
      const img = new Image();
      img.onload = function () { URL.revokeObjectURL(url); resolve(img); };
      img.onerror = function () { URL.revokeObjectURL(url); reject(new Error('No se pudo leer la imagen')); };
      img.src = url;
    });
  }

  ui.carrierUpload.addEventListener('change', async function () {
    const file = ui.carrierUpload.files && ui.carrierUpload.files[0];
    ui.carrierUpload.value = '';
    if (!file) return;
    try {
      const bmp = await loadBitmap(file);
      const scale = Math.min(1, MAX_UPLOAD_SIDE / Math.max(bmp.width, bmp.height));
      ui.carrierCanvas.width = Math.max(1, Math.round(bmp.width * scale));
      ui.carrierCanvas.height = Math.max(1, Math.round(bmp.height * scale));
      carrierCtx.fillStyle = '#000';
      carrierCtx.fillRect(0, 0, ui.carrierCanvas.width, ui.carrierCanvas.height); // aplana transparencias
      carrierCtx.drawImage(bmp, 0, 0, ui.carrierCanvas.width, ui.carrierCanvas.height);
      if (bmp.close) bmp.close();
      ui.entropySource.textContent = 'PORTADORA: ' + file.name + ' (' + ui.carrierCanvas.width + '×' + ui.carrierCanvas.height + ')';
      markCarrierReady();
      Sound.confirm();
      setStatus('PORTADORA PROPIA CARGADA', 'ok');
    } catch (err) {
      Sound.error();
      setStatus('[ ERROR: IMAGEN NO VÁLIDA ]', 'error');
    }
  });

  function downloadBlob(blob, name) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url; a.download = name; a.rel = 'noopener';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 4000);
  }

  ui.btnEncode.addEventListener('click', async function () {
    if (state.busy) return;
    const message = ui.txMessage.value;
    const password = ui.txPassword.value;
    if (!message.trim()) { Sound.error(); setStatus('[ ERROR: MENSAJE VACÍO ]', 'error'); ui.txMessage.focus(); return; }
    if (!password) { Sound.error(); setStatus('[ ERROR: FALTA LA CLAVE DE CIFRADO ]', 'error'); ui.txPassword.focus(); return; }

    state.busy = true;
    ui.btnEncode.disabled = true;
    setLed(ui.txLed, true, true);
    try {
      if (!state.hasCarrier) {
        setStatus('SIN PORTADORA · GENERANDO UNA AUTOMÁTICAMENTE…', 'busy');
        const ent = await fetchEntropy();
        ui.carrierCanvas.width = CARRIER_SIZE; ui.carrierCanvas.height = CARRIER_SIZE;
        drawGenerativeArt(carrierCtx, ent.seed);
        ui.entropySource.textContent = 'FUENTE DE ENTROPÍA: ' + ent.source;
        markCarrierReady();
      }

      setStatus('DERIVANDO CLAVE (PBKDF2 · 100.000 ITERACIONES)…', 'busy');
      const packet = await encryptAndPack(message, password);

      const W = ui.carrierCanvas.width, H = ui.carrierCanvas.height;
      const totalBits = packet.length * 8;
      if (capacityBits(W, H) < totalBits) {
        throw Object.assign(new Error('CAPACITY'), { code: 'CAPACITY', needed: totalBits, available: capacityBits(W, H) });
      }

      setStatus('INYECTANDO ' + totalBits.toLocaleString('es-ES') + ' BITS EN LSB RGB…', 'busy');
      // Copia de trabajo: la portadora visible queda limpia para reutilizarla
      const out = document.createElement('canvas');
      out.width = W; out.height = H;
      const octx = out.getContext('2d', { willReadFrequently: true });
      const imgData = carrierCtx.getImageData(0, 0, W, H);
      embedBytes(imgData.data, W, H, packet);
      octx.putImageData(imgData, 0, 0);

      const blob = await new Promise(function (resolve, reject) {
        out.toBlob(function (b) { b ? resolve(b) : reject(new Error('toBlob falló')); }, 'image/png');
      });
      downloadBlob(blob, 'deaddrop_carrier_' + Date.now() + '.png');

      Sound.confirm();
      flashPress(ui.btnEncode);
      setStatus('TRANSMISIÓN LISTA · PNG DESCARGADO (' + (blob.size / 1024).toFixed(1) + ' KB) · ENVÍALO COMO ARCHIVO', 'ok');
    } catch (err) {
      Sound.error();
      if (err.code === 'CAPACITY') {
        const msg = 'EL MENSAJE NO CABE EN LA PORTADORA: necesita ' + Math.ceil(err.needed / 8) +
          ' B y caben ' + Math.floor(err.available / 8) + ' B. Acorta el texto o usa una imagen más grande.';
        setStatus('[ ERROR: CAPACIDAD EXCEDIDA ]', 'error');
        root.alert(msg);
      } else {
        setStatus('[ ERROR DE TRANSMISIÓN ] ' + (err.message || err), 'error');
      }
    } finally {
      setLed(ui.txLed, false, false);
      ui.btnEncode.disabled = false;
      state.busy = false;
    }
  });

  /* ------------------------------------------------------------------ */
  /* 9. FLUJO RX                                                         */
  /* ------------------------------------------------------------------ */
  function setOutput(text, isError) {
    clearTimeout(state.typingTimer);
    ui.rxOutput.classList.remove('is-typing');
    ui.rxOutput.classList.toggle('is-error', !!isError);
    ui.rxOutput.textContent = text;
  }

  /** Efecto teletipo; respeta prefers-reduced-motion. */
  function typeOut(text) {
    clearTimeout(state.typingTimer);
    ui.rxOutput.classList.remove('is-error');
    const prefix = '> ';
    if (reducedMotion.matches || text.length > 4000) {
      ui.rxOutput.textContent = prefix + text;
      return;
    }
    ui.rxOutput.textContent = prefix;
    ui.rxOutput.classList.add('is-typing');
    const chars = Array.from(text);
    const perTick = Math.max(1, Math.ceil(chars.length / 220));
    let i = 0;
    (function step() {
      ui.rxOutput.textContent += chars.slice(i, i + perTick).join('');
      i += perTick;
      if (i < chars.length) state.typingTimer = setTimeout(step, 18);
      else ui.rxOutput.classList.remove('is-typing');
    })();
  }

  async function handleRxFile(file) {
    if (!file) return;
    if (file.type && file.type !== 'image/png') {
      Sound.error();
      ui.rxFileInfo.textContent = 'ARCHIVO: ' + file.name + ' — no es PNG. JPEG/WebP destruyen los LSB.';
      ui.rxFileInfo.className = 'meta is-bad';
      setStatus('[ ERROR: FORMATO NO SOPORTADO · SOLO PNG ]', 'error');
      return;
    }
    try {
      const bmp = await loadBitmap(file);
      const c = document.createElement('canvas');
      c.width = bmp.width; c.height = bmp.height;
      const cx = c.getContext('2d', { willReadFrequently: true });
      cx.drawImage(bmp, 0, 0);
      state.rxImageData = cx.getImageData(0, 0, c.width, c.height);
      if (state.rxBitmap && state.rxBitmap.close) state.rxBitmap.close();
      state.rxBitmap = bmp;
      ui.rxFileInfo.textContent = 'ARCHIVO: ' + file.name + ' · ' + c.width + '×' + c.height + ' px · ' + (file.size / 1024).toFixed(1) + ' KB';
      ui.rxFileInfo.className = 'meta is-ok';
      ui.btnDecode.disabled = false;
      setOutput('> SEÑAL CAPTURADA. INTRODUCE LA CLAVE Y PULSA EXTRAER.', false);
      ui.btnCopy.hidden = true;
      Sound.click();
      setStatus('PNG CARGADO · LISTO PARA EXTRAER', 'ok');
      Scope.scanImage(bmp, null);
    } catch (err) {
      Sound.error();
      setStatus('[ ERROR: NO SE PUDO LEER EL ARCHIVO ]', 'error');
    }
  }

  ui.rxFile.addEventListener('change', function () {
    const f = ui.rxFile.files && ui.rxFile.files[0];
    ui.rxFile.value = '';
    handleRxFile(f);
  });

  ['dragenter', 'dragover'].forEach(function (ev) {
    ui.dropZone.addEventListener(ev, function (e) {
      e.preventDefault();
      if (e.dataTransfer) e.dataTransfer.dropEffect = 'copy';
      ui.dropZone.classList.add('is-dragover');
    });
  });
  ['dragleave', 'drop'].forEach(function (ev) {
    ui.dropZone.addEventListener(ev, function () { ui.dropZone.classList.remove('is-dragover'); });
  });
  ui.dropZone.addEventListener('drop', function (e) {
    e.preventDefault();
    const f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
    handleRxFile(f);
  });
  // Evita que soltar fuera de la zona abra la imagen en la pestaña
  ['dragover', 'drop'].forEach(function (ev) {
    root.addEventListener(ev, function (e) { if (!ui.dropZone.contains(e.target)) e.preventDefault(); });
  });

  function rxFail(msg) {
    Sound.error();
    setOutput(msg, true);
    ui.btnCopy.hidden = true;
    setStatus(msg, 'error');
  }

  ui.btnDecode.addEventListener('click', function () {
    if (state.busy || !state.rxImageData) return;
    const password = ui.rxPassword.value;
    if (!password) { Sound.error(); setStatus('[ ERROR: FALTA LA CLAVE DE DESCIFRADO ]', 'error'); ui.rxPassword.focus(); return; }

    state.busy = true;
    ui.btnDecode.disabled = true;
    setLed(ui.rxLed, true, true);
    setStatus('ESCANEANDO BITS MENOS SIGNIFICATIVOS…', 'busy');
    setOutput('> ESCANEANDO…', false);

    Scope.scanImage(state.rxBitmap, async function () {
      try {
        const img = state.rxImageData;
        const capBytes = Math.floor(capacityBits(img.width, img.height) / 8);
        if (capBytes < HEADER_LEN) return rxFail('[ ERROR: SIN SEÑAL OCULTA DETECTADA ]');

        const header = extractBytes(img.data, 0, HEADER_LEN);
        const parsed = parseHeader(header);
        if (!parsed) return rxFail('[ ERROR: SIN SEÑAL OCULTA DETECTADA ]');
        if (parsed.length < GCM_TAG_LEN || HEADER_LEN + parsed.length > capBytes) {
          return rxFail('[ ERROR: SEÑAL CORRUPTA · LONGITUD INVÁLIDA ]');
        }

        setStatus('CABECERA DD01 VÁLIDA · DERIVANDO CLAVE…', 'busy');
        const ciphertext = extractBytes(img.data, HEADER_LEN, parsed.length);
        let plaintext;
        try {
          plaintext = await decryptPayload(ciphertext, password, parsed.salt, parsed.iv);
        } catch (err) {
          if (err && err.name === 'OperationError') return rxFail('[ ACCESO DENEGADO: CLAVE INVÁLIDA ]');
          throw err;
        }
        state.lastPlaintext = plaintext;
        Sound.confirm();
        typeOut(plaintext);
        ui.btnCopy.hidden = false;
        setStatus('MENSAJE DESCIFRADO · ' + parsed.length + ' B DE CARGA ÚTIL', 'ok');
      } catch (err) {
        rxFail('[ ERROR DE RECEPCIÓN ] ' + (err.message || err));
      } finally {
        setLed(ui.rxLed, false, false);
        ui.btnDecode.disabled = false;
        state.busy = false;
      }
    });
  });

  ui.btnCopy.addEventListener('click', async function () {
    const text = state.lastPlaintext;
    try {
      await navigator.clipboard.writeText(text);
    } catch (_) {
      const ta = document.createElement('textarea');
      ta.value = text; ta.setAttribute('readonly', '');
      ta.style.position = 'fixed'; ta.style.opacity = '0';
      document.body.appendChild(ta); ta.select();
      try { document.execCommand('copy'); } catch (__) { /* sin portapapeles */ }
      ta.remove();
    }
    Sound.confirm();
    ui.btnCopy.textContent = '[ COPIADO ✓ ]';
    setTimeout(function () { ui.btnCopy.textContent = '[ COPIAR MENSAJE ]'; }, 1600);
  });

  /* ------------------------------------------------------------------ */
  /* 10. ARRANQUE                                                        */
  /* ------------------------------------------------------------------ */
  if (!root.isSecureContext || !root.crypto || !root.crypto.subtle) {
    setStatus('[ AVISO: WEB CRYPTO REQUIERE HTTPS O LOCALHOST ]', 'error');
  }
  Scope.init();
  updateCapacity();

  root.DeadDrop = DD;
})(typeof window !== 'undefined' ? window : globalThis);
