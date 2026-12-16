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
  const MAGIC = 'DD01';          // carga útil = texto UTF-8
  const MAGIC_FILE = 'DD02';     // carga útil = texto opcional + archivo adjunto
  const MAGIC_LEN = 4;
  const SALT_LEN = 16;
  const IV_LEN = 12;
  const LENGTH_LEN = 4;
  const HEADER_LEN = MAGIC_LEN + SALT_LEN + IV_LEN + LENGTH_LEN; // 36 bytes
  const PBKDF2_ITERATIONS = 100000;
  const GCM_TAG_LEN = 16;
  const CARRIER_SIZE = 600;
  const MAX_CARRIER_SIDE = 4096;
  const MAX_UPLOAD_SIDE = 2048;
  const MAX_FILE_BYTES = 3 * 1024 * 1024;
  const FLAG_GZIP = 1;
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
   * [MAGIC (4)] + [SALT (16)] + [IV (12)] + [PAYLOAD_LENGTH (4, Uint32 BE)] + [CIPHERTEXT]
   * `input` puede ser texto (DD01) o bytes ya empaquetados (DD02).
   */
  async function encryptAndPack(input, password, magic) {
    const m = magic || MAGIC;
    const plainBytes = typeof input === 'string' ? enc.encode(input) : input;
    const salt = randomBytes(SALT_LEN);
    const iv = randomBytes(IV_LEN);
    const key = await deriveKey(password, salt);
    const cipherBuf = await getSubtle().encrypt({ name: 'AES-GCM', iv: iv }, key, plainBytes);
    const ciphertext = new Uint8Array(cipherBuf);

    const packet = new Uint8Array(HEADER_LEN + ciphertext.length);
    packet.set(enc.encode(m), 0);
    packet.set(salt, MAGIC_LEN);
    packet.set(iv, MAGIC_LEN + SALT_LEN);
    new DataView(packet.buffer).setUint32(MAGIC_LEN + SALT_LEN + IV_LEN, ciphertext.length, false);
    packet.set(ciphertext, HEADER_LEN);
    return packet;
  }

  /** Lee la cabecera de 36 bytes. Devuelve null si el MAGIC no es DD01 ni DD02. */
  function parseHeader(header) {
    if (!header || header.length < HEADER_LEN) return null;
    const magic = String.fromCharCode(header[0], header[1], header[2], header[3]);
    if (magic !== MAGIC && magic !== MAGIC_FILE) return null;
    const dv = new DataView(header.buffer, header.byteOffset, header.byteLength);
    return {
      magic: magic,
      salt: header.slice(MAGIC_LEN, MAGIC_LEN + SALT_LEN),
      iv: header.slice(MAGIC_LEN + SALT_LEN, MAGIC_LEN + SALT_LEN + IV_LEN),
      length: dv.getUint32(MAGIC_LEN + SALT_LEN + IV_LEN, false)
    };
  }

  /** Descifra a bytes. Lanza un Error con name 'OperationError' si la clave es incorrecta. */
  async function decryptBytes(ciphertext, password, salt, iv) {
    const key = await deriveKey(password, salt);
    return new Uint8Array(await getSubtle().decrypt({ name: 'AES-GCM', iv: iv }, key, ciphertext));
  }

  /** Descifra a texto (DD01). */
  async function decryptPayload(ciphertext, password, salt, iv) {
    return dec.decode(await decryptBytes(ciphertext, password, salt, iv));
  }

  function estimatePacketBytes(text) {
    return HEADER_LEN + enc.encode(text).length + GCM_TAG_LEN;
  }

  /* ---------- Carga útil con archivo (DD02) ----------
     Texto plano antes de cifrar:
       [FLAGS (1)] + CUERPO   (FLAGS bit0 = CUERPO comprimido con gzip)
     CUERPO:
       [NAME_LEN (2, BE)] [NAME utf8] [MIME_LEN (1)] [MIME ascii]
       [TEXT_LEN (4, BE)] [TEXT utf8] [FILE bytes]
     Nombre y tipo van DENTRO del cifrado: un interceptor no ve qué archivo es. */
  async function gzip(bytes, mode) {
    const Stream = mode === 'c' ? root.CompressionStream : root.DecompressionStream;
    if (typeof Stream === 'undefined') return null;
    const s = new Blob([bytes]).stream().pipeThrough(new Stream('gzip'));
    return new Uint8Array(await new Response(s).arrayBuffer());
  }

  function fileBodyLength(text, name, mime, size) {
    return 2 + enc.encode(name).length + 1 + mime.length + 4 + enc.encode(text).length + size;
  }

  function estimateFilePacketBytes(text, name, mime, size) {
    return HEADER_LEN + GCM_TAG_LEN + 1 + fileBodyLength(text, name, mime, size);
  }

  async function packFilePayload(text, name, mime, fileBytes) {
    const nameB = enc.encode(String(name || 'archivo').slice(0, 200));
    const mimeB = enc.encode(/^[\w.+-]+\/[\w.+-]+$/.test(mime || '') ? mime.slice(0, 100) : 'application/octet-stream');
    const textB = enc.encode(text || '');
    const body = new Uint8Array(2 + nameB.length + 1 + mimeB.length + 4 + textB.length + fileBytes.length);
    const dv = new DataView(body.buffer);
    let o = 0;
    dv.setUint16(o, nameB.length, false); o += 2;
    body.set(nameB, o); o += nameB.length;
    body[o++] = mimeB.length;
    body.set(mimeB, o); o += mimeB.length;
    dv.setUint32(o, textB.length, false); o += 4;
    body.set(textB, o); o += textB.length;
    body.set(fileBytes, o);

    let flags = 0, payloadBody = body;
    const packed = await gzip(body, 'c');
    if (packed && packed.length < body.length * 0.95) { flags |= FLAG_GZIP; payloadBody = packed; }
    const out = new Uint8Array(1 + payloadBody.length);
    out[0] = flags;
    out.set(payloadBody, 1);
    return out;
  }

  async function unpackFilePayload(plain) {
    if (!plain || plain.length < 1) throw new Error('Carga vacía');
    let body = plain.subarray(1);
    if (plain[0] & FLAG_GZIP) {
      body = await gzip(body, 'd');
      if (!body) throw new Error('Este navegador no puede descomprimir el adjunto (DecompressionStream).');
    }
    const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
    let o = 0;
    const need = function (n) { if (o + n > body.length) throw new Error('Carga útil corrupta'); };
    need(2); const nameLen = dv.getUint16(o, false); o += 2;
    need(nameLen); const name = dec.decode(body.subarray(o, o + nameLen)); o += nameLen;
    need(1); const mimeLen = body[o++];
    need(mimeLen); const mime = dec.decode(body.subarray(o, o + mimeLen)); o += mimeLen;
    need(4); const textLen = dv.getUint32(o, false); o += 4;
    need(textLen); const text = dec.decode(body.subarray(o, o + textLen)); o += textLen;
    return { name: name, mime: mime, text: text, bytes: body.slice(o) };
  }

  /** Lado mínimo de portadora cuadrada para `bytes` bytes ocultos. */
  function sideForBytes(bytes) {
    return Math.max(CARRIER_SIZE, Math.ceil(Math.sqrt((bytes * 8) / 3) * 1.01));
  }

  /** Nombre seguro para descargar (el nombre viene del emisor: no se confía en él). */
  function safeFileName(name) {
    const clean = String(name || '').replace(/[\\/:*?"<>|\u0000-\u001f]/g, '_').replace(/^\.+/, '').trim();
    return clean.slice(0, 150) || 'archivo_recuperado';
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
  /* 3b. DOBLE FONDO (compartimento oculto con negación plausible)       */
  /* ------------------------------------------------------------------ */
  /*
   * El paquete normal (DD01/DD02) va al principio de la imagen. El
   * compartimento oculto empieza en la MITAD de la capacidad y NO tiene
   * cabecera en claro:
   *   [SALT (16)] [IV (12)] [LEN_CT (4 + 16 tag)] [BODY_CT]
   *   BODY = [KIND (1): 0 texto · 1 archivo DD02] + datos
   * Antes de escribir, TODOS los LSB de la imagen se rellenan con ruido
   * criptográfico, así que una imagen sin compartimento oculto es
   * indistinguible de una con él: sin la clave real no se puede probar que exista.
   */
  const SLOT_HEAD = SALT_LEN + IV_LEN + 4 + GCM_TAG_LEN; // 48 bytes
  const KIND_TEXT = 0;
  const KIND_FILE = 1;

  /** Rellena el LSB de R, G y B con bits aleatorios y fuerza alpha = 255. */
  function randomizeLSB(data) {
    const CHUNK = 65536; // límite de getRandomValues por llamada
    const rnd = new Uint8Array(CHUNK);
    let pos = CHUNK;
    for (let i = 0; i < data.length; i += 4) {
      if (pos + 3 > CHUNK) { root.crypto.getRandomValues(rnd); pos = 0; }
      data[i] = (data[i] & 0xFE) | (rnd[pos++] & 1);
      data[i + 1] = (data[i + 1] & 0xFE) | (rnd[pos++] & 1);
      data[i + 2] = (data[i + 2] & 0xFE) | (rnd[pos++] & 1);
      data[i + 3] = 255;
    }
    return data;
  }

  /** Escribe `bytes` en el flujo LSB empezando en el byte `byteOffset`. */
  function embedBytesAt(data, byteOffset, bytes) {
    const startBit = byteOffset * 8;
    const total = bytes.length * 8;
    for (let k = 0; k < total; k++) {
      const bit = startBit + k;
      const idx = Math.floor(bit / 3) * 4 + (bit % 3);
      if (idx >= data.length) throw Object.assign(new Error('CAPACITY'), { code: 'CAPACITY' });
      const v = (bytes[k >> 3] >> (7 - (k & 7))) & 1;
      data[idx] = (data[idx] & 0xFE) | v;
      data[idx - (bit % 3) + 3] = 255;
    }
    return data;
  }

  function slotIv2(iv) {
    const iv2 = iv.slice();
    iv2[IV_LEN - 1] ^= 0x5A; // IV distinto para el bloque de longitud
    return iv2;
  }

  /** Cifra el contenido real para el compartimento oculto. */
  async function packHiddenSlot(kind, bytes, password) {
    const salt = randomBytes(SALT_LEN);
    const iv = randomBytes(IV_LEN);
    const key = await deriveKey(password, salt);
    const body = new Uint8Array(1 + bytes.length);
    body[0] = kind;
    body.set(bytes, 1);
    const bodyCt = new Uint8Array(await getSubtle().encrypt({ name: 'AES-GCM', iv: iv }, key, body));
    const lenPlain = new Uint8Array(4);
    new DataView(lenPlain.buffer).setUint32(0, bodyCt.length, false);
    const lenCt = new Uint8Array(await getSubtle().encrypt({ name: 'AES-GCM', iv: slotIv2(iv) }, key, lenPlain));
    const out = new Uint8Array(SLOT_HEAD + bodyCt.length);
    out.set(salt, 0);
    out.set(iv, SALT_LEN);
    out.set(lenCt, SALT_LEN + IV_LEN);
    out.set(bodyCt, SLOT_HEAD);
    return out;
  }

  /** Intenta abrir el compartimento con `password`. Devuelve null si no hay nada (o la clave no es). */
  async function openHiddenSlot(data, byteOffset, maxBytes, password) {
    if (maxBytes < SLOT_HEAD + GCM_TAG_LEN + 1) return null;
    const head = extractBytes(data, byteOffset, SLOT_HEAD);
    const salt = head.slice(0, SALT_LEN);
    const iv = head.slice(SALT_LEN, SALT_LEN + IV_LEN);
    const lenCt = head.slice(SALT_LEN + IV_LEN);
    const key = await deriveKey(password, salt);
    let len;
    try {
      const lp = new Uint8Array(await getSubtle().decrypt({ name: 'AES-GCM', iv: slotIv2(iv) }, key, lenCt));
      len = new DataView(lp.buffer).getUint32(0, false);
    } catch (_) {
      return null;
    }
    if (len < GCM_TAG_LEN + 1 || SLOT_HEAD + len > maxBytes) return null;
    const bodyCt = extractBytes(data, byteOffset + SLOT_HEAD, len);
    const body = new Uint8Array(await getSubtle().decrypt({ name: 'AES-GCM', iv: iv }, key, bodyCt));
    return { kind: body[0], bytes: body.slice(1) };
  }

  function estimateHiddenBytes(text, attachment) {
    const inner = attachment
      ? 1 + fileBodyLength(text, attachment.name, attachment.mime, attachment.bytes.length)
      : enc.encode(text).length;
    return SLOT_HEAD + 1 + inner + GCM_TAG_LEN;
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

  /** Dibuja la portadora. El arte se compone a 600 px y se escala a `size`;
      el grano se aplica a resolución completa. */
  function drawGenerativeArt(ctx, seed, size) {
    const S = CARRIER_SIZE;
    const full = size || S;
    ctx.setTransform(full / S, 0, 0, full / S, 0, 0);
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
    ctx.setTransform(1, 0, 0, 1, 0, 0);
    const img = ctx.getImageData(0, 0, full, full);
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
  /* 4b. CÓDIGO MORSE (ITU + Ñ)                                          */
  /* ------------------------------------------------------------------ */
  const MORSE_TABLE = {
    A: '.-', B: '-...', C: '-.-.', D: '-..', E: '.', F: '..-.', G: '--.', H: '....', I: '..',
    J: '.---', K: '-.-', L: '.-..', M: '--', N: '-.', 'Ñ': '--.--', O: '---', P: '.--.', Q: '--.-',
    R: '.-.', S: '...', T: '-', U: '..-', V: '...-', W: '.--', X: '-..-', Y: '-.--', Z: '--..',
    0: '-----', 1: '.----', 2: '..---', 3: '...--', 4: '....-', 5: '.....', 6: '-....', 7: '--...',
    8: '---..', 9: '----.', '.': '.-.-.-', ',': '--..--', '?': '..--..', '!': '-.-.--', '/': '-..-.',
    '-': '-....-', '(': '-.--.', ')': '-.--.-', '@': '.--.-.', ':': '---...', '=': '-...-', '+': '.-.-.',
    '"': '.-..-.', "'": '.----.', '¿': '..-.-', '¡': '--...-'
  };
  const MORSE_REVERSE = Object.keys(MORSE_TABLE).reduce(function (acc, k) {
    if (!acc[MORSE_TABLE[k]]) acc[MORSE_TABLE[k]] = k;
    return acc;
  }, {});

  /** Normaliza a mayúsculas sin tildes (la Ñ se conserva). */
  function morseChar(ch) {
    const up = ch.toUpperCase();
    if (up === 'Ñ') return up;
    return up.normalize('NFD').replace(/[̀-ͯ]/g, '');
  }

  /** Texto → lista de { ch, code } (los espacios son code ' '; lo intraducible se omite). */
  function textToMorseTokens(text) {
    const out = [];
    Array.from(String(text || '')).forEach(function (raw) {
      if (/\s/.test(raw)) {
        if (out.length && out[out.length - 1].code !== ' ') out.push({ ch: ' ', code: ' ' });
        return;
      }
      const c = morseChar(raw);
      if (MORSE_TABLE[c]) out.push({ ch: c, code: MORSE_TABLE[c] });
    });
    while (out.length && out[out.length - 1].code === ' ') out.pop();
    return out;
  }

  /** Texto → cadena Morse legible: ".- -... / -.-." */
  function textToMorse(text) {
    return textToMorseTokens(text).map(function (t) { return t.code === ' ' ? '/' : t.code; }).join(' ');
  }

  /**
   * Cronograma de tonos (ms). Unidad = 1200 / PPM. `spread` alarga solo los
   * silencios entre letras y palabras (espaciado Farnsworth) para oír mejor.
   */
  function buildMorseTimeline(text, wpm, spread) {
    const unit = 1200 / (wpm || 14);
    const gapK = spread || 1;
    const tokens = textToMorseTokens(text);
    const tones = [];
    const marks = []; // inicio de cada token (para resaltar)
    let t = 0;
    tokens.forEach(function (tok, i) {
      marks.push({ index: i, start: t });
      if (tok.code === ' ') { t += unit * 4 * gapK; return; } // 3 ya sumados + 4 = 7
      Array.from(tok.code).forEach(function (sym, k) {
        const len = sym === '.' ? unit : unit * 3;
        tones.push({ start: t, end: t + len, token: i });
        t += len;
        if (k < tok.code.length - 1) t += unit;
      });
      t += unit * 3 * gapK;
    });
    return { tokens: tokens, tones: tones, marks: marks, total: t, unit: unit };
  }

  /* ---------- Estación de números: A=01 … Z=27 (con Ñ), dígitos 30–39, espacio 00 ---------- */
  const NUM_LETTERS = 'ABCDEFGHIJKLMNÑOPQRSTUVWXYZ';
  const NUM_TABLE = (function () {
    const t = { ' ': '00' };
    Array.from(NUM_LETTERS).forEach(function (ch, i) { t[ch] = String(i + 1).padStart(2, '0'); });
    for (let d = 0; d <= 9; d++) t[String(d)] = String(30 + d);
    return t;
  })();
  const NUM_REVERSE = Object.keys(NUM_TABLE).reduce(function (acc, k) { acc[NUM_TABLE[k]] = k; return acc; }, {});

  /** Texto → grupos de 5 cifras. Devuelve también lo que no se pudo convertir. */
  function textToNumberGroups(text) {
    let digits = '';
    let lossy = false;
    Array.from(String(text || '')).forEach(function (raw) {
      const c = /\s/.test(raw) ? ' ' : morseChar(raw);
      if (NUM_TABLE[c]) {
        if (raw !== raw.toLowerCase() && raw.toLowerCase() !== raw.toUpperCase()) lossy = true; // mayúscula
        digits += NUM_TABLE[c];
      } else {
        lossy = true;
      }
    });
    while (digits.length % 5) digits += '0';
    const groups = digits.match(/\d{5}/g) || [];
    return { groups: groups, lossy: lossy };
  }

  /** Cifras (con o sin espacios) → texto en minúsculas. */
  function numbersToText(input) {
    const digits = String(input || '').replace(/\D/g, '');
    let out = '';
    for (let i = 0; i + 1 < digits.length; i += 2) {
      const ch = NUM_REVERSE[digits.slice(i, i + 2)];
      out += ch === undefined ? '?' : ch;
    }
    return out.toLowerCase().replace(/\s+$/, '');
  }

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
    /** Fanfarria corta de misión cumplida (arpegio). */
    fanfare: function () {
      const ac = this.ensure(); if (!ac) return;
      const t = ac.currentTime;
      [523.25, 659.25, 783.99, 1046.5].forEach(function (f, i) {
        const at = t + i * 0.11;
        const osc = ac.createOscillator(); osc.type = 'square'; osc.frequency.value = f;
        const lp = ac.createBiquadFilter(); lp.type = 'lowpass'; lp.frequency.value = 2200;
        const g = ac.createGain();
        g.gain.setValueAtTime(0.0001, at);
        g.gain.exponentialRampToValueAtTime(0.12, at + 0.01);
        g.gain.exponentialRampToValueAtTime(0.0001, at + (i === 3 ? 0.5 : 0.14));
        osc.connect(lp).connect(g).connect(ac.destination);
        osc.start(at); osc.stop(at + 0.55);
      });
    },
    /** Tick muy suave al teclear (telégrafo). */
    /** Sintonía de la estación: motivo original de caja de música. */
    chime: function () {
      const ac = this.ensure(); if (!ac) return;
      const t = ac.currentTime;
      [880, 740, 659, 740, 587, 659].forEach(function (f, i) {
        const at = t + i * 0.2;
        const osc = ac.createOscillator(); osc.type = 'triangle'; osc.frequency.value = f;
        const g = ac.createGain();
        g.gain.setValueAtTime(0.0001, at);
        g.gain.exponentialRampToValueAtTime(0.14, at + 0.01);
        g.gain.exponentialRampToValueAtTime(0.0001, at + 0.45);
        osc.connect(g).connect(ac.destination);
        osc.start(at); osc.stop(at + 0.5);
      });
    },
    /** Tono continuo del manipulador (sidetone). */
    toneOn: function () {
      const ac = this.ensure(); if (!ac || this._tone) return;
      const osc = ac.createOscillator(); osc.type = 'sine'; osc.frequency.value = 650;
      const g = ac.createGain(); g.gain.setValueAtTime(0.0001, ac.currentTime);
      g.gain.exponentialRampToValueAtTime(0.18, ac.currentTime + 0.006);
      osc.connect(g).connect(ac.destination); osc.start();
      this._tone = { osc: osc, g: g };
    },
    toneOff: function () {
      if (!this._tone || !this.ctx) return;
      const t = this.ctx.currentTime, tone = this._tone;
      tone.g.gain.cancelScheduledValues(t);
      tone.g.gain.setValueAtTime(tone.g.gain.value, t);
      tone.g.gain.exponentialRampToValueAtTime(0.0001, t + 0.008);
      tone.osc.stop(t + 0.02);
      this._tone = null;
    },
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
    MAGIC: MAGIC, MAGIC_FILE: MAGIC_FILE, HEADER_LEN: HEADER_LEN, PBKDF2_ITERATIONS: PBKDF2_ITERATIONS,
    deriveKey: deriveKey, encryptAndPack: encryptAndPack, parseHeader: parseHeader,
    decryptPayload: decryptPayload, decryptBytes: decryptBytes, estimatePacketBytes: estimatePacketBytes,
    packFilePayload: packFilePayload, unpackFilePayload: unpackFilePayload,
    estimateFilePacketBytes: estimateFilePacketBytes, sideForBytes: sideForBytes, safeFileName: safeFileName,
    capacityBits: capacityBits, embedBytes: embedBytes, extractBytes: extractBytes,
    makeRng: makeRng,
    textToMorse: textToMorse, textToMorseTokens: textToMorseTokens,
    buildMorseTimeline: buildMorseTimeline, MORSE_REVERSE: MORSE_REVERSE,
    randomizeLSB: randomizeLSB, embedBytesAt: embedBytesAt, packHiddenSlot: packHiddenSlot,
    openHiddenSlot: openHiddenSlot, textToNumberGroups: textToNumberGroups, numbersToText: numbersToText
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
    statusLed: $('statusLed'), statusLine: $('statusLine'),
    btnHelp: $('btnHelp'), rankBadge: $('rankBadge'),
    txSteps: $('txSteps'), rxSteps: $('rxSteps'),
    keyFill: $('keyFill'), keyStrength: $('keyStrength'), encodeLabel: $('encodeLabel'),
    txResult: $('txResult'), txResultInfo: $('txResultInfo'),
    btnShare: $('btnShare'), btnRedownload: $('btnRedownload'), btnTryRx: $('btnTryRx'),
    decodeLabel: $('decodeLabel'),
    missionBox: $('missionBox'), missionDots: $('missionDots'), missionClue: $('missionClue'),
    btnMission: $('btnMission'), btnHint: $('btnHint'),
    briefing: $('briefing'), briefCount: $('briefCount'), briefSkip: $('briefSkip'), briefNext: $('briefNext'),
    txFile: $('txFile'), attachChip: $('attachChip'), attachIcon: $('attachIcon'),
    attachName: $('attachName'), attachSize: $('attachSize'), attachRemove: $('attachRemove'),
    rxFileCard: $('rxFileCard'), rxPreview: $('rxPreview'), rxPreviewImg: $('rxPreviewImg'),
    rxRecName: $('rxRecName'), rxRecMeta: $('rxRecMeta'), btnSaveFile: $('btnSaveFile'),
    telegraphKey: $('telegraphKey'), morseBuffer: $('morseBuffer'), morseWpm: $('morseWpm'),
    morseUndo: $('morseUndo'), morsePlayTx: $('morsePlayTx'),
    btnMorsePlay: $('btnMorsePlay'), rxMorse: $('rxMorse'),
    missionMorse: $('missionMorse'), btnListen: $('btnListen'), btnSheetMission: $('btnSheetMission'),
    morseSheet: $('morseSheet'), sheetGrid: $('sheetGrid'), sheetClose: $('sheetClose'),
    btnStationTx: $('btnStationTx'), stationTxGroups: $('stationTxGroups'), stationTxNote: $('stationTxNote'),
    decoyBox: $('decoyBox'), decoyOn: $('decoyOn'), decoyMessage: $('decoyMessage'), decoyPassword: $('decoyPassword'),
    numGrid: $('numGrid'), numDecoder: $('numDecoder'), numDecoded: $('numDecoded')
  };

  const state = {
    mode: 'tx',
    hasCarrier: false,
    rxImageData: null,
    rxBitmap: null,
    busy: false,
    lastPlaintext: '',
    typingTimer: null,
    lastBlob: null,
    lastName: '',
    lastCanvas: null,
    sentDirty: false,      // el mensaje cambió desde la última transmisión
    decoded: false,
    activeMission: null,   // índice de misión cargada en RX
    missionFails: 0,
    attachment: null,        // { name, mime, bytes } adjunto en TX
    carrierKind: null,       // 'generated' | 'upload'
    recovered: null          // { name, mime, url } archivo recuperado en RX
  };

  /* Almacenamiento ligero por visitante (puede fallar en modo privado) */
  const store = {
    get: function (k) { try { return root.localStorage.getItem(k); } catch (_) { return null; } },
    set: function (k, v) { try { root.localStorage.setItem(k, v); } catch (_) { /* sin persistencia */ } }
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
    MorsePlayer.stop();
    NumberStation.stop();
    Scope.reset();
    Sound.click();
    setStatus(mode === 'tx'
      ? 'MODO TX · SIGUE LOS PASOS 1 → 4 PARA ESCONDER TU MENSAJE'
      : 'MODO RX · TOCA EL OSCILOSCOPIO PARA CARGAR UN PNG, O PRUEBA LA OPERACIÓN ENTRENAMIENTO');
    updateTxSteps();
    updateRxSteps();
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

    let banner = null; // { text, until, color }
    let keyed = false; // portadora Morse activa

    function drawBanner(t) {
      if (!banner || t > banner.until) { banner = null; return; }
      const size = Math.max(14, Math.min(28, w / 18));
      ctx.font = '700 ' + size + 'px "JetBrains Mono", "Courier New", monospace';
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      const blink = Math.floor(t / 280) % 2 === 0 || reducedMotion.matches;
      ctx.fillStyle = 'rgba(2,6,4,0.75)';
      const tw = ctx.measureText(banner.text).width + 32;
      ctx.fillRect((w - tw) / 2, h / 2 - size, tw, size * 2);
      if (blink) {
        ctx.fillStyle = banner.color;
        ctx.shadowColor = banner.color; ctx.shadowBlur = 14;
        ctx.fillText(banner.text, w / 2, h / 2);
        ctx.shadowBlur = 0;
      }
      ctx.textAlign = 'left';
      ctx.textBaseline = 'alphabetic';
    }

    function draw(t) {
      ctx.clearRect(0, 0, w, h);
      grid();
      if (scan) drawScan(t); else wave(t);
      drawBanner(t);
    }

    function loop(t) {
      if (!running) return;
      const dt = Math.min(64, t - (lastT || t));
      lastT = t;
      amp += (ampTarget - amp) * 0.12;
      freq += (freqTarget - freq) * 0.08;
      if (keyed) { ampTarget = 0.95; freqTarget = 9; }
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
      /** Portadora Morse: onda fuerte mientras el tono está activo. */
      key: function (on) {
        keyed = !!on;
        if (!on) { ampTarget = 0.12; freqTarget = 2; }
        start();
      },
      /** Reacciona a una pulsación: el código del carácter modula la frecuencia. */
      pulse: function (charCode, length) {
        const reduced = reducedMotion.matches;
        ampTarget = Math.min(1, ampTarget + (reduced ? 0.15 : 0.45));
        freqTarget = 1.5 + ((charCode || 32) % 64) / 6 + Math.min(4, length / 120);
      },
      reset: function () { scan = null; banner = null; ampTarget = 0.08; freqTarget = 2; },
      /** Rótulo parpadeante centrado en la pantalla CRT. */
      banner: function (text, ms, color) {
        banner = { text: text, until: performance.now() + (ms || 2500), color: color || '#00ff66' };
        ampTarget = 1; freqTarget = 6;
        start();
        if (!running) draw(performance.now());
      },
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
  function fmtBytes(n) {
    return n < 1024 ? n + ' B' : n < 1048576 ? (n / 1024).toFixed(1) + ' KB' : (n / 1048576).toFixed(2) + ' MB';
  }

  /** Tamaño estimado del paquete según haya o no adjunto. */
  function decoyActive() { return ui.decoyOn.checked; }

  function payloadBytes() {
    const a = state.attachment;
    if (decoyActive()) {
      // Señuelo en la primera mitad, compartimento real en la segunda
      const decoy = estimatePacketBytes(ui.decoyMessage.value);
      const real = estimateHiddenBytes(ui.txMessage.value, a);
      return 2 * Math.max(decoy, real) + 2;
    }
    return a ? estimateFilePacketBytes(ui.txMessage.value, a.name, a.mime, a.bytes.length)
      : estimatePacketBytes(ui.txMessage.value);
  }

  function updateCapacity() {
    const bytes = payloadBytes();
    ui.readBytes.textContent = fmtBytes(bytes);
    if (!state.hasCarrier) {
      ui.capacityReadout.textContent = 'CAPACIDAD: genera o carga una portadora · paquete ≈ ' + fmtBytes(bytes);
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
    if (ratio > 1) {
      ui.capacityReadout.textContent += state.carrierKind === 'generated'
        ? ' · no cabe: al transmitir se creará una imagen más grande'
        : ' · no cabe en tu foto: usa GENERAR PORTADORA (se adapta al tamaño)';
    }
  }

  /** Marca cada paso como hecho / actual y adapta el texto del botón principal. */
  function setSteps(list, done) {
    let currentSet = false;
    list.querySelectorAll('li').forEach(function (li) {
      const ok = !!done[li.dataset.step];
      li.classList.toggle('is-done', ok);
      const isCurrent = !ok && !currentSet;
      li.classList.toggle('is-current', isCurrent);
      if (isCurrent) currentSet = true;
    });
  }

  function updateTxSteps() {
    const hasMsg = ui.txMessage.value.trim().length > 0 || !!state.attachment;
    const hasKey = ui.txPassword.value.length > 0;
    const sent = !!state.lastBlob && !state.sentDirty;
    const what = state.attachment ? (ui.txMessage.value.trim() ? 'MENSAJE + ARCHIVO' : 'ARCHIVO') : 'MENSAJE';
    setSteps(ui.txSteps, { msg: hasMsg, key: hasKey, carrier: state.hasCarrier || (hasMsg && hasKey), send: sent });
    ui.encodeLabel.textContent = !hasMsg ? 'PASO 1 · ESCRIBE UN MENSAJE O ADJUNTA UN ARCHIVO'
      : !hasKey ? 'PASO 2 · PON UNA CLAVE'
      : !state.hasCarrier ? 'ESCONDER ' + what + ' (SE CREARÁ UNA IMAGEN) ▶'
      : 'CIFRAR · ESCONDER ' + what + ' · DESCARGAR PNG ▶';
    ui.btnEncode.classList.toggle('is-ready', hasMsg && hasKey);
  }

  /** Estimación de entropía de la clave → texto y medidor. */
  function updateKeyStrength() {
    const p = ui.txPassword.value;
    const meter = ui.keyFill.parentElement;
    if (!p) {
      ui.keyStrength.textContent = 'FUERZA DE LA CLAVE: —';
      ui.keyStrength.className = 'meta';
      ui.keyFill.style.transform = 'scaleX(0)';
      meter.classList.remove('is-mid', 'is-strong');
      return;
    }
    let pool = 0;
    if (/[a-zñ]/.test(p)) pool += 27;
    if (/[A-ZÑ]/.test(p)) pool += 27;
    if (/[0-9]/.test(p)) pool += 10;
    if (/[^a-zA-ZñÑ0-9]/.test(p)) pool += 33;
    const bits = Math.round(Array.from(p).length * Math.log2(Math.max(pool, 2)));
    const levels = bits < 30 ? ['DÉBIL · SE ROMPE EN UN RATO', 'is-bad', '']
      : bits < 50 ? ['ACEPTABLE · AÑADE MÁS PALABRAS', 'is-warn', 'is-mid']
      : bits < 75 ? ['FUERTE', 'is-ok', 'is-strong']
      : ['NIVEL KGB · IMPENETRABLE', 'is-ok', 'is-strong'];
    ui.keyStrength.textContent = 'FUERZA DE LA CLAVE: ' + levels[0] + ' (~' + bits + ' bits)';
    ui.keyStrength.className = 'meta ' + levels[1];
    meter.classList.remove('is-mid', 'is-strong');
    if (levels[2]) meter.classList.add(levels[2]);
    ui.keyFill.style.transform = 'scaleX(' + Math.min(1, bits / 90).toFixed(3) + ')';
  }

  let lastTick = 0;
  ui.txMessage.addEventListener('input', function (e) {
    const v = ui.txMessage.value;
    const ch = e.data ? e.data.charCodeAt(e.data.length - 1) : v.charCodeAt(v.length - 1);
    Scope.pulse(ch, v.length);
    const now = performance.now();
    if (now - lastTick > 45) { Sound.tick(600 + ((ch || 0) % 32) * 25); lastTick = now; }
    state.sentDirty = true;
    updateCapacity();
    updateTxSteps();
  });

  ui.txPassword.addEventListener('input', function () {
    state.sentDirty = true;
    updateKeyStrength();
    updateTxSteps();
  });
  ui.txPassword.addEventListener('keydown', function (e) {
    if (e.key === 'Enter') { e.preventDefault(); ui.btnEncode.click(); }
  });

  /* ---------- Adjuntos ---------- */
  function fileBadge(name, mime) {
    const ext = (String(name).split('.').pop() || '').slice(0, 4).toUpperCase();
    if (ext && ext !== String(name).toUpperCase()) return ext;
    return (mime.split('/')[0] || 'BIN').slice(0, 4).toUpperCase();
  }

  async function attachFile(file) {
    if (!file) return;
    if (file.size > MAX_FILE_BYTES) {
      Sound.error();
      setStatus('[ ARCHIVO DEMASIADO GRANDE · MÁXIMO ' + fmtBytes(MAX_FILE_BYTES) + ' ]', 'error');
      root.alert('«' + file.name + '» pesa ' + fmtBytes(file.size) + '. El máximo es ' + fmtBytes(MAX_FILE_BYTES) +
        ': por encima, la imagen resultante sería enorme. Comprímelo en un ZIP o divídelo.');
      return;
    }
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      state.attachment = { name: file.name || 'archivo', mime: file.type || 'application/octet-stream', bytes: bytes };
      ui.attachName.textContent = state.attachment.name;
      ui.attachSize.textContent = fmtBytes(bytes.length) + ' · ' + state.attachment.mime + ' · se cifrará junto al mensaje';
      ui.attachIcon.textContent = fileBadge(state.attachment.name, state.attachment.mime);
      ui.attachChip.hidden = false;
      state.sentDirty = true;
      Scope.pulse(65, bytes.length / 50);
      Sound.confirm();
      updateCapacity();
      updateTxSteps();
      setStatus('ARCHIVO ADJUNTO · ' + fmtBytes(bytes.length), 'ok');
    } catch (err) {
      Sound.error();
      setStatus('[ NO SE PUDO LEER EL ARCHIVO ]', 'error');
    }
  }

  ui.txFile.addEventListener('change', function () {
    const f = ui.txFile.files && ui.txFile.files[0];
    ui.txFile.value = '';
    attachFile(f);
  });
  ui.attachRemove.addEventListener('click', function () {
    state.attachment = null;
    ui.attachChip.hidden = true;
    state.sentDirty = true;
    Sound.click();
    updateCapacity();
    updateTxSteps();
    setStatus('ADJUNTO QUITADO', 'ok');
  });

  /* ---------- Doble fondo ---------- */
  function syncDecoy() {
    ui.decoyBox.classList.toggle('is-active', decoyActive());
    state.sentDirty = true;
    updateCapacity();
    updateTxSteps();
  }
  ui.decoyOn.addEventListener('change', function () {
    Sound.click();
    if (decoyActive()) setStatus('DOBLE FONDO ACTIVADO · TU MENSAJE REAL IRÁ AL COMPARTIMENTO OCULTO', 'ok');
    syncDecoy();
  });
  [ui.decoyMessage, ui.decoyPassword].forEach(function (el) {
    el.addEventListener('input', function () {
      if (!ui.decoyOn.checked && el.value) ui.decoyOn.checked = true; // escribir aquí lo activa
      syncDecoy();
    });
  });

  function markCarrierReady() {
    state.hasCarrier = true;
    state.sentDirty = true;
    ui.carrierCanvas.parentElement.classList.add('has-image');
    updateCapacity();
    updateTxSteps();
  }

  /** Genera una portadora del tamaño justo para el contenido (mínimo 600×600). */
  async function generateCarrier() {
    const side = sideForBytes(payloadBytes());
    if (side > MAX_CARRIER_SIDE) {
      throw Object.assign(new Error('CAPACITY'), { code: 'CAPACITY', needed: payloadBytes() * 8, available: capacityBits(MAX_CARRIER_SIDE, MAX_CARRIER_SIDE) });
    }
    const ent = await fetchEntropy();
    if (side > CARRIER_SIZE) {
      setStatus('CREANDO PORTADORA DE ' + side + '×' + side + ' PX PARA EL ADJUNTO…', 'busy');
      await new Promise(function (r) { setTimeout(r, 30); }); // deja pintar el estado
    }
    ui.carrierCanvas.width = side;
    ui.carrierCanvas.height = side;
    drawGenerativeArt(carrierCtx, ent.seed, side);
    state.carrierKind = 'generated';
    ui.entropySource.textContent = 'FUENTE DE ENTROPÍA: ' + ent.source + ' · ' + side + '×' + side + ' px';
    markCarrierReady();
    return side;
  }

  ui.btnGenerate.addEventListener('click', async function () {
    if (state.busy) return;
    state.busy = true;
    ui.btnGenerate.disabled = true;
    setLed(ui.genLed, true, true);
    setStatus('SINTONIZANDO FUENTE DE ENTROPÍA…', 'busy');
    try {
      const side = await generateCarrier();
      Sound.confirm();
      setStatus('PORTADORA GENERADA · ' + side + '×' + side + ' PX', 'ok');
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
      state.carrierKind = 'upload';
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
    const att = state.attachment;
    if (!message.trim() && !att) { Sound.error(); setStatus('[ ESCRIBE UN MENSAJE O ADJUNTA UN ARCHIVO ]', 'error'); ui.txMessage.focus(); return; }
    if (!password) { Sound.error(); setStatus('[ ERROR: FALTA LA CLAVE DE CIFRADO ]', 'error'); ui.txPassword.focus(); return; }

    state.busy = true;
    ui.btnEncode.disabled = true;
    setLed(ui.txLed, true, true);
    try {
      const decoy = decoyActive();
      if (decoy) {
        if (!ui.decoyMessage.value.trim()) throw Object.assign(new Error('Escribe el mensaje señuelo (o desactiva el doble fondo).'), { field: ui.decoyMessage });
        if (!ui.decoyPassword.value) throw Object.assign(new Error('Pon una clave señuelo.'), { field: ui.decoyPassword });
        if (ui.decoyPassword.value === password) throw Object.assign(new Error('La clave señuelo debe ser distinta de la real.'), { field: ui.decoyPassword });
      }
      const needBits = payloadBytes() * 8;
      const tooSmall = state.hasCarrier && capacityBits(ui.carrierCanvas.width, ui.carrierCanvas.height) < needBits;
      if (!state.hasCarrier || (tooSmall && state.carrierKind === 'generated')) {
        setStatus(tooSmall ? 'EL CONTENIDO NO CABE · AMPLIANDO PORTADORA…' : 'SIN PORTADORA · GENERANDO UNA AUTOMÁTICAMENTE…', 'busy');
        await generateCarrier();
      }

      setStatus('DERIVANDO CLAVE (PBKDF2 · 100.000 ITERACIONES)…', 'busy');
      let packet, hidden = null;
      if (decoy) {
        packet = await encryptAndPack(ui.decoyMessage.value, ui.decoyPassword.value);
        setStatus('SELLANDO COMPARTIMENTO OCULTO…', 'busy');
        hidden = att
          ? await packHiddenSlot(KIND_FILE, await packFilePayload(message, att.name, att.mime, att.bytes), password)
          : await packHiddenSlot(KIND_TEXT, enc.encode(message), password);
      } else {
        packet = att
          ? await encryptAndPack(await packFilePayload(message, att.name, att.mime, att.bytes), password, MAGIC_FILE)
          : await encryptAndPack(message, password);
      }

      const W = ui.carrierCanvas.width, H = ui.carrierCanvas.height;
      const capBytes = Math.floor(capacityBits(W, H) / 8);
      const half = Math.floor(capBytes / 2);
      const totalBits = (packet.length + (hidden ? hidden.length : 0)) * 8;
      const fits = hidden ? (packet.length <= half && hidden.length <= capBytes - half) : packet.length <= capBytes;
      if (!fits) {
        throw Object.assign(new Error('CAPACITY'), { code: 'CAPACITY', needed: (hidden ? 2 * Math.max(packet.length, hidden.length) : packet.length) * 8, available: capacityBits(W, H) });
      }

      setStatus('INYECTANDO ' + totalBits.toLocaleString('es-ES') + ' BITS EN LSB RGB…', 'busy');
      // Copia de trabajo: la portadora visible queda limpia para reutilizarla
      const out = document.createElement('canvas');
      out.width = W; out.height = H;
      const octx = out.getContext('2d', { willReadFrequently: true });
      const imgData = carrierCtx.getImageData(0, 0, W, H);
      // Todo el plano LSB pasa a ser ruido: así nadie puede saber si hay doble fondo
      randomizeLSB(imgData.data);
      embedBytesAt(imgData.data, 0, packet);
      if (hidden) embedBytesAt(imgData.data, half, hidden);
      octx.putImageData(imgData, 0, 0);

      const blob = await new Promise(function (resolve, reject) {
        out.toBlob(function (b) { b ? resolve(b) : reject(new Error('toBlob falló')); }, 'image/png');
      });
      const name = 'deaddrop_carrier_' + Date.now() + '.png';
      downloadBlob(blob, name);

      state.lastBlob = blob;
      state.lastName = name;
      state.lastCanvas = out;
      state.sentDirty = false;
      ui.txResultInfo.textContent = name + ' · ' + W + '×' + H + ' px · ' + fmtBytes(blob.size) + ' · ' +
        fmtBytes(packet.length + (hidden ? hidden.length : 0)) + ' ocultos' + (att ? ' (incluye «' + att.name + '»)' : '') +
        (hidden ? ' · DOBLE FONDO: la clave señuelo abre el señuelo y la real, el compartimento oculto' : '') +
        '. Comprueba que se descifra bien antes de enviarlo.';
      ui.btnShare.hidden = !canShareFile(blob, name);
      ui.txResult.hidden = false;
      updateTxSteps();

      Sound.confirm();
      flashPress(ui.btnEncode);
      Scope.banner('◆ TRANSMISIÓN LISTA ◆', 2200, '#ffb000');
      setStatus('TRANSMISIÓN LISTA · PNG DESCARGADO (' + (blob.size / 1024).toFixed(1) + ' KB) · ENVÍALO COMO ARCHIVO', 'ok');
      ui.txResult.scrollIntoView({ behavior: reducedMotion.matches ? 'auto' : 'smooth', block: 'nearest' });
    } catch (err) {
      Sound.error();
      if (err.code === 'CAPACITY') {
        const msg = 'EL CONTENIDO NO CABE: necesita ' + fmtBytes(Math.ceil(err.needed / 8)) +
          ' y caben ' + fmtBytes(Math.floor(err.available / 8)) + '. ' +
          (state.carrierKind === 'upload' ? 'Pulsa GENERAR PORTADORA: crea una imagen del tamaño necesario.' : 'Usa un archivo más pequeño.');
        setStatus('[ ERROR: CAPACIDAD EXCEDIDA ]', 'error');
        root.alert(msg);
      } else if (err.field) {
        ui.decoyBox.open = true;
        err.field.focus();
        setStatus('[ DOBLE FONDO ] ' + err.message.toUpperCase(), 'error');
      } else {
        setStatus('[ ERROR DE TRANSMISIÓN ] ' + (err.message || err), 'error');
      }
    } finally {
      setLed(ui.txLed, false, false);
      ui.btnEncode.disabled = false;
      state.busy = false;
    }
  });

  function makeFile(blob, name) {
    try { return new File([blob], name, { type: 'image/png' }); } catch (_) { return null; }
  }
  function canShareFile(blob, name) {
    const f = makeFile(blob, name);
    return !!(f && navigator.canShare && navigator.share && navigator.canShare({ files: [f] }));
  }

  ui.btnShare.addEventListener('click', async function () {
    if (!state.lastBlob) return;
    const f = makeFile(state.lastBlob, state.lastName);
    try {
      await navigator.share({
        files: [f],
        title: 'Transmisión DEAD-DROP',
        text: 'Ábrelo en modo RX: https://whitecurrix.github.io/dead-drop-translator/ (la clave te la doy por otro lado)'
      });
      setStatus('ENVIADO · RECUERDA: COMO ARCHIVO/DOCUMENTO, NO COMO FOTO', 'ok');
    } catch (err) {
      if (err && err.name !== 'AbortError') setStatus('[ NO SE PUDO COMPARTIR · USA «DESCARGAR OTRA VEZ» ]', 'error');
    }
  });

  ui.btnRedownload.addEventListener('click', function () {
    if (state.lastBlob) { downloadBlob(state.lastBlob, state.lastName); Sound.click(); }
  });

  /** Lleva la imagen recién creada al modo RX para comprobar que se descifra. */
  ui.btnTryRx.addEventListener('click', function () {
    if (!state.lastCanvas) return;
    const c = state.lastCanvas;
    const data = c.getContext('2d', { willReadFrequently: true }).getImageData(0, 0, c.width, c.height);
    setMode('rx');
    loadRxSource(data, c, state.lastName + ' (recién creado)', null);
    ui.rxPassword.value = '';
    ui.rxPassword.focus();
    setStatus('PRUEBA DE RECEPCIÓN · ESCRIBE LA MISMA CLAVE Y DESCIFRA', 'ok');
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

  /** Efecto teletipo con tic de telégrafo; respeta prefers-reduced-motion. */
  function typeOut(text, onDone) {
    clearTimeout(state.typingTimer);
    ui.rxOutput.classList.remove('is-error');
    const prefix = '> ';
    if (reducedMotion.matches || text.length > 4000) {
      ui.rxOutput.textContent = prefix + text;
      if (onDone) onDone();
      return;
    }
    ui.rxOutput.textContent = prefix;
    ui.rxOutput.classList.add('is-typing');
    const chars = Array.from(text);
    const perTick = Math.max(1, Math.ceil(chars.length / 220));
    let i = 0, n = 0;
    (function step() {
      const chunk = chars.slice(i, i + perTick).join('');
      ui.rxOutput.textContent += chunk;
      if (n++ % 2 === 0 && chunk.trim()) Sound.tick(1100 + (chunk.charCodeAt(0) % 12) * 40);
      i += perTick;
      if (i < chars.length) state.typingTimer = setTimeout(step, 22);
      else { ui.rxOutput.classList.remove('is-typing'); if (onDone) onDone(); }
    })();
  }

  function updateRxSteps() {
    const hasFile = !!state.rxImageData;
    const hasKey = ui.rxPassword.value.length > 0;
    setSteps(ui.rxSteps, { file: hasFile, key: hasKey, read: state.decoded });
    ui.decodeLabel.textContent = !hasFile ? 'PASO 1 · CARGA UN PNG (TOCA EL OSCILOSCOPIO)'
      : !hasKey ? 'PASO 2 · ESCRIBE LA CLAVE'
      : 'EXTRAER · DESCIFRAR ▶';
    ui.btnDecode.disabled = !hasFile || state.busy;
  }

  ui.rxPassword.addEventListener('input', updateRxSteps);
  ui.rxPassword.addEventListener('keydown', function (e) {
    if (e.key === 'Enter') { e.preventDefault(); if (!ui.btnDecode.disabled) ui.btnDecode.click(); }
  });

  /**
   * Carga una imagen en el receptor (archivo, imagen recién creada o misión).
   * @param {ImageData} imageData  píxeles a analizar
   * @param {CanvasImageSource} visual  lo que se dibuja en el escáner
   * @param {string} label  descripción para el usuario
   * @param {number|null} missionIndex  misión asociada o null
   */
  function loadRxSource(imageData, visual, label, missionIndex) {
    if (state.rxBitmap && state.rxBitmap.close && state.rxBitmap !== visual) state.rxBitmap.close();
    state.rxImageData = imageData;
    state.rxBitmap = visual;
    state.decoded = false;
    state.activeMission = missionIndex;
    state.missionFails = 0;
    ui.btnHint.hidden = true;
    clearRecovered();
    resetRxMorse();
    ui.rxFileInfo.textContent = 'SEÑAL: ' + label + ' · ' + imageData.width + '×' + imageData.height + ' px';
    ui.rxFileInfo.className = 'meta is-ok';
    setOutput('> SEÑAL CAPTURADA. ESCRIBE LA CLAVE Y PULSA EXTRAER.', false);
    ui.btnCopy.hidden = true;
    Sound.click();
    Scope.scanImage(visual, null);
    updateRxSteps();
  }

  function clearRecovered() {
    if (state.recovered && state.recovered.url) URL.revokeObjectURL(state.recovered.url);
    state.recovered = null;
    ui.rxFileCard.hidden = true;
    ui.rxPreview.hidden = true;
    ui.rxPreviewImg.removeAttribute('src');
  }

  /** Muestra el archivo descifrado. Nombre y tipo vienen del emisor: se tratan como texto. */
  function showRecovered(file) {
    clearRecovered();
    const name = safeFileName(file.name);
    const blob = new Blob([file.bytes], { type: 'application/octet-stream' });
    const url = URL.createObjectURL(blob);
    state.recovered = { name: name, url: url };
    ui.rxRecName.textContent = name;
    ui.rxRecMeta.textContent = fmtBytes(file.bytes.length) + ' · ' + (file.mime || 'desconocido') +
      ' · ábrelo solo si confías en quien te lo envió.';
    // Vista previa solo para imágenes raster (en <img>, sin ejecutar nada)
    if (/^image\/(png|jpe?g|gif|webp|avif|bmp)$/.test(file.mime)) {
      const previewUrl = URL.createObjectURL(new Blob([file.bytes], { type: file.mime }));
      ui.rxPreviewImg.onload = ui.rxPreviewImg.onerror = function () { URL.revokeObjectURL(previewUrl); };
      ui.rxPreviewImg.src = previewUrl;
      ui.rxPreview.hidden = false;
    }
    ui.rxFileCard.hidden = false;
  }

  ui.btnSaveFile.addEventListener('click', function () {
    if (!state.recovered) return;
    const a = document.createElement('a');
    a.href = state.recovered.url; a.download = state.recovered.name; a.rel = 'noopener';
    document.body.appendChild(a); a.click(); a.remove();
    Sound.confirm();
    setStatus('ARCHIVO GUARDADO · ' + state.recovered.name, 'ok');
  });

  /** Comprueba si un PNG lleva una transmisión DEAD-DROP (sin descifrar). */
  async function hasDeadDropSignal(file) {
    try {
      const bmp = await loadBitmap(file);
      const c = document.createElement('canvas');
      c.width = bmp.width; c.height = Math.min(bmp.height, 4);
      if (bmp.width * c.height * 3 < 32) return false;
      const cx = c.getContext('2d', { willReadFrequently: true });
      cx.drawImage(bmp, 0, 0);
      if (bmp.close) bmp.close();
      const m = extractBytes(cx.getImageData(0, 0, c.width, c.height).data, 0, 4);
      const s = String.fromCharCode(m[0], m[1], m[2], m[3]);
      return s === MAGIC || s === MAGIC_FILE;
    } catch (_) { return false; }
  }

  async function handleRxFile(file) {
    if (!file) return;
    if (file.type && file.type !== 'image/png') {
      Sound.error();
      ui.rxFileInfo.textContent = 'ARCHIVO: ' + file.name + ' — no es PNG. JPEG/WebP destruyen los bits ocultos.';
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
      loadRxSource(cx.getImageData(0, 0, c.width, c.height), bmp,
        file.name + ' · ' + (file.size / 1024).toFixed(1) + ' KB', null);
      setStatus('PNG CARGADO · AHORA ESCRIBE LA CLAVE', 'ok');
      ui.rxPassword.focus();
    } catch (err) {
      Sound.error();
      setStatus('[ ERROR: NO SE PUDO LEER EL ARCHIVO ]', 'error');
    }
  }

  /* ---------- Operación Entrenamiento ---------- */
  const MISSIONS = [
    {
      code: 'TRANSMISIÓN 01 // «GIRALDA»',
      password: 'sevilla',
      clue: 'La Central avisa: <em>«la clave es la ciudad de la Giralda»</em>. Escríbela en minúsculas.',
      hint: 'Siete letras, empieza por S y tiene río Guadalquivir.',
      message: 'AQUÍ CENTRAL. Si lees esto, ya sabes vaciar un buzón muerto. ' +
        'Para la siguiente transmisión, la clave es el número de iteraciones PBKDF2 que usa esta consola para reforzar las claves (solo cifras). ' +
        'Lo encontrarás en el briefing, botón «? BRIEFING» arriba.'
    },
    {
      code: 'TRANSMISIÓN 02 // «PBKDF2»',
      password: '100000',
      clue: 'Clave: <em>el número de iteraciones PBKDF2 de esta consola</em>, solo cifras. Está en el briefing (botón «? BRIEFING»).',
      hint: 'Cien mil, escrito sin puntos: un 1 y cinco ceros.',
      message: 'CORRECTO, AGENTE. Esas 100.000 vueltas hacen que probar contraseñas a lo bruto sea lentísimo: cada intento cuesta trabajo de verdad. ' +
        'Última prueba: la clave es el color del LED de alerta de esta consola, en inglés.'
    },
    {
      code: 'TRANSMISIÓN 03 // «ALERTA»',
      password: 'red',
      clue: 'Clave: <em>el color del LED de alerta de la consola, en inglés</em>. Fíjate en lo que se enciende cuando algo falla.',
      hint: 'Tres letras. Es el color del «ACCESO DENEGADO».',
      message: 'BIEN VISTO. Rojo para el peligro, como en cualquier estación. ' +
        'Atención, agente: la siguiente clave no te la vamos a escribir. Llegará por radio, en código Morse. ' +
        'Pulsa ESCUCHAR EN MORSE, apunta los puntos y rayas y tradúcelos con la CHULETA.'
    },
    {
      code: 'TRANSMISIÓN 04 // «TELÉGRAFO»',
      password: 'radio',
      morse: true,
      clue: 'La Central emite la clave <em>en código Morse</em>. Pulsa <em>▶ ESCUCHAR EN MORSE</em> y tradúcela con la <em>☰ CHULETA</em> (toca cada letra para oírla).',
      hint: 'Son 5 letras: empieza por R y es justo lo que estás usando para recibir esto.',
      message: 'MORSE DE OÍDO, BIEN HECHO. Queda una última prueba, la más clásica de la Guerra Fría: ' +
        'una estación de números. Una voz leerá cifras en grupos de cinco. Cada letra son dos cifras (A=01, B=02…). ' +
        'Usa la tabla de la CHULETA o su descodificador.'
    },
    {
      code: 'TRANSMISIÓN 05 // «ESTACIÓN DE NÚMEROS»',
      password: 'espia',
      numbers: true,
      clue: 'Una <em>estación de números</em> emite la clave. Pulsa <em>▶ ESCUCHAR EMISIÓN</em>, apunta las cifras y descodifícalas con la <em>☰ CHULETA</em> (cada letra = 2 cifras).',
      hint: 'Junta las cifras y sepáralas de dos en dos: 05 = E, 20 = S… Es lo que eres tú ahora mismo.',
      message: 'MISIÓN COMPLETADA. Has vaciado un buzón muerto, descifrado Morse de oído y escuchado una estación de números. ' +
        'Rango desbloqueado: OPERADOR DD-01. Ahora te toca a ti: cambia a TX, escribe tu mensaje (o tecléalo en Morse), ' +
        'prueba el DOBLE FONDO y dicta la clave por voz a tu contacto. Corto y cierro.'
    }
  ];

  function missionProgress() {
    const n = parseInt(store.get('dd_mission') || '0', 10);
    return Number.isFinite(n) ? Math.max(0, Math.min(MISSIONS.length, n)) : 0;
  }

  function renderMission() {
    const done = missionProgress();
    if (ui.missionDots.children.length !== MISSIONS.length) {
      ui.missionDots.textContent = '';
      MISSIONS.forEach(function () { ui.missionDots.appendChild(document.createElement('i')); });
    }
    const am = state.activeMission !== null && !state.decoded ? MISSIONS[state.activeMission] : null;
    const audioMission = !!(am && (am.morse || am.numbers));
    ui.btnListen.hidden = !audioMission;
    ui.btnSheetMission.hidden = !audioMission;
    if (!audioMission) { ui.missionMorse.hidden = true; ui.missionMorse.textContent = ''; }
    ui.btnListen.textContent = am && am.numbers ? '▶ ESCUCHAR ESTACIÓN' : '▶ ESCUCHAR EN MORSE';
    ui.missionDots.querySelectorAll('i').forEach(function (dot, i) { dot.classList.toggle('is-on', i < done); });
    ui.missionDots.setAttribute('aria-label', 'Progreso: ' + done + ' de ' + MISSIONS.length);
    ui.rankBadge.hidden = done < MISSIONS.length;
    if (state.activeMission !== null && !state.decoded) {
      ui.missionClue.innerHTML = MISSIONS[state.activeMission].clue; // texto propio, no del usuario
      return;
    }
    if (done >= MISSIONS.length) {
      ui.missionClue.textContent = 'Operación completada. Puedes repetirla cuando quieras o pasar a TX y mandar tus propias transmisiones.';
      ui.btnMission.textContent = '↺ REPETIR ENTRENAMIENTO';
    } else if (done === 0) {
      ui.missionClue.textContent = '¿Primera vez? Intercepta ' + MISSIONS.length + ' transmisiones de la Central y descubre sus claves a partir de las pistas. Las últimas llegan en Morse y desde una estación de números.';
      ui.btnMission.textContent = '▶ INTERCEPTAR TRANSMISIÓN';
    } else {
      ui.missionClue.textContent = 'Transmisión ' + done + ' de ' + MISSIONS.length + ' descifrada. Hay otra señal en el aire.';
      ui.btnMission.textContent = '▶ INTERCEPTAR TRANSMISIÓN ' + String(done + 1).padStart(2, '0');
    }
  }

  ui.btnMission.addEventListener('click', async function () {
    if (state.busy) return;
    let idx = missionProgress();
    if (idx >= MISSIONS.length) { store.set('dd_mission', '0'); idx = 0; }
    const m = MISSIONS[idx];
    state.busy = true;
    ui.btnMission.disabled = true;
    setStatus('SINTONIZANDO FRECUENCIA DE LA CENTRAL…', 'busy');
    try {
      const c = document.createElement('canvas');
      c.width = CARRIER_SIZE; c.height = CARRIER_SIZE;
      const cx = c.getContext('2d', { willReadFrequently: true });
      drawGenerativeArt(cx, randomBytes(16));
      const packet = await encryptAndPack(m.message, m.password);
      const data = cx.getImageData(0, 0, c.width, c.height);
      embedBytes(data.data, c.width, c.height, packet);
      cx.putImageData(data, 0, 0);
      state.busy = false;
      loadRxSource(data, c, m.code, idx);
      ui.rxPassword.value = '';
      ui.rxPassword.type = 'text';
      updateRxSteps();
      renderMission();
      Scope.banner('▲ SEÑAL INTERCEPTADA ▲', 1800, '#ffb000');
      setStatus('SEÑAL INTERCEPTADA · DESCUBRE LA CLAVE CON LA PISTA', 'ok');
      ui.rxPassword.focus({ preventScroll: true });
    } catch (err) {
      Sound.error();
      setStatus('[ ERROR AL INTERCEPTAR ] ' + (err.message || err), 'error');
    } finally {
      state.busy = false;
      ui.btnMission.disabled = false;
    }
  });

  ui.btnHint.addEventListener('click', function () {
    if (state.activeMission === null) return;
    ui.missionClue.innerHTML = MISSIONS[state.activeMission].clue + '<br>Pista extra: <em></em>';
    ui.missionClue.querySelector('em:last-child').textContent = MISSIONS[state.activeMission].hint;
    ui.btnHint.hidden = true;
    Sound.click();
  });

  ui.rxFile.addEventListener('change', function () {
    const f = ui.rxFile.files && ui.rxFile.files[0];
    ui.rxFile.value = '';
    handleRxFile(f);
  });

  /* Soltar un PNG en CUALQUIER parte de la página, en cualquier modo:
     cambia a RX y lo carga. Una capa a pantalla completa avisa al arrastrar. */
  let dragDepth = 0;
  function isFileDrag(e) {
    const types = e.dataTransfer && e.dataTransfer.types;
    return !!types && Array.prototype.indexOf.call(types, 'Files') !== -1;
  }
  function setDragging(on) {
    ui.body.classList.toggle('is-dragging', on);
    ui.dropZone.classList.toggle('is-dragover', on);
  }
  root.addEventListener('dragenter', function (e) {
    e.preventDefault();
    if (isFileDrag(e)) { dragDepth++; setDragging(true); }
  });
  root.addEventListener('dragover', function (e) {
    e.preventDefault();
    if (e.dataTransfer) e.dataTransfer.dropEffect = 'copy';
  });
  root.addEventListener('dragleave', function () {
    dragDepth = Math.max(0, dragDepth - 1);
    if (dragDepth === 0) setDragging(false);
  });
  root.addEventListener('drop', function (e) {
    e.preventDefault();
    dragDepth = 0;
    setDragging(false);
    const dt = e.dataTransfer;
    const f = dt && dt.files && dt.files[0];
    if (state.mode === 'tx' && f) {
      // En TX: un PNG con transmisión oculta se lee; cualquier otro archivo se adjunta
      (async function () {
        const isPng = f.type === 'image/png' || /\.png$/i.test(f.name);
        if (isPng && await hasDeadDropSignal(f)) {
          setMode('rx');
          handleRxFile(f);
          setStatus('PNG CON SEÑAL OCULTA DETECTADO · CAMBIADO A RX', 'ok');
        } else {
          attachFile(f);
        }
      })();
      return;
    }
    if (state.mode !== 'rx') setMode('rx');
    if (!f) {
      Sound.error();
      ui.rxFileInfo.textContent = 'No llegó ningún archivo. Arrastra el PNG desde una carpeta (no desde otra web ni desde un chat), o toca el osciloscopio para elegirlo.';
      ui.rxFileInfo.className = 'meta is-bad';
      setStatus('[ NO SE RECIBIÓ NINGÚN ARCHIVO ]', 'error');
      return;
    }
    handleRxFile(f);
  });

  function rxFail(msg) {
    Sound.error();
    setOutput(msg, true);
    ui.btnCopy.hidden = true;
    setStatus(msg, 'error');
    Scope.banner('✕ ' + msg.replace(/[[\]]/g, '').trim().split(':')[0], 1600, '#ff3b30');
  }

  ui.btnDecode.addEventListener('click', function () {
    if (state.busy || !state.rxImageData) return;
    let password = ui.rxPassword.value;
    if (!password) { Sound.error(); setStatus('[ FALTA LA CLAVE DE DESCIFRADO ]', 'error'); ui.rxPassword.focus(); return; }
    // En el entrenamiento se perdonan mayúsculas y espacios
    if (state.activeMission !== null) password = password.trim().toLowerCase().replace(/[.\s]/g, '');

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
        let plaintext, recovered = null;
        try {
          if (parsed.magic === MAGIC_FILE) {
            recovered = await unpackFilePayload(await decryptBytes(ciphertext, password, parsed.salt, parsed.iv));
            plaintext = recovered.text;
          } else {
            plaintext = await decryptPayload(ciphertext, password, parsed.salt, parsed.iv);
          }
        } catch (err) {
          if (!(err && err.name === 'OperationError')) throw err;
          // ¿Abre el compartimento oculto? (si no existe, es ruido y simplemente falla)
          let slot = null;
          if (state.activeMission === null) {
            const half = Math.floor(capBytes / 2);
            try { slot = await openHiddenSlot(img.data, half, capBytes - half, password); } catch (_) { slot = null; }
          }
          if (!slot) {
            if (state.activeMission !== null) {
              state.missionFails++;
              if (state.missionFails >= 1) ui.btnHint.hidden = false;
            }
            return rxFail('[ ACCESO DENEGADO: CLAVE INVÁLIDA ]');
          }
          if (slot.kind === KIND_FILE) {
            recovered = await unpackFilePayload(slot.bytes);
            plaintext = recovered.text;
          } else {
            plaintext = dec.decode(slot.bytes);
          }
        }
        state.lastPlaintext = plaintext;
        state.decoded = true;
        updateRxSteps();
        Sound.confirm();
        ui.btnCopy.hidden = !plaintext;
        ui.btnMorsePlay.hidden = !textToMorseTokens(plaintext).length;
        if (recovered) {
          showRecovered(recovered);
          if (!plaintext) plaintext = '[ SIN TEXTO ] · ARCHIVO ADJUNTO RECUPERADO ↓';
        }
        setStatus('MENSAJE DESCIFRADO · ' + parsed.length + ' B DE CARGA ÚTIL', 'ok');

        const mi = state.activeMission;
        if (mi !== null) {
          if (missionProgress() <= mi) store.set('dd_mission', String(mi + 1));
          const finished = mi === MISSIONS.length - 1;
          Scope.banner(finished ? '★ MISIÓN COMPLETADA ★' : '✓ TRANSMISIÓN ' + String(mi + 1).padStart(2, '0') + ' DESCIFRADA', 2600, finished ? '#ffb000' : '#00ff66');
          typeOut(plaintext, function () {
            state.activeMission = null;
            renderMission();
            if (finished) { Sound.fanfare(); setStatus('★ RANGO DESBLOQUEADO: OPERADOR DD-01 ★', 'ok'); }
          });
        } else {
          Scope.banner(recovered ? '✓ ARCHIVO RECUPERADO' : '✓ MENSAJE DESCIFRADO', 1800);
          typeOut(plaintext);
        }
      } catch (err) {
        rxFail('[ ERROR DE RECEPCIÓN ] ' + (err.message || err));
      } finally {
        setLed(ui.rxLed, false, false);
        state.busy = false;
        updateRxSteps();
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
  /* 9b. MORSE: REPRODUCTOR, MANIPULADOR Y CHULETA                       */
  /* ------------------------------------------------------------------ */
  const MorsePlayer = (function () {
    let job = null;

    function stop() {
      if (!job) return;
      cancelAnimationFrame(job.raf);
      if (job.osc) { try { job.osc.stop(); } catch (_) { /* ya parado */ } }
      Scope.key(false);
      const done = job.onEnd;
      job = null;
      if (done) done(true);
    }

    /**
     * Reproduce `text` en Morse: audio (si está activado) + osciloscopio.
     * opts: { wpm, spread, onToken(i), onEnd(stopped) }
     */
    function play(text, opts) {
      stop();
      const o = opts || {};
      const tl = buildMorseTimeline(text, o.wpm || 14, o.spread || 1);
      if (!tl.tones.length) return null;
      const ac = Sound.ensure();
      const lead = 120; // ms de margen para programar el audio
      let osc = null;
      if (ac) {
        const t0 = ac.currentTime + lead / 1000;
        osc = ac.createOscillator(); osc.type = 'sine'; osc.frequency.value = 650;
        const g = ac.createGain(); g.gain.setValueAtTime(0, ac.currentTime);
        tl.tones.forEach(function (tn) {
          const s = t0 + tn.start / 1000, e = t0 + tn.end / 1000;
          g.gain.setValueAtTime(0, s);
          g.gain.linearRampToValueAtTime(0.2, s + 0.005);
          g.gain.setValueAtTime(0.2, Math.max(s + 0.005, e - 0.005));
          g.gain.linearRampToValueAtTime(0, e);
        });
        osc.connect(g).connect(ac.destination);
        osc.start(t0);
        osc.stop(t0 + tl.total / 1000 + 0.05);
      }
      const startAt = performance.now() + lead;
      let toneIdx = 0, markIdx = -1;
      job = { osc: osc, raf: 0, onEnd: o.onEnd };
      const me = job;
      (function frame() {
        if (job !== me) return;
        const el = performance.now() - startAt;
        while (toneIdx < tl.tones.length && el >= tl.tones[toneIdx].end) toneIdx++;
        const tn = tl.tones[toneIdx];
        Scope.key(!!tn && el >= tn.start && el < tn.end);
        while (markIdx + 1 < tl.marks.length && el >= tl.marks[markIdx + 1].start) {
          markIdx++;
          if (o.onToken) o.onToken(tl.marks[markIdx].index, tl.tokens[tl.marks[markIdx].index]);
        }
        if (el >= tl.total) {
          Scope.key(false);
          job = null;
          if (o.onEnd) o.onEnd(false);
          return;
        }
        me.raf = requestAnimationFrame(frame);
      })();
      return tl;
    }

    return { play: play, stop: stop, isPlaying: function () { return !!job; } };
  })();

  /** Pinta tokens Morse en `el` como <span> (para resaltar el que suena). */
  function renderMorseTokens(el, tokens, withLetters) {
    el.textContent = '';
    tokens.forEach(function (tok, i) {
      const s = document.createElement('span');
      s.dataset.i = i;
      s.textContent = tok.code === ' ' ? ' / ' : (withLetters ? tok.ch + ' ' : '') + tok.code.replace(/\./g, '·').replace(/-/g, '—');
      el.appendChild(s);
      if (i < tokens.length - 1) el.appendChild(document.createTextNode(' '));
    });
  }
  function highlightToken(el, i) {
    el.querySelectorAll('span').forEach(function (s) {
      const k = +s.dataset.i;
      s.classList.toggle('is-now', k === i);
      s.classList.toggle('is-past', k < i);
    });
  }

  /* ---------- RX: retransmitir el mensaje descifrado ---------- */
  function resetRxMorse() {
    MorsePlayer.stop();
    if (typeof NumberStation !== 'undefined') NumberStation.stop();
    ui.btnMorsePlay.hidden = true;
    ui.btnMorsePlay.textContent = '▶ MORSE';
    ui.rxMorse.hidden = true;
    ui.rxMorse.textContent = '';
  }

  ui.btnMorsePlay.addEventListener('click', function () {
    if (MorsePlayer.isPlaying()) { MorsePlayer.stop(); return; }
    const text = state.lastPlaintext.slice(0, 600);
    const tokens = textToMorseTokens(text);
    if (!tokens.length) { setStatus('[ ESTE MENSAJE NO TIENE CARACTERES TRANSMISIBLES EN MORSE ]', 'error'); return; }
    renderMorseTokens(ui.rxMorse, tokens, true);
    ui.rxMorse.hidden = false;
    ui.btnMorsePlay.textContent = '■ PARAR';
    setStatus(Sound.enabled ? 'RETRANSMITIENDO EN MORSE · 16 PPM' : 'RETRANSMITIENDO EN MORSE (AUDIO OFF: SOLO VISUAL)', 'busy');
    MorsePlayer.play(text, {
      wpm: 16,
      onToken: function (i) { highlightToken(ui.rxMorse, i); },
      onEnd: function () {
        ui.btnMorsePlay.textContent = '▶ MORSE';
        highlightToken(ui.rxMorse, Infinity);
        setStatus('FIN DE LA RETRANSMISIÓN · CORTO Y CIERRO', 'ok');
      }
    });
  });

  /* ---------- TX: manipulador telegráfico ---------- */
  const Keyer = (function () {
    let unit = 110;          // ms por punto; se adapta al ritmo de quien teclea
    let downAt = 0;
    let buffer = '';
    let letterTimer = 0, wordTimer = 0;

    function show() {
      ui.morseBuffer.textContent = buffer ? buffer.replace(/\./g, '·').replace(/-/g, '—') : '·—';
      ui.morseWpm.textContent = 'VELOCIDAD ~' + Math.round(1200 / unit) + ' PPM';
    }

    function append(str) {
      ui.txMessage.value += str;
      ui.txMessage.dispatchEvent(new Event('input', { bubbles: true }));
    }

    function commitLetter() {
      if (!buffer) return;
      const ch = MORSE_REVERSE[buffer];
      if (ch) {
        append(ch);
        setStatus('MORSE: ' + buffer.replace(/\./g, '·').replace(/-/g, '—') + ' → «' + ch + '»', 'ok');
      } else {
        Sound.error();
        setStatus('[ ' + buffer.replace(/\./g, '·').replace(/-/g, '—') + ' NO ES UNA LETRA · MIRA LA CHULETA ]', 'error');
      }
      buffer = '';
      show();
      wordTimer = setTimeout(function () {
        if (ui.txMessage.value && !/\s$/.test(ui.txMessage.value)) append(' ');
      }, unit * 5);
    }

    function down(e) {
      if (downAt) return;
      if (e) e.preventDefault();
      clearTimeout(letterTimer); clearTimeout(wordTimer);
      MorsePlayer.stop();
      downAt = performance.now();
      ui.telegraphKey.classList.add('is-down');
      Sound.toneOn();
      Scope.key(true);
    }

    function up() {
      if (!downAt) return;
      const dur = performance.now() - downAt;
      downAt = 0;
      ui.telegraphKey.classList.remove('is-down');
      Sound.toneOff();
      Scope.key(false);
      if (dur < 25) return; // rebote
      const isDot = dur < unit * 2;
      buffer += isDot ? '.' : '-';
      // Adaptación suave al ritmo del operador
      unit = Math.min(260, Math.max(45, unit * 0.75 + (isDot ? dur : dur / 3) * 0.25));
      if (buffer.length > 7) buffer = buffer.slice(-7);
      show();
      letterTimer = setTimeout(commitLetter, unit * 3);
    }

    const k = ui.telegraphKey;
    k.addEventListener('pointerdown', function (e) {
      if (e.button !== undefined && e.button !== 0) return;
      try { k.setPointerCapture(e.pointerId); } catch (_) { /* sin captura */ }
      down(e);
    });
    ['pointerup', 'pointercancel', 'lostpointercapture'].forEach(function (ev) { k.addEventListener(ev, up); });
    k.addEventListener('contextmenu', function (e) { e.preventDefault(); });
    k.addEventListener('keydown', function (e) {
      if ((e.key === ' ' || e.key === 'Enter') && !e.repeat) down(e);
      else if (e.key === ' ' || e.key === 'Enter') e.preventDefault();
    });
    k.addEventListener('keyup', function (e) { if (e.key === ' ' || e.key === 'Enter') { e.preventDefault(); up(); } });
    k.addEventListener('blur', up);

    ui.morseUndo.addEventListener('click', function () {
      clearTimeout(letterTimer); clearTimeout(wordTimer);
      if (buffer) { buffer = ''; show(); return; }
      ui.txMessage.value = ui.txMessage.value.replace(/\s*\S?$/, '');
      ui.txMessage.dispatchEvent(new Event('input', { bubbles: true }));
      Sound.click();
    });

    show();
    return { show: show };
  })();

  ui.morsePlayTx.addEventListener('click', function () {
    if (MorsePlayer.isPlaying()) { MorsePlayer.stop(); return; }
    const text = ui.txMessage.value.slice(0, 600);
    if (!textToMorseTokens(text).length) { Sound.error(); setStatus('[ ESCRIBE ALGO PRIMERO ]', 'error'); return; }
    ui.morsePlayTx.textContent = '■ PARAR';
    MorsePlayer.play(text, {
      wpm: 16,
      onToken: function (i, tok) {
        ui.morseBuffer.textContent = tok.code === ' ' ? '/' : tok.code.replace(/\./g, '·').replace(/-/g, '—');
        setStatus('EMITIENDO «' + tok.ch + '»', 'busy');
      },
      onEnd: function () {
        ui.morsePlayTx.textContent = '▶ OÍR MI MENSAJE';
        Keyer.show();
        setStatus('FIN DE LA EMISIÓN', 'ok');
      }
    });
  });

  /* ---------- Chuleta Morse ---------- */
  (function buildSheet() {
    const order = 'ABCDEFGHIJKLMNÑOPQRSTUVWXYZ0123456789.,?!'.split('');
    order.forEach(function (ch) {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'sheet__cell';
      b.setAttribute('aria-label', ch + ': ' + MORSE_TABLE[ch].replace(/\./g, 'punto ').replace(/-/g, 'raya '));
      const l = document.createElement('b'); l.textContent = ch;
      const c = document.createElement('span'); c.textContent = MORSE_TABLE[ch].replace(/\./g, '·').replace(/-/g, '—');
      b.appendChild(l); b.appendChild(c);
      b.addEventListener('click', function () {
        ui.sheetGrid.querySelectorAll('.is-now').forEach(function (x) { x.classList.remove('is-now'); });
        b.classList.add('is-now');
        MorsePlayer.play(ch, { wpm: 14, onEnd: function () { b.classList.remove('is-now'); } });
      });
      ui.sheetGrid.appendChild(b);
    });
  })();

  /** Abre un <dialog> como modal; si el navegador no lo admite, lo muestra igualmente. */
  function openDialog(d) {
    if (d.open) return;
    try {
      if (typeof d.showModal === 'function') { d.showModal(); return; }
    } catch (_) { /* cae al modo atributo */ }
    d.setAttribute('open', '');
    d.classList.add('is-fallback');
  }
  function closeDialog(d) {
    try { if (typeof d.close === 'function' && d.open) { d.close(); } } catch (_) { /* sin soporte */ }
    d.removeAttribute('open');
    d.classList.remove('is-fallback');
  }

  function openSheet() {
    openDialog(ui.morseSheet);
    Sound.click();
  }
  document.querySelectorAll('[data-open-sheet]').forEach(function (b) { b.addEventListener('click', openSheet); });
  ui.sheetClose.addEventListener('click', function () { MorsePlayer.stop(); closeDialog(ui.morseSheet); });
  ui.morseSheet.addEventListener('click', function (e) { if (e.target === ui.morseSheet) ui.sheetClose.click(); });

  /* ---------- Misión Morse: escuchar la clave ---------- */
  ui.btnListen.addEventListener('click', function () {
    const m = state.activeMission !== null ? MISSIONS[state.activeMission] : null;
    if (!m || !(m.morse || m.numbers)) return;
    if (MorsePlayer.isPlaying()) { MorsePlayer.stop(); return; }
    if (NumberStation.isPlaying()) { NumberStation.stop(); return; }
    if (m.numbers) {
      const groups = textToNumberGroups(m.password).groups;
      renderGroups(ui.missionMorse, groups);
      ui.btnListen.textContent = '■ PARAR';
      setStatus(Sound.enabled ? 'SINTONIZANDO ESTACIÓN DE NÚMEROS…' : 'AUDIO OFF · LOS GRUPOS APARECEN EN PANTALLA', 'busy');
      NumberStation.play(groups, {
        onGroup: function (i) { highlightGroup(ui.missionMorse, i); },
        onEnd: function () {
          ui.btnListen.textContent = '↻ ESCUCHAR OTRA VEZ';
          setStatus('EMISIÓN TERMINADA · DESCODIFICA LAS CIFRAS CON LA CHULETA', 'ok');
        }
      });
      return;
    }
    const tokens = textToMorseTokens(m.password);
    renderMorseTokens(ui.missionMorse, tokens, false);
    ui.missionMorse.hidden = false;
    ui.btnListen.textContent = '■ PARAR';
    setStatus(Sound.enabled ? 'RECIBIENDO CLAVE EN MORSE · 12 PPM' : 'AUDIO OFF · SIGUE LOS SÍMBOLOS EN PANTALLA', 'busy');
    MorsePlayer.play(m.password, {
      wpm: 12, spread: 2.2,
      onToken: function (i) { highlightToken(ui.missionMorse, i); },
      onEnd: function () {
        ui.btnListen.textContent = '↻ ESCUCHAR OTRA VEZ';
        highlightToken(ui.missionMorse, -1);
        setStatus('CLAVE RECIBIDA · TRADÚCELA CON LA CHULETA Y DESCIFRA', 'ok');
      }
    });
  });

  /* ------------------------------------------------------------------ */
  /* 9c. ESTACIÓN DE NÚMEROS (síntesis de voz del navegador)             */
  /* ------------------------------------------------------------------ */
  const DIGIT_WORDS = ['cero', 'uno', 'dos', 'tres', 'cuatro', 'cinco', 'seis', 'siete', 'ocho', 'nueve'];

  const NumberStation = (function () {
    const synth = root.speechSynthesis;
    let job = null;

    function pickVoice() {
      if (!synth) return null;
      const voices = synth.getVoices() || [];
      return voices.find(function (v) { return /^es[-_]ES/i.test(v.lang); }) ||
        voices.find(function (v) { return /^es/i.test(v.lang); }) || null;
    }
    if (synth && 'onvoiceschanged' in synth) synth.onvoiceschanged = function () { /* precarga */ };

    function stop() {
      if (!job) return;
      job.cancelled = true;
      job.timers.forEach(clearTimeout);
      if (synth) synth.cancel();
      Scope.key(false);
      const end = job.onEnd;
      job = null;
      if (end) end(true);
    }

    /**
     * Emite los grupos: sintonía → «Atención» → grupos ×2 → «Fin».
     * Sin voz disponible (o audio OFF) recorre los grupos solo en pantalla.
     * opts: { onGroup(i), onEnd(stopped) }
     */
    function play(groups, opts) {
      stop();
      const o = opts || {};
      const me = { cancelled: false, timers: [], onEnd: o.onEnd };
      job = me;
      const voice = pickVoice();
      const canSpeak = !!synth && Sound.enabled && typeof root.SpeechSynthesisUtterance === 'function';

      function finish() {
        if (job !== me) return;
        Scope.key(false);
        job = null;
        if (o.onGroup) o.onGroup(-1);
        if (o.onEnd) o.onEnd(false);
      }

      function visualOnly(delay) {
        // Modo visual: un grupo cada 2,2 s, dos pasadas
        const seq = groups.concat(groups);
        seq.forEach(function (_, k) {
          me.timers.push(setTimeout(function () {
            if (job !== me) return;
            Scope.banner(seq[k].split('').join(' '), 1900, '#ffb000');
            if (o.onGroup) o.onGroup(k % groups.length);
          }, delay + k * 2200));
        });
        me.timers.push(setTimeout(finish, delay + seq.length * 2200));
      }

      Sound.chime();
      if (!canSpeak) { visualOnly(1600); return; }
      let started = false;

      const lines = [{ text: 'Atención. Atención.', group: -1 }];
      [0, 1].forEach(function (rep) {
        if (rep === 1) lines.push({ text: 'Repito.', group: -1 });
        groups.forEach(function (g, i) {
          lines.push({ text: 'Grupo ' + (i + 1) + '. ' + g.split('').map(function (d) { return DIGIT_WORDS[+d]; }).join('. ') + '.', group: i });
        });
      });
      lines.push({ text: 'Fin de la transmisión.', group: -1 });

      me.timers.push(setTimeout(function () {
        if (job !== me) return;
        lines.forEach(function (line, k) {
          const u = new root.SpeechSynthesisUtterance(line.text);
          u.lang = 'es-ES';
          if (voice) u.voice = voice;
          u.rate = 0.82;
          u.pitch = 0.75;
          u.onstart = function () { started = true; if (job !== me) return; Scope.key(true); if (o.onGroup) o.onGroup(line.group); };
          u.onend = function () { if (job !== me) return; Scope.key(false); if (k === lines.length - 1) finish(); };
          u.onerror = function () { if (k === lines.length - 1) finish(); };
          synth.speak(u);
        });
        // Vigilante: si el navegador no llega a hablar, se emite en pantalla
        me.timers.push(setTimeout(function () {
          if (job !== me || started) return;
          synth.cancel();
          setStatus('SIN VOZ DISPONIBLE EN ESTE NAVEGADOR · EMISIÓN EN PANTALLA', 'busy');
          visualOnly(0);
        }, 3500));
        // Red de seguridad por si un evento final no llega
        me.timers.push(setTimeout(finish, 2000 + lines.length * 6000));
      }, 1500)); // tras la sintonía
    }

    return { play: play, stop: stop, isPlaying: function () { return !!job; } };
  })();

  function renderGroups(el, groups) {
    el.textContent = '';
    groups.forEach(function (g, i) {
      const s = document.createElement('span');
      s.dataset.i = i;
      s.textContent = g;
      el.appendChild(s);
      if (i < groups.length - 1) el.appendChild(document.createTextNode(' '));
    });
    el.hidden = false;
  }
  function highlightGroup(el, i) {
    el.querySelectorAll('span').forEach(function (s) { s.classList.toggle('is-now', +s.dataset.i === i); });
  }

  /* ---------- TX: dictar la clave ---------- */
  ui.btnStationTx.addEventListener('click', function () {
    if (NumberStation.isPlaying()) { NumberStation.stop(); return; }
    const pw = ui.txPassword.value;
    if (!pw) { Sound.error(); setStatus('[ ESCRIBE PRIMERO LA CLAVE ]', 'error'); ui.txPassword.focus(); return; }
    const conv = textToNumberGroups(pw);
    if (!conv.groups.length) { Sound.error(); setStatus('[ LA CLAVE NO TIENE LETRAS NI NÚMEROS QUE EMITIR ]', 'error'); return; }
    renderGroups(ui.stationTxGroups, conv.groups);
    ui.stationTxNote.hidden = false;
    ui.stationTxNote.className = 'meta ' + (conv.lossy ? 'is-warn' : 'is-ok');
    ui.stationTxNote.textContent = conv.lossy
      ? '⚠ La estación solo emite letras minúsculas, números y espacios: las mayúsculas, tildes y símbolos se pierden. Para dictarla así, usa una clave solo con minúsculas y números.'
      : 'Tu contacto la descodifica con la tabla de la CHULETA (cada letra = 2 cifras). Ponlo en altavoz durante una llamada.';
    ui.btnStationTx.textContent = '■ PARAR EMISIÓN';
    setStatus('EMITIENDO CLAVE · ' + conv.groups.length + ' GRUPOS', 'busy');
    NumberStation.play(conv.groups, {
      onGroup: function (i) { highlightGroup(ui.stationTxGroups, i); },
      onEnd: function () {
        ui.btnStationTx.textContent = '((·)) DICTAR CLAVE COMO ESTACIÓN DE NÚMEROS';
        setStatus('FIN DE LA EMISIÓN', 'ok');
      }
    });
  });

  /* ---------- Chuleta: tabla de números y descodificador ---------- */
  (function buildNumberTable() {
    (NUM_LETTERS + '0123456789').split('').concat([' ']).forEach(function (ch) {
      const cell = document.createElement('div');
      cell.className = 'sheet__cell';
      const l = document.createElement('b'); l.textContent = ch === ' ' ? '␣' : ch;
      const c = document.createElement('span'); c.textContent = NUM_TABLE[ch];
      cell.appendChild(l); cell.appendChild(c);
      ui.numGrid.appendChild(cell);
    });
  })();
  ui.numDecoder.addEventListener('input', function () {
    const t = numbersToText(ui.numDecoder.value);
    ui.numDecoded.textContent = '→ ' + (t || '—');
  });

  /* ------------------------------------------------------------------ */
  /* 10. BRIEFING                                                        */
  /* ------------------------------------------------------------------ */
  const Briefing = (function () {
    const dlg = ui.briefing;
    const slides = dlg.querySelectorAll('.briefing__slide');
    let current = 0;

    function show(i) {
      current = i;
      slides.forEach(function (s, k) { s.hidden = k !== i; });
      ui.briefCount.textContent = (i + 1) + ' / ' + slides.length;
      ui.briefNext.textContent = i === slides.length - 1 ? 'EMPEZAR ENTRENAMIENTO ▶' : 'SIGUIENTE ▶';
    }
    function open() {
      show(0);
      openDialog(dlg);
      ui.briefNext.focus();
    }
    function close() {
      store.set('dd_briefed', '1');
      closeDialog(dlg);
    }

    ui.briefNext.addEventListener('click', function () {
      Sound.click();
      if (current < slides.length - 1) { show(current + 1); return; }
      close();
      setMode('rx');
      ui.missionBox.scrollIntoView({ behavior: reducedMotion.matches ? 'auto' : 'smooth', block: 'center' });
    });
    ui.briefSkip.addEventListener('click', function () { Sound.click(); close(); });
    dlg.addEventListener('close', function () { store.set('dd_briefed', '1'); });
    dlg.addEventListener('click', function (e) { if (e.target === dlg) close(); }); // clic fuera
    ui.btnHelp.addEventListener('click', function () { Sound.click(); open(); });

    return { open: open };
  })();

  /* ------------------------------------------------------------------ */
  /* 11. ARRANQUE                                                        */
  /* ------------------------------------------------------------------ */
  if (!root.isSecureContext || !root.crypto || !root.crypto.subtle) {
    setStatus('[ AVISO: WEB CRYPTO REQUIERE HTTPS O LOCALHOST ]', 'error');
  }
  Scope.init();
  updateCapacity();
  updateTxSteps();
  updateRxSteps();
  renderMission();
  if (!store.get('dd_briefed')) setTimeout(Briefing.open, 400);

  root.DeadDrop = DD;
})(typeof window !== 'undefined' ? window : globalThis);
