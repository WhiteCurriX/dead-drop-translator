# DEAD-DROP TRANSLATOR

> Consola de radio 100 % client-side que cifra mensajes con **AES-256-GCM** y los oculta en los bits menos significativos de una imagen **PNG**.
> A 100 % client-side radio console that encrypts messages with **AES-256-GCM** and hides them in the least significant bits of a **PNG** image.

**Demo:** https://whitecurrix.github.io/dead-drop-translator/

---

## 🇪🇸 Español

### Qué es
Una "estación de números" de bolsillo. En modo **TX** escribes un mensaje, eliges una clave y el mensaje se cifra y se inyecta dentro de una imagen portadora que se descarga como PNG. En modo **RX** cargas ese PNG, introduces la clave y el mensaje se extrae y se descifra.

No hay backend, ni dependencias npm, ni bundlers, ni CDN. Todo ocurre en tu navegador: el texto y la clave **nunca salen del dispositivo**.

### Arquitectura de seguridad

| Capa | Detalle |
|---|---|
| Derivación de clave | `PBKDF2` · `SHA-256` · 100 000 iteraciones · salt aleatorio de 16 bytes |
| Cifrado | `AES-GCM` 256 bits · IV aleatorio de 12 bytes por mensaje · etiqueta de autenticación de 128 bits |
| Esteganografía | LSB en los canales R, G y B (3 bits por píxel); canal Alpha forzado a 255 |
| Formato de salida | `image/png` (sin pérdida) |

Formato binario del paquete oculto:

```
[ MAGIC "DD01" (4 B) ][ SALT (16 B) ][ IV (12 B) ][ LONGITUD (4 B, Uint32 big-endian) ][ CIPHERTEXT + TAG ]
```

**Archivos adjuntos (`DD02`).** Si adjuntas un archivo, el MAGIC pasa a `"DD02"` y lo que se cifra es:

```
[ FLAGS (1 B, bit0 = gzip) ] + [ NAME_LEN (2) ][ NOMBRE ][ MIME_LEN (1) ][ MIME ][ TEXT_LEN (4) ][ TEXTO ][ BYTES DEL ARCHIVO ]
```

El nombre y el tipo del archivo también van cifrados. Si comprimir con gzip ahorra más de un 5 %, se comprime (útil para TXT, CSV, PDF de texto…). Máximo 3 MB por archivo; la portadora generada crece sola (hasta 4096×4096) para que quepa.

- Los bytes se escriben MSB primero, un bit por canal: `(byte & 0xFE) | bit`.
- Capacidad: `ancho × alto × 3` bits. Una portadora de 600×600 admite ~135 000 bytes.
- Forzar `alpha = 255` evita que el navegador premultiplique el color y destruya los LSB.
- AES-GCM es autenticado: una clave errónea o una imagen manipulada provoca `OperationError` → `[ ACCESO DENEGADO: CLAVE INVÁLIDA ]`.
- La semilla de **random.org** (con timeout de 1,5 s y fallback a `crypto.getRandomValues()`) solo decide el **dibujo** de la portadora. La sal y el IV siempre salen de `crypto.getRandomValues()`.

> ⚠️ La esteganografía oculta *que* hay un mensaje, pero no es invisible a un análisis estadístico. La confidencialidad real la da AES-GCM: usa una frase de paso larga y compártela por otro canal.

### Advertencia sobre la compresión de imagen
**Enviar siempre como ARCHIVO / DOCUMENTO sin compresión.** WhatsApp, Telegram (como foto), Instagram, X, etc. recomprimen o convierten a JPEG/WebP y eso **borra los bits ocultos**. Tampoco edites, recortes ni redimensiones el PNG.

### Uso
1. **TX:** escribe el mensaje y/o adjunta un archivo (botón o arrastrándolo) → introduce la clave → pulsa **GENERAR PORTADORA** (o carga una imagen propia) → **CIFRAR · INYECTAR · DESCARGAR PNG**. Se descarga `deaddrop_carrier_[timestamp].png`.
2. Envía el PNG **como documento**. Comparte la clave por otro canal.
3. **RX:** activa el interruptor → suelta el PNG en el osciloscopio (o púlsalo para elegirlo) → introduce la clave → **EXTRAER · DESCIFRAR** → **[ COPIAR MENSAJE ]** y, si había adjunto, **GUARDAR ARCHIVO**.

### Operación Entrenamiento
En modo RX hay un minijuego para aprender a usar la consola: la Central te manda 5 transmisiones interceptadas y tienes que descubrir cada clave con una pista. La cuarta llega **en código Morse** y la quinta desde una **estación de números**; ambas se descifran con la chuleta. Si fallas, aparece una pista extra. Al completarlas se desbloquea el rango **OPERADOR DD-01**. El progreso se guarda en tu navegador.

### Doble fondo (negación plausible)
Puedes añadir un **mensaje señuelo** con su propia clave. El señuelo va como paquete normal al principio de la imagen; tu mensaje real (y su adjunto) va a un **compartimento oculto** en la segunda mitad, sin cabecera en claro:

```
[ SALT (16) ][ IV (12) ][ LONGITUD cifrada (4 + 16) ][ CUERPO cifrado: TIPO (1) + datos ]
```

Antes de escribir nada, **todos** los LSB de la imagen se rellenan con ruido criptográfico. Por eso una imagen sin doble fondo es indistinguible de una con él: sin la clave real nadie puede demostrar que el compartimento existe. Al descifrar, la consola prueba primero el paquete normal y, si la clave no lo abre, el compartimento oculto, sin indicar nunca cuál de los dos ha abierto.

### Estación de números
El botón **((·)) DICTAR CLAVE** convierte tu clave en grupos de 5 cifras (A=01 … Z=27 con Ñ, dígitos 30–39, espacio 00) y una voz en español los lee dos veces, como las estaciones de la Guerra Fría, para dictarla en una llamada. La chuleta incluye la tabla y un descodificador. Si el navegador no tiene voz, la emisión se muestra en pantalla.

### Código Morse
- **Manipulador telegráfico (TX):** escribe el mensaje pulsando: toque corto = punto, largo = raya. Se adapta a tu ritmo y traduce las letras en directo (también con la barra espaciadora).
- **Retransmisión (RX):** el botón **▶ MORSE** emite el mensaje descifrado con tono de 650 Hz, resaltando la letra que suena.
- **Chuleta interactiva:** alfabeto ITU completo con Ñ, números y signos; toca una letra para oírla.
- Todo el sonido se sintetiza con Web Audio; con el audio en OFF, el Morse se sigue viendo en el osciloscopio.

### Ejecutar en local
Web Crypto necesita un contexto seguro (HTTPS o `localhost`):
```bash
git clone https://github.com/WhiteCurriX/dead-drop-translator.git
cd dead-drop-translator
python3 -m http.server 8080   # abre http://localhost:8080
```

### Archivos
- `index.html` — estructura semántica de la consola.
- `style.css` — estética de hardware analógico, responsive, con `prefers-reduced-motion`.
- `app.js` — criptografía, esteganografía LSB, arte generativo, osciloscopio y sonido Web Audio.

---

## 🇬🇧 English

### What it is
A pocket "numbers station". In **TX** mode you type a message and a passphrase; the message is encrypted and injected into a carrier image that is downloaded as a PNG. In **RX** mode you load that PNG, enter the passphrase, and the message is extracted and decrypted.

No backend, no npm dependencies, no bundlers, no CDNs. Everything runs in your browser; plaintext and passphrase **never leave the device**.

### Security architecture
- **Key derivation:** PBKDF2-SHA-256, 100,000 iterations, random 16-byte salt.
- **Encryption:** AES-256-GCM, random 12-byte IV per message, 128-bit auth tag.
- **Steganography:** LSB of the R, G, B channels (3 bits/pixel); alpha forced to 255 to avoid browser premultiplication.
- **Packet:** `"DD01" (4) | salt (16) | IV (12) | length (4, Uint32 BE) | ciphertext+tag`.
- **File attachments (`DD02`):** any file up to 3 MB (PDF, ZIP, audio, images…) can be hidden along with an optional message. File name and MIME type are encrypted too; the payload is gzip-compressed when it helps, and the generated carrier grows (up to 4096×4096) to fit it.
- **Entropy:** random.org (1.5 s `AbortController` timeout, silent fallback to `crypto.getRandomValues()`) only seeds the carrier artwork; salt and IV always come from `crypto.getRandomValues()`.

### Compression warning
**Always send the PNG as a FILE / DOCUMENT.** Messaging apps that send it as a regular photo recompress it and destroy the hidden bits. Do not edit, crop, or resize the image.

### Usage
1. **TX:** message → passphrase → **GENERAR PORTADORA** (or upload your own image) → **CIFRAR · INYECTAR · DESCARGAR PNG**.
2. Send the PNG as a document; share the passphrase through another channel.
3. **RX:** flip the switch → drop the PNG onto the oscilloscope → passphrase → **EXTRAER · DESCIFRAR**.

### Decoy (plausible deniability) & numbers station
An optional **decoy message** with its own password goes in the normal packet; the real message sits in a hidden compartment with no plaintext header, and the whole LSB plane is always filled with cryptographic noise, so its existence can't be proven. A **numbers station** mode reads your password aloud in Spanish as 5-digit groups (speech synthesis) so it can be dictated over a call.

### Morse code
A telegraph key lets you type messages in Morse (adaptive timing), decrypted messages can be replayed in Morse, and the 4th training mission sends its password in Morse audio, with an interactive ITU chart (including Ñ).

### Run locally
```bash
python3 -m http.server 8080   # then open http://localhost:8080
```

---

MIT · Hecho por [WhiteCurriX](https://github.com/WhiteCurriX)
