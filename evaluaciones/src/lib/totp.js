'use strict';
// 2FA por TOTP (RFC 6238) para SUPER_ADMIN. Sin dependencias externas salvo bcryptjs (códigos de recuperación).
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const PERIODO_S = 30;
const DIGITOS = 6;
const VENTANA = 1; // ±1 intervalo de tolerancia por desfase de reloj
const ALFABETO_B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const COSTO_RECUPERACION = 12;
const NUM_CODIGOS_RECUPERACION = 8;
const VIDA_TOKEN_2FA_S = 5 * 60;
const ISSUER_2FA = 'sgch-evaluaciones';
const TIPO_2FA = '2fa';

// --- Base32 (RFC 4648, sin relleno) ---
function base32Codificar(buf) {
  let bits = 0, valor = 0, salida = '';
  for (const byte of buf) {
    valor = (valor << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      salida += ALFABETO_B32[(valor >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) salida += ALFABETO_B32[(valor << (5 - bits)) & 31];
  return salida;
}
function base32Decodificar(texto) {
  const limpio = String(texto).replace(/=+$/, '').replace(/\s+/g, '').toUpperCase();
  let bits = 0, valor = 0;
  const bytes = [];
  for (const c of limpio) {
    const i = ALFABETO_B32.indexOf(c);
    if (i < 0) throw new Error('Base32 inválido');
    valor = (valor << 5) | i;
    bits += 5;
    if (bits >= 8) {
      bytes.push((valor >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

function generarSecreto() { return base32Codificar(crypto.randomBytes(20)); } // 160 bits

// --- HOTP/TOTP ---
function hotp(secretoBuf, contador, algoritmo = 'sha1') {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(contador));
  const h = crypto.createHmac(algoritmo, secretoBuf).update(msg).digest();
  const o = h[h.length - 1] & 0x0f;
  const bin = ((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(bin % 10 ** DIGITOS).padStart(DIGITOS, '0');
}
function pasoActual(ahoraMs = Date.now()) { return Math.floor(ahoraMs / 1000 / PERIODO_S); }
function codigoTotp(secretoBase32, ahoraMs = Date.now()) {
  return hotp(base32Decodificar(secretoBase32), pasoActual(ahoraMs));
}

// Devuelve el intervalo (paso) aceptado o null. Rechaza pasos <= ultimoPaso (un código no se reutiliza).
function verificarTotp(secretoBase32, codigo, { ahoraMs = Date.now(), ultimoPaso = null } = {}) {
  if (typeof codigo !== 'string' || !/^\d{6}$/.test(codigo.trim())) return null;
  const limpio = codigo.trim();
  let buf;
  try { buf = base32Decodificar(secretoBase32); } catch (_) { return null; }
  const centro = pasoActual(ahoraMs);
  let aceptado = null;
  for (let d = -VENTANA; d <= VENTANA; d++) {
    const paso = centro + d;
    const esperado = Buffer.from(hotp(buf, paso));
    const recibido = Buffer.from(limpio);
    // Se recorren siempre todas las ventanas y se compara en tiempo constante.
    if (crypto.timingSafeEqual(esperado, recibido) && aceptado === null) aceptado = paso;
  }
  if (aceptado === null) return null;
  if (ultimoPaso !== null && ultimoPaso !== undefined && aceptado <= Number(ultimoPaso)) return null;
  return aceptado;
}

function uriOtpauth({ secreto, cuenta, emisor = 'SGCH Evaluaciones' }) {
  const etiqueta = encodeURIComponent(`${emisor}:${cuenta}`);
  const q = new URLSearchParams({ secret: secreto, issuer: emisor, algorithm: 'SHA1', digits: String(DIGITOS), period: String(PERIODO_S) });
  return `otpauth://totp/${etiqueta}?${q.toString()}`;
}

// --- Cifrado del secreto en BD: AES-256-GCM con TOTP_ENC_KEY (32 bytes en base64), distinta de JWT_SECRET ---
function claveCifradoValida(valor) {
  if (typeof valor !== 'string' || !valor) return false;
  try { return Buffer.from(valor, 'base64').length === 32; } catch (_) { return false; }
}
function claveBuf(valor) {
  if (!claveCifradoValida(valor)) throw new Error('TOTP_ENC_KEY inválida (32 bytes en base64)');
  return Buffer.from(valor, 'base64');
}
function cifrarSecreto(secretoBase32, claveB64 = process.env.TOTP_ENC_KEY) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', claveBuf(claveB64), iv);
  const ct = Buffer.concat([c.update(secretoBase32, 'utf8'), c.final()]);
  return ['v1', iv.toString('base64'), c.getAuthTag().toString('base64'), ct.toString('base64')].join(':');
}
function descifrarSecreto(almacenado, claveB64 = process.env.TOTP_ENC_KEY) {
  const [v, iv, tag, ct] = String(almacenado).split(':');
  if (v !== 'v1' || !iv || !tag || !ct) throw new Error('Formato de secreto no reconocido');
  const d = crypto.createDecipheriv('aes-256-gcm', claveBuf(claveB64), Buffer.from(iv, 'base64'));
  d.setAuthTag(Buffer.from(tag, 'base64'));
  return Buffer.concat([d.update(Buffer.from(ct, 'base64')), d.final()]).toString('utf8');
}

// --- Códigos de recuperación: 8 códigos de un solo uso (XXXXX-XXXXX), guardados como hashes bcrypt ---
function normalizarCodigoRecuperacion(c) {
  return String(c || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
}
function generarCodigosRecuperacion(n = NUM_CODIGOS_RECUPERACION) {
  const codigos = [];
  for (let i = 0; i < n; i++) {
    const b = base32Codificar(crypto.randomBytes(7)).slice(0, 10); // 50 bits
    codigos.push(`${b.slice(0, 5)}-${b.slice(5)}`);
  }
  return codigos;
}
async function hashearCodigosRecuperacion(codigos, costo = COSTO_RECUPERACION) {
  return Promise.all(codigos.map((c) => bcrypt.hash(normalizarCodigoRecuperacion(c), costo)));
}
// Devuelve { ok, restantes } con el arreglo de hashes sin el código consumido (si fue válido).
async function consumirCodigoRecuperacion(codigo, hashes) {
  const lista = Array.isArray(hashes) ? hashes : [];
  const norm = normalizarCodigoRecuperacion(codigo);
  if (norm.length !== 10) return { ok: false, restantes: lista };
  let idx = -1;
  for (let i = 0; i < lista.length; i++) {
    if (await bcrypt.compare(norm, lista[i]) && idx < 0) idx = i;
  }
  if (idx < 0) return { ok: false, restantes: lista };
  return { ok: true, restantes: lista.filter((_, i) => i !== idx) };
}

// --- Token temporal del paso 2 (5 min). Firmado con una clave DERIVADA de JWT_SECRET, de modo que ni
// verificarToken ni el portal (que comparten JWT_SECRET) lo acepten como sesión. No contiene rol. ---
function claveToken2fa(jwtSecret = process.env.JWT_SECRET) {
  return crypto.createHmac('sha256', String(jwtSecret)).update('sgch-2fa-pendiente-v1').digest();
}
function firmarToken2fa({ id, fase }, jwtSecret = process.env.JWT_SECRET) {
  if (fase !== 'verificar' && fase !== 'alta') throw new Error('fase inválida');
  return jwt.sign({ sub: String(id), typ: TIPO_2FA, fase }, claveToken2fa(jwtSecret), {
    algorithm: 'HS256', issuer: ISSUER_2FA, expiresIn: VIDA_TOKEN_2FA_S,
  });
}
// Devuelve { id, fase } o null.
function verificarToken2fa(token, jwtSecret = process.env.JWT_SECRET) {
  try {
    const p = jwt.verify(token, claveToken2fa(jwtSecret), { algorithms: ['HS256'], issuer: ISSUER_2FA });
    if (p.typ !== TIPO_2FA || !/^\d+$/.test(String(p.sub))) return null;
    return { id: Number(p.sub), fase: p.fase };
  } catch (_) { return null; }
}

module.exports = {
  PERIODO_S, DIGITOS, VENTANA, NUM_CODIGOS_RECUPERACION, VIDA_TOKEN_2FA_S,
  base32Codificar, base32Decodificar, generarSecreto, hotp, pasoActual, codigoTotp, verificarTotp, uriOtpauth,
  claveCifradoValida, cifrarSecreto, descifrarSecreto,
  generarCodigosRecuperacion, hashearCodigosRecuperacion, consumirCodigoRecuperacion, normalizarCodigoRecuperacion,
  firmarToken2fa, verificarToken2fa,
};
