'use strict';
// Нова (v1 и v2): рукопожатие (X25519 + ML-KEM-768 всегда) и кадры со сменой ключей и полиморфным дополнением.
// Своих шифров нет: X25519, ML-KEM-768, HKDF-SHA256, ChaCha20-Poly1305. Описание: SPEC.md. Внешнего аудита нет.
const crypto = require('crypto');
const KEM = require('./mlkem');

const TAG = 16, SKEW = 30, MAX_DATA = 16000;
const T = { DATA: 0, OPEN: 1, OK: 2, FAIL: 3, CLOSE: 4, PING: 5, PONG: 6, SCHEME: 7, REKEY: 8, WINDOW: 9, UDP: 10, JUNK: 11 };
// Нова 2: UDP (кадр UDP = адрес | данные, sid — номер UDP-связки) и мусорные кадры JUNK (их выбрасывают обе стороны).
// Сервер v1 неизвестные кадры игнорирует, поэтому клиент v2 с ним совместим (без UDP).
const CAP_V2 = 1;
const EMPTY = Buffer.alloc(0);

const b64u = (b) => Buffer.from(b).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = (s) => Buffer.from(String(s).replace(/-/g, '+').replace(/_/g, '/'), 'base64');
const X_PRIV = Buffer.from('302e020100300506032b656e04220420', 'hex');
const X_PUB = Buffer.from('302a300506032b656e032100', 'hex');
const privObj = (raw) => crypto.createPrivateKey({ key: Buffer.concat([X_PRIV, raw]), format: 'der', type: 'pkcs8' });
const pubObj = (raw) => crypto.createPublicKey({ key: Buffer.concat([X_PUB, raw]), format: 'der', type: 'spki' });
function genKeyPair() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('x25519');
  return { priv: privateKey.export({ type: 'pkcs8', format: 'der' }).subarray(-32), pub: publicKey.export({ type: 'spki', format: 'der' }).subarray(-32) };
}
const pubOf = (priv) => crypto.createPublicKey(privObj(priv)).export({ type: 'spki', format: 'der' }).subarray(-32);
const dh = (priv, pub) => crypto.diffieHellman({ privateKey: privObj(priv), publicKey: pubObj(pub) });
const hkdf = (ikm, salt, info, n = 32) => Buffer.from(crypto.hkdfSync('sha256', ikm, salt, info, n));
const sha256 = (...b) => crypto.createHash('sha256').update(Buffer.concat(b)).digest();

function nonce(c) { const n = Buffer.alloc(12); n.writeBigUInt64BE(BigInt(c), 4); return n; }
function seal(key, ctr, data, aad) {
  const c = crypto.createCipheriv('chacha20-poly1305', key, nonce(ctr), { authTagLength: TAG });
  if (aad) c.setAAD(aad);
  return Buffer.concat([c.update(data), c.final(), c.getAuthTag()]);
}
function open(key, ctr, data, aad) {
  if (data.length < TAG) throw new Error('короткий кадр');
  const d = crypto.createDecipheriv('chacha20-poly1305', key, nonce(ctr), { authTagLength: TAG });
  if (aad) d.setAAD(aad);
  d.setAuthTag(data.subarray(data.length - TAG));
  return Buffer.concat([d.update(data.subarray(0, data.length - TAG)), d.final()]);
}

// ---------- рукопожатие ----------
// C→S: epk(32) | len(2, замаскирован) | AEAD(k1, ts(8) | token(16) | caps(1) | plen(2) | pad | ek_mlkem(1184))
// S→C: eps(32) | AEAD(k2, ct_mlkem(1088)) | дальше кадры; первый кадр сервера — SCHEME (доказывает, что сервер знает свой ключ)
const HDR = 27;
function clientHello(serverPub, token, caps = 0, now = Date.now()) {
  const e = genKeyPair();
  const k1 = hkdf(dh(e.priv, serverPub), EMPTY, 'nova/1 hello');
  const pad = crypto.randomBytes(crypto.randomInt(0, 128));
  const kem = KEM.keygen();
  const pt = Buffer.alloc(HDR + pad.length + KEM.EK_LEN);
  pt.writeBigUInt64BE(BigInt(Math.floor(now / 1000)), 0); token.copy(pt, 8); pt[24] = caps; pt.writeUInt16BE(pad.length, 25);
  pad.copy(pt, HDR); kem.ek.copy(pt, HDR + pad.length);
  const ct = seal(k1, 0, pt, e.pub);
  const mask = hkdf(k1, EMPTY, 'nova/1 len', 2);
  const len = Buffer.alloc(2); len.writeUInt16BE(ct.length); len[0] ^= mask[0]; len[1] ^= mask[1];
  return { bytes: Buffer.concat([e.pub, len, ct]), e, kem };
}
async function serverReadHello(read, serverPriv, tokens, replay, now = Date.now()) {
  const epk = await read(32);
  const k1 = hkdf(dh(serverPriv, epk), EMPTY, 'nova/1 hello');
  const mask = hkdf(k1, EMPTY, 'nova/1 len', 2);
  const lb = await read(2); const len = ((lb[0] ^ mask[0]) << 8) | (lb[1] ^ mask[1]);
  if (len < HDR + KEM.EK_LEN + TAG || len > HDR + 127 + KEM.EK_LEN + TAG) throw new Error('bad len');
  const pt = open(k1, 0, await read(len), epk);
  const ts = Number(pt.readBigUInt64BE(0)), token = pt.subarray(8, 24), caps = pt[24], plen = pt.readUInt16BE(25);
  if (pt.length !== HDR + plen + KEM.EK_LEN) throw new Error('bad pt');
  const ek = pt.subarray(pt.length - KEM.EK_LEN);
  if (!KEM.checkEk(ek)) throw new Error('bad ek');
  if (Math.abs(ts - now / 1000) > SKEW) throw new Error('bad time');
  const key = epk.toString('hex');
  for (const [k, t] of replay) if (now - t > 2 * SKEW * 1000) replay.delete(k);
  if (replay.has(key)) throw new Error('replay');
  if (!tokens.some((t) => t.length === 16 && crypto.timingSafeEqual(t, token))) throw new Error('bad token');
  replay.set(key, now);
  return { epk, token, caps, ek };
}
const stageKey = (epc, eps, d1, d2) => hkdf(Buffer.concat([d1, d2]), sha256(epc, eps), 'nova/1 stage');
function sessionKeys(epc, eps, d1, d2, ss, ek, ct, isClient) {
  const salt = sha256(epc, eps, ek, ct), ikm = Buffer.concat([d1, d2, ss]);
  const c2s = hkdf(ikm, salt, 'nova/1 c2s'), s2c = hkdf(ikm, salt, 'nova/1 s2c');
  const seed = hkdf(ikm, salt, 'nova/1 shape', 32);   // общее зерно рисунка трафика сеанса (полиморфный провод)
  return isClient ? { tx: c2s, rx: s2c, seed } : { tx: s2c, rx: c2s, seed };
}

// ---------- полиморфный рисунок: «корзины» размеров кадров, выводятся из зерна сеанса и обновляются сервером ----------
// scheme = { p: 0..255 (вероятность дополнения), buckets: [..размеры тела кадра..] }
function schemeFromSeed(seed, epoch = 0) {
  const h = hkdf(seed, EMPTY, 'nova/1 scheme ' + epoch, 40);
  const n = 4 + (h[0] % 5), set = new Set();
  for (let i = 0; i < n; i++) set.add(64 + ((h[1 + i * 2] << 8 | h[2 + i * 2]) % 1200));
  return { p: 96 + (h[39] % 140), buckets: [...set].sort((a, b) => a - b) };
}
const encScheme = (s) => { const b = Buffer.alloc(2 + s.buckets.length * 2); b[0] = s.p; b[1] = s.buckets.length; s.buckets.forEach((x, i) => b.writeUInt16BE(x, 2 + i * 2)); return b; };
function decScheme(b) {
  if (b.length < 2) throw new Error('bad scheme');
  const n = b[1]; if (b.length !== 2 + n * 2 || n > 32) throw new Error('bad scheme');
  const buckets = []; for (let i = 0; i < n; i++) buckets.push(b.readUInt16BE(2 + i * 2));
  return { p: b[0], buckets: buckets.sort((a, c) => a - c) };
}

// ---------- кадры ----------
// запись = AEAD(len, 2 байта) | AEAD(тело); тело = type(1) | sid(4) | dlen(2) | data | pad
// REKEY: после него ключ направления заменяется на HKDF(ключ, "nova/1 rekey"), счётчик обнуляется
class Codec {
  constructor(tx, rx, opts = {}) {
    this.tx = tx; this.rx = rx; this.txc = 0; this.rxc = 0; this.buf = EMPTY; this.need = null;
    this.rekeyAfter = opts.rekeyAfter || (1 << 20); this.scheme = null; this.rekeys = 0;
  }
  setScheme(s) { this.scheme = s; }
  _pad(n) {
    const s = this.scheme;
    if (!s || !s.buckets.length || crypto.randomInt(0, 255) >= s.p) return 0;
    const ok = s.buckets.filter((b) => b >= n);
    return ok.length ? ok[crypto.randomInt(0, Math.min(2, ok.length))] - n : 0;
  }
  _rec(type, sid, data) {
    const pad = type === T.REKEY ? 0 : this._pad(7 + data.length);
    const body = Buffer.alloc(7 + data.length + pad);
    body[0] = type; body.writeUInt32BE(sid, 1); body.writeUInt16BE(data.length, 5); data.copy(body, 7);
    const l = Buffer.alloc(2); l.writeUInt16BE(body.length);
    const r = Buffer.concat([seal(this.tx, this.txc++, l), seal(this.tx, this.txc++, body)]);
    if (type === T.REKEY) { this.tx = hkdf(this.tx, EMPTY, 'nova/1 rekey'); this.txc = 0; this.rekeys++; }
    return r;
  }
  seal(type, sid, data = EMPTY) {
    if (data.length > MAX_DATA) throw new Error('кадр слишком большой');
    if (this.txc >= this.rekeyAfter && type !== T.REKEY) return Buffer.concat([this._rec(T.REKEY, 0, EMPTY), this._rec(type, sid, data)]);
    return this._rec(type, sid, data);
  }
  push(chunk) {
    this.buf = this.buf.length ? Buffer.concat([this.buf, chunk]) : chunk;
    const out = [];
    for (;;) {
      if (this.need === null) {
        if (this.buf.length < 2 + TAG) break;
        this.need = open(this.rx, this.rxc++, this.buf.subarray(0, 2 + TAG)).readUInt16BE(0);
        this.buf = this.buf.subarray(2 + TAG);
      }
      if (this.buf.length < this.need + TAG) break;
      const body = open(this.rx, this.rxc++, this.buf.subarray(0, this.need + TAG));
      this.buf = this.buf.subarray(this.need + TAG); this.need = null;
      if (body.length < 7) throw new Error('bad body');
      const dlen = body.readUInt16BE(5);
      if (7 + dlen > body.length) throw new Error('bad dlen');
      const f = { type: body[0], sid: body.readUInt32BE(1), data: body.subarray(7, 7 + dlen) };
      if (f.type === T.REKEY) { this.rx = hkdf(this.rx, EMPTY, 'nova/1 rekey'); this.rxc = 0; }
      out.push(f);
    }
    return out;
  }
}

// ---------- адрес назначения (в кадре OPEN): atyp | адрес | порт ----------
function ipv6Bytes(s) {
  const [head, tail = ''] = s.split('::'); const h = head ? head.split(':') : [], t = tail ? tail.split(':') : [];
  const parts = [...h, ...Array(8 - h.length - t.length).fill('0'), ...t]; const b = Buffer.alloc(16);
  parts.forEach((x, i) => b.writeUInt16BE(parseInt(x || '0', 16), i * 2)); return b;
}
function encodeAddr(host, port) {
  let a;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) a = Buffer.concat([Buffer.from([1]), Buffer.from(host.split('.').map(Number))]);
  else if (host.includes(':')) { if (!require('net').isIPv6(host)) throw new Error('bad ipv6'); a = Buffer.concat([Buffer.from([4]), ipv6Bytes(host)]); }
  else { const h = Buffer.from(host, 'utf8'); if (!h.length || h.length > 255) throw new Error('bad host'); a = Buffer.concat([Buffer.from([3, h.length]), h]); }
  const p = Buffer.alloc(2); p.writeUInt16BE(port); return Buffer.concat([a, p]);
}
function decodeAddr(b) {
  let i = 0, host; const t = b[i++];
  if (t === 1) { host = [...b.subarray(i, i + 4)].join('.'); i += 4; }
  else if (t === 3) { const n = b[i++]; host = b.subarray(i, i + n).toString('utf8'); i += n; if (!host || /[\s/]/.test(host)) throw new Error('bad host'); }
  else if (t === 4) { const g = []; for (let k = 0; k < 8; k++) g.push(b.readUInt16BE(i + k * 2).toString(16)); host = g.join(':'); i += 16; }
  else throw new Error('bad atyp');
  if (b.length < i + 2) throw new Error('short addr');
  const port = b.readUInt16BE(i); if (!port) throw new Error('bad port');
  return { host, port, len: i + 2 };
}

module.exports = { T, CAP_V2, TAG, MAX_DATA, KEM, b64u, unb64u, genKeyPair, pubOf, dh, hkdf, seal, open, clientHello, serverReadHello, stageKey, sessionKeys, schemeFromSeed, encScheme, decScheme, Codec, encodeAddr, decodeAddr };
