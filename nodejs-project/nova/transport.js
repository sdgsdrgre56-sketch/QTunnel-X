'use strict';
// Нова поверх TLS 1.3 / TCP: сервер, клиент (с готовым запасным сеансом), «Созвездие» (Нова 2) и локальный SOCKS5.
// Нова 2 к серверу добавляет: UDP, мусорные кадры после рукопожатия и маскировку — чужое соединение уходит на настоящий сайт.
const tls = require('tls');
const net = require('net');
const dgram = require('dgram');
const dns = require('dns');
const crypto = require('crypto');
const P = require('./proto');
const { Session } = require('./session');

class Reader {
  constructor(sock) {
    this.sock = sock; this.buf = Buffer.alloc(0); this.w = null; this.err = null; this.used = [];
    this.onData = (d) => { this.buf = Buffer.concat([this.buf, d]); this._tick(); };
    sock.on('data', this.onData);
    sock.on('error', (e) => { this.err = e; this._tick(); }); sock.on('close', () => { this.err = this.err || new Error('closed'); this._tick(); });
  }
  _tick() {
    if (!this.w) return;
    if (this.buf.length >= this.w.n) { const { n, res } = this.w; this.w = null; const out = this.buf.subarray(0, n); this.buf = this.buf.subarray(n); if (this.used) this.used.push(out); res(out); }
    else if (this.err) { const { rej } = this.w; this.w = null; rej(this.err); }
  }
  read(n, timeout = 10000) {
    return new Promise((res, rej) => {
      const t = setTimeout(() => { this.w = null; rej(new Error('timeout')); }, timeout);
      this.w = { n, res: (b) => { clearTimeout(t); res(b); }, rej: (e) => { clearTimeout(t); rej(e); } }; this._tick();
    });
  }
  detach() { this.sock.removeListener('data', this.onData); const b = this.buf; this.buf = Buffer.alloc(0); this.used = null; return b; }
  /** Всё, что пришло от клиента (прочитанное и непрочитанное) — чтобы отдать соединение настоящему сайту */
  replay() { const all = Buffer.concat([...(this.used || []), this.buf]); this.detach(); return all; }
}

const HTML404 = 'HTTP/1.1 404 Not Found\r\nServer: nginx\r\nContent-Type: text/html\r\nContent-Length: 146\r\nConnection: close\r\n\r\n<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n';

// Чужое соединение (сканер, проверка DPI): его байты целиком уходят на настоящий сайт cover:443 и ответ идёт обратно.
// Если сайт не ответил — как раньше, страница nginx 404.
function toCover(sock, rd, cover, log) {
  const data = rd.replay();
  if (!cover) { sock.end(HTML404); return; }
  const [h, p] = String(cover).split(':');
  const up = tls.connect({ host: h, port: Number(p) || 443, servername: net.isIP(h) ? undefined : h, ALPNProtocols: [sock.alpnProtocol || 'http/1.1'], rejectUnauthorized: false });   // ALPN как у клиента (h2 или http/1.1); сертификат сайта не проверяем — только пересылаем байты
  let ok = false;
  up.setTimeout(10000, () => up.destroy());
  up.once('secureConnect', () => { ok = true; up.setTimeout(0); if (data.length) up.write(data); sock.pipe(up); up.pipe(sock); });
  up.once('error', (e) => { log('сайт-прикрытие: ' + e.message); if (!ok) sock.end(HTML404); else sock.destroy(); });
  up.on('close', () => { if (ok) sock.destroy(); });
  sock.on('close', () => up.destroy()); sock.on('error', () => up.destroy());
}

// Нова 2, сервер: UDP-связка клиента. Свой сокет на каждую связку, тишина 2 минуты — закрываем
function udpAssoc(sess, sid, log) {
  const socks = {}; let timer = null;
  const bump = () => { clearTimeout(timer); timer = setTimeout(() => u.close(), 120000); timer.unref && timer.unref(); };
  const get = (fam) => {
    if (socks[fam]) return socks[fam];
    const so = dgram.createSocket(fam === 6 ? 'udp6' : 'udp4');
    so.on('message', (m, r) => { bump(); sess.sendUdp(sid, r.address, r.port, m); });
    so.on('error', () => {});
    socks[fam] = so; return so;
  };
  const u = {
    recv(a, data) {
      bump();
      const go = (ip, fam) => { try { get(fam).send(data, a.port, ip); } catch { /* сокет закрыт */ } };
      const fam = net.isIP(a.host);
      if (fam) go(a.host, fam);
      else dns.lookup(a.host, (e, ip, f) => { if (!e) go(ip, f); });
    },
    close() {
      clearTimeout(timer);
      for (const so of Object.values(socks)) try { so.close(); } catch { /* уже закрыт */ }
      if (sess.udp.get(sid) === u) { sess.udp.delete(sid); sess.send(P.T.CLOSE, sid, Buffer.from([0])); }
    },
  };
  bump();
  return u;
}

/** cfg: { cert, key, priv(b64u), tokens:[b64u], connect?(host,port)→socket, rekeyAfter?, rotateEvery?(мс), cover?('сайт[:порт]'), udp?(false — выкл), junk?(0 — выкл), log? } */
function createServer(cfg) {
  const priv = P.unb64u(cfg.priv), tokens = cfg.tokens.map(P.unb64u), replay = new Map(), log = cfg.log || (() => {});
  const connect = cfg.connect || ((h, p) => net.connect({ host: h, port: p }));
  const srv = tls.createServer({ cert: cfg.cert, key: cfg.key, minVersion: 'TLSv1.3', ALPNProtocols: ['h2', 'http/1.1'] }, async (sock) => {
    sock.setNoDelay(true);
    const rd = new Reader(sock);
    let hello;
    try { hello = await P.serverReadHello((n) => rd.read(n, cfg.helloTimeout || 10000), priv, tokens, replay); }
    catch (e) { log('чужое соединение: ' + e.message); toCover(sock, rd, cfg.cover, log); return; }   // выглядим как обычный сайт
    try {
      const eps = P.genKeyPair();
      const d1 = P.dh(eps.priv, hello.epk), d2 = P.dh(priv, hello.epk);
      const enc = P.KEM.encapsulate(hello.ek);
      const stage = P.seal(P.stageKey(hello.epk, eps.pub, d1, d2), 0, enc.ct);
      const keys = P.sessionKeys(hello.epk, eps.pub, d1, d2, enc.ss, hello.ek, enc.ct, false);
      const codec = new P.Codec(keys.tx, keys.rx, { rekeyAfter: cfg.rekeyAfter });
      const left = rd.detach();
      sock.write(Buffer.concat([eps.pub, stage]));
      const sess = new Session(sock, codec, {
        isClient: false,
        onOpen: (stream, a, reply) => {
          const t = connect(a.host, a.port); let up = false;
          t.once('connect', () => { up = true; reply(true); stream.pipe(t); t.pipe(stream); });
          t.once('error', () => { if (!up) reply(false); t.destroy(); stream.destroy(); });
          t.on('close', () => { if (!stream.destroyed) stream.end(); });
          stream.on('close', () => t.destroy());
        },
        onUdp: cfg.udp === false ? null : (sid, a, data) => {
          let u = sess.udp.get(sid);
          if (!u) { if (sess.udp.size >= 512) return; u = udpAssoc(sess, sid, log); sess.udp.set(sid, u); }
          u.recv(a, data);
        },
      });
      let epoch = 0;
      const scheme0 = P.schemeFromSeed(keys.seed, epoch);
      sess.setScheme(scheme0);
      if (cfg.junk !== 0 && (hello.caps & P.CAP_V2)) sess.junk(1 + crypto.randomInt(0, 3));   // Нова 2: несколько кадров шума, чтобы начало сеанса не было одинаковым
      const rot = cfg.rotateEvery === 0 ? null : setInterval(() => { if (!sess.dead) sess.setScheme(P.schemeFromSeed(keys.seed, ++epoch)); }, cfg.rotateEvery || 60000);
      if (rot) { rot.unref(); sess.on('close', () => clearInterval(rot)); }
      if (left.length) sess._onSock(left);
    } catch (e) { log('ошибка: ' + e.message); sock.destroy(); }
  });
  srv.on('tlsClientError', () => {});
  srv.publicKey = P.pubOf(priv);
  return srv;
}

/** opts: { host, port, pub(b64u), token(b64u), pin?(sha256 hex), sni?, rekeyAfter?, optimistic?, warm?, v2? } */
class NovaClient {
  constructor(opts) { this.opts = opts; this.cur = null; this.next = null; this.closed = false; this.dialing = new Set(); }
  async _dial() {
    if (this.closed) throw new Error('клиент остановлен');
    const o = this.opts;
    const sock = await new Promise((res, rej) => {
      const s = tls.connect({ host: o.host, port: o.port, servername: o.sni || undefined, minVersion: 'TLSv1.3', rejectUnauthorized: false, ALPNProtocols: ['h2', 'http/1.1'] }, () => res(s));
      s.once('error', rej); s.setTimeout(15000, () => s.destroy(new Error('timeout')));
      this.dialing.add(s); s.once('close', () => this.dialing.delete(s));
    });
    try {
      if (o.pin) {
        const fp = (sock.getPeerCertificate().fingerprint256 || '').replace(/:/g, '').toLowerCase();
        if (fp !== String(o.pin).replace(/:/g, '').toLowerCase()) throw new Error('Отпечаток сертификата сервера не совпал');
      }
      sock.setNoDelay(true); sock.setTimeout(0);
      const rd = new Reader(sock), spub = P.unb64u(o.pub);
      const hello = P.clientHello(spub, P.unb64u(o.token), o.v2 ? P.CAP_V2 : 0);
      sock.write(hello.bytes);
      const eps = await rd.read(32);
      const d1 = P.dh(hello.e.priv, eps), d2 = P.dh(hello.e.priv, spub);
      const ct = P.open(P.stageKey(hello.e.pub, eps, d1, d2), 0, await rd.read(P.KEM.CT_LEN + P.TAG));
      const keys = P.sessionKeys(hello.e.pub, eps, d1, d2, P.KEM.decapsulate(hello.kem.dk, ct), hello.kem.ek, ct, true);
      const left = rd.detach();
      const codec = new P.Codec(keys.tx, keys.rx, { rekeyAfter: o.rekeyAfter });
      const sess = new Session(sock, codec, { isClient: true, pingEvery: o.pingEvery });
      if (left.length) sess._onSock(left);
      await Promise.race([sess.ready, new Promise((_, rej) => setTimeout(() => rej(new Error('Сервер не ответил')), 10000))]);
      if (o.v2) sess.junk(1 + crypto.randomInt(0, 3));
      this.dialing.delete(sock);
      return sess;
    } catch (e) { this.dialing.delete(sock); sock.destroy(); throw e; }
  }
  /** Готовый сеанс. Запасной сеанс открывается заранее: следующий поток не ждёт рукопожатия. */
  async session() {
    if (this.cur && !this.cur.dead && !this.cur.full) return this.cur;
    // Несколько потоков сразу (или «прогрев» вместе с первым сайтом) ждут один и тот же сеанс:
    // раньше каждый открывал свой, и лишние соединения оставались висеть.
    if (!this.opening) {
      const p = this.next || this._dial();
      this.next = null;
      this.opening = p.then((s) => {
        // остановили, пока шло рукопожатие: сеанс не нужен
        if (this.closed) { s.destroy(); throw new Error('клиент остановлен'); }
        this.cur = s;
        s.once('close', () => { if (this.cur === s) this.cur = null; });
        if (this.opts.warm !== false) this._warm();
        return s;
      }).finally(() => { this.opening = null; });
    }
    return this.opening;
  }
  _warm() { if (!this.next && !this.closed) { this.next = this._dial(); this.next.catch(() => { this.next = null; }); } }
  async open(host, port) {
    for (let i = 0; i < 2; i++) {
      const s = await this.session();
      try { return await s.open(host, port, !!this.opts.optimistic); }
      catch (e) { if (s.dead && i === 0) continue; throw e; }
    }
  }
  get load() { return this.cur && !this.cur.dead ? this.cur.streams.size + this.cur.udp.size : 0; }
  async openUdp(recv, onEnd) { const s = await this.session(); return s.openUdp(recv, onEnd); }
  close() { this.closed = true; for (const s of this.dialing) s.destroy(); this.dialing.clear(); if (this.cur) this.cur.destroy(); if (this.next) this.next.then((s) => s.destroy(), () => {}); this.cur = this.next = null; }
}

/** Нова 2, «Созвездие»: несколько линий (TCP-соединений) к одному или нескольким серверам сразу.
 * Новый поток идёт по самой свободной живой линии: скорость складывается, а ограничение «на одно соединение»
 * у провайдера бьёт только по одной линии. Сервер, который не отвечает, на 30 с выводится из оборота, потоки идут через остальные.
 * opts: как у NovaClient + lanes?(линий на сервер, 1..8, по умолчанию 3) + paths?[{host,port,pub,token,pin,sni}] (запасные серверы) */
class NovaPool {
  constructor(opts) {
    const lanes = Math.max(1, Math.min(8, Number(opts.lanes) || 3));
    const ends = [opts, ...(Array.isArray(opts.paths) ? opts.paths : [])].filter((e) => e && e.host && e.port && e.pub && e.token);
    this.lanes = [];
    ends.forEach((e, ei) => {
      for (let i = 0; i < lanes; i++) this.lanes.push({ ep: ei, name: e.host + ':' + e.port, c: new NovaClient({ ...opts, ...e, paths: undefined, v2: opts.v2 !== false, warm: i === 0 && opts.warm !== false }) });
    });
    this.down = new Map(); this.log = opts.log || (() => {});
  }
  _pick(skip) {
    const now = Date.now();
    const live = this.lanes.filter((l) => !skip.has(l) && !((this.down.get(l.ep) || 0) > now));
    const pool = live.length ? live : this.lanes.filter((l) => !skip.has(l));
    if (!pool.length) return null;
    // меньше всего потоков; при равенстве — предпочитаем основной сервер, потом случайно
    const min = Math.min(...pool.map((l) => l.c.load + l.ep * 0.5));
    const best = pool.filter((l) => l.c.load + l.ep * 0.5 === min);
    return best[crypto.randomInt(0, best.length)];
  }
  async _run(fn) {
    const skip = new Set(); let last;
    for (let i = 0; i < this.lanes.length; i++) {
      const l = this._pick(skip); if (!l) break;
      try { const r = await fn(l.c); this.down.delete(l.ep); return r; }
      catch (e) {
        last = e; skip.add(l);
        if (!l.c.cur || l.c.cur.dead) { if (!this.down.has(l.ep)) this.log(`линия ${l.name}: ${e.message}`); this.down.set(l.ep, Date.now() + 30000); }
        else throw e;   // сервер жив, но не достал до сайта — другие линии не помогут
      }
    }
    throw last || new Error('нет живых линий');
  }
  open(host, port) { return this._run((c) => c.open(host, port)); }
  openUdp(recv, onEnd) { return this._run((c) => c.openUdp(recv, onEnd)); }
  /** заранее поднять все линии, чтобы первые сайты открывались сразу */
  warmUp() { for (const l of this.lanes) l.c.session().catch(() => {}); }
  close() { for (const l of this.lanes) l.c.close(); }
}

// SOCKS5 UDP: заголовок RSV(2) FRAG(1) ATYP адрес порт
function socksUdpParse(b) {
  if (b.length < 4 || b[2] !== 0) return null;   // фрагменты не поддерживаем (их почти никто не шлёт)
  try {
    const a = P.decodeAddr(b.subarray(3));
    return { host: a.host, port: a.port, data: b.subarray(3 + a.len) };
  } catch { return null; }
}
function socksUdpHead(host, port) {
  const a = P.encodeAddr(host, port);
  return Buffer.concat([Buffer.from([0, 0, 0]), a]);
}

/** Локальный SOCKS5 (CONNECT и UDP ASSOCIATE, без пароля, только 127.0.0.1). client — NovaClient или NovaPool */
function createSocks(client, log = () => {}) {
  return net.createServer((c) => {
    c.on('error', () => {});
    const rd = new Reader(c);
    (async () => {
      const g = await rd.read(2); if (g[0] !== 5) return c.destroy();
      await rd.read(g[1]); c.write(Buffer.from([5, 0]));
      const h = await rd.read(4); if (h[1] !== 1 && !(h[1] === 3 && client.openUdp)) { c.end(Buffer.from([5, 7, 0, 1, 0, 0, 0, 0, 0, 0])); return; }
      let host;
      if (h[3] === 1) host = [...(await rd.read(4))].join('.');
      else if (h[3] === 3) { const n = (await rd.read(1))[0]; host = (await rd.read(n)).toString('utf8'); }
      else if (h[3] === 4) { const b = await rd.read(16); const g6 = []; for (let i = 0; i < 8; i++) g6.push(b.readUInt16BE(i * 2).toString(16)); host = g6.join(':'); }
      else return c.destroy();
      const port = (await rd.read(2)).readUInt16BE(0);
      if (h[1] === 3) return udpAssociate(c, rd, client, log);
      let s;
      try { s = await client.open(host, port); }
      catch (e) { log('туннель: ' + e.message); c.end(Buffer.from([5, 5, 0, 1, 0, 0, 0, 0, 0, 0])); return; }
      c.write(Buffer.from([5, 0, 0, 1, 0, 0, 0, 0, 0, 0]));
      const early = rd.detach(); if (early.length) s.write(early);
      c.pipe(s); s.pipe(c);
      c.on('close', () => { if (!s.destroyed) s.end(); });
      s.on('close', () => c.destroy());
    })().catch(() => c.destroy());
  });
}

// UDP ASSOCIATE: локальный UDP-порт ↔ UDP-связка Новы. Живёт, пока открыто управляющее TCP-соединение
async function udpAssociate(c, rd, client, log) {
  const so = dgram.createSocket('udp4'); let peer = null, u = null, done = false;
  const end = () => { if (done) return; done = true; try { so.close(); } catch { /* закрыт */ } if (u) u.close(); c.destroy(); };
  so.on('error', end);
  await new Promise((r) => so.bind(0, '127.0.0.1', r));
  try {
    u = await client.openUdp((a, data) => { if (peer && !done) so.send(Buffer.concat([socksUdpHead(a.host, a.port), data]), peer.port, peer.address); }, end);
  } catch (e) { log('UDP: ' + e.message); try { so.close(); } catch { /* закрыт */ } c.end(Buffer.from([5, 1, 0, 1, 0, 0, 0, 0, 0, 0])); return; }
  const rep = Buffer.from([5, 0, 0, 1, 127, 0, 0, 1, 0, 0]); rep.writeUInt16BE(so.address().port, 8); c.write(rep);
  rd.detach();
  so.on('message', (m, r) => {
    if (r.address !== '127.0.0.1' && r.address !== '::ffff:127.0.0.1') return;
    peer = r; const p = socksUdpParse(m); if (!p || !p.data.length) return;
    u.send(p.host, p.port, p.data);
  });
  c.on('data', () => {}); c.on('close', end); c.on('error', end);
}

function genConfig() {
  const k = P.genKeyPair();
  return { priv: P.b64u(k.priv), pub: P.b64u(k.pub), token: P.b64u(crypto.randomBytes(16)) };
}

module.exports = { createServer, NovaClient, NovaPool, createSocks, genConfig, socksUdpParse, socksUdpHead };
