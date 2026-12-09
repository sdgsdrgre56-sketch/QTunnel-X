'use strict';
// Нова: сеанс — много потоков в одном зашифрованном соединении, у каждого потока своё окно (управление потоком).
const { Duplex } = require('stream');
const { EventEmitter } = require('events');
const P = require('./proto');
const { T, MAX_DATA } = P;

const INIT_WIN = 262144;
const EMPTY = Buffer.alloc(0);

class Stream extends Duplex {
  constructor(sess, id) {
    super({ allowHalfOpen: true });
    this.sess = sess; this.id = id; this.credit = INIT_WIN; this.unacked = 0; this.waiting = null;
    this.finRecv = false; this.rstRecv = false; this.finSent = false;
  }
  _write(chunk, enc, cb) { this._send(chunk, 0, cb); }
  _send(chunk, off, cb) {
    if (this.destroyed || this.sess.dead) return cb();
    while (off < chunk.length) {
      if (this.credit <= 0) { this.waiting = () => this._send(chunk, off, cb); return; }
      const n = Math.min(MAX_DATA, this.credit, chunk.length - off);
      this.credit -= n;
      this.sess.send(T.DATA, this.id, chunk.subarray(off, off + n));
      off += n;
    }
    this.sess.drained(cb);
  }
  _final(cb) { this.finSent = true; this.sess.send(T.CLOSE, this.id, Buffer.from([0])); cb(); }
  _read() { this._ack(true); }
  _ack(force) {
    if (this.unacked >= 32768 || (force && this.unacked > 0)) {
      const w = Buffer.alloc(4); w.writeUInt32BE(this.unacked); this.unacked = 0;
      this.sess.send(T.WINDOW, this.id, w);
    }
  }
  _destroy(err, cb) {
    if (this.sess.streams.delete(this.id) && !this.rstRecv && !(this.finSent && this.finRecv)) this.sess.send(T.CLOSE, this.id, Buffer.from([1]));
    cb(err);
  }
  // от сеанса
  gotData(d) { const ok = this.push(d); this.unacked += d.length; if (ok) this._ack(false); }
  gotFin() { this.finRecv = true; this.push(null); }
  gotRst() { this.rstRecv = true; this.destroy(); }
  gotWindow(n) { this.credit += n; if (this.waiting) { const w = this.waiting; this.waiting = null; w(); } }
}

/** opts: { isClient, onOpen(stream, {host,port}, reply(ok)), onUdp(sid, {host,port}, data) — сервер, pingEvery } */
class Session extends EventEmitter {
  constructor(sock, codec, opts = {}) {
    super();
    this.sock = sock; this.codec = codec; this.isClient = !!opts.isClient; this.onOpen = opts.onOpen || null; this.onUdp = opts.onUdp || null;
    this.udp = new Map();   // Нова 2: UDP-связки по номеру: { recv(addr, data), close() }
    this.streams = new Map(); this.pending = new Map(); this.nextId = this.isClient ? 1 : 2;
    this.dead = false; this.gotScheme = false; this.lastRx = Date.now();
    this.ready = new Promise((res, rej) => { this._ready = res; this._notReady = rej; });
    this.ready.catch(() => {});
    sock.on('data', (d) => this._onSock(d));
    sock.on('close', () => this._die()); sock.on('error', () => {});
    if (this.isClient && opts.pingEvery !== 0) {
      this.timer = setInterval(() => {
        if (Date.now() - this.lastRx > (opts.pingEvery || 20000) * 2.5) return this.destroy();
        this.send(T.PING, 0);
      }, opts.pingEvery || 20000);
      this.timer.unref();
    }
  }
  get full() { return this.nextId > 0xfffffff0; }
  send(type, sid, data = EMPTY) { if (!this.dead) this.sock.write(this.codec.seal(type, sid, data)); }
  /** Нова 2: UDP-датаграмма. Если канал забит — пакет теряется, как и положено UDP */
  sendUdp(sid, host, port, data) {
    if (this.dead || this.sock.writableNeedDrain) return false;
    const a = P.encodeAddr(host, port); if (a.length + data.length > MAX_DATA) return false;
    this.send(T.UDP, sid, Buffer.concat([a, data])); return true;
  }
  /** Клиент: новая UDP-связка. recv(addr, data) — ответы сервера, onEnd() — связка закрыта (в т.ч. сеанс оборвался) */
  openUdp(recv, onEnd) {
    if (this.dead) throw new Error('сеанс закрыт');
    const id = this.nextId; this.nextId += 2;
    const u = { id, recv, send: (host, port, data) => this.sendUdp(id, host, port, data), close: () => { if (this.udp.delete(id)) this.send(T.CLOSE, id, Buffer.from([0])); if (onEnd) { const f = onEnd; onEnd = null; f(); } } };
    this.udp.set(id, u); return u;
  }
  junk(n = 1) { for (let i = 0; i < n; i++) this.send(T.JUNK, 0, require('crypto').randomBytes(require('crypto').randomInt(0, 900))); }
  drained(cb) { if (this.dead || !this.sock.writableNeedDrain) cb(); else this.sock.once('drain', cb); }
  _onSock(d) {
    this.lastRx = Date.now();
    try { for (const f of this.codec.push(d)) this._frame(f); } catch { this.destroy(); }
  }
  _frame(f) {
    if (!this.gotScheme) {   // первым делом сервер обязан прислать SCHEME: так клиент убеждается, что это настоящий сервер
      if (this.isClient && f.type === T.SCHEME) { this.gotScheme = true; this.codec.setScheme(P.decScheme(f.data)); this._ready(); return; }
      if (!this.isClient) this.gotScheme = true; else throw new Error('нет SCHEME');
    }
    const s = this.streams.get(f.sid);
    switch (f.type) {
      case T.DATA: if (s) s.gotData(f.data); break;
      case T.OPEN: {
        if (this.isClient || !this.onOpen || this.streams.has(f.sid) || f.sid % 2 !== 1) { this.send(T.CLOSE, f.sid, Buffer.from([1])); break; }
        let a; try { a = P.decodeAddr(f.data); } catch { this.send(T.FAIL, f.sid); break; }
        const st = new Stream(this, f.sid); this.streams.set(f.sid, st);
        this.onOpen(st, a, (ok) => { if (ok) this.send(T.OK, f.sid); else { this.send(T.FAIL, f.sid); st.rstRecv = true; st.destroy(); } });
        break;
      }
      case T.OK: { const p = this.pending.get(f.sid); if (p) { this.pending.delete(f.sid); p.ok(); } break; }
      case T.FAIL: { const p = this.pending.get(f.sid); if (p) { this.pending.delete(f.sid); p.fail(); } else if (s) s.gotRst(); break; }
      case T.CLOSE: if (s) { if (f.data[0] === 1) s.gotRst(); else s.gotFin(); } else if (this.udp.has(f.sid)) { const u = this.udp.get(f.sid); this.udp.delete(f.sid); u.close(); } break;
      case T.UDP: {
        let a; try { a = P.decodeAddr(f.data); } catch { break; }
        const data = f.data.subarray(a.len);
        if (this.isClient) { const u = this.udp.get(f.sid); if (u) u.recv(a, data); }
        else if (this.onUdp && f.sid % 2 === 1) this.onUdp(f.sid, a, data);
        break;
      }
      case T.WINDOW: if (s && f.data.length === 4) s.gotWindow(f.data.readUInt32BE(0)); break;
      case T.PING: this.send(T.PONG, 0); break;
      case T.SCHEME: this.codec.setScheme(P.decScheme(f.data)); break;
      default: break;   // PONG, REKEY, JUNK и неизвестные игнорируются
    }
  }
  /** Открывает поток к host:port. optimistic=true — не ждать ответа сервера (на 1 RTT быстрее; отказ придёт как сброс потока) */
  open(host, port, optimistic = false) {
    if (this.dead) return Promise.reject(new Error('сеанс закрыт'));
    const id = this.nextId; this.nextId += 2;
    const s = new Stream(this, id); this.streams.set(id, s);
    this.send(T.OPEN, id, P.encodeAddr(host, port));
    if (optimistic) return Promise.resolve(s);
    return new Promise((res, rej) => {
      const t = setTimeout(() => { this.pending.delete(id); s.destroy(); rej(new Error('сервер не ответил')); }, 15000);
      this.pending.set(id, {
        ok: () => { clearTimeout(t); res(s); },
        fail: () => { clearTimeout(t); s.rstRecv = true; s.destroy(); rej(new Error('сервер не смог подключиться к ' + host + ':' + port)); },
      });
    });
  }
  setScheme(s) { this.codec.setScheme(s); this.send(T.SCHEME, 0, P.encScheme(s)); }
  destroy() { if (!this.dead) this.sock.destroy(); this._die(); }
  _die() {
    if (this.dead) return; this.dead = true; clearInterval(this.timer);
    for (const p of this.pending.values()) p.fail(); this.pending.clear();
    for (const s of [...this.streams.values()]) { s.rstRecv = true; s.destroy(); }
    for (const u of [...this.udp.values()]) { try { u.close(); } catch { /* уже закрыта */ } } this.udp.clear();
    this._notReady(new Error('сеанс закрыт')); this.emit('close');
  }
}

module.exports = { Session, Stream, INIT_WIN };
