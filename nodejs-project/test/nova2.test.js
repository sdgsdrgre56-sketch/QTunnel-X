'use strict';
// Нова 2: «Созвездие» (несколько линий), UDP через SOCKS5, мусорные кадры, маскировка под сайт, совместимость с v1
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const net = require('net');
const tls = require('tls');
const dgram = require('dgram');
const crypto = require('crypto');
const { execFileSync } = require('child_process');
const P = require('../nova/proto');
const T = require('../nova/transport');

function mkCert(cn = 'test') {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-'));
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', d + '/k.pem', '-out', d + '/c.pem', '-days', '2', '-subj', '/CN=' + cn], { stdio: 'ignore' });
  const cert = fs.readFileSync(d + '/c.pem'), key = fs.readFileSync(d + '/k.pem');
  return { cert, key, pin: new crypto.X509Certificate(cert).fingerprint256.replace(/:/g, '').toLowerCase() };
}
const listen = (srv) => new Promise((r) => srv.listen(0, '127.0.0.1', () => r(srv.address().port)));
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

async function setup(extra = {}) {
  const { cert, key, pin } = mkCert();
  const kp = P.genKeyPair(), token = crypto.randomBytes(16);
  const echo = net.createServer((s) => s.pipe(s)); const echoPort = await listen(echo);
  const uecho = dgram.createSocket('udp4'); uecho.on('message', (m, r) => uecho.send(Buffer.concat([Buffer.from('эхо:'), m]), r.port, r.address));
  await new Promise((r) => uecho.bind(0, '127.0.0.1', r));
  const logs = []; const conns = { n: 0 };
  const srv = T.createServer({ cert, key, priv: P.b64u(kp.priv), tokens: [P.b64u(token)], log: (l) => logs.push(l), ...extra });
  srv.on('secureConnection', () => conns.n++);
  const port = await listen(srv);
  const base = { host: '127.0.0.1', port, pub: P.b64u(kp.pub), token: P.b64u(token), pin, optimistic: true };
  return { base, echoPort, udpPort: uecho.address().port, logs, conns, port, close: () => { srv.close(); echo.close(); uecho.close(); } };
}
const pipeEcho = (s, data) => new Promise((res, rej) => {
  let got = Buffer.alloc(0);
  s.on('data', (d) => { got = Buffer.concat([got, d]); if (got.length >= data.length) res(got.subarray(0, data.length)); });
  s.on('error', rej); s.write(data);
});

async function socksUdp(socksPort, target, payload) {
  const c = net.connect(socksPort, '127.0.0.1'); await new Promise((r) => c.once('connect', r));
  const read = (n) => new Promise((r) => { let b = Buffer.alloc(0); const f = (d) => { b = Buffer.concat([b, d]); if (b.length >= n) { c.removeListener('data', f); r(b); } }; c.on('data', f); });
  c.write(Buffer.from([5, 1, 0])); await read(2);
  c.write(Buffer.from([5, 3, 0, 1, 0, 0, 0, 0, 0, 0]));
  const rep = await read(10); assert.equal(rep[1], 0, 'UDP ASSOCIATE принят');
  const relay = rep.readUInt16BE(8);
  const u = dgram.createSocket('udp4'); await new Promise((r) => u.bind(0, '127.0.0.1', r));
  const got = new Promise((r) => u.once('message', r));
  const hdr = Buffer.from([0, 0, 0, 1, 127, 0, 0, 1, 0, 0]); hdr.writeUInt16BE(target, 8);
  u.send(Buffer.concat([hdr, payload]), relay, '127.0.0.1');
  const m = await Promise.race([got, wait(3000).then(() => null)]);
  u.close(); c.destroy();
  return m;
}

test('Созвездие: потоки расходятся по нескольким TCP-линиям, данные целы', async () => {
  const s = await setup();
  const pool = new T.NovaPool({ ...s.base, lanes: 3, warm: false });
  try {
    const streams = [];
    for (let i = 0; i < 6; i++) streams.push(await pool.open('127.0.0.1', s.echoPort));
    const big = crypto.randomBytes(200000);
    const outs = await Promise.all(streams.map((st, i) => pipeEcho(st, i ? Buffer.from('поток ' + i) : big)));
    assert.ok(outs[0].equals(big));
    assert.equal(outs[3].toString(), 'поток 3');
    assert.equal(pool.lanes.filter((l) => l.c.cur && !l.c.cur.dead).length, 3, 'все три линии в работе');
    assert.ok(s.conns.n >= 3);
    streams.forEach((st) => st.destroy());
  } finally { pool.close(); s.close(); }
});

test('UDP: SOCKS5 UDP ASSOCIATE → Нова 2 → UDP-эхо и обратно', async () => {
  const s = await setup();
  const pool = new T.NovaPool({ ...s.base, lanes: 2, warm: false });
  const socks = T.createSocks(pool); const sp = await listen(socks);
  try {
    const m = await socksUdp(sp, s.udpPort, Buffer.from('пинг'));
    assert.ok(m, 'ответ по UDP пришёл');
    const p = T.socksUdpParse(m);
    assert.equal(p.port, s.udpPort);
    assert.equal(p.data.toString(), 'эхо:пинг');
  } finally { socks.close(); pool.close(); s.close(); }
});

test('Созвездие: мёртвый запасной сервер не мешает, поток идёт через живой', async () => {
  const s = await setup();
  const dead = net.createServer((c) => c.destroy()); const dp = await listen(dead);
  const pool = new T.NovaPool({ ...s.base, lanes: 1, warm: false, paths: [{ ...s.base, port: dp }] });
  try {
    for (let i = 0; i < 4; i++) {
      const st = await pool.open('127.0.0.1', s.echoPort);
      assert.equal((await pipeEcho(st, Buffer.from('ok' + i))).toString(), 'ok' + i);
      st.destroy();
    }
  } finally { pool.close(); dead.close(); s.close(); }
});

test('чужое соединение уходит на сайт-прикрытие; без прикрытия — nginx 404', async () => {
  const cc = mkCert('cover');
  const cover = tls.createServer({ cert: cc.cert, key: cc.key }, (c) => c.once('data', (d) => c.end('HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\ncover:' + d.toString().split(' ')[0])));
  const cp = await listen(cover);
  for (const [cfg, want] of [[{ cover: '127.0.0.1:' + cp }, /200 OK[\s\S]*cover:GET/], [{}, /404 Not Found/]]) {
    const s = await setup(cfg);
    try {
      const body = await new Promise((res) => {
        const c = tls.connect({ host: '127.0.0.1', port: s.port, rejectUnauthorized: false }, () => c.write('GET / HTTP/1.1\r\nHost: x\r\n\r\n' + 'x'.repeat(2000)));
        let b = ''; c.on('data', (d) => { b += d; }); c.on('close', () => res(b)); c.on('error', () => res(b));
        setTimeout(() => c.destroy(), 3000);
      });
      assert.match(body, want);
    } finally { s.close(); }
  }
  cover.close();
});

test('совместимость: клиент v1 работает с сервером Новы 2', async () => {
  const s = await setup();
  const cl = new T.NovaClient({ ...s.base, warm: false });
  try {
    const st = await cl.open('127.0.0.1', s.echoPort);
    assert.equal((await pipeEcho(st, Buffer.from('v1'))).toString(), 'v1');
    st.destroy();
  } finally { cl.close(); s.close(); }
});

test('мусорные кадры: сервер шлёт их только клиенту v2, обе стороны их выбрасывают', async () => {
  const s = await setup();
  const cl = new T.NovaClient({ ...s.base, warm: false, v2: true });
  try {
    const sess = await cl.session();
    const st = await sess.open('127.0.0.1', s.echoPort);
    assert.equal((await pipeEcho(st, Buffer.from('после шума'))).toString(), 'после шума');
    st.destroy();
  } finally { cl.close(); s.close(); }
});

test('UDP-кадр: адрес с длиной разбирается, обрезанный — ошибка', () => {
  const a = P.encodeAddr('example.com', 53);
  const d = P.decodeAddr(Buffer.concat([a, Buffer.from('dns')]));
  assert.deepEqual([d.host, d.port, d.len], ['example.com', 53, a.length]);
  assert.throws(() => P.decodeAddr(a.subarray(0, a.length - 1)));
});
