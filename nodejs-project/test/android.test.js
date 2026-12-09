'use strict';
// Android: клиенты Новы, Новы 2, Фотона и Antohin работают внутри процесса Квазара (второй Node на телефоне не запустить),
// sing-box не открывает свой TUN (туннель держит приложение), ядра нельзя скачивать.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const net = require('net');
const crypto = require('crypto');
const { execFileSync } = require('child_process');
const NP = require('../nova/proto');
const NT = require('../nova/transport');
const PP = require('../photon/proto');
const PT = require('../photon/transport');
const COREREG = require('../lib/cores');
const { buildClientConfig } = require('../lib/clientconf');

function mkCert() {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'qa-'));
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', d + '/k.pem', '-out', d + '/c.pem', '-days', '2', '-subj', '/CN=test'], { stdio: 'ignore' });
  const cert = fs.readFileSync(d + '/c.pem'), key = fs.readFileSync(d + '/k.pem');
  return { cert, key, pin: new crypto.X509Certificate(cert).fingerprint256.replace(/:/g, '').toLowerCase() };
}
const listen = (srv) => new Promise((r) => srv.listen(0, '127.0.0.1', () => r(srv.address().port)));

// SOCKS5 CONNECT к 127.0.0.1:port через локальный SOCKS и проверка эха
async function socksEcho(socksPort, port, data) {
  const c = net.connect(socksPort, '127.0.0.1');
  await new Promise((r, j) => { c.once('connect', r); c.once('error', j); });
  const chunks = []; let need = 2, resolveNeed;
  c.on('data', (d) => { chunks.push(d); if (Buffer.concat(chunks).length >= need && resolveNeed) resolveNeed(); });
  const take = async (n) => { need = n; while (Buffer.concat(chunks).length < n) await new Promise((r) => { resolveNeed = r; }); const all = Buffer.concat(chunks); chunks.length = 0; if (all.length > n) chunks.push(all.subarray(n)); return all.subarray(0, n); };
  c.write(Buffer.from([5, 1, 0])); await take(2);
  const p = Buffer.alloc(2); p.writeUInt16BE(port);
  c.write(Buffer.concat([Buffer.from([5, 1, 0, 1, 127, 0, 0, 1]), p]));
  const rep = await take(10); assert.equal(rep[1], 0, 'SOCKS ответил ошибкой');
  c.write(data); const got = await take(data.length); c.destroy();
  return got;
}

async function withInproc(fn) {
  const prev = process.env.QUASAR_INPROC; process.env.QUASAR_INPROC = '1';
  try { await fn(); } finally { if (prev === undefined) delete process.env.QUASAR_INPROC; else process.env.QUASAR_INPROC = prev; }
}

test('Android: Нова и Нова 2 работают внутри процесса и останавливаются без следов', async () => withInproc(async () => {
  const { cert, key, pin } = mkCert();
  const kp = NP.genKeyPair(), token = crypto.randomBytes(16);
  const echo = net.createServer((s) => s.pipe(s)); const echoPort = await listen(echo);
  const srv = NT.createServer({ cert, key, priv: NP.b64u(kp.priv), tokens: [NP.b64u(token)], log: () => {} }); const port = await listen(srv);
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qa-data-'));
  const logs = [];
  const ext = new COREREG.ExtCore({ dataDir, appDir: path.join(__dirname, '..'), log: (l) => logs.push(l) });
  try {
    for (const proto of ['nova', 'nova2']) {
      const item = { proto, host: '127.0.0.1', port, x: { pub: NP.b64u(kp.pub), token: NP.b64u(token), pin, sni: '', lanes: 2 } };
      const ad = COREREG.adapterFor(item);
      const r = await ext.start(item, ad);
      assert.equal(r.procName, 'quasar');
      assert.ok(ext.running);
      const data = crypto.randomBytes(5000);
      assert.deepEqual(await socksEcho(r.port, echoPort, data), data);
      await ext.stop();
      assert.ok(!ext.running);
      await assert.rejects(() => new Promise((res, rej) => { const c = net.connect(r.port, '127.0.0.1'); c.once('connect', () => { c.destroy(); res(); }); c.once('error', rej); }));
    }
    assert.ok(logs.some((l) => /внутри Квазара/.test(l)));
  } finally { await ext.stop(); srv.close(); echo.close(); }
}));

test('Android: Фотон и Antohin работают внутри процесса', async () => withInproc(async () => {
  const { cert, key, pin } = mkCert();
  const echo = net.createServer((s) => s.pipe(s)); const echoPort = await listen(echo);
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qa-data-'));
  const ext = new COREREG.ExtCore({ dataDir, appDir: path.join(__dirname, '..'), log: () => {} });
  try {
    for (const [proto, pq] of [['photon', 'off'], ['antohin', 'only']]) {
      const kp = PP.genKeyPair(), token = crypto.randomBytes(16);
      const srv = PT.createServer({ cert, key, priv: PP.b64u(kp.priv), tokens: [PP.b64u(token)], pq, log: () => {} }); const port = await listen(srv);
      const item = { proto, host: '127.0.0.1', port, x: { pub: PP.b64u(kp.pub), token: PP.b64u(token), pin, sni: '' } };
      const r = await ext.start(item, COREREG.adapterFor(item));
      const data = crypto.randomBytes(3000);
      assert.deepEqual(await socksEcho(r.port, echoPort, data), data, proto);
      await ext.stop(); srv.close();
    }
  } finally { await ext.stop(); echo.close(); }
}));

test('Android: sing-box не открывает свой TUN, ядра не скачиваются', () => {
  const desc = Object.getOwnPropertyDescriptor(process, 'platform');
  Object.defineProperty(process, 'platform', { value: 'android' });
  try {
    const item = { proto: 'trojan', name: 't', host: 'example.com', port: 443, password: 'p', sni: 'example.com' };
    const cfg = buildClientConfig(item, { tun: true });
    assert.ok(!cfg.inbounds.some((i) => i.type === 'tun'));
    assert.ok(cfg.inbounds.some((i) => i.type === 'mixed' && i.listen_port === 10808));
    const st = COREREG.status(path.join(__dirname, '..'));
    assert.ok(st.every((c) => !c.canInstall));
  } finally { Object.defineProperty(process, 'platform', desc); }
});

test('Android: Core.startDirect помечает подключение без запуска sing-box и чисто останавливается', async () => {
  const { Core } = require('../lib/core');
  const k = new Core({ dataDir: require('os').tmpdir(), appDir: require('path').join(__dirname, '..') });
  const events = [];
  k.on('started', (s) => events.push(['started', s.mixedPort, s.itemId]));
  k.on('exit', () => events.push(['exit']));
  const st = k.startDirect('srv1', 40555);
  assert.equal(k.running, true);
  assert.equal(k.state.running, true);
  assert.equal(k.state.mixedPort, 40555);
  assert.equal(k.state.itemId, 'srv1');
  assert.equal(st.mixedPort, 40555);
  assert.deepEqual(events[0], ['started', 40555, 'srv1']);
  await k.stop();   // не должно пытаться убить процесс
  assert.equal(k.running, false);
  assert.equal(k.state.running, false);
  assert.deepEqual(events[1], ['exit']);
});
