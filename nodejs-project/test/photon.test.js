'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const net = require('net');
const tls = require('tls');
const crypto = require('crypto');
const { execFileSync } = require('child_process');
const P = require('../photon/proto');
const T = require('../photon/transport');

function mkCert() {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'ph-'));
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', d + '/k.pem', '-out', d + '/c.pem', '-days', '2', '-subj', '/CN=test'], { stdio: 'ignore' });
  const cert = fs.readFileSync(d + '/c.pem'), key = fs.readFileSync(d + '/k.pem');
  return { cert, key, pin: new crypto.X509Certificate(cert).fingerprint256.replace(/:/g, '').toLowerCase() };
}
const listen = (srv) => new Promise((r) => srv.listen(0, '127.0.0.1', () => r(srv.address().port)));

async function setup() {
  const { cert, key, pin } = mkCert();
  const kp = P.genKeyPair(), token = crypto.randomBytes(16);
  const echo = net.createServer((s) => s.pipe(s)); const echoPort = await listen(echo);
  const logs = [];
  const srv = T.createServer({ cert, key, priv: P.b64u(kp.priv), tokens: [P.b64u(token)], log: (l) => logs.push(l) });
  const port = await listen(srv);
  const base = { host: '127.0.0.1', port, pub: P.b64u(kp.pub), token: P.b64u(token), pin };
  return { base, echoPort, logs, kp, token, close: () => { srv.close(); echo.close(); } };
}
const roundtrip = (t, data) => new Promise((res) => { let got = Buffer.alloc(0); t.onData((d) => { if (d === null) return; got = Buffer.concat([got, d]); if (got.length >= data.length) res(got); }); t.write(data); });

test('рукопожатие и кадры: туннель до эха, большие данные целы', async () => {
  const s = await setup();
  try {
    const t = await T.dial(s.base, '127.0.0.1', s.echoPort);
    assert.equal((await roundtrip(t, Buffer.from('привет, квазар'))).toString(), 'привет, квазар');
    const big = crypto.randomBytes(300000);
    assert.ok((await roundtrip(t, big)).subarray(0, big.length).equals(big));
    t.destroy();
  } finally { s.close(); }
});

test('локальный SOCKS5 → туннель → цель', async () => {
  const s = await setup();
  const socks = T.createSocks(s.base); const sp = await listen(socks);
  try {
    const c = net.connect(sp, '127.0.0.1');
    const got = await new Promise((res, rej) => {
      let st = 0, acc = Buffer.alloc(0);
      c.on('error', rej);
      c.on('data', (d) => {
        if (st === 0) { st = 1; const p = Buffer.alloc(2); p.writeUInt16BE(s.echoPort); c.write(Buffer.concat([Buffer.from([5, 1, 0, 3, 9]), Buffer.from('127.0.0.1'), p])); }
        else if (st === 1) { st = 2; c.write('ping'); }
        else { acc = Buffer.concat([acc, d]); if (acc.length >= 4) res(acc.toString()); }
      });
      c.write(Buffer.from([5, 1, 0]));
    });
    assert.equal(got, 'ping');
    c.destroy();
  } finally { socks.close(); s.close(); }
});

test('чужой токен, чужой ключ сервера и неверный отпечаток не пускают; пробник видит обычный 404', async () => {
  const s = await setup();
  try {
    await assert.rejects(T.dial({ ...s.base, token: P.b64u(crypto.randomBytes(16)) }, '127.0.0.1', s.echoPort));
    await assert.rejects(T.dial({ ...s.base, pub: P.b64u(P.genKeyPair().pub) }, '127.0.0.1', s.echoPort));
    await assert.rejects(T.dial({ ...s.base, pin: 'ab'.repeat(32) }, '127.0.0.1', s.echoPort), /Отпечаток/);
    // любопытный пробник: TLS-соединение и мусор вместо рукопожатия
    const reply = await new Promise((res) => {
      const c = tls.connect({ host: '127.0.0.1', port: s.base.port, rejectUnauthorized: false }, () => c.write(crypto.randomBytes(200)));
      let b = ''; c.on('data', (d) => { b += d; }); c.on('close', () => res(b)); c.on('error', () => res(b));
    });
    assert.match(reply, /^HTTP\/1\.1 404 Not Found/);
  } finally { s.close(); }
});

test('повтор записанного приветствия отклоняется, старое время тоже', async () => {
  const kp = P.genKeyPair(), token = crypto.randomBytes(16), replay = new Map();
  const reader = (buf) => { let i = 0; return async (n) => { const o = buf.subarray(i, i + n); i += n; if (o.length < n) throw new Error('eof'); return o; }; };
  const h = P.clientHello(kp.pub, token);
  const ok = await P.serverReadHello(reader(h.bytes), kp.priv, [token], replay);
  assert.ok(ok.epk.equals(h.e.pub));
  await assert.rejects(P.serverReadHello(reader(h.bytes), kp.priv, [token], replay), /replay/);
  const old = P.clientHello(kp.pub, token, Date.now() - 120000);
  await assert.rejects(P.serverReadHello(reader(old.bytes), kp.priv, [token], new Map()), /bad time/);
});

test('кадры: подделка и перестановка ломают расшифровку', () => {
  const k1 = crypto.randomBytes(32), k2 = crypto.randomBytes(32);
  const a = new P.Framer(k1, k2), b = new P.Framer(k2, k1);
  const f1 = a.seal(Buffer.from('один')), f2 = a.seal(Buffer.from('два'));
  assert.deepEqual(b.push(Buffer.concat([f1, f2])).map(String), ['один', 'два']);
  const c = new P.Framer(k2, k1); assert.throws(() => c.push(f2));            // порядок нарушен
  const bad = Buffer.from(f1); bad[bad.length - 1] ^= 1;
  assert.throws(() => new P.Framer(k2, k1).push(bad));                          // бит перевёрнут
  assert.deepEqual(new P.Framer(k2, k1).push(f1.subarray(0, 5)), []);           // неполный кадр ждёт продолжения
});

test('запрос соединения: имя, IPv4, IPv6', () => {
  for (const [h, p, want] of [['example.com', 443, 'example.com'], ['10.1.2.3', 80, '10.1.2.3'], ['2001:db8::1', 8080, '2001:db8:0:0:0:0:0:1']]) {
    const r = P.decodeRequest(P.encodeRequest(h, p));
    assert.equal(r.port, p); assert.equal(r.host, want);
  }
});

test('сервер как отдельный процесс + клиент как ядро Квазара: полный путь через SOCKS', async () => {
  const { spawn } = require('child_process');
  const C = require('../lib/cores');
  const { cert, key, pin } = mkCert();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ph-'));
  fs.writeFileSync(dir + '/c.pem', cert); fs.writeFileSync(dir + '/k.pem', key);
  const kp = P.genKeyPair(), token = P.b64u(crypto.randomBytes(16));
  const free = await new Promise((r) => { const s = net.createServer(); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => r(p)); }); });
  fs.writeFileSync(dir + '/s.json', JSON.stringify({ listen: '127.0.0.1', port: free, cert: dir + '/c.pem', key: dir + '/k.pem', priv: P.b64u(kp.priv), tokens: [token] }));
  const srv = spawn(process.execPath, [path.join(__dirname, '..', 'photon', 'server.js'), dir + '/s.json'], { stdio: 'ignore' });
  const echo = net.createServer((s) => s.pipe(s)); const echoPort = await listen(echo);
  const ext = new C.ExtCore({ dataDir: dir, appDir: path.join(__dirname, '..') });
  try {
    await new Promise((r) => setTimeout(r, 600));
    const item = { proto: 'photon', host: '127.0.0.1', port: free, x: { pub: P.b64u(kp.pub), token, pin, sni: '' } };
    const r = await ext.start(item, C.adapterFor(item));
    const c = net.connect(r.port, '127.0.0.1');
    const out = await new Promise((res, rej) => {
      let st = 0, acc = Buffer.alloc(0); c.on('error', rej);
      c.on('data', (d) => {
        if (st === 0) { st = 1; const p = Buffer.alloc(2); p.writeUInt16BE(echoPort); c.write(Buffer.concat([Buffer.from([5, 1, 0, 1, 127, 0, 0, 1]), p])); }
        else if (st === 1) { st = 2; c.write('через ядро'); }
        else { acc = Buffer.concat([acc, d]); if (acc.length >= Buffer.byteLength('через ядро')) res(acc.toString()); }
      });
      c.write(Buffer.from([5, 1, 0]));
    });
    assert.equal(out, 'через ядро');
    c.destroy();
  } finally { await ext.stop(); srv.kill(); echo.close(); }
});

// ---------- Antohin: постквантовый режим ----------
const KEM = require('../photon/mlkem');
test('ML-KEM-768: известный ответ эталона Go (crypto/mlkem), порча шифртекста даёт другой ключ', () => {
  const seed = Buffer.from('261ee80044f270e87451edfb48deb0e5488760669b8fefde5e150fe68ac114d88c7a3e708985fa6f86b6634c474637102d8c5e580532b859bca6aaa366868a42', 'hex');
  const kp = KEM.keygen(seed.subarray(0, 32), seed.subarray(32));
  assert.equal(crypto.createHash('sha256').update(kp.ek).digest('hex'), '87cca4335818224b0c22444cae6f51ae4df24b2f43856aba9f6cfacd7d995291');
  const e = KEM.encapsulate(kp.ek);
  assert.equal(KEM.decapsulate(kp.dk, e.ct).toString('hex'), e.ss.toString('hex'));
  const bad = Buffer.from(e.ct); bad[5] ^= 1;
  assert.notEqual(KEM.decapsulate(kp.dk, bad).toString('hex'), e.ss.toString('hex'));
  const badEk = Buffer.from(kp.ek); badEk[1] = 0xff; badEk[2] = 0xff;
  assert.throws(() => KEM.encapsulate(badEk));
});

async function pqServer(pq) {
  const { cert, key, pin } = mkCert(), kp = P.genKeyPair(), token = P.b64u(crypto.randomBytes(16));
  const echo = net.createServer((s) => s.pipe(s)); const echoPort = await listen(echo);
  const srv = T.createServer({ cert, key, priv: P.b64u(kp.priv), tokens: [token], pq });
  const port = await listen(srv);
  return { srv, echo, echoPort, opts: { host: '127.0.0.1', port, pub: P.b64u(kp.pub), token, pin }, close() { srv.close(); echo.close(); } };
}
async function pqRoundtrip(o, msg) {
  const t = await T.dial(o.opts, '127.0.0.1', o.echoPort);
  return new Promise((res) => { t.onData((d) => { if (d) { res(d.toString()); t.destroy(); } }); t.write(Buffer.from(msg)); });
}
test('Antohin: туннель работает, а v1 на том же порту тоже (режим allow)', async () => {
  const o = await pqServer('allow');
  try {
    assert.equal(await pqRoundtrip({ ...o, opts: { ...o.opts, pq: true } }, 'постквантовый привет'), 'постквантовый привет');
    assert.equal(await pqRoundtrip(o, 'старый v1'), 'старый v1');
  } finally { o.close(); }
});
test('Antohin: режим only не пускает v1, режим off не пускает Antohin', async () => {
  let o = await pqServer('only');
  try { await assert.rejects(T.dial(o.opts, '127.0.0.1', o.echoPort)); } finally { o.close(); }
  o = await pqServer('off');
  try { await assert.rejects(T.dial({ ...o.opts, pq: true }, '127.0.0.1', o.echoPort)); } finally { o.close(); }
});
test('Antohin: чужой токен получает тот же ответ nginx 404', async () => {
  const o = await pqServer('allow');
  try {
    const r = await new Promise((res) => {
      const tls = require('tls'); const s = tls.connect({ host: '127.0.0.1', port: o.opts.port, rejectUnauthorized: false }, () => { s.write(P.clientHello(P.unb64u(o.opts.pub), crypto.randomBytes(16), Date.now(), true).bytes); });
      let a = ''; s.on('data', (d) => a += d); s.on('close', () => res(a)); s.on('error', () => res(a));
    });
    assert.match(r, /404 Not Found/);
  } finally { o.close(); }
});

test('Фотон и Antohin — два отдельных протокола: свой порт, ключи, токен и режим', () => {
  const M = require('../lib/serverconf'), plan = M.buildServerPlan({ host: '203.0.113.5', name: 'T' });
  assert.notEqual(plan.photon.port, plan.antohin.port); assert.notEqual(plan.photon.pub, plan.antohin.pub); assert.notEqual(plan.photon.token, plan.antohin.token);
  assert.equal(plan.photon.cfg.pq, 'off'); assert.equal(plan.antohin.cfg.pq, 'only');
  const it = M.buildItems(plan, undefined, 'AB'.repeat(32), { antohinPin: 'CD'.repeat(32) });
  assert.ok(it.some((i) => i.proto === 'photon' && !i.x.pq)); assert.ok(it.some((i) => i.proto === 'antohin' && i.x.pq));
  const S = require('../lib/script'); const sh = (S.buildScript || S.installScript || Object.values(S)[0])(plan);
  assert.match(sh, /quasar-antohin\.service/); assert.match(sh, /QUASAR_ANTOHIN_CERT_SHA256/); assert.match(sh, /quasar-photon\.service/);
});

test('установка Фотона и Antohin: если на сервере нет Node.js 18+, ставится свой в /opt/quasar/node, системный не трогается', () => {
  const sh = require('../lib/script').installScript(require('../lib/serverconf').buildServerPlan({ host: '203.0.113.5', name: 'T' }));
  assert.match(sh, /NODE_BIN=\/opt\/quasar\/node\/bin\/node/); assert.match(sh, /sha256sum \/tmp\/quasar-node\.tgz/);
  assert.match(sh, /ExecStart=\$NODE_BIN \/opt\/quasar-antohin\/server\.js/); assert.match(sh, /ExecStart=\$NODE_BIN \/opt\/quasar-photon\/server\.js/);
  assert.ok(!/apt-get install -y nodejs|dnf install -y nodejs|yum install -y nodejs/.test(sh));
});
