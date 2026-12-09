'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const net = require('node:net');
const tls = require('node:tls');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const N = require('../lib/net');

// Локальный TLS-сервер с самоподписанным сертификатом и «прокси», которое понимает CONNECT.
function makeCert() {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'quasar-cert-'));
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', path.join(d, 'k.pem'), '-out', path.join(d, 'c.pem'), '-days', '2', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost'], { stdio: 'ignore' });
  return { key: fs.readFileSync(path.join(d, 'k.pem')), cert: fs.readFileSync(path.join(d, 'c.pem')) };
}
const listen = (srv) => new Promise((r) => srv.listen(0, '127.0.0.1', () => r(srv.address().port)));
// Сервер, до которого тест ходит по имени localhost: Node 18 сначала пробует IPv6 (::1), Node 20+ — оба адреса.
// Поэтому слушаем на обоих (:: c IPv4 внутри), а где IPv6 нет — как раньше на 127.0.0.1.
const listenBoth = (srv) => new Promise((r) => {
  const v4 = () => srv.listen(0, '127.0.0.1', () => r(srv.address().port));
  srv.once('error', v4);
  srv.listen({ port: 0, host: '::', ipv6Only: false }, () => { srv.removeListener('error', v4); r(srv.address().port); });
});

async function setup() {
  const c = makeCert();
  const https = require('node:https');
  const web = https.createServer(c, (req, res) => { res.end('203.0.113.77\n'); });
  const webPort = await listenBoth(web);
  const seen = [];
  const proxy = net.createServer((s) => {
    let b = '';
    s.on('data', function f(d) {
      b += d.toString('latin1');
      if (!b.includes('\r\n\r\n')) return;
      s.removeListener('data', f);
      seen.push(b.split('\r\n')[0]);
      const up = net.connect(webPort, '127.0.0.1', () => { s.write('HTTP/1.1 200 OK\r\n\r\n'); s.pipe(up); up.pipe(s); });
      up.on('error', () => s.destroy());
    });
  });
  const proxyPort = await listen(proxy);
  return { c, web, webPort, proxy, proxyPort, seen, close() { web.close(); proxy.close(); } };
}

test('TCP-пинг: живой порт отвечает числом, закрытый возвращает null', async () => {
  const srv = net.createServer((s) => s.end());
  const port = await listen(srv);
  const ms = await N.pingMedian('127.0.0.1', port, 3, 1000);
  assert.ok(ms >= 1 && ms < 1000);
  srv.close();
  assert.equal(await N.pingMedian('127.0.0.1', port, 2, 500), null);
});

test('задержка до сайта и запрос IP идут через прокси (CONNECT), а не напрямую', async () => {
  const e = await setup();
  try {
    const ms = await N.siteLatency({ proxyPort: e.proxyPort, host: 'localhost', port: e.webPort, ca: e.c.cert });
    assert.ok(ms >= 1);
    const ip = await N.whatIsMyIp({ proxyPort: e.proxyPort, ca: e.c.cert, url: `https://localhost:${e.webPort}/` });
    assert.equal(ip, '203.0.113.77');
    assert.ok(e.seen.length >= 2 && e.seen.every((l) => l.startsWith('CONNECT localhost:' + e.webPort)));
    const direct = await N.siteLatencyDirect({ host: 'localhost', port: e.webPort, ca: e.c.cert });
    assert.ok(direct >= 1);
  } finally { e.close(); }
});

test('прокси отказал — понятная ошибка; ответ не-IP отвергается', async () => {
  const bad = net.createServer((s) => { s.once('data', () => s.end('HTTP/1.1 403 Forbidden\r\n\r\n')); });
  const p = await listen(bad);
  await assert.rejects(N.connectViaProxy(p, 'example.com', 443), /отказал.*403/);
  bad.close();
  const e = await setup();
  try {
    const web2 = require('node:https').createServer(e.c, (q, r) => r.end('hello world'));
    const p2 = await listenBoth(web2);
    await assert.rejects(N.whatIsMyIp({ ca: e.c.cert, url: `https://localhost:${p2}/` }), /не IP/);
    web2.close();
    await assert.rejects(N.httpsGet('http://localhost/'), /https/);
  } finally { e.close(); }
});
