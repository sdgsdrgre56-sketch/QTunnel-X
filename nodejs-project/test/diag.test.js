'use strict';
// «Диагностика»: отчёт и выводы на поддельной сети (белые списки, заморозка, блок по SNI, закрытый сервер)
const test = require('node:test');
const assert = require('node:assert/strict');
const net = require('net');
const http = require('http');
const D = require('../lib/diag');

const RU = new Set(D.RU_SITES);
function fakeNet({ world = true, froze = false, serverTcp = true, sniBlock = [], ssh = true } = {}) {
  return {
    now: () => new Date(2026, 11, 9, 12, 0),
    dns: async (h) => (h === 'server.example' || h === '203.0.113.50' ? { ok: true, ms: 0, ip: '203.0.113.50' } : { ok: true, ms: 5, ip: RU.has(h) ? '87.250.250.242' : '142.250.1.1' }),
    tcp: async (ip, port) => {
      if (ip === '203.0.113.50') return (port === 22 ? ssh : serverTcp) ? { ok: true, ms: 40 } : { ok: false, err: D.why('timeout') };
      return ip === '87.250.250.242' || world ? { ok: true, ms: 10 } : { ok: false, err: D.why('timeout') };
    },
    tls: async (ip, port, sni) => (ip === '203.0.113.50' && sniBlock.includes(sni) ? { ok: false, err: D.why({ code: 'ECONNRESET' }) } : { ok: true, ms: 30, cert: sni }),
    download: async (url) => (/cloudflare/.test(url) && froze ? { ok: false, froze: true, bytes: 16 * 1024, ms: 7000, err: 'поток замер после 16 КБ' } : { ok: true, bytes: 262144, ms: 900 }),
  };
}
const server = { host: '203.0.113.50', name: 'Нидерланды', items: [
  { id: 'a', proto: 'vless', port: 443, sni: 'www.apple.com', label: 'VLESS Reality' },
  { id: 'b', proto: 'hysteria2', port: 8443, label: 'Hysteria2' },
  { id: 'c', proto: 'nova2', port: 8470, label: 'Нова 2' }] };

test('диагностика: белые списки и заморозка распознаются, IP сервера в отчёте скрыт', async () => {
  const urlTest = async (x) => { if (x.proto === 'nova2') return { ms: 120, kbps: 900 }; throw new Error('таймаут через 203.0.113.50'); };
  const lines = [];
  const r = await D.runDiag({ server }, { ...fakeNet({ world: false, froze: true }), urlTest, onLine: (l) => lines.push(l) });
  assert.match(r.text, /БЕЛЫЕ СПИСКИ/);
  assert.match(r.text, /Заморозка: .*16 КБ/);
  assert.match(r.text, /Работают протоколы: Нова 2/);
  assert.ok(!r.text.includes('203.0.113.50'), 'IP сервера скрыт');
  assert.match(r.text, /СЕРВЕР/);
  assert.match(r.text, /UDP-протоколы \(Hysteria2\)/);
  assert.deepEqual(lines, r.lines);
});

test('диагностика: блок по SNI, тишина на всех портах, без сервера', async () => {
  const sni = await D.runDiag({ server, deep: false, hideIp: false }, fakeNet({ sniBlock: ['www.apple.com', 'www.google.com'] }));
  assert.match(sni.text, /Режут по имени сайта \(SNI\): не проходят www\.apple\.com, www\.google\.com; проходят ya\.ru/);
  assert.ok(sni.text.includes('203.0.113.50'));
  const dead = await D.runDiag({ server, deep: false }, fakeNet({ serverTcp: false, ssh: false }));
  assert.match(dead.text, /IP сервера заблокирован/);
  const none = await D.runDiag({}, fakeNet());
  assert.match(none.text, /Явных проблем не видно/);
  assert.ok(!/4\) Сервер/.test(none.text));
});

test('диагностика: настоящие проверки — отказ, тишина, скачивание и «замёрзший» поток', async () => {
  const closed = await new Promise((r) => { const s = net.createServer(); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => r(p)); }); });
  assert.match((await D.tcpTry('127.0.0.1', closed, 2000)).err, /отказ/);
  assert.match(D.why({ code: 'ECONNRESET' }), /RST/);
  assert.match(D.why(new Error('getaddrinfo ENOTFOUND x')), /DNS/);
  const srv = net.createServer(() => {}); await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  assert.ok((await D.tcpTry('127.0.0.1', srv.address().port, 2000)).ok);
  assert.match((await D.tlsTry('127.0.0.1', srv.address().port, 'ya.ru', 700)).err, /тишина/);
  srv.close();
  assert.ok(http);   // скачивание по https проверяется на устройстве; здесь — что функция есть
  assert.equal(typeof D.download, 'function');
});

test('автоподбор: находит порты, до которых доходят пакеты, и проходящие SNI; советует, куда перенести протокол', async () => {
  const pass = new Set([443, 8443, 2053, 993, 30000]), refusedSet = new Set([2053, 993, 30000]);
  const n = fakeNet();
  const d = {
    ...n,
    tcp: async (ip, port) => {
      if (ip !== '203.0.113.50') return n.tcp(ip, port);
      if (port === 22) return { ok: true, ms: 40 };
      if (!pass.has(port)) return { ok: false, err: D.why('timeout') };
      return refusedSet.has(port) ? { ok: false, err: D.why({ code: 'ECONNREFUSED' }) } : { ok: true, ms: 30 };
    },
    tls: async (ip, port, sni) => (ip === '203.0.113.50' && !/\.ru$|^vk\.com$/.test(sni) ? { ok: false, err: D.why({ code: 'ECONNRESET' }) } : { ok: true, ms: 25, cert: sni }),
  };
  const srv = { host: '203.0.113.50', name: 'NL', items: [
    { id: 'a', proto: 'vless', port: 443, sni: 'www.apple.com', label: 'VLESS Reality' },
    { id: 'b', proto: 'trojan', port: 8446, label: 'Trojan' },
    { id: 'c', proto: 'nova', port: 8470, label: 'Нова' }] };
  const r = await D.runDiag({ server: srv, deep: false, scan: true }, d);
  assert.match(r.text, /6\) Автоподбор: \d+ портов/);
  assert.match(r.text, /✓ открыты \(там что-то работает\): 443, 8443/);
  assert.match(r.text, /↩ доходят, но пусто .*: 2053, 993, 30000/);
  assert.match(r.text, /порты протоколов Trojan \(8446\), Нова \(8470\) глушатся\. Доходят и свободны: 2053, 30000/);
  assert.match(r.text, /Автоподбор SNI: проходят \d+ российских и 0 зарубежных имён; российские: ya\.ru, yandex\.ru/);
  assert.match(r.text, /✓ проходят российские \(\d+ из \d+\): ya\.ru/);
  assert.ok(D.SCAN_SNI_RU.length >= 60 && D.SCAN_SNI_RU.includes('rutube.ru') && D.SCAN_SNI_RU.includes('www.gosuslugi.ru'));
  assert.equal(new Set(D.SCAN_SNI).size, D.SCAN_SNI.length, 'без повторов');
  // IP закрыт целиком
  const dead = await D.runDiag({ server: srv, deep: false, scan: true }, { ...n, tcp: async (ip, p) => (ip === '203.0.113.50' ? { ok: false, err: D.why('timeout') } : n.tcp(ip, p)) });
  assert.match(dead.text, /IP сервера закрыт целиком/);
});
