'use strict';
// «Поиск доступа»: без своего сервера — что пропускает провайдер, и варианты установки из найденного
const test = require('node:test');
const assert = require('node:assert/strict');
const A = require('../lib/access');
const D = require('../lib/diag');

const IP = { 'ya.ru': '87.250.250.242', 'www.cloudflare.com': '104.16.1.1', 'portquiz.net': '35.180.1.1', 'open.zorinaq.com': '1.2.3.4', 'www.google.com': '142.250.1.1', 'cloudflare-quic.com': '104.16.2.2', 'stun.cloudflare.com': '162.159.1.1', 'stun.l.google.com': '74.125.1.1', '1.1.1.1': '1.1.1.1' };
function fake({ yandex = true, foreign = true, tcp = [80, 443, 8443, 2053, 30000], sniCut = [], udp443 = true, stun = true, froze = false, portquiz = true } = {}) {
  return {
    now: () => new Date(2026, 11, 9),
    dns: async (h) => (IP[h] ? { ok: true, ms: 3, ip: IP[h] } : { ok: false, err: 'DNS: имя не найдено' }),
    port: async (ip, p) => (ip === IP['portquiz.net'] && portquiz && foreign && tcp.includes(p) ? { ok: true, ms: 50 } : { ok: false, err: D.why('timeout') }),
    tls: async (ip, p, sni) => {
      if (ip === IP['ya.ru']) return { ok: true, ms: 10 };
      if (!foreign) return { ok: false, err: D.why('timeout') };
      return sniCut.includes(sni) ? { ok: false, err: D.why({ code: 'ECONNRESET' }) } : { ok: true, ms: 40 };
    },
    udp: async (ip, port, buf) => {
      if (ip === '77.88.8.8' && port === 53 && yandex) {   // Яндекс DNS отвечает и при белых списках
        const r = Buffer.alloc(300); buf.copy(r, 0, 0, 2); r[2] = 0x81; r[3] = /google\.com/.test(buf.toString('latin1')) && buf[12] !== 6 ? 0x83 : 0x80;
        if (buf[12] === 6) r[3] = 0x80;   // «google.com» (первая метка длиной 6) — есть, остальное — нет такого
        return { ok: true, ms: 120, reply: r };
      }
      if (!foreign) return { ok: false, err: 'нет ответа (тишина)' };
      if (port === 443 && udp443) { const r = Buffer.alloc(16); r[0] = 0x80; r.writeUInt32BE(0, 1); return { ok: true, ms: 30, reply: r }; }
      if ((port === 3478 || port === 19302) && stun) {
        const r = Buffer.alloc(32); r.writeUInt16BE(0x0101, 0); r.writeUInt32BE(0x2112A442, 4); buf.subarray(8, 20).copy(r, 8);
        r.writeUInt16BE(0x0020, 20); r.writeUInt16BE(8, 22); r[25] = 1; r.writeUInt16BE(1234 ^ 0x2112, 26); r.writeUInt32BE((0x05060708 ^ 0x2112A442) >>> 0, 28);
        return { ok: true, ms: 20, reply: r };
      }
      return { ok: false, err: 'нет ответа (тишина)' };
    },
    download: async () => (froze ? { ok: false, froze: true, bytes: 16384, ms: 7000, err: 'поток замер после 16 КБ' } : { ok: true, bytes: 262144, ms: 800 }),
    dnsRecursion: async () => ({ ok: true }),
  };
}

test('поиск доступа: находит проходящие порты, SNI, QUIC и предлагает варианты установки', async () => {
  const lines = [];
  const r = await A.findAccess({ ...fake({ sniCut: ['www.google.com', 'www.apple.com'] }), onLine: (l) => lines.push(l) });
  assert.deepEqual(lines, r.lines);
  assert.deepEqual([...r.found.tcp].sort((a, b) => a - b), [80, 443, 2053, 8443, 30000]);
  assert.ok(r.found.udp443 && r.found.udpStun && r.found.foreign);
  const tcpV = r.variants.find((v) => v.id === 'tcp');
  assert.equal(tcpV.ports.vless, 443); assert.equal(tcpV.ports.xhttp, 8443); assert.equal(tcpV.ports.trojan, 2053); assert.equal(tcpV.ports.anytls, 30000);
  assert.equal(tcpV.ports.shadowtls, undefined, 'на всех портов не хватило — остальные получат случайные');
  assert.equal(tcpV.realitySni, 'vk.com', 'российская маскировка, если проходит');
  const u = r.variants.find((v) => v.id === 'udp443'); assert.equal(u.ports.hysteria2, 443); assert.equal(u.ports.tuic, 3478);
  const m = A.mergePorts(r.variants); assert.equal(m.ports.vless, 443); assert.equal(m.ports.hysteria2, 443); assert.equal(m.realitySni, 'vk.com');
  assert.match(r.text, /Найдено вариантов: 2/);
  assert.match(r.text, /режутся: www\.google\.com, www\.apple\.com/);
});

test('поиск доступа: белые списки — вариантов нет и это сказано прямо; заморозка и запасной порт звонков', async () => {
  const wl = await A.findAccess(fake({ foreign: false }));
  assert.equal(wl.variants.length, 0);
  assert.match(wl.text, /БЕЛЫЕ СПИСКИ по IP/);
  assert.match(wl.text, /РАБОЧИЙ ПУТЬ: DNS-туннель через Яндекс \(обычный DNS, UDP 53\)/);
  assert.ok(wl.found.dnsYa);
  const none = await A.findAccess(fake({ foreign: false, yandex: false }));
  assert.ok(!none.found.dnsYa); assert.ok(!/РАБОЧИЙ ПУТЬ/.test(none.text));
  const fz = await A.findAccess(fake({ froze: true, udp443: false }));
  assert.ok(fz.variants.some((v) => v.id === 'multi'));
  const st = fz.variants.find((v) => v.id === 'udpstun'); assert.equal(st.ports.hysteria2, 3478);
  // portquiz недоступен — порты проверяются по CDN
  const cdn = await A.findAccess(fake({ portquiz: false }));
  assert.match(cdn.text, /проверяю порты по CDN/);
  assert.ok(cdn.found.tcp.includes(443));
});

test('поиск доступа: QUIC-проба — пакет с выдуманной версией, ответ «согласование версий» распознаётся', () => {
  const p = A.quicProbe(); assert.equal(p.length, 1200); assert.ok(p[0] & 0x80); assert.equal(p.readUInt32BE(1), 0x1a2a3a4a);
  const vn = Buffer.alloc(20); vn[0] = 0x80; assert.ok(A.quicVn(vn)); assert.ok(!A.quicVn(Buffer.from([0x40, 0, 0, 0, 1, 0, 0])));
});

test('порт 53: перехват провайдером распознаётся; зацепка — UDP 53 к разным зарубежным DNS без перехвата', async () => {
  const dnsReply = () => { const b = Buffer.alloc(12); b.writeUInt16BE(0x7151, 0); b[2] = 0x81; b[3] = 0x80; return b; };
  const base = fake({ foreign: false });
  const hij = await A.findAccess({ ...base, udp: async (ip, port) => (port === 53 ? { ok: true, ms: 5, reply: dnsReply() } : { ok: false, err: 'тишина' }), tcp: async () => ({ ok: false, err: 'тишина' }) });
  assert.match(hij.text, /ПЕРЕХВАТЫВАЕТ весь DNS/); assert.ok(hij.found.hijack53);
  const real = ['8.8.8.8', '9.9.9.9', '208.67.222.222', '77.88.8.8'];
  const hole = await A.findAccess({ ...base, udp: async (ip, port) => (port === 53 && real.includes(ip) ? { ok: true, ms: 40, reply: dnsReply() } : { ok: false, err: 'тишина' }), tcp: async () => ({ ok: false, err: 'тишина' }) });
  assert.ok(hole.found.hole53 && !hole.found.hijack53); assert.match(hole.text, /ЗАЦЕПКА: UDP 53 доходит до 3 зарубежных/);
});

test('полный перебор: все 65 535 портов, открытые попадают в найденные, прогресс пишется', async () => {
  const lines = [];
  const base = fake({ portquiz: false });
  const r = await A.findAccess({ ...base, full: true, fullConc: 2000, tcp: async (ip, p) => (p === 47123 || p === 443 ? { ok: true, ms: 9 } : p % 2 ? { ok: false, err: D.why({ code: 'ECONNREFUSED' }) } : { ok: false, err: D.why('timeout') }), onLine: (l) => lines.push(l) });
  assert.match(r.text, /полный перебор: ✓ открыто 2: 443, 47123 · ↩ отказ 32766 · ✗ тишина 32767/);
  assert.ok(r.found.tcp.includes(47123));
  assert.ok(lines.some((l) => /… 65000 из 65535/.test(l)));
});

test('DNS-туннель: из разрешённых DNS выбирается зашифрованный (DNS поверх TLS), если он проходит', async () => {
  const base = fake({ foreign: false });
  const reply = (buf) => { const r = Buffer.alloc(300); buf.copy(r, 0, 0, 2); r[2] = 0x81; r[3] = buf[12] === 6 ? 0x80 : 0x83; return r; };
  const r = await A.findAccess({ ...base,
    udp: async (ip, port, buf) => (port === 53 && ['77.88.8.8', '1.1.1.1'].includes(ip) ? { ok: true, ms: 90, reply: reply(buf) } : { ok: false, err: 'тишина' }),
    tls: async (ip, port, sni) => (ip === '87.250.250.242' || (ip === '1.1.1.1' && port === 853) ? { ok: true, ms: 50 } : { ok: false, err: D.why('timeout') }),
    tcp: async () => ({ ok: false, err: 'тишина' }) });
  assert.equal(r.found.dnsVia, 'dot:1.1.1.1:853');
  assert.ok(r.found.dnsVias.includes('udp:77.88.8.8:53') && r.found.dnsVias.includes('udp:1.1.1.1:53'));
  assert.match(r.text, /лучший путь для туннеля: Cloudflare — dot:1\.1\.1\.1:853 \(зашифровано/);
  assert.match(r.text, /РАБОЧИЙ ПУТЬ: DNS-туннель через Cloudflare \(DNS поверх TLS — зашифрованный\)/);
});
