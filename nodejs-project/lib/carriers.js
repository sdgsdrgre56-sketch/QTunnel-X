'use strict';
// «Пробы носителей»: какие каналы до интернета живут у провайдера — на чём можно строить скрытый транспорт.
// Проверяем исходящий UDP (STUN, NTP), рекурсию DNS и прямой UDP/53, DoH. Сеть подставляется в тестах (deps).
const dgram = require('dgram');
const net = require('net');
const { why } = require('./diag');

const ms0 = () => process.hrtime.bigint();
const msSince = (t0) => Math.max(1, Math.round(Number(process.hrtime.bigint() - t0) / 1e6));

// Один UDP-обмен: шлём payload, ждём первый ответ. Так проверяем, пропускает ли провайдер исходящий UDP на этот порт.
function udpExchange(host, port, payload, timeout = 4000) {
  return new Promise((resolve) => {
    let s; try { s = dgram.createSocket(net.isIPv6(host) ? 'udp6' : 'udp4'); } catch (e) { return resolve({ ok: false, err: why(e) }); }
    const t0 = ms0(); let done = false;
    const fin = (v) => { if (done) return; done = true; clearTimeout(timer); try { s.close(); } catch { /* уже */ } resolve(v); };
    const timer = setTimeout(() => fin({ ok: false, err: 'нет ответа (тишина)' }), timeout);
    s.once('error', (e) => fin({ ok: false, err: why(e) }));
    s.once('message', (msg) => fin({ ok: true, ms: msSince(t0), reply: msg }));
    try { s.send(payload, port, host, (e) => { if (e) fin({ ok: false, err: why(e) }); }); } catch (e) { fin({ ok: false, err: why(e) }); }
  });
}

// ---------- STUN (RFC 5389): узнаём, проходит ли UDP наружу, и свой внешний IP ----------
function buildStun() {
  const tid = require('crypto').randomBytes(12);
  const b = Buffer.alloc(20);
  b.writeUInt16BE(0x0001, 0); b.writeUInt16BE(0, 2); b.writeUInt32BE(0x2112A442, 4); tid.copy(b, 8);
  return { buf: b, tid };
}
function parseStun(msg, tid) {
  if (!msg || msg.length < 20 || msg.readUInt16BE(0) !== 0x0101) return null;
  if (tid && !msg.subarray(8, 20).equals(tid)) return null;
  const magic = 0x2112A442; let i = 20;
  while (i + 4 <= msg.length) {
    const type = msg.readUInt16BE(i), len = msg.readUInt16BE(i + 2), v = msg.subarray(i + 4, i + 4 + len);
    if ((type === 0x0020 || type === 0x0001) && v.length >= 8) {   // XOR-MAPPED-ADDRESS / MAPPED-ADDRESS, только IPv4
      const xor = type === 0x0020;
      const port = v.readUInt16BE(2) ^ (xor ? (magic >>> 16) : 0);
      const ipn = v.readUInt32BE(4) ^ (xor ? magic : 0);
      return { ip: [ipn >>> 24, (ipn >>> 16) & 255, (ipn >>> 8) & 255, ipn & 255].join('.'), port };
    }
    i += 4 + len + ((4 - (len % 4)) % 4);
  }
  return null;
}

// ---------- NTP: проверка исходящего UDP/123 ----------
const ntpReq = () => { const b = Buffer.alloc(48); b[0] = 0x1b; return b; };
const ntpOk = (msg) => !!(msg && msg.length >= 48 && (msg[0] & 0x07) === 4);

// ---------- DNS: прямой запрос по UDP/53 (туннель к своему серверу) ----------
function buildDns(name, id = 0x7151) {
  const parts = String(name).split('.').filter(Boolean);
  const q = Buffer.concat([...parts.map((p) => Buffer.concat([Buffer.from([p.length]), Buffer.from(p)])), Buffer.from([0])]);
  const h = Buffer.alloc(12); h.writeUInt16BE(id, 0); h.writeUInt16BE(0x0100, 2); h.writeUInt16BE(1, 4);   // RD, 1 вопрос
  const tail = Buffer.alloc(4); tail.writeUInt16BE(16, 0); tail.writeUInt16BE(1, 2);   // TXT, IN
  return Buffer.concat([h, q, tail]);
}
const dnsRcode = (msg, id) => (!msg || msg.length < 12 || (id != null && msg.readUInt16BE(0) !== id) ? null : (msg[3] & 0x0f));

/**
 * deps: { udp(host,port,payload,timeout), dnsRecursion(label)→{ok,ms,rcode}, doh(url)→{ok,ms}, onLine }
 * Возвращает { lines, verdict, text }
 */
async function probeCarriers(deps0 = {}) {
  const crypto = require('crypto');
  const d = {
    udp: udpExchange,
    // Рекурсия системного резолвера (как в DNS-туннеле через резолвер провайдера): случайное имя → должно вернуть NXDOMAIN
    dnsRecursion: async (label) => {
      const t0 = ms0();
      try { await require('dns').promises.resolve4('ya.ru'); } catch (e) { return { ok: false, err: 'DNS не находит даже ya.ru: ' + why(e) }; }
      try { await require('dns').promises.resolve4(label); return { ok: true, ms: msSince(t0), rcode: 0 }; }
      catch (e) { return e.code === 'ENOTFOUND' ? { ok: true, ms: msSince(t0), rcode: 3 } : { ok: false, err: why(e) }; }
    },
    doh: async (url) => { try { const r = await require('./net').httpsGet(url, { timeout: 6000, maxBytes: 4096 }); return { ok: true, ms: 0, len: r.length }; } catch (e) { return { ok: false, err: why(e) }; } },
    ...deps0,
  };
  const lines = [], verdict = [], say = (l) => { lines.push(l); if (d.onLine) d.onLine(l); };
  const live = [];
  say('Квазар · пробы носителей · ' + new Date().toLocaleString('ru-RU'));
  say('Что из этого живо — на том и можно строить скрытый канал до сервера.');

  say(''); say('UDP наружу (STUN — звонки, WebRTC, QUIC-носитель):');
  let udpOut = false, myip = '';
  for (const srv of [['stun.l.google.com', 19302], ['stun.cloudflare.com', 3478]]) {
    const { buf, tid } = buildStun();
    const r = await d.udp(srv[0], srv[1], buf, 4000);
    const a = r.ok ? parseStun(r.reply, tid) : null;
    say(`  STUN ${srv[0]}:${srv[1]}  ` + (a ? `✓ ${r.ms} мс · внешний IP ${a.ip}` : '✗ ' + (r.err || 'ответ не разобран')));
    if (a) { udpOut = true; myip = a.ip; }
  }
  if (udpOut) { live.push('UDP/WebRTC'); verdict.push('Исходящий UDP работает → годятся QUIC, WebRTC и UDP-протоколы (Hysteria2, TUIC, ShadowQUIC).' + (myip ? ' Внешний IP: ' + myip + '.' : '')); }
  else verdict.push('Исходящий UDP не проходит → QUIC/WebRTC/Hysteria2 бесполезны, остаются TCP и DNS.');

  say(''); say('UDP/123 (NTP — ещё одна проверка UDP):');
  { const r = await d.udp('pool.ntp.org', 123, ntpReq(), 4000); say('  NTP pool.ntp.org:123  ' + (r.ok && ntpOk(r.reply) ? '✓ ' + r.ms + ' мс' : '✗ ' + (r.err || 'нет NTP-ответа'))); }

  say(''); say('DNS-туннель (главный канал при белых списках — провайдер сам донесёт запрос до твоего домена):');
  const rec = [];
  for (let i = 0; i < 3; i++) { const label = crypto.randomBytes(6).toString('hex') + '.quasar-probe.net'; const r = await d.dnsRecursion(label); rec.push(r); say(`  рекурсия ${label.slice(0, 12)}…  ` + (r.ok ? `✓ ${r.ms} мс (${r.rcode === 3 ? 'NXDOMAIN — дошло до авторитативного' : 'ответ есть'})` : '✗ ' + r.err)); }
  const recOk = rec.filter((r) => r.ok).length;
  // Прямой UDP/53 на публичный резолвер — туннель к своему серверу на 53 без резолвера провайдера
  const dq = buildDns(crypto.randomBytes(4).toString('hex') + '.example.com');
  const d53 = await d.udp('1.1.1.1', 53, dq, 4000);
  say('  прямой UDP/53 на 1.1.1.1  ' + (d53.ok && dnsRcode(d53.reply, 0x7151) !== null ? '✓ ' + d53.ms + ' мс' : '✗ ' + (d53.err || 'нет DNS-ответа')));
  if (recOk) { live.push('DNS'); verdict.push('DNS-рекурсия работает → DNS-туннель через твой домен реален (нужна NS-запись домена на твой сервер). Медленно, но проходит белые списки.'); }
  else verdict.push('DNS-рекурсия до внешних серверов не работает — редкость; DNS-туннель через домен не выйдет.');
  if (d53.ok) { live.push('UDP/53'); verdict.push('Прямой UDP/53 открыт → можно поднять туннель прямо на порт 53 своего сервера (ещё и быстрее, чем через домен), если IP сервера не режут.'); }

  say(''); say('DoH (DNS over HTTPS — канал внутри обычного HTTPS):');
  for (const url of ['https://cloudflare-dns.com/dns-query?name=example.com&type=A', 'https://dns.google/resolve?name=example.com&type=A']) {
    const r = await d.doh(url); say('  ' + url.split('/')[2].padEnd(20) + ' ' + (r.ok ? '✓' : '✗ ' + r.err));
    if (r.ok) { if (!live.includes('DoH')) live.push('DoH'); }
  }

  say(''); say('Итог — живые носители: ' + (live.length ? live.join(', ') : 'только TCP/TLS (проверь во вкладке «Диагностика»)'));
  (verdict.length ? verdict : ['Ничего не прошло — похоже, этот провайдер режет почти всё.']).forEach((v) => say('  • ' + v));
  return { lines, verdict, live, text: lines.join('\n') };
}

module.exports = { probeCarriers, udpExchange, buildStun, parseStun, ntpReq, ntpOk, buildDns, dnsRcode };
