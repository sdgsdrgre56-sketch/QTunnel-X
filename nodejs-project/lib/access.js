'use strict';
// «Поиск доступа» без своего сервера: что провайдер пропускает наружу — порты TCP, имена сайтов (SNI), UDP/QUIC,
// «заморозку», DNS. По итогам — готовые варианты установки (какой протокол, какой порт, какая маскировка).
// Для портов — публичные серверы, которые слушают все 65 535 TCP-портов (portquiz.net, open.zorinaq.com).
// Сеть подставляется в тестах (deps).
const net = require('net');
const tls = require('tls');
const crypto = require('crypto');
const D = require('./diag');
const C = require('./carriers');

const PORT_HOSTS = ['portquiz.net', 'open.zorinaq.com'];
// Те же порты, что в автоподборе диагностики: веб, CDN, почта, звонки, игры, DNS поверх TLS, высокие
const PORTS = D.SCAN_PORTS;
// TLS-узлы для проверки SNI: «зарубежный адрес» и «российский адрес» (видно, режут ли по паре IP + имя)
const SNI_TARGETS = [['зарубеж', 'www.cloudflare.com'], ['Россия', 'ya.ru']];
// Если DNS провайдера сломан или подменён — адреса без DNS: Cloudflare (1.1.1.1 отвечает по TLS на 443) и Яндекс
const FALLBACK_IP = { 'www.cloudflare.com': '1.1.1.1', 'cloudflare-quic.com': '1.1.1.1', 'ya.ru': '77.88.44.242', 'stun.cloudflare.com': '1.1.1.1' };
const UDP_PROTOS = ['hysteria2', 'tuic', 'juicity', 'shadowquic'];
// Порядок важности: лучшие проходящие порты достаются первым
const TCP_ORDER = ['vless', 'xhttp', 'trojan', 'anytls', 'shadowtls', 'http', 'restls', 'photon', 'antohin', 'snell', 'tlsmirror', 'mieru', 'sudoku', 'brook', 'shadowsocks'];

// TLS «дошёл до сервера»: рукопожатие или любой TLS-ответ (alert) — DPI пропустил; сброс или тишина — нет
function tlsReach(host, port, sni, timeout = 6000) {
  return new Promise((resolve) => {
    const t0 = process.hrtime.bigint(); let done = false;
    const ms = () => Math.max(1, Math.round(Number(process.hrtime.bigint() - t0) / 1e6));
    const s = tls.connect({ host, port, servername: sni, rejectUnauthorized: false, ALPNProtocols: ['h2', 'http/1.1'] });
    const fin = (v) => { if (done) return; done = true; s.destroy(); resolve(v); };
    s.setTimeout(timeout, () => fin({ ok: false, err: D.why('timeout') }));
    s.once('secureConnect', () => fin({ ok: true, ms: ms() }));
    s.once('error', (e) => {
      const m = String((e && (e.code || '') + ' ' + e.message) || e);
      if (/alert|SSL_R_|ERR_SSL|handshake failure|unrecognized name|wrong version/i.test(m) && !/ECONNRESET|ETIMEDOUT/.test(m)) fin({ ok: true, ms: ms(), alert: true });
      else fin({ ok: false, err: D.why(e) });
    });
  });
}

// Проверка порта на сервере «слушаю всё»: TCP + ответ HTTP (чтобы не принять за успех подмену провайдером)
function portReach(host, port, timeout = 4500) {
  return new Promise((resolve) => {
    const t0 = process.hrtime.bigint(); let done = false, got = '';
    const s = net.connect({ host, port });
    const fin = (v) => { if (done) return; done = true; s.destroy(); resolve(v); };
    s.setTimeout(timeout, () => fin(got ? { ok: true, ms: Math.round(Number(process.hrtime.bigint() - t0) / 1e6) } : { ok: false, err: D.why('timeout') }));
    s.once('error', (e) => fin({ ok: false, err: D.why(e) }));
    s.once('connect', () => s.write(`GET / HTTP/1.0\r\nHost: ${host}\r\nUser-Agent: curl/8\r\n\r\n`));
    s.on('data', (d) => { got += d.toString('latin1'); if (/^HTTP\/1\.[01] \d{3}/.test(got)) fin({ ok: true, ms: Math.round(Number(process.hrtime.bigint() - t0) / 1e6) }); });
    s.once('end', () => fin(got ? { ok: /^HTTP\//.test(got), ms: 1, err: 'ответ не HTTP' } : { ok: false, err: 'закрыли без ответа' }));
  });
}

// QUIC: пакет с выдуманной версией — настоящий QUIC-сервер отвечает «согласованием версий». Так видно, проходит ли UDP/443 (QUIC)
function quicProbe() {
  const b = Buffer.alloc(1200);
  b[0] = 0xc0 | crypto.randomInt(0, 16); b.writeUInt32BE(0x1a2a3a4a, 1);
  b[5] = 8; crypto.randomBytes(8).copy(b, 6); b[14] = 8; crypto.randomBytes(8).copy(b, 15);
  return b;
}
const quicVn = (msg) => !!(msg && msg.length >= 7 && (msg[0] & 0x80) && msg.readUInt32BE(1) === 0);

// Все 65 535 TCP-портов до сервера «слушаю всё»: ✓ соединилось · ↩ отказ (отбивают) · ✗ тишина. Прогресс — каждые 5000 портов
async function fullScan(tgt, d, say, tcpOk) {
  say(`  полный перебор: все 65 535 портов до ${tgt.host} (2–6 минут)…`);
  const ports = Array.from({ length: 65535 }, (_, i) => i + 1);
  let done = 0, refused = 0, silent = 0; const open = [];
  await pool(ports, d.fullConc || 300, async (p) => {
    const r = await d.tcp(tgt.ip, p, d.fullTimeout || 2500);
    if (r.ok) open.push(p); else if (/отказ/.test(r.err)) refused++; else silent++;
    if (++done % 5000 === 0) say(`    … ${done} из 65535: открыто ${open.length}, отказ ${refused}, тишина ${silent}`);
  });
  open.sort((a, b) => a - b);
  say(`  полный перебор: ✓ открыто ${open.length}${open.length ? ': ' + open.slice(0, 60).join(', ') + (open.length > 60 ? ' …' : '') : ''} · ↩ отказ ${refused} · ✗ тишина ${silent}`);
  for (const p of open) if (!tcpOk.includes(p)) tcpOk.push(p);
  return open;
}

async function pool(list, n, fn) { const out = new Array(list.length); let i = 0; await Promise.all(Array.from({ length: Math.min(n, list.length) }, async () => { while (i < list.length) { const k = i++; out[k] = await fn(list[k], k); } })); return out; }

/**
 * Возвращает { lines, text, found:{ tcp:[порты], sniForeign:[…], sniRu:[…], udp443, udpStun, dns, froze, foreign, ru }, variants:[…] }
 * variants: [{ id, title, why, ports:{proto:port}, realitySni, certSni, shadowtlsSni, protos:[…] }]
 */
async function findAccess(deps0 = {}) {
  const d = {
    dns: D.dnsLookup, port: portReach, tls: tlsReach, udp: C.udpExchange, download: D.download, tcp: D.tcpTry,
    // Рекурсия жива, если существующее имя находится, а выдуманное — «нет такого» (а не «DNS не отвечает»)
    dnsRecursion: async (label) => {
      const P = require('dns').promises;
      try { await P.resolve4('ya.ru'); } catch (e) { return { ok: false, err: 'не находит даже ya.ru (' + (e.code || e.message) + ')' }; }
      try { await P.resolve4(label); return { ok: false, err: 'выдуманное имя «нашлось» — DNS подменяет ответы' }; } catch (e) { return e.code === 'ENOTFOUND' ? { ok: true } : { ok: false, err: 'на выдуманное имя ' + (e.code || e.message) + ' (рекурсию наружу режут)' }; }
    },
    now: () => new Date(), ...deps0,
  };
  const dns0 = d.dns;
  let dnsBroken = false;
  d.dns = async (h) => { const r = await dns0(h); if (r.ok || !FALLBACK_IP[h]) return r; dnsBroken = true; return { ok: true, ms: 0, ip: FALLBACK_IP[h], fallback: true }; };
  const lines = [], say = (l) => { lines.push(l); if (d.onLine) d.onLine(l); };
  say(`Квазар · поиск доступа · ${d.now().toLocaleString('ru-RU')}`);
  say('Своего сервера не нужно: проверяю, что провайдер вообще пропускает наружу.');

  // 1. Интернет вообще: российский и зарубежный сайты
  say(''); say('1) Есть ли интернет');
  const ruSite = await d.dns('ya.ru'), wSite = await d.dns('www.cloudflare.com');
  const ru = ruSite.ok ? await d.tls(ruSite.ip, 443, 'ya.ru') : { ok: false, err: ruSite.err };
  const foreign = wSite.ok ? await d.tls(wSite.ip, 443, 'www.cloudflare.com') : { ok: false, err: wSite.err };
  say(`  российский сайт (ya.ru)       ${ru.ok ? '✓ ' + ru.ms + ' мс' : '✗ ' + ru.err}`);
  say(`  зарубежный (cloudflare.com)   ${foreign.ok ? '✓ ' + foreign.ms + ' мс' : '✗ ' + foreign.err}`);

  // 2. Порты TCP наружу
  say(''); say(`2) Порты TCP наружу (${PORTS.length} портов, сервер «слушаю все порты»)`);
  let ph = null;
  for (const h of PORT_HOSTS) { const r = await d.dns(h); if (r.ok) { const t = await d.port(r.ip, 80); if (t.ok) { ph = { host: h, ip: r.ip }; break; } say(`  ${h}: ${t.err}`); } else say(`  ${h}: ${r.err}`); }
  const tcpOk = [], tcpBad = [];
  if (!ph) say('  ✗ ни один сервер «слушаю все порты» не доступен — проверяю порты по CDN Cloudflare');
  // Полный перебор: все 65 535 портов. Даже если порт 80 у сервера «слушаю всё» закрыт — вдруг провайдер открыл какой-то другой
  if (d.full) {
    const tgt = ph || await (async () => { for (const h of PORT_HOSTS) { const r = await d.dns(h); if (r.ok) return { host: h, ip: r.ip }; } return null; })();
    if (tgt) await fullScan(tgt, d, say, tcpOk);
    else say('  полный перебор: адрес сервера «слушаю всё» не найден в DNS');
  }
  const res = await pool(ph ? PORTS : [80, 443, 2052, 2053, 2082, 2083, 2086, 2087, 2095, 2096, 8080, 8443, 8880], 8, async (p) => [p, ph ? await d.port(ph.ip, p) : (wSite.ok ? await d.tls(wSite.ip, p, 'www.cloudflare.com') : { ok: false, err: 'нет адреса' })]);
  for (const [p, r] of res) { if (r.ok) { if (!tcpOk.includes(p)) tcpOk.push(p); } else if (!tcpOk.includes(p)) tcpBad.push(p); }
  say(`  ✓ проходят: ${tcpOk.join(', ') || 'нет'}`);
  if (tcpBad.length) say(`  ✗ режутся: ${tcpBad.join(', ')}`);

  // 3. SNI: на зарубежный и российский адрес
  say(''); say(`3) Имена сайтов (SNI): ${D.SCAN_SNI.length} имён на зарубежный и российский адрес`);
  const sniRes = {};
  for (const [where, h] of SNI_TARGETS) {
    const r = await d.dns(h); if (!r.ok) { say(`  ${where}: адрес не найден`); continue; }
    const out = await pool(D.SCAN_SNI, 6, async (sni) => [sni, await d.tls(r.ip, 443, sni, 5000)]);
    const pass = out.filter(([, x]) => x.ok).map(([s]) => s), cut = out.filter(([, x]) => !x.ok).map(([s]) => s);
    sniRes[where] = pass;
    const pRu = pass.filter((s) => D.SCAN_SNI_RU.includes(s));
    say(`  на ${where === 'зарубеж' ? 'зарубежный' : 'российский'} адрес: проходят ${pass.length} из ${D.SCAN_SNI.length} (российских ${pRu.length})` + (cut.length ? `; режутся: ${cut.slice(0, 12).join(', ')}${cut.length > 12 ? ' …' : ''}` : ''));
  }
  const sniForeign = sniRes['зарубеж'] || [], sniRuAddr = sniRes['Россия'] || [];

  // 4. UDP и QUIC
  say(''); say('4) UDP наружу (QUIC, звонки, DNS)');
  const udp = {};
  for (const [key, title, host, port, mk, okf] of [
    ['quic443', 'QUIC UDP/443 (google)', 'www.google.com', 443, quicProbe, quicVn],
    ['quic443cf', 'QUIC UDP/443 (cloudflare)', 'cloudflare-quic.com', 443, quicProbe, quicVn],
    ['stun3478', 'STUN UDP/3478 (звонки)', 'stun.cloudflare.com', 3478, () => C.buildStun(), null],
    ['stun19302', 'STUN UDP/19302 (google)', 'stun.l.google.com', 19302, () => C.buildStun(), null],
    ['dns53', 'DNS UDP/53 (1.1.1.1)', '1.1.1.1', 53, () => ({ buf: C.buildDns(crypto.randomBytes(3).toString('hex') + '.example.com') }), (m) => C.dnsRcode(m) !== null],
  ]) {
    const r0 = await d.dns(host); if (!r0.ok) { udp[key] = false; say(`  ${title.padEnd(28)} ✗ ${r0.err}`); continue; }
    const pk = mk(); const buf = Buffer.isBuffer(pk) ? pk : pk.buf;
    const r = await d.udp(r0.ip, port, buf, 3500);
    const ok = r.ok && (okf ? okf(r.reply) : (pk.tid ? !!C.parseStun(r.reply, pk.tid) : true));
    udp[key] = ok; say(`  ${title.padEnd(28)} ${ok ? '✓ ' + r.ms + ' мс' : '✗ ' + (r.err || 'ответ не тот')}`);
  }
  const udp443 = udp.quic443 || udp.quic443cf, udpStun = udp.stun3478 || udp.stun19302;

  // 5. Заморозка
  say(''); say('5) Долгое соединение за рубеж (заморозка после 15–20 КБ)');
  const dl = await d.download('https://speed.cloudflare.com/__down?bytes=262144');
  say(`  ${dl.ok ? '✓' : '✗'} ${Math.round(dl.bytes / 1024)} КБ за ${(dl.ms / 1000).toFixed(1)} с` + (!dl.ok && dl.err ? ' · ' + dl.err : ''));
  const froze = !!dl.froze;

  // 6. DNS-рекурсия
  // 6. DNS-туннель через разрешённый публичный DNS: он сам ходит к чужим DNS-серверам — значит, донесёт запросы и до твоего сервера.
  //    Проверяем прямыми запросами (на Android системный DNS из Node не виден). Лучше всего — DNS поверх TLS: провайдер не видит даже имён.
  say(''); say('6) DNS-туннель через разрешённые публичные DNS');
  const RESOLVERS = [['Яндекс', '77.88.8.8', 'common.dot.dns.yandex.net'], ['Cloudflare', '1.1.1.1', 'cloudflare-dns.com'], ['Google', '8.8.8.8', 'dns.google']];
  const rid = () => crypto.randomInt(1, 65535), good = [];
  for (const [name, ip, tlsName] of RESOLVERS) {
    const q1 = rid(), r1 = await d.udp(ip, 53, C.buildDns(crypto.randomBytes(5).toString('hex') + '.google.com', q1), 3500);
    const rc1 = r1.ok ? C.dnsRcode(r1.reply, q1) : null;
    const rec1 = rc1 === 3 || rc1 === 0;
    let txt = 0;
    if (rec1) { const q2 = rid(), r2 = await d.udp(ip, 53, C.buildDns('google.com', q2), 3500); txt = r2.ok && C.dnsRcode(r2.reply, q2) === 0 ? r2.reply.length : 0; }
    const dot = await d.tls(ip, 853, tlsName, 5000);
    say(`  ${(name + ' ' + ip).padEnd(20)} UDP 53: ${rec1 ? '✓ пересылает' + (txt ? ', TXT ' + txt + ' байт' : ', но TXT не отдаёт') : '✗ ' + (r1.ok ? 'код ' + rc1 : r1.err || 'тишина')}   DNS поверх TLS (853): ${dot.ok ? '✓ ' + dot.ms + ' мс' : '✗ ' + dot.err}`);
    if (rec1 && txt && dot.ok) good.push({ name, via: `dot:${ip}:853`, enc: true });
    if (rec1 && txt) good.push({ name, via: `udp:${ip}:53`, enc: false });
    else if (dot.ok) good.push({ name, via: `dot:${ip}:853`, enc: true, unverified: true });
  }
  good.sort((a, b) => (b.enc - a.enc) || (!!a.unverified - !!b.unverified));
  const rec = { ok: good.length > 0 };
  const dnsVia = good.length ? good[0].via : null, dnsViaName = good.length ? good[0].name : '';
  if (good.length) say(`  лучший путь для туннеля: ${dnsViaName} — ${dnsVia}${good[0].enc ? ' (зашифровано: провайдер не видит даже имён)' : ''}`);

  // 7. Порт 53: настоящая дыра или провайдер перехватывает весь DNS и отвечает сам
  say(''); say('7) Порт 53 наружу: дыра или перехват');
  const q = (ip, name) => d.udp(ip, 53, C.buildDns(name), 3000).then((r) => ({ ...r, rcode: r.ok ? C.dnsRcode(r.reply) : null }));
  const fakeA = await q('192.0.2.1', 'ya.ru'), fakeB = await q('198.51.100.7', 'ya.ru');
  const hijack = (fakeA.ok && fakeA.rcode !== null) || (fakeB.ok && fakeB.rcode !== null);
  say(`  DNS на адрес, где DNS нет (192.0.2.1, 198.51.100.7): ${hijack ? '✓ ответ пришёл — провайдер ПЕРЕХВАТЫВАЕТ весь DNS и отвечает сам' : '✗ тишина — перехвата нет'}`);
  const res53 = [];
  for (const [n, ip] of [['Google', '8.8.8.8'], ['Quad9', '9.9.9.9'], ['OpenDNS', '208.67.222.222'], ['AdGuard', '94.140.14.14'], ['Яндекс', '77.88.8.8']]) {
    const r = await q(ip, 'www.google.com'); res53.push([n, r]);
    say(`  UDP 53 → ${(n + ' ' + ip).padEnd(24)} ${r.ok ? '✓ ' + r.ms + ' мс' + (r.rcode ? ' (отказ, код ' + r.rcode + ')' : '') : '✗ ' + (r.err || 'тишина')}`);
  }
  const t53 = await d.tcp('1.1.1.1', 53, 3500), t853 = await d.tcp('1.1.1.1', 853, 3500);
  say(`  TCP 53 → 1.1.1.1  ${t53.ok ? '✓' : '✗ ' + t53.err}   ·   TCP 853 (DNS поверх TLS) → 1.1.1.1  ${t853.ok ? '✓' : '✗ ' + t853.err}`);
  const foreign53 = res53.filter(([n, r]) => n !== 'Яндекс' && r.ok).length;
  const hole53 = !hijack && foreign53 >= 2;

  if (dnsBroken) say('\nВнимание: DNS не отвечает или подменён — часть проверок шла по запасным адресам (1.1.1.1, Яндекс)');
  const found = { dnsVia, dnsVias: good.map((g) => g.via), dnsYa: rec.ok, hijack53: hijack, hole53, foreign53, tcp53: !!t53.ok, dnsBroken, tcp: tcpOk, sniForeign, sniRu: sniRuAddr, udp443: !!udp443, udpStun: !!udpStun, dns: !!rec.ok, froze, foreign: !!foreign.ok, ru: !!ru.ok };
  const variants = buildVariants(found);
  say(''); say('Итог:');
  if (!found.foreign && found.ru) say('  • Зарубежные адреса закрыты, российские открыты — БЕЛЫЕ СПИСКИ по IP. Напрямую к зарубежному серверу не выйти: нужен сервер с российским IP из разрешённых (мост).');
  if (!found.foreign && !found.ru) say('  • Интернета нет вообще — проверь Wi-Fi или мобильные данные.');
  if (froze) say('  • Долгие соединения за рубеж замерзают — нужны протоколы, которые дробят трафик на короткие соединения (XHTTP, Нова 2).');
  if (hijack) say('  • Порт 53 провайдер перехватывает: ответ «от 1.1.1.1» на самом деле от его DNS. Через порт 53 наружу не выйти.');
  else if (hole53) say(`  • ЗАЦЕПКА: UDP 53 доходит до ${foreign53} зарубежных DNS-серверов без перехвата. Возможно, порт 53 открыт к ЛЮБОМУ адресу — тогда туннель на UDP 53 до твоего сервера пройдёт. Проверь кнопкой «Проверить UDP до моего сервера» ниже.`);
  else if (foreign53) say('  • UDP 53 проходит только до отдельных зарубежных DNS (их адреса в белом списке): напрямую к своему серверу так не выйти, но через них работает DNS-туннель (п. 6).');
  if (found.dnsYa && !found.foreign) say(`  • РАБОЧИЙ ПУТЬ: DNS-туннель через ${dnsViaName} (${dnsVia.startsWith('dot:') ? 'DNS поверх TLS — зашифрованный' : 'обычный DNS, UDP 53'}). Нужен свой домен и сервер; скорость 10–50 КБ/с — мессенджеры, почта, текст. Кнопка «Поставить DNS-туннель» ниже.`);
  else if (found.dns && !found.foreign) say('  • DNS-рекурсия жива — теоретически остаётся DNS-туннель через свой домен (медленно, только текст и мессенджеры).');
  if (variants.length) { say(`  • Найдено вариантов: ${variants.length}. Нажми «Добавить сервер» — протоколы встанут ровно на эти порты и с этой маскировкой:`); variants.forEach((v, i) => say(`    ${i + 1}. ${v.title} — ${v.why}`)); }
  else say('  • Рабочих вариантов для прямого подключения не найдено.');
  return { lines, text: lines.join('\n'), found, variants };
}

// Варианты установки из найденного: TCP-протоколы — на лучшие проходящие порты, UDP — на 443 (под QUIC) или порт звонков
function buildVariants(f) {
  if (!f.foreign) return [];
  const prefer = [443, 8443, 2053, 2083, 2087, 2096, 9443, 10443, 993, 995, 465, 5223, 30000, 40000, 50000, 60000, 20000];
  const tcp = [...new Set([...prefer.filter((p) => f.tcp.includes(p)), ...f.tcp.filter((p) => p >= 1024 && p !== 3389)])];
  const ruSni = f.sniForeign.filter((s) => D.SCAN_SNI_RU.includes(s)), wSni = f.sniForeign.filter((s) => !D.SCAN_SNI_RU.includes(s));
  // Маскировка: сайт, который проходит на зарубежный адрес; российский — если проходит (выглядит «своим» для провайдера)
  const mask = ['vk.com', 'ya.ru', 'yandex.ru', 'dzen.ru', 'rutube.ru', 'mail.ru', 'ok.ru'].find((s) => ruSni.includes(s)) || ruSni[0] || wSni.find((s) => /apple|microsoft|samsung|amazon/.test(s)) || wSni[0] || '';
  const out = [];
  if (tcp.length && mask) {
    const ports = {}; TCP_ORDER.forEach((k, i) => { if (tcp[i]) ports[k] = tcp[i]; });
    out.push({ id: 'tcp', title: `VLESS Reality на TCP ${tcp[0]} под «${mask}»`, why: `порт ${tcp[0]} и имя ${mask} проходят` + (tcp.length > 1 ? `; ещё ${Object.keys(ports).length - 1} протоколов на проходящих портах ${tcp.slice(1, Object.keys(ports).length).join(', ')}` : ''), ports, realitySni: mask, certSni: mask, shadowtlsSni: mask, protos: Object.keys(ports) });
  }
  if (f.froze && tcp.length && mask) out.push({ id: 'multi', title: `XHTTP и Нова 2 на TCP ${tcp[1] || tcp[0]}`, why: 'дробят трафик на короткие соединения — против заморозки', ports: { xhttp: tcp[1] || tcp[0] }, realitySni: mask, certSni: mask, protos: ['xhttp', 'nova2'] });
  if (f.udp443) out.push({ id: 'udp443', title: 'Hysteria2 на UDP 443 (выглядит как QUIC)', why: 'QUIC на 443 проходит', ports: { hysteria2: 443, tuic: f.udpStun ? 3478 : undefined }, certSni: mask || undefined, protos: ['hysteria2', 'tuic'] });
  else if (f.udpStun) out.push({ id: 'udpstun', title: 'Hysteria2 на UDP 3478 (порт звонков)', why: 'QUIC на 443 режется, а UDP звонков проходит', ports: { hysteria2: 3478 }, certSni: mask || undefined, protos: ['hysteria2'] });
  for (const v of out) for (const k of Object.keys(v.ports)) if (v.ports[k] === undefined) delete v.ports[k];
  return out;
}

// Все варианты вместе — порты для установки: TCP и UDP могут совпадать по номеру (это разные порты)
function mergePorts(variants) {
  const ports = {}, sni = {};
  for (const v of variants) {
    for (const [k, p] of Object.entries(v.ports)) if (!(k in ports)) ports[k] = p;
    for (const k of ['realitySni', 'certSni', 'shadowtlsSni']) if (v[k] && !sni[k]) sni[k] = v[k];
  }
  return { ports, ...sni };
}

module.exports = { findAccess, buildVariants, mergePorts, tlsReach, portReach, quicProbe, quicVn, UDP_PROTOS, TCP_ORDER, PORT_HOSTS };
