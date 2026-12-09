'use strict';
// «Диагностика»: где обрывается путь до интернета и до своего сервера. Проверки идут напрямую (мимо VPN),
// результат — текстовый отчёт, который можно скопировать и прислать. Сеть подставляется в тестах (deps).
const net = require('net');
const tls = require('tls');
const https = require('https');
const dnsP = require('dns').promises;

const RU_SITES = ['ya.ru', 'vk.com', 'rutube.ru', 'dzen.ru', 'www.gosuslugi.ru', 'mail.ru'];
const WORLD_SITES = ['www.google.com', 'www.cloudflare.com', 'github.com', 'www.apple.com', 'telegram.org'];
const SNI_TRY = ['ya.ru', 'vk.com', 'rutube.ru', 'www.google.com', 'www.apple.com'];
// Большие файлы для проверки «заморозки» (ТСПУ замирают долгие соединения за рубеж после 15–20 КБ)
const DL_WORLD = 'https://speed.cloudflare.com/__down?bytes=262144';
const DL_RU = 'https://yastatic.net/jquery/3.3.1/jquery.min.js';
// Автоподбор: порты, которые провайдеры обычно пропускают (веб, почта, звонки, игры, DNS поверх TLS) и высокие
const SCAN_PORTS = [443, 80, 8443, 8080, 2053, 2083, 2087, 2096, 8880, 2052, 2082, 2086, 2095, 53, 853, 993, 995, 465, 587, 143, 110, 25,
  5222, 5223, 3478, 5349, 1935, 3389, 1194, 1723, 500, 4500, 7844, 9443, 10443, 8000, 8888, 25565, 27015, 20000, 30000, 40000, 50000, 60000];
// Автоподбор SNI: российские сайты, которые обычно открыты и при белых списках (поиск, соцсети, видео, банки, госуслуги,
// магазины, операторы, новости, CDN этих сервисов), и крупные зарубежные — для сравнения
const SCAN_SNI_RU = [
  'ya.ru', 'yandex.ru', 'dzen.ru', 'yastatic.net', 'market.yandex.ru', 'music.yandex.ru', 'eda.yandex.ru', 'taxi.yandex.ru', 'disk.yandex.ru', 'cloud.yandex.ru', 'www.kinopoisk.ru',
  'vk.com', 'vk.ru', 'vkvideo.ru', 'st.vk.com', 'userapi.com', 'stats.vk-portal.net', 'mail.ru', 'e.mail.ru', 'ok.ru', 'max.ru',
  'rutube.ru', 'smotrim.ru', 'www.1tv.ru', 'www.ntv.ru', 'www.ivi.ru', 'okko.tv', 'premier.one',
  'www.gosuslugi.ru', 'www.nalog.gov.ru', 'www.mos.ru', 'kremlin.ru', 'government.ru', 'www.cbr.ru', 'www.pochta.ru', 'www.rzd.ru',
  'www.sberbank.ru', 'online.sberbank.ru', 'www.tbank.ru', 'www.vtb.ru', 'alfabank.ru', 'www.gazprombank.ru', 'www.raiffeisen.ru',
  'www.ozon.ru', 'www.wildberries.ru', 'avito.ru', 'www.dns-shop.ru', 'www.mvideo.ru', 'www.citilink.ru', 'www.lamoda.ru', 'www.cian.ru', 'auto.ru', 'hh.ru', '2gis.ru',
  'www.mts.ru', 'www.megafon.ru', 'beeline.ru', 't2.ru', 'www.rt.ru',
  'ria.ru', 'tass.ru', 'www.rbc.ru', 'lenta.ru', 'www.kp.ru'];
const SCAN_SNI_WORLD = ['www.google.com', 'www.microsoft.com', 'www.apple.com', 'www.cloudflare.com', 'github.com', 'dl.google.com', 'www.amazon.com', 'www.samsung.com', 'speedtest.net'];
const SCAN_SNI = [...SCAN_SNI_RU, ...SCAN_SNI_WORLD];
const RU_SET = new Set(SCAN_SNI_RU);
const TLS_PROTOS = new Set(['vless', 'trojan', 'anytls', 'http', 'naive', 'photon', 'antohin', 'nova', 'nova2', 'shadowtls', 'brook', 'restls', 'snell', 'tlsmirror']);
const UDP_PROTOS = new Set(['hysteria2', 'tuic', 'juicity', 'shadowquic', 'warp']);

// Ошибку сети — понятными словами (что именно произошло — важно для поиска обхода)
function why(e) {
  const c = (e && (e.code || e.message)) || String(e);
  if (/ECONNREFUSED/.test(c)) return 'отказ (порт закрыт)';
  if (/ECONNRESET|EPIPE|socket hang up/i.test(c)) return 'сброс соединения (RST) — похоже на DPI';
  if (/ETIMEDOUT|timeout|таймаут/i.test(c)) return 'нет ответа (тишина)';
  if (/ENOTFOUND/.test(c)) return 'DNS: имя не найдено';
  if (/EAI_AGAIN/.test(c)) return 'DNS не отвечает';
  if (/ENETUNREACH|EHOSTUNREACH/.test(c)) return 'нет маршрута (нет сети)';
  return String(c).slice(0, 80);
}
const ms0 = () => process.hrtime.bigint();
const msSince = (t0) => Math.max(1, Math.round(Number(process.hrtime.bigint() - t0) / 1e6));

async function dnsLookup(host, timeout = 5000) {
  if (net.isIP(host)) return { ok: true, ms: 0, ip: host };
  const t0 = ms0();
  try {
    const r = await Promise.race([dnsP.lookup(host, { all: true }), new Promise((_, j) => setTimeout(() => j(new Error('timeout')), timeout))]);
    return { ok: true, ms: msSince(t0), ip: (r.find((a) => a.family === 4) || r[0]).address };
  } catch (e) { return { ok: false, err: why(e) }; }
}

function tcpTry(host, port, timeout = 5000) {
  return new Promise((resolve) => {
    const t0 = ms0(); const s = net.connect({ host, port }); let done = false;
    const fin = (v) => { if (done) return; done = true; s.destroy(); resolve(v); };
    s.setTimeout(timeout, () => fin({ ok: false, err: why('timeout') }));
    s.once('error', (e) => fin({ ok: false, err: why(e) }));
    s.once('connect', () => fin({ ok: true, ms: msSince(t0) }));
  });
}

// TLS-рукопожатие с выбранным именем сайта (SNI) до любого адреса: видно, режут ли по SNI
function tlsTry(host, port, sni, timeout = 7000) {
  return new Promise((resolve) => {
    const t0 = ms0(); let done = false;
    const s = tls.connect({ host, port, servername: net.isIP(sni) ? undefined : sni, rejectUnauthorized: false, ALPNProtocols: ['h2', 'http/1.1'] });
    const fin = (v) => { if (done) return; done = true; s.destroy(); resolve(v); };
    s.setTimeout(timeout, () => fin({ ok: false, err: why('timeout') }));
    s.once('error', (e) => fin({ ok: false, err: why(e) }));
    s.once('secureConnect', () => {
      const c = s.getPeerCertificate() || {};
      fin({ ok: true, ms: msSince(t0), cert: (c.subject && c.subject.CN) || '', valid: s.authorized === true || !s.authorizationError });
    });
  });
}

// Скачивание напрямую: сколько байт пришло и не «замёрз» ли поток (стоп больше stallMs — заморозка)
function download(url, { maxBytes = 262144, timeout = 20000, stallMs = 6000 } = {}) {
  return new Promise((resolve) => {
    const t0 = ms0(); let got = 0, done = false, stall = null, first = 0;
    const fin = (v) => { if (done) return; done = true; clearTimeout(stall); clearTimeout(all); try { req.destroy(); } catch { /* уже */ } resolve({ bytes: got, ms: msSince(t0), ...v }); };
    const all = setTimeout(() => fin({ ok: got >= maxBytes, froze: got > 0 && got < maxBytes, err: 'не успело за ' + timeout / 1000 + ' с' }), timeout);
    const arm = () => { clearTimeout(stall); stall = setTimeout(() => fin({ ok: false, froze: got > 0, err: got ? `поток замер после ${Math.round(got / 1024)} КБ` : 'данные не пошли' }), stallMs); };
    const req = https.get(url, { headers: { 'User-Agent': 'Mozilla/5.0 Quasar-diag' }, rejectUnauthorized: true }, (res) => {
      arm();
      res.on('data', (d) => { if (!first) first = msSince(t0); got += d.length; arm(); if (got >= maxBytes) fin({ ok: true }); });
      res.on('end', () => fin({ ok: got > 0, status: res.statusCode }));
      res.on('error', (e) => fin({ ok: false, froze: got > 0, err: why(e) }));
    });
    req.on('error', (e) => fin({ ok: false, err: why(e) }));
  });
}

async function site(host, d) {
  const r = { host, dns: await d.dns(host) };
  if (!r.dns.ok) return r;
  r.tcp = await d.tcp(r.dns.ip, 443);
  if (r.tcp.ok) r.tls = await d.tls(r.dns.ip, 443, host);
  return r;
}
const okSite = (r) => !!(r.tls && r.tls.ok);
const fmtSite = (r) => `  ${r.host.padEnd(18)} ` + (!r.dns.ok ? 'DNS ✗ ' + r.dns.err
  : `DNS ${r.dns.ms} мс → ${r.dns.ip} · TCP ${r.tcp.ok ? r.tcp.ms + ' мс' : '✗ ' + r.tcp.err}` + (r.tls ? ` · TLS ${r.tls.ok ? r.tls.ms + ' мс' : '✗ ' + r.tls.err}` : ''));

// Автоподбор: какие порты до сервера доходят и какие имена сайтов (SNI) пропускают.
// «Отказ» (RST от сервера) — путь открыт, просто на порту ничего нет: туда можно перенести протокол. «Тишина» — порт режут по дороге.
async function autoScan(srv, d, say, verdict) {
  const dn = await d.dns(srv.host); if (!dn.ok) return;
  const ip = dn.ip, own = (srv.items || []).filter((x) => x.port && !UDP_PROTOS.has(x.proto));
  const ports = [...new Set([...SCAN_PORTS, ...own.map((x) => x.port)])];
  say(''); say(`6) Автоподбор: ${ports.length} портов до сервера (✓ открыт · ↩ отказ, но пакеты доходят · ✗ тишина)`);
  const res = await pool(ports, 8, async (p) => [p, await d.tcp(ip, p, 3500)]);
  const open = [], refused = [], silent = [];
  for (const [p, r] of res) { if (r.ok) open.push(p); else if (/отказ/.test(r.err)) refused.push(p); else silent.push(p); }
  say(`  ✓ открыты (там что-то работает): ${open.join(', ') || 'нет'}`);
  say(`  ↩ доходят, но пусто (сюда можно перенести протокол): ${refused.join(', ') || 'нет'}`);
  say(`  ✗ глушатся по дороге: ${silent.join(', ') || 'нет'}`);
  const reach = [...open, ...refused];
  if (!reach.length) { verdict.push('Автоподбор: до сервера не доходит ни один из ' + ports.length + ' портов — IP сервера закрыт целиком. Нужен другой IP (у хостера) или мост.'); return; }
  const badOwn = own.filter((x) => silent.includes(x.port));
  if (badOwn.length) {
    const free = refused.filter((p) => p >= 1024 || [443, 8443, 2053, 2083, 2087, 2096].includes(p));
    verdict.push(`Автоподбор: порты протоколов ${badOwn.map((x) => `${x.label || x.proto} (${x.port})`).join(', ')} глушатся. ` +
      (free.length ? `Доходят и свободны: ${free.slice(0, 8).join(', ')} — перенеси туда («Мои серверы» → порт протокола → ✓, или «Авто»).` : 'Свободных проходящих портов не нашлось.'));
  }
  if (silent.length && reach.length && silent.length > reach.length) verdict.push(`Автоподбор: проходит мало портов (${reach.length} из ${ports.length}) — провайдер пропускает только избранные: ${reach.slice(0, 10).join(', ')}.`);
  // SNI на открытом TLS-порту сервера (на порту с маскировкой Reality сервер отвечает сертификатом настоящего сайта)
  const tlsItem = own.find((x) => TLS_PROTOS.has(x.proto) && open.includes(x.port));
  if (!tlsItem) { say('  SNI: нет открытого TLS-порта на сервере — перебор имён сайтов пропущен'); return; }
  say(`  SNI на порту ${tlsItem.port} (${tlsItem.label || tlsItem.proto}), ${SCAN_SNI.length} имён:`);
  const sres = await pool(SCAN_SNI, 6, async (sni) => [sni, await d.tls(ip, tlsItem.port, sni, 6000)]);
  const pass = sres.filter(([, r]) => r.ok).map(([s]) => s), cut = sres.filter(([, r]) => !r.ok);
  const passRu = pass.filter((x) => RU_SET.has(x)), passW = pass.filter((x) => !RU_SET.has(x));
  say(`  ✓ проходят российские (${passRu.length} из ${SCAN_SNI_RU.length}): ${passRu.join(', ') || 'нет'}`);
  say(`  ✓ проходят зарубежные (${passW.length} из ${SCAN_SNI_WORLD.length}): ${passW.join(', ') || 'нет'}`);
  if (cut.length) say(`  ✗ режутся: ${cut.map(([s, r]) => `${s} (${r.err})`).join(', ')}`);
  if (pass.length && cut.length) {
    verdict.push(`Автоподбор SNI: проходят ${passRu.length} российских и ${passW.length} зарубежных имён` + (passRu.length ? `; российские: ${passRu.slice(0, 10).join(', ')}` : '') + (passW.length ? `; зарубежные: ${passW.slice(0, 5).join(', ')}` : '') + '. Возьми маскировку из этого списка («Мои серверы» → маскировка → ✓).');
  } else if (!pass.length) verdict.push('Автоподбор SNI: на открытом порту сервера не прошло ни одно имя сайта — режут сам TLS к этому адресу.');
}

async function pool(list, n, fn) { const q = list.slice(), out = new Array(list.length); let i = 0; await Promise.all(Array.from({ length: Math.min(n, q.length) }, async () => { while (i < list.length) { const k = i++; out[k] = await fn(list[k]); } })); return out; }

/**
 * opts: { server: { host, name, sshPort?, items:[{id, proto, port, sni, name}] } | null, hideIp = true, deep: bool }
 * deps: { dns, tcp, tls, download, urlTest(item) → {ms, kbps}|throws, now, onLine(line) }
 * Возвращает { lines, verdict:[…], text }
 */
async function runDiag(opts = {}, deps0 = {}) {
  const d = { dns: dnsLookup, tcp: tcpTry, tls: tlsTry, download, now: () => new Date(), ...deps0 };
  const srv = opts.server || null, hide = opts.hideIp !== false;
  const mask = (s) => (srv && hide && srv.host && s ? String(s).split(srv.host).join('СЕРВЕР') : s);
  const lines = [], say = (l) => { const m = mask(l); lines.push(m); if (d.onLine) d.onLine(m); };
  const verdict = [];
  say(`Квазар · диагностика сети · ${d.now().toLocaleString('ru-RU')} · ${process.platform === 'android' || process.env.QUASAR_ANDROID ? 'Android' : process.platform}`);
  if (opts.vpnOn) say('Внимание: VPN был включён — проверки Квазара всё равно идут напрямую, но для чистоты лучше отключиться');

  say(''); say('1) Российские сайты напрямую');
  const ru = await pool(RU_SITES, 3, (h) => site(h, d)); ru.forEach((r) => say(fmtSite(r)));
  say(''); say('2) Зарубежные сайты напрямую');
  const world = await pool(WORLD_SITES, 3, (h) => site(h, d)); world.forEach((r) => say(fmtSite(r)));
  const ruOk = ru.filter(okSite).length, worldOk = world.filter(okSite).length;
  if (!ruOk && !worldOk) verdict.push('Интернета нет вообще (ни российские, ни зарубежные сайты не открываются) — проверь Wi-Fi или мобильные данные.');
  else if (ruOk && !worldOk) verdict.push('Похоже на БЕЛЫЕ СПИСКИ: российские сайты открываются, зарубежные — нет. Напрямую к зарубежному серверу не пробиться, нужен мост через сервер в РФ.');
  else if (!ruOk && worldOk) verdict.push('Российские сайты не открываются, а зарубежные — да: похоже, весь трафик уже идёт через VPN или зарубежный прокси.');
  else if (worldOk < world.length) verdict.push(`Часть зарубежных сайтов не открывается (${world.length - worldOk} из ${world.length}) — обычные блокировки.`);

  say(''); say('3) Скачивание напрямую (ловим «заморозку» после 15–20 КБ)');
  for (const [title, url] of [['зарубежный файл', DL_WORLD], ['российский файл', DL_RU]]) {
    const r = await d.download(url);
    say(`  ${title.padEnd(18)} ${r.ok ? '✓' : '✗'} ${Math.round(r.bytes / 1024)} КБ за ${(r.ms / 1000).toFixed(1)} с` + (r.err && !r.ok ? ' · ' + r.err : ''));
    if (title === 'зарубежный файл' && r.froze) verdict.push(`Заморозка: зарубежное соединение замирает после ${Math.round(r.bytes / 1024)} КБ — так ТСПУ режут долгие соединения за рубеж. Лечится протоколами с несколькими короткими соединениями (Нова 2, XHTTP) или мостом в РФ.`);
  }

  if (srv && srv.host) {
    say(''); say(`4) Сервер «${srv.name || 'без имени'}» (${hide ? 'адрес скрыт' : srv.host})`);
    const dn = await d.dns(srv.host);
    if (!dn.ok) { say('  DNS ✗ ' + dn.err); verdict.push('Адрес сервера не находится в DNS.'); }
    else {
      const ip = dn.ip, items = srv.items || [];
      const ports = [...new Map(items.filter((x) => !UDP_PROTOS.has(x.proto) && x.port).map((x) => [x.port, x])).values()];
      const tcpRes = [];
      const ssh = await d.tcp(ip, srv.sshPort || 22); say(`  SSH ${String(srv.sshPort || 22).padEnd(6)} ${ssh.ok ? '✓ ' + ssh.ms + ' мс' : '✗ ' + ssh.err}`); tcpRes.push(ssh);
      for (const x of ports) { const r = await d.tcp(ip, x.port); tcpRes.push(r); say(`  TCP ${String(x.port).padEnd(6)} ${(x.label || x.proto).padEnd(16)} ${r.ok ? '✓ ' + r.ms + ' мс' : '✗ ' + r.err}`); }
      const udp = items.filter((x) => UDP_PROTOS.has(x.proto));
      if (udp.length) say(`  UDP-протоколы (${[...new Set(udp.map((x) => x.label || x.proto))].join(', ')}) напрямую не проверить — см. п. 5`);
      if (tcpRes.length && tcpRes.every((r) => !r.ok)) {
        const allTimeout = tcpRes.every((r) => /тишина/.test(r.err));
        verdict.push(allTimeout ? 'До сервера не доходит ни один TCP-порт (тишина): IP сервера заблокирован у твоего провайдера или сервер выключен. Если зарубежные сайты открываются — скорее блок IP.' : 'Сервер отвечает отказом на всех портах: службы на сервере не запущены или порты закрыты файрволом.');
      } else if (!ssh.ok && tcpRes.some((r) => r.ok)) verdict.push('SSH недоступен, а порты протоколов — да: «Тревога» и смена маскировки не смогут зайти на сервер (можно через WARP).');
      // SNI: одно и то же рукопожатие к серверу с разными именами сайтов
      const tlsPort = ports.find((x) => TLS_PROTOS.has(x.proto) && tcpRes[ports.indexOf(x) + 1] && tcpRes[ports.indexOf(x) + 1].ok);
      if (tlsPort) {
        const snis = [...new Set([tlsPort.sni, ...SNI_TRY].filter(Boolean))];
        say(`  TLS к порту ${tlsPort.port} (${tlsPort.label || tlsPort.proto}) с разными SNI:`);
        const res = [];
        for (const sni of snis) { const r = await d.tls(ip, tlsPort.port, sni); res.push([sni, r]); say(`    SNI ${sni.padEnd(16)} ${r.ok ? '✓ ' + r.ms + ' мс' + (r.cert ? ' · сертификат ' + r.cert : '') : '✗ ' + r.err}`); }
        const good = res.filter(([, r]) => r.ok).map(([s]) => s), bad = res.filter(([, r]) => !r.ok).map(([s]) => s);
        if (good.length && bad.length) verdict.push(`Режут по имени сайта (SNI): не проходят ${bad.join(', ')}; проходят ${good.join(', ')}. Маскировку стоит взять из прошедших.`);
      }
    }
    if (opts.deep !== false && d.urlTest && (srv.items || []).length) {
      say(''); say('5) Сквозь каждый протокол сервера (скачивание через протокол)');
      const ok = [];
      for (const x of srv.items) {
        try { const r = await d.urlTest(x); const v = typeof r === 'object' ? r : { ms: r }; ok.push(x); say(`  ${(x.label || x.proto).padEnd(18)} ✓ ${v.ms} мс` + (v.kbps ? ` · ${v.kbps} КБ/с` : '')); }
        catch (e) { say(`  ${(x.label || x.proto).padEnd(18)} ✗ ${String((e && e.message) || e).slice(0, 140)}`); }
      }
      if (ok.length) verdict.push(`Работают протоколы: ${ok.map((x) => x.label || x.proto).join(', ')}.`);
      else verdict.push('Ни один протокол этого сервера сейчас не пропускает трафик.');
    }
  }
  if (srv && srv.host && opts.scan) await autoScan(srv, d, say, verdict);
  say(''); say('Итог:'); (verdict.length ? verdict : ['Явных проблем не видно.']).forEach((v) => say('  • ' + v));
  return { lines, verdict: verdict.map(mask), text: lines.join('\n') };
}

module.exports = { SCAN_PORTS, SCAN_SNI, SCAN_SNI_RU, SCAN_SNI_WORLD, autoScan, runDiag, why, download, tlsTry, tcpTry, dnsLookup, RU_SITES, WORLD_SITES, SNI_TRY };
