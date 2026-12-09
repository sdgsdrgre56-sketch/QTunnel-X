'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const L = require('../lib/links');
const { outboundFor } = require('../lib/clientconf');
const { buildServerPlan, buildItems } = require('../lib/serverconf');
const { installScript } = require('../lib/script');

test('HTTP, HTTPS и SOCKS5: разбор ссылок и обратная сборка', () => {
  const h = L.parseLink('http://user:p%40ss@203.0.113.7:3128#Офис');
  assert.deepEqual([h.proto, h.tls, h.username, h.password, h.port, h.name], ['http', false, 'user', 'p@ss', 3128, 'Офис']);
  const hs = L.parseLink('https://u:p@proxy.example.com:8448?sni=proxy.example.com&insecure=1#TLS');
  assert.equal(hs.proto, 'http'); assert.equal(hs.tls, true); assert.equal(hs.insecure, true);
  const s5 = L.parseLink('socks5://u:p@10.0.0.1:1080#S');
  assert.equal(s5.proto, 'socks');
  assert.throws(() => L.parseLink('socks4://10.0.0.1:1080'), /SOCKS4/);
  assert.throws(() => L.parseLink('https://example.com/page'), /адреса или порта/);   // обычный сайт не принимаем за прокси
  for (const it of [h, hs, s5]) { const b = L.parseLink(L.buildLink(it)); assert.equal(b.proto, it.proto); assert.equal(b.host, it.host); assert.equal(b.username, it.username); assert.equal(b.password, it.password); }
});

test('HTTP и SOCKS5: исходящие sing-box', () => {
  assert.deepEqual(outboundFor({ proto: 'http', host: 'h', port: 3128, username: 'u', password: 'p', tls: false }), { type: 'http', tag: 'proxy', server: 'h', server_port: 3128, username: 'u', password: 'p' });
  const t = outboundFor({ proto: 'http', host: 'h', port: 8448, username: 'u', password: 'p', tls: true, sni: 's', insecure: true });
  assert.deepEqual(t.tls, { enabled: true, server_name: 's', insecure: true });
  assert.deepEqual(outboundFor({ proto: 'socks', host: 'h', port: 1080 }), { type: 'socks', tag: 'proxy', server: 'h', server_port: 1080, version: '5' });
});

test('сервер: HTTPS-прокси в конфиге sing-box, Xray XHTTP и Naive попадают в ссылки только если встали', () => {
  const plan = buildServerPlan({ host: '203.0.113.5' });
  const http = plan.config.inbounds.find((i) => i.type === 'http');
  assert.equal(http.listen_port, 8448); assert.ok(http.tls.enabled); assert.equal(http.users[0].username, 'quasar');
  assert.equal(plan.xray.cfg.inbounds[0].streamSettings.network, 'xhttp');
  assert.equal(plan.xray.cfg.inbounds[0].streamSettings.realitySettings.privateKey, plan.secrets.reality.privateKey);
  assert.match(JSON.stringify(plan.naive.cfg), /__QUASAR_DOMAIN__/);                // домен подставит сервер при установке
  assert.ok(!buildItems(plan, 'AB'.repeat(32)).some((i) => i.transport === 'xhttp'));
  const items = buildItems(plan, 'AB'.repeat(32), undefined, { xray: true });
  const x = items.find((i) => i.transport === 'xhttp');
  assert.equal(x.flow, ''); assert.equal(x.path, plan.xray.path);
  const back = L.unpackBundle(L.packBundle({ name: 'n', host: 'h', items })).items.find((i) => i.transport === 'xhttp');
  assert.equal(back.path, plan.xray.path); assert.equal(back.flow, '');
  assert.ok(items.find((i) => i.proto === 'http').tls);

  assert.equal(plan.naive.cfg.inbounds[0].type, 'naive');
  assert.equal(plan.naive.cfg.inbounds[0].tls.acme.disable_tls_alpn_challenge, true);   // 443 занят VLESS Reality, проверка идёт через порт 80
  assert.ok(!buildItems(plan, undefined, undefined, { naive: true }).some((i) => i.proto === 'naive'));   // без домена от сервера в ссылку не попадает
  const nv = buildItems(plan, undefined, undefined, { naive: true, naiveDomain: '203-0-113-5.nip.io' }).find((i) => i.proto === 'naive');
  assert.equal(nv.host, '203.0.113.5'); assert.equal(nv.x.domain, '203-0-113-5.nip.io');
  const C = require('../lib/cores');
  assert.match(JSON.parse(C.CORES.naive.make(nv, 1).files[0].content).proxy, /@203-0-113-5\.nip\.io:8451$/);
});

test('установщик: все протоколы в одном скрипте, домен для Naive ищется сам, порты разные', () => {
  const a = installScript(buildServerPlan({ host: '203.0.113.5' }));
  for (const u of ['photon', 'xray', 'sudoku', 'shadowquic', 'naive']) assert.match(a, new RegExp('quasar-' + u + '\\.service'));
  assert.match(a, /QUASAR_XRAY=\$XRAY/); assert.match(a, /QUASAR_NAIVE=\$NAIVE/); assert.match(a, /QUASAR_NAIVE_DOMAIN=\$ND/);
  assert.match(a, /H="203\.0\.113\.5"; DOM=""/);
  assert.match(a, /\.nip\.io \$D\.sslip\.io/);
  const b = installScript(buildServerPlan({ host: '203.0.113.5', domain: 'vpn.example.com' }));
  assert.match(b, /DOM="vpn\.example\.com"/);
  const ports = Object.values(buildServerPlan({ host: 'h' }).ports); assert.equal(new Set(ports).size, ports.length);
});

test('Sudoku: сервер mihomo и клиент с одним ключом и одинаковыми параметрами', () => {
  const C = require('../lib/cores');
  const plan = buildServerPlan({ host: '203.0.113.5' });
  assert.equal(plan.ports.sudoku, 8452);
  for (const line of ['type: sudoku', `key: "${plan.sudoku.key}"`, 'aead-method: chacha20-poly1305', 'table-type: prefer_ascii', 'mode: legacy', 'MATCH,DIRECT']) assert.ok(plan.sudoku.yaml.includes(line), line);
  assert.ok(!buildItems(plan).some((i) => i.proto === 'sudoku'));                       // только если встал на сервере
  const it = buildItems(plan, undefined, undefined, { sudoku: true }).find((i) => i.proto === 'sudoku');
  assert.equal(it.x.key, plan.sudoku.key);
  const y = C.CORES.mihomo.make(it, 1090).files[0].content;
  for (const k of ['aead-method', 'padding-min', 'padding-max', 'table-type', 'enable-pure-downlink']) {
    const srv = plan.sudoku.yaml.split('\n').find((l) => l.trim().startsWith(k + ':')).trim();
    assert.ok(y.split('\n').some((l) => l.trim() === srv), 'клиент и сервер расходятся в ' + k);
  }
  assert.match(y, /socks-port: 1090/);
  assert.match(installScript(plan), /QUASAR_SUDOKU=\$SUDOKU/);
  const L2 = require('../lib/links');
  assert.deepEqual(L2.unpackBundle(L2.packBundle({ name: 'n', host: 'h', items: [it] })).items[0].x, it.x);
});

test('ShadowQUIC: сервер и клиент согласованы, exe с GitHub ставится без архива', async () => {
  const fs = require('fs'), os = require('os'), path = require('path');
  const C = require('../lib/cores');
  const { installCore } = require('../lib/coreinstall');
  const plan = buildServerPlan({ host: '203.0.113.5' });
  assert.equal(plan.ports.shadowquic, 8453);
  assert.ok(plan.firewall.some((f) => f.port === 8453 && f.proto === 'udp'));
  assert.match(plan.shadowquic.yaml, /addr: "cloudflare\.com:443"/);
  const it = buildItems(plan, undefined, undefined, { shadowquic: true }).find((i) => i.proto === 'shadowquic');
  const y = C.CORES.shadowquic.make(it, 1089).files[0].content;
  assert.match(y, /bind-addr: "127\.0\.0\.1:1089"/);
  assert.ok(y.includes(`password: "${plan.shadowquic.pass}"`) && plan.shadowquic.yaml.includes(`password: "${plan.shadowquic.pass}"`));
  assert.match(y, /server-name: "cloudflare\.com"/);                                  // должен совпадать с jls-upstream на сервере
  assert.match(installScript(plan), /QUASAR_SHADOWQUIC=\$SQ/);
  const appDir = fs.mkdtempSync(path.join(os.tmpdir(), 'q-'));
  await installCore('shadowquic', { appDir,
    getJson: async () => ({ tag_name: 'v0.4.4', assets: [{ name: 'shadowquic-aarch64-windows.exe', browser_download_url: 'https://x/a' }, { name: 'shadowquic-x86_64-windows.exe', browser_download_url: 'https://x/b' }] }),
    getFile: async (u) => Buffer.from('EXE:' + u), extract: async () => { throw new Error('архива быть не должно'); } });
  assert.equal(fs.readFileSync(path.join(appDir, 'bin', 'cores', 'shadowquic', C.exeName('shadowquic')), 'utf8'), 'EXE:https://x/b');
});

test('маскировка Reality: проверка с компьютера, заглушка в конфигах, выбор сервера попадает в ссылки', async () => {
  const R = require('../lib/reality');
  const { deployServer } = require('../lib/deploy');
  const pr = await R.probeFromClient(['www.apple.com', 'bad host', 'dl.google.com', 'www.blocked.example'], {
    probe: async ({ host }) => { if (host === 'www.blocked.example') throw new Error('reset'); return host === 'dl.google.com' ? 20 : 50; } });
  assert.deepEqual(pr.ok, ['dl.google.com', 'www.apple.com']); assert.deepEqual(pr.blocked, ['www.blocked.example']);

  const plan = buildServerPlan({ host: '203.0.113.5', realityCandidates: ['dl.google.com', 'www.apple.com'] });
  const cfg = JSON.stringify(plan.config) + JSON.stringify(plan.xray.cfg);
  assert.ok(cfg.includes('__QUASAR_REALITY__') && !cfg.includes('www.microsoft.com'));
  const sc = installScript(plan);
  assert.match(sc, /for D in dl\.google\.com www\.apple\.com; do/);
  assert.equal((sc.match(/sed "s\/__QUASAR_REALITY__\/\$RS\/g"/g) || []).length, 5);   // sing-box, Xray, Restls, Snell, TLSMirror — один проверенный сайт

  // сервер сообщил выбор → у VLESS и XHTTP в ссылке тот же SNI
  const lines = ['QUASAR_CERT_SHA256=' + 'AB'.repeat(32), 'QUASAR_XRAY=1', 'QUASAR_REALITY_SNI=www.apple.com', 'QUASAR_DONE=1'];
  const r = await deployServer({ host: '203.0.113.5', password: 'x', realityCandidates: ['dl.google.com', 'www.apple.com'] },
    { transport: { run: async (_s, on) => { lines.forEach(on); return 0; } } });
  const v = r.items.filter((i) => i.proto === 'vless');
  assert.equal(v.length, 2); assert.ok(v.every((i) => i.sni === 'www.apple.com'));
  // чужое значение от сервера не принимаем
  const r2 = await deployServer({ host: '203.0.113.5', password: 'x', realityCandidates: ['dl.google.com'] },
    { transport: { run: async (_s, on) => { ['QUASAR_CERT_SHA256=' + 'AB'.repeat(32), 'QUASAR_REALITY_SNI=evil.example', 'QUASAR_DONE=1'].forEach(on); return 0; } } });
  assert.equal(r2.items.find((i) => i.proto === 'vless').sni, 'dl.google.com');
});

test('Mieru, Juicity, Brook: план сервера, скрипт, ответ сервера и ядра клиента', async () => {
  const { deployServer } = require('../lib/deploy');
  const C = require('../lib/cores');
  const { uninstallScript } = require('../lib/uninstall');
  const plan = buildServerPlan({ host: '203.0.113.20', name: 'Т' });
  // Mieru: listener mihomo с рисунком трафика, у клиента свой рисунок
  assert.match(plan.mieru.yaml, /type: mieru/); assert.match(plan.mieru.yaml, /transport: TCP/); assert.match(plan.mieru.yaml, /traffic-pattern: "[A-Za-z0-9+/=]+"/);
  assert.notEqual(plan.mieru.tpServer, plan.mieru.tpClient);
  assert.equal(plan.juicity.cfg.listen, ':' + plan.juicity.port); assert.equal(plan.juicity.cfg.users[plan.juicity.uuid], plan.juicity.pass);
  assert.ok(plan.firewall.some((f) => f.port === plan.juicity.port && f.proto === 'udp'));
  const sc = installScript(plan);
  for (const u of ['quasar-mieru', 'quasar-juicity', 'quasar-brook']) assert.match(sc, new RegExp(u + '\\.service'));
  assert.match(sc, /brook wssserver --domainaddress www\.bing\.com:8457 --password [A-Za-z0-9_-]+ --path \/[A-Za-z0-9]+ --cert/);
  // необязательные порты не валят всю установку, если заняты
  const busyLoop = sc.slice(sc.indexOf('for P in'), sc.indexOf('[ -z "$BUSY" ]'));
  for (const p of [plan.mieru.port, plan.juicity.port, plan.brook.port]) assert.ok(!busyLoop.includes(`"${p}/`), 'порт ' + p + ' не в общей проверке');

  // ответ сервера → профили
  const pem = '-----BEGIN CERTIFICATE-----\n' + 'A'.repeat(64) + '\n' + 'B'.repeat(40) + '==\n-----END CERTIFICATE-----\n';
  const lines = ['QUASAR_CERT_SHA256=' + 'AB'.repeat(32), 'QUASAR_MIERU=1', 'QUASAR_JUICITY_CERT_SHA256=' + 'CD'.repeat(32), 'QUASAR_JUICITY=1',
    'QUASAR_BROOK_CA=' + Buffer.from(pem).toString('base64'), 'QUASAR_BROOK=1', 'QUASAR_DONE=1'];
  const r = await deployServer({ host: '203.0.113.20', password: 'x' }, { transport: { run: async (_s, on) => { lines.forEach(on); return 0; } } });
  const by = (p) => r.items.find((i) => i.proto === p);
  assert.equal(by('mieru').x.transport, 'TCP'); assert.ok(by('mieru').x.tp);
  assert.equal(by('juicity').x.pin, 'CD'.repeat(32));
  assert.equal(by('brook').x.ca, pem);
  // испорченный сертификат Brook и неверный хэш Juicity не принимаем; Mieru=0 — профиля нет
  const bad = ['QUASAR_CERT_SHA256=' + 'AB'.repeat(32), 'QUASAR_MIERU=0', 'QUASAR_JUICITY_CERT_SHA256=zz', 'QUASAR_BROOK_CA=' + Buffer.from('<script>').toString('base64'), 'QUASAR_DONE=1'];
  const r2 = await deployServer({ host: '203.0.113.20', password: 'x' }, { transport: { run: async (_s, on) => { bad.forEach(on); return 0; } } });
  assert.ok(!r2.items.some((i) => ['mieru', 'juicity', 'brook'].includes(i.proto)));
  // в ссылке quasar:// всё переживает упаковку
  const back = L.unpackBundle(r.link).items;
  assert.equal(back.find((i) => i.proto === 'brook').x.ca, pem);

  // ядра клиента
  const mi = C.CORES.mihomo.make(by('mieru'), 1080).files[0].content;
  assert.match(mi, /type: mieru/); assert.match(mi, /traffic-pattern: "/); assert.match(mi, /socks-port: 1080/);
  const jc = JSON.parse(C.CORES.juicity.make(by('juicity'), 1081).files[0].content);
  assert.equal(jc.listen, '127.0.0.1:1081'); assert.equal(jc.pinned_certchain_sha256, Buffer.from('CD'.repeat(32), 'hex').toString('base64'));   // juicity-client читает base64 assert.equal(jc.allow_insecure, false);
  const bk = C.CORES.brook.make(by('brook'), 1082).args;
  assert.deepEqual([bk[0], bk[1], bk[3], bk[4]], ['connect', '--link', '--socks5', '127.0.0.1:1082']);
  const q = new URL(bk[2].replace('brook://', 'http://')).searchParams;
  assert.equal(q.get('ca'), pem); assert.equal(q.get('tlsfingerprint'), 'chrome'); assert.equal(q.get('address'), '203.0.113.20:' + plan.brook.port);
  assert.ok(!q.get('insecure'));
  // снятие с сервера знает о новых службах
  const un = uninstallScript([]);
  for (const u of ['quasar-mieru', 'quasar-juicity', 'quasar-brook']) assert.ok(un.includes(u));
});

test('Restls, Snell, TLSMirror: план сервера, скрипт, ответ сервера и ядра клиента', async () => {
  const { deployServer } = require('../lib/deploy');
  const C = require('../lib/cores');
  const { uninstallScript } = require('../lib/uninstall');
  const plan = buildServerPlan({ host: '203.0.113.21', name: 'Т' });
  // Restls: Shadowsocks 2022-листенер mihomo, сверху JLS (как Reality)
  assert.match(plan.restls.yaml, /type: shadowsocks/); assert.match(plan.restls.yaml, /cipher: 2022-blake3-aes-128-gcm/);
  assert.match(plan.restls.yaml, /jls-config:\n\s+enable: true/); assert.match(plan.restls.yaml, /dest: "__QUASAR_REALITY__:443"/); assert.match(plan.restls.yaml, /sni: "__QUASAR_REALITY__"/); assert.doesNotMatch(plan.restls.yaml, /res-tls/);   // сайт подставит сервер при установке
  // Snell — с ShadowTLS v3 (с Restls провайдер его распознавал)
  assert.match(plan.snell.yaml, /type: snell/); assert.match(plan.snell.yaml, /version: 4/);
  assert.match(plan.snell.yaml, /shadow-tls:\n\s+enable: true\n\s+version: 3/); assert.match(plan.snell.yaml, /users:\n\s+- name: quasar\n\s+password: "[^"]+"/);   // mihomo без users не поднимает вход ShadowTLS v3 assert.match(plan.snell.yaml, /dest: "__QUASAR_REALITY__:443"/); assert.doesNotMatch(plan.snell.yaml, /res-tls/);
  assert.doesNotMatch(plan.tlsmirror.yaml, /transport-layer-padding|sequence-watermarking|explicit-nonce/);   // TLSMirror — базовый режим
  // TLSMirror: VMess + tlsmirror-config
  assert.match(plan.tlsmirror.yaml, /type: vmess/); assert.match(plan.tlsmirror.yaml, /tlsmirror-config:/);
  assert.match(plan.tlsmirror.yaml, /primary-key: "[A-Za-z0-9+/=]+"/); assert.equal(Buffer.from(plan.tlsmirror.primaryKey, 'base64').length, 32);
  const sc = installScript(plan);
  for (const u of ['quasar-restls', 'quasar-snell', 'quasar-tlsmirror']) assert.match(sc, new RegExp(u + '\\.service'));
  // необязательные порты не валят всю установку, если заняты
  const busyLoop = sc.slice(sc.indexOf('for P in'), sc.indexOf('[ -z "$BUSY" ]'));
  for (const p of [plan.restls.port, plan.snell.port, plan.tlsmirror.port]) assert.ok(!busyLoop.includes(`"${p}/`), 'порт ' + p + ' не в общей проверке');

  // ответ сервера → профили
  const lines = ['QUASAR_CERT_SHA256=' + 'AB'.repeat(32), 'QUASAR_REALITY_SNI=www.icloud.com', 'QUASAR_RESTLS=1', 'QUASAR_SNELL=1', 'QUASAR_TLSMIRROR=1', 'QUASAR_DONE=1'];
  const r = await deployServer({ host: '203.0.113.21', password: 'x' }, { transport: { run: async (_s, on) => { lines.forEach(on); return 0; } } });
  const by = (p) => r.items.find((i) => i.proto === p);
  assert.equal(by('restls').x.site, 'www.icloud.com'); assert.equal(by('snell').x.site, 'www.icloud.com'); assert.equal(by('tlsmirror').x.site, 'www.icloud.com');   // сайт, выбранный сервером assert.ok(by('snell').x.psk); assert.ok(by('tlsmirror').x.primaryKey);
  // выключенные протоколы (0) — профиля нет
  const off = ['QUASAR_CERT_SHA256=' + 'AB'.repeat(32), 'QUASAR_RESTLS=0', 'QUASAR_SNELL=0', 'QUASAR_TLSMIRROR=0', 'QUASAR_DONE=1'];
  const r2 = await deployServer({ host: '203.0.113.21', password: 'x' }, { transport: { run: async (_s, on) => { off.forEach(on); return 0; } } });
  assert.ok(!r2.items.some((i) => ['restls', 'snell', 'tlsmirror'].includes(i.proto)));
  // в ссылке quasar:// всё переживает упаковку
  const back = L.unpackBundle(r.link).items;
  assert.equal(back.find((i) => i.proto === 'tlsmirror').x.primaryKey, by('tlsmirror').x.primaryKey);

  // ядра клиента
  const rt = C.CORES.mihomo.make(by('restls'), 1083).files[0].content;
  assert.match(rt, /type: ss/); assert.match(rt, /plugin: jls/); assert.match(rt, /username: "quasar"/); assert.match(rt, /client-fingerprint: chrome/); assert.match(rt, /socks-port: 1083/);
  // старый профиль Restls (до переустановки) — по-прежнему res-tls
  const rtOld = C.CORES.mihomo.make({ ...by('restls'), x: { ...by('restls').x, obfs: undefined } }, 1083).files[0].content;
  assert.match(rtOld, /plugin: restls/); assert.match(rtOld, /version-hint: "tls13"/);
  const sn = C.CORES.mihomo.make(by('snell'), 1084).files[0].content;
  assert.match(sn, /type: snell/); assert.match(sn, /mode: shadow-tls/); assert.match(sn, /version: 3/);
  // старый профиль Snell (до переустановки) по-прежнему с Restls
  assert.match(C.CORES.mihomo.make({ ...by('snell'), x: { ...by('snell').x, obfs: undefined } }, 1084).files[0].content, /mode: restls/);
  const tm = C.CORES.mihomo.make(by('tlsmirror'), 1085).files[0].content;
  assert.match(tm, /type: vmess/); assert.match(tm, /tlsmirror-opts:/); assert.match(tm, new RegExp('primary-key: "' + by('tlsmirror').x.primaryKey.replace(/[+/=]/g, '\\$&') + '"'));
  // снятие с сервера знает о новых службах
  const un = uninstallScript([]);
  for (const u of ['quasar-restls', 'quasar-snell', 'quasar-tlsmirror']) assert.ok(un.includes(u));
});

test('Mieru traffic pattern: protobuf по номерам полей mieru', () => {
  const M = require('../lib/mieru');
  // эталон: строка, которую официальный декодер mieru v3.39.0 разобрал как
  // seed=5 unlockAll tcpFragment{enable,10} nonce{PRINTABLE_SUBSET,3,9} padding{255,0} lowEntropy{MODE_56, ROTATE_LEFT_15}
  const b = M.encodeTrafficPattern({ seed: 5, unlockAll: true, tcpFragment: { enable: true, maxSleepMs: 10 }, nonce: { type: 2, minLen: 3, maxLen: 9 }, padding: { maxMiddle: 255, maxEnd: 0 }, lowEntropy: { mode: 4, rotation: 240 } });
  assert.equal(Buffer.from(b, 'base64').toString('hex'), '080510011a04080110' + '0a' + '2206080218032009' + '2a0508ff011000' + '3205080410f001');
  const p = M.quasarPattern(() => Buffer.from([0, 0, 0, 7, 10, 20]));
  assert.equal(p.nonce.type, M.NONCE.PRINTABLE); assert.equal(p.lowEntropy.mode, M.LOW_ENTROPY.M48); assert.equal(p.seed, 7);
});

test('Trojan и AnyTLS за Reality: на сервере настоящий сайт вместо самодельного сертификата, ссылка и клиент совпадают', () => {
  const M = require('../index'), CC = require('../lib/clientconf');
  const plan = M.buildServerPlan({ host: '203.0.113.30', name: 'R' });
  const items = M.buildItems(plan, 'AB'.repeat(32), undefined, { realitySni: 'www.apple.com' });
  for (const proto of ['trojan', 'anytls']) {
    const srv = plan.config.inbounds.find((i) => i.type === proto);
    assert.equal(srv.tls.reality.enabled, true); assert.equal(srv.tls.certificate_path, undefined);   // самодельного сертификата нет
    assert.equal(srv.tls.server_name, '__QUASAR_REALITY__'); assert.equal(srv.tls.reality.handshake.server, '__QUASAR_REALITY__');
    const it = items.find((i) => i.proto === proto);
    assert.match(it.uri, /security=reality/); assert.match(it.uri, /pbk=/); assert.match(it.uri, /fp=chrome/);
    const back = M.importText(M.packBundle({ name: 'R', host: '203.0.113.30', items })).items.find((i) => i.proto === proto);
    const ob = CC.outboundFor(back);
    assert.equal(ob.tls.server_name, 'www.apple.com'); assert.equal(ob.tls.utls.fingerprint, 'chrome');
    assert.equal(ob.tls.reality.public_key, plan.secrets.reality.publicKey);
    assert.equal(ob.tls.reality.short_id, srv.tls.reality.short_id[0]);
    assert.equal(ob.tls.insecure, undefined);
  }
  // свои short_id у каждого протокола
  const ids = new Set(['vless', 'trojan', 'anytls'].map((t) => plan.config.inbounds.find((i) => i.type === t).tls.reality.short_id[0]));
  assert.equal(ids.size, 3);
  // старые ссылки (обычный TLS) по-прежнему работают
  const old = M.parseLink('trojan://pw@203.0.113.30:443?security=tls&sni=x.example&allowInsecure=1#o');
  assert.equal(CC.outboundFor(old).tls.insecure, true); assert.equal(CC.outboundFor(old).tls.reality, undefined);
});
