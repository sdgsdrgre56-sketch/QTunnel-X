'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const http = require('http');
const C = require('../lib/cores');
const { installCore } = require('../lib/coreinstall');
const { buildClientConfig } = require('../lib/clientconf');
const L = require('../lib/links');
const { createApp } = require('../server');

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'q-'));

test('адаптеры: конфиги ядер собираются из данных сервера', () => {
  const naive = C.CORES.naive.make({ host: 'h.example', port: 443, x: { username: 'u@x', password: 'p w' } }, 1081);
  const cfg = JSON.parse(naive.files[0].content);
  assert.equal(cfg.listen, 'socks://127.0.0.1:1081');
  assert.equal(cfg.proxy, 'https://u%40x:p%20w@h.example:443');
  const xray = JSON.parse(C.CORES.xray.make({ host: 'h', port: 443, uuid: 'U', sni: 's', publicKey: 'K', shortId: 'a', transport: 'xhttp', path: '/p' }, 1082).files[0].content);
  assert.equal(xray.outbounds[0].streamSettings.network, 'xhttp');
  assert.equal(xray.inbounds[0].port, 1082);
  const sq = C.CORES.shadowquic.make({ host: 'h', port: 443, x: { username: 'u', password: 'p', sni: 'd.com' } }, 1083).files[0].content;
  assert.match(sq, /bind-addr: "127.0.0.1:1083"/);
  assert.throws(() => C.CORES.usque.make({}, 1, { dataDir: tmp() }), /не зарегистрирован/);
  assert.throws(() => C.CORES.naive.makeItem({ host: 'a', port: 443, username: '', password: 'x' }), /Логин/);
  assert.equal(C.adapterFor({ proto: 'vless', transport: 'xhttp' }).id, 'xray');
  assert.equal(C.adapterFor({ proto: 'vless' }), null);
});

test('ссылки: серверы внешних ядер и XHTTP переживают единую ссылку', () => {
  const items = [
    { proto: 'naive', name: 'N', host: 'h', port: 443, x: { username: 'u', password: 'p' } },
    { proto: 'warp', name: 'W', host: 'engage.cloudflareclient.com', port: 443, x: {} },
    L.parseLink('vless://U@h:443?type=xhttp&path=%2Fp&mode=auto&security=reality&sni=s&pbk=K&sid=a#X'),
  ];
  assert.equal(items[2].transport, 'xhttp');
  const back = L.unpackBundle(L.packBundle({ name: 'n', host: 'h', items })).items;
  assert.deepEqual(back[0].x, { username: 'u', password: 'p' });
  assert.equal(back[1].proto, 'warp');
  assert.equal(back[2].transport, 'xhttp'); assert.equal(back[2].path, '/p');
  assert.ok(!L.toSubscription(items).includes('naive'));   // в обычную подписку эти протоколы не попадают
});

test('sing-box ходит к внешнему ядру как к socks, свой трафик ядра не заворачивает в TUN', () => {
  const c = buildClientConfig({ proto: 'naive', host: 'h', port: 443, x: {} }, { tun: true, external: { port: 5555, procName: 'naive.exe' } });
  assert.deepEqual(c.outbounds[0], { type: 'socks', tag: 'proxy', server: '127.0.0.1', server_port: 5555, version: '5' });
  assert.ok(c.route.rules.some((r) => r.process_name && r.process_name[0] === 'naive.exe' && r.outbound === 'direct'));
});

test('ExtCore: запускает ядро, ждёт порт, останавливает', async () => {
  const appDir = tmp(), dataDir = tmp();
  const fake = path.join(appDir, 'fake-naive'); 
  fs.writeFileSync(fake, `#!/usr/bin/env node
const cfg = JSON.parse(require('fs').readFileSync(process.argv[2], 'utf8'));
const port = Number(cfg.listen.split(':').pop());
require('net').createServer((s) => s.end()).listen(port, '127.0.0.1');
`, { mode: 0o755 });
  process.env.QUASAR_CORE_NAIVE = fake;
  try {
    const ext = new C.ExtCore({ dataDir, appDir });
    const r = await ext.start({ proto: 'naive', host: 'h', port: 443, x: { username: 'u', password: 'p' } }, C.adapterFor({ proto: 'naive' }));
    assert.ok(r.port > 0 && ext.running);
    await ext.stop(); assert.equal(ext.running, false);
    delete process.env.QUASAR_CORE_NAIVE;
    await assert.rejects(ext.start({ proto: 'naive', host: 'h', port: 443, x: { username: 'u', password: 'p' } }, C.adapterFor({ proto: 'naive' })), /не установлено/);
  } finally { delete process.env.QUASAR_CORE_NAIVE; }
});

test('установка ядра: выбирает нужный архив, кладёт exe в bin/cores', async () => {
  const appDir = tmp(); let asked = '';
  const r = await installCore('naive', {
    appDir,
    getJson: async () => ({ tag_name: 'v9', assets: [{ name: 'naiveproxy-v9-linux-x64.tar.xz', browser_download_url: 'https://x/l' }, { name: 'naiveproxy-v9-win-x64.zip', browser_download_url: 'https://x/w.zip' }] }),
    getFile: async (u) => { asked = u; return Buffer.from('zip'); },
    extract: async (zip, dest) => { fs.mkdirSync(path.join(dest, 'naiveproxy-v9-win-x64')); fs.writeFileSync(path.join(dest, 'naiveproxy-v9-win-x64', 'naive'), 'BIN'); },
  });
  assert.equal(asked, 'https://x/w.zip'); assert.equal(r.version, 'v9');
  assert.equal(fs.readFileSync(path.join(appDir, 'bin', 'cores', 'naive', C.exeName('naive')), 'utf8'), 'BIN');
  await assert.rejects(installCore('naive', { appDir, getJson: async () => ({ assets: [] }) }), /нет архива/);
  await assert.rejects(installCore('dnstt', { appDir }), /нельзя скачать/);
});

test('API: ядра в состоянии, сервер WARP/Naive добавляется, неустановленное ядро даёт понятную ошибку', async () => {
  const dataDir = tmp(), appDir = tmp();
  const app = createApp({ dataDir, appDir, token: 't', pollMs: 100000 });
  await app.listen(0);
  const call = async (m, p, b) => { const r = await fetch(app.url().split('?')[0].replace(/\/$/, '') + p, { method: m, headers: { 'X-Quasar-Token': 't', 'Content-Type': 'application/json' }, body: b ? JSON.stringify(b) : undefined }); return { s: r.status, j: await r.json() }; };
  try {
    let r = await call('GET', '/api/state');
    assert.ok(r.j.cores.some((c) => c.id === 'naive' && !c.installed && c.canInstall));
    assert.ok(r.j.cores.find((c) => c.id === 'photon').installed && r.j.cores.find((c) => c.id === 'photon').addable);
    r = await call('POST', '/api/cores/add', { core: 'naive', values: { host: 'h.example', port: 443, username: 'u', password: 'p' } });
    assert.equal(r.j.servers[0].proto, 'naive');
    assert.ok(!JSON.stringify(r.j).includes('"p"'));   // секреты наружу не отдаются
    r = await call('POST', '/api/connect', { id: r.j.servers[0].id });
    assert.equal(r.s, 400); assert.match(r.j.error, /не установлено/);
    r = await call('POST', '/api/warp/register');
    assert.match(r.j.error, /скачай ядро WARP/);
    r = await call('POST', '/api/cores/add', { core: 'singbox', values: {} });
    assert.equal(r.s, 400);
  } finally { await app.close(); }
});

test('juicity: отпечаток из hex переводится в base64 (juicity-client читает base64 первым)', () => {
  const C = require('../lib/cores');
  const hex = 'AB'.repeat(32);
  const cfg = JSON.parse(C.CORES.juicity.make({ host: '1.2.3.4', port: 8456, x: { uuid: 'u', password: 'p', sni: 's', pin: hex } }, 1080).files[0].content);
  assert.equal(Buffer.from(cfg.pinned_certchain_sha256, 'base64').toString('hex').toUpperCase(), hex);
});

test('tlsmirror: в клиенте указан сайт-маска (servername), у старых профилей — www.bing.com', () => {
  const C = require('../lib/cores');
  const mk = (x) => C.CORES.mihomo.make({ proto: 'tlsmirror', host: '1.2.3.4', port: 8460, x }, 1080).files[0].content;
  assert.match(mk({ uuid: 'u', primaryKey: 'k', site: 'www.apple.com' }), /servername: "www\.apple\.com"/);
  assert.match(mk({ uuid: 'u', primaryKey: 'k' }), /servername: "www\.bing\.com"/);
  assert.match(mk({ uuid: 'u', primaryKey: 'k', site: 'bad"\nx: 1' }), /servername: "www\.bing\.com"/);
});
