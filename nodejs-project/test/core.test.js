'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const M = require('../index');
const { buildClientConfig, outboundFor, AD_DOMAINS } = require('../lib/clientconf');
const { Core } = require('../lib/core');
const { tcpPing } = require('../lib/net');

const items = () => M.buildItems(M.buildServerPlan({ host: '203.0.113.5', name: 'T' }), 'AB'.repeat(32)).map((i) => (i.uri ? { ...M.parseLink(i.uri) } : i));

test('для каждого протокола собирается исходящее подключение с нужными полями', () => {
  const byProto = Object.fromEntries(items().map((i) => [i.proto, i]));
  const v = outboundFor(byProto.vless);
  assert.equal(v.type, 'vless'); assert.equal(v.tls.reality.public_key, byProto.vless.publicKey); assert.equal(v.flow, 'xtls-rprx-vision');
  assert.equal(outboundFor(byProto.hysteria2).tls.insecure, true);
  assert.equal(outboundFor(byProto.tuic).uuid, byProto.tuic.uuid);
  assert.equal(outboundFor(byProto.anytls).type, 'anytls');
  assert.equal(outboundFor(byProto.trojan).password, byProto.trojan.password);
  assert.equal(outboundFor(byProto.shadowsocks).method, '2022-blake3-aes-128-gcm');
  const st = outboundFor(byProto.shadowtls);
  assert.equal(st.length, 2);
  assert.equal(st[1].detour, st[0].tag);
  assert.throws(() => outboundFor({ proto: 'vmess' }), /нельзя запустить/);
});

test('hysteria2 с obfs: пароль маскировки переносится в конфиг', () => {
  const item = M.parseLink(M.buildLink({ proto: 'hysteria2', name: 'x', host: 'h.example', port: 8443, password: 'pw', sni: 'h.example', obfsPassword: 'salt' }));
  assert.deepEqual(outboundFor(item).obfs, { type: 'salamander', password: 'salt' });
});

test('конфиг клиента: только локально по умолчанию; в сеть — только с паролем; реклама режется по флагу', () => {
  const it = items()[0];
  const local = buildClientConfig(it, { secret: 's' });
  assert.equal(local.inbounds[0].listen, '127.0.0.1');
  assert.equal(local.inbounds[0].users, undefined);
  assert.equal(local.route.final, 'proxy');
  assert.deepEqual(local.route.rules[0].domain_suffix, AD_DOMAINS);
  assert.equal(local.experimental.clash_api.secret, 's');
  assert.throws(() => buildClientConfig(it, { lan: true }), /пароль/);
  const lan = buildClientConfig(it, { lan: true, lanPass: 'p', adblock: false });
  assert.equal(lan.inbounds[0].listen, '127.0.0.1');                              // свой вход приложения остаётся локальным и без пароля
  assert.equal(lan.inbounds[0].users, undefined);
  const lin = lan.inbounds.find((i) => i.tag === 'lan-in');
  assert.equal(lin.listen, '0.0.0.0'); assert.equal(lin.listen_port, 10810);
  assert.deepEqual(lin.users, [{ username: 'quasar', password: 'p' }]);
  assert.ok(lan.outbounds.some((o) => o.tag === 'direct'));
  // для PS4: без пароля, но чужих (не из домашней сети) ядро отклоняет первым правилом
  const ps4 = buildClientConfig(it, { lan: true, lanAuth: false, adblock: false });
  assert.equal(ps4.inbounds.find((i) => i.tag === 'lan-in').users, undefined);
  const guard = ps4.route.rules[0];
  assert.equal(guard.type, 'logical'); assert.equal(guard.mode, 'and'); assert.equal(guard.action, 'reject');
  assert.deepEqual(guard.rules[0], { inbound: ['lan-in'] });
  assert.equal(guard.rules[1].invert, true); assert.ok(guard.rules[1].source_ip_cidr.includes('192.168.0.0/16'));
  const one = buildClientConfig(it, { lan: true, lanAuth: false, lanDevice: '192.168.1.50', adblock: false });
  assert.deepEqual(one.route.rules[0].rules[1].source_ip_cidr, ['192.168.1.50/32']);   // только эта приставка
  assert.throws(() => buildClientConfig(it, { lan: true, lanAuth: false, lanPort: 10808 }), /отличаться/);
});

function fakeSingbox(dir, { crash = false } = {}) {
  const js = path.join(dir, 'fake.js');
  fs.writeFileSync(js, `
    const fs=require('fs'),net=require('net');
    const cfg=JSON.parse(fs.readFileSync(process.argv[process.argv.indexOf('-c')+1],'utf8'));
    if(${crash}){console.error('FATAL bad config');process.exit(3);}
    net.createServer(s=>s.end()).listen(cfg.inbounds[0].listen_port,'127.0.0.1',()=>console.log('started'));
    process.on('SIGTERM',()=>process.exit(0));`);
  const sh = path.join(dir, 'fake-sing-box');
  fs.writeFileSync(sh, `#!/bin/sh\nexec node "${js}" "$@"\n`, { mode: 0o755 });
  return sh;
}

const freePort = () => new Promise((r) => { const s = require('node:net').createServer().listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => r(p)); }); });

test('ядро: запускается, порт открывается, останавливается; конфиг на диске не читается чужими', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'quasar-core-'));
  const core = new Core({ dataDir: dir, appDir: dir, exe: fakeSingbox(dir) });
  const port = await freePort();
  const st = await core.start('id1', buildClientConfig(items()[0], { mixedPort: port }), { mixedPort: port, apiPort: port + 1, secret: 'x' });
  assert.equal(st.running, true);
  assert.equal(st.secret, undefined);
  assert.notEqual(await tcpPing('127.0.0.1', port, 500), null);
  if (process.platform !== 'win32') assert.equal(fs.statSync(path.join(dir, 'run.json')).mode & 0o077, 0);
  await core.stop();
  assert.equal(core.running, false);
  assert.equal(await tcpPing('127.0.0.1', port, 300), null);
});

test('ядро: если упало при старте — ошибка с последними строками журнала; нет файла — подсказка', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'quasar-core-'));
  const port = await freePort();
  const bad = new Core({ dataDir: dir, appDir: dir, exe: fakeSingbox(dir, { crash: true }) });
  await assert.rejects(bad.start('i', buildClientConfig(items()[0], { mixedPort: port }), { mixedPort: port, apiPort: port + 1, secret: '' }), /не запустилось.*bad config/);
  const none = new Core({ dataDir: dir, appDir: path.join(dir, 'nope') });
  const saved = process.env.PATH; process.env.PATH = '';
  try { await assert.rejects(none.start('i', {}, { mixedPort: port }), /start\.bat/); } finally { process.env.PATH = saved; }
});

// Windows: прежний TUN-адаптер ещё занят — ядро открывает порт, потом падает с «create adapter». Квазар должен сам запустить его снова.
function flakyTunSingbox(dir) {
  const js = path.join(dir, 'flaky.js'), mark = path.join(dir, 'runs.txt');
  fs.writeFileSync(js, `
    const fs=require('fs'),net=require('net');
    const cfg=JSON.parse(fs.readFileSync(process.argv[process.argv.indexOf('-c')+1],'utf8'));
    const n=(fs.existsSync(${JSON.stringify(mark)})?Number(fs.readFileSync(${JSON.stringify(mark)},'utf8')):0)+1; fs.writeFileSync(${JSON.stringify(mark)},String(n));
    const srv=net.createServer(s=>s.end()).listen(cfg.inbounds[0].listen_port,'127.0.0.1');
    if(n===1) setTimeout(()=>{console.error('FATAL[0015] start service: start inbound: start inbound/tun[tun-in]: configure tun interface: (create adapter: Cannot create a file when that file already exists. | open existing adapter: Element not found.)');process.exit(1);},300);
    process.on('SIGTERM',()=>process.exit(0));`);
  const sh = path.join(dir, 'flaky-sing-box');
  fs.writeFileSync(sh, `#!/bin/sh\nexec node "${js}" "$@"\n`, { mode: 0o755 });
  return { sh, mark };
}

test('ядро: занятый TUN-адаптер — перезапускается само, подключение не теряется и не считается упавшим', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'quasar-core-'));
  const { sh, mark } = flakyTunSingbox(dir);
  const core = new Core({ dataDir: dir, appDir: dir, exe: sh });
  const port = await freePort();
  let exits = 0; core.on('exit', () => exits++);
  await core.start('id1', { inbounds: [{ type: 'mixed', listen_port: port }, { type: 'tun' }] }, { mixedPort: port, apiPort: port + 1, secret: '' });
  await new Promise((r) => setTimeout(r, 1200));
  assert.equal(core.respawning, true);           // упало и ждёт перезапуска
  assert.equal(core.state.running, true);        // для приложения подключение не пропало
  assert.equal(exits, 0);                        // раздача и системный прокси не сбрасываются
  await new Promise((r) => setTimeout(r, 3500));
  assert.equal(fs.readFileSync(mark, 'utf8'), '2');
  assert.equal(core.running, true);
  assert.notEqual(await tcpPing('127.0.0.1', port, 500), null);
  assert.ok(core.logs.some((l) => /TUN-адаптер/.test(l)));
  await core.stop();
  assert.equal(core.state.running, false);
});

test('ядро: остановка, пока ждёт перезапуска из-за TUN, — сразу и без повторного запуска', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'quasar-core-'));
  const { sh, mark } = flakyTunSingbox(dir);
  const core = new Core({ dataDir: dir, appDir: dir, exe: sh });
  const port = await freePort();
  await core.start('id1', { inbounds: [{ type: 'mixed', listen_port: port }, { type: 'tun' }] }, { mixedPort: port, apiPort: port + 1, secret: '' });
  await new Promise((r) => setTimeout(r, 1000));
  const t0 = Date.now(); await core.stop();
  assert.ok(Date.now() - t0 < 500);
  await new Promise((r) => setTimeout(r, 3500));
  assert.equal(fs.readFileSync(mark, 'utf8'), '1');   // второй раз не запускалось
  assert.equal(core.state.running, false);
});

test('ядро: без TUN падение не перезапускается (настоящая ошибка видна сразу)', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'quasar-core-'));
  const { sh, mark } = flakyTunSingbox(dir);
  const core = new Core({ dataDir: dir, appDir: dir, exe: sh });
  const port = await freePort();
  await core.start('id1', { inbounds: [{ type: 'mixed', listen_port: port }] }, { mixedPort: port, apiPort: port + 1, secret: '' });
  await new Promise((r) => setTimeout(r, 1500));
  assert.equal(core.state.running, false);
  assert.equal(fs.readFileSync(mark, 'utf8'), '1');
});
