'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const net = require('node:net');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const M = require('../index');
const { createApp } = require('../server');
const { Core } = require('../lib/core');
const NET = require('../lib/net');

function fakeSingbox(dir) {
  const js = path.join(dir, 'fake.js');
  fs.writeFileSync(js, `
    const fs=require('fs'),net=require('net');
    const cfg=JSON.parse(fs.readFileSync(process.argv[process.argv.indexOf('-c')+1],'utf8'));
    fs.writeFileSync(process.argv[process.argv.indexOf('-c')+1]+'.seen','1');
    net.createServer(s=>s.end()).listen(cfg.inbounds[0].listen_port,'127.0.0.1');
    require('http').createServer((q,r)=>{ if(q.headers.authorization!=='Bearer '+cfg.experimental.clash_api.secret){r.statusCode=401;return r.end('{}');}
      r.end(JSON.stringify({downloadTotal:5000,uploadTotal:700,connections:[{metadata:{sourceIP:'192.168.137.12',host:'netflix.com',destinationPort:'443'},chains:['proxy'],upload:10,download:20}]})); })
      .listen(Number(cfg.experimental.clash_api.external_controller.split(':')[1]),'127.0.0.1');
    process.on('SIGTERM',()=>process.exit(0));`);
  const sh = path.join(dir, 'fake-sing-box');
  fs.writeFileSync(sh, `#!/bin/sh\nexec node "${js}" "$@"\n`, { mode: 0o755 });
  return sh;
}
const freePort = () => new Promise((r) => { const s = net.createServer().listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => r(p)); }); });

async function boot() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'quasar-app-'));
  const app = createApp({ dataDir: dir, token: 'tok123', core: new Core({ dataDir: dir, appDir: dir, exe: fakeSingbox(dir) }), pollMs: 100000 });
  app.deps.realityProbe = async ({ host }) => 20 + (host.length % 7);   // без настоящей сети: проверка сайтов маскировки в тестах мгновенная
  const port = await app.listen(0);
  app.store.data.settings.mixedPort = await freePort();
  app.store.data.settings.apiPort = await freePort();
  const call = async (method, p, body, headers = {}) => {
    const r = await fetch(`http://127.0.0.1:${port}${p}`, { method, headers: { 'X-Quasar-Token': 'tok123', 'Content-Type': 'application/json', ...headers }, body: body ? JSON.stringify(body) : undefined });
    return { status: r.status, json: await r.json().catch(() => null) };
  };
  return { app, port, dir, call };
}
const bundle = () => { const plan = M.buildServerPlan({ host: '127.0.0.1', name: 'Т' }); return M.packBundle({ name: 'Т', host: '127.0.0.1', items: M.buildItems(plan, 'AB'.repeat(32)) }); };

test('защита: без токена 401, чужой Host и чужой Origin отвергаются, страница отдаётся с CSP', async () => {
  const { app, port, call } = await boot();
  try {
    assert.equal((await call('GET', '/api/state', null, { 'X-Quasar-Token': 'bad' })).status, 401);
    const evil = await new Promise((res) => http.get({ host: '127.0.0.1', port, path: '/api/state', headers: { Host: 'evil.example', 'X-Quasar-Token': 'tok123' } }, (r) => { r.resume(); res(r.statusCode); }));
    assert.equal(evil, 403);
    assert.equal((await call('GET', '/api/state', null, { Origin: 'http://evil.example' })).status, 403);
    const page = await fetch(`http://127.0.0.1:${port}/`);
    assert.equal(page.status, 200);
    assert.match(page.headers.get('content-security-policy'), /script-src 'self'/);
    assert.equal((await fetch(`http://127.0.0.1:${port}/../server.js`)).status, 404);
    assert.equal((await fetch(`http://127.0.0.1:${port}/lib/store.js`)).status, 404);
  } finally { await app.close(); }
});

test('импорт единой ссылки: 7 протоколов в списке, ключи в интерфейс не отдаются', async () => {
  const { app, call } = await boot();
  try {
    const r = await call('POST', '/api/import', { text: bundle() });
    assert.equal(r.json.added, 8);
    assert.equal(r.json.state.servers.length, 8);
    const dump = JSON.stringify(r.json.state);
    const sec = app.store.data.servers.flatMap((s) => [s.uuid, s.password, s.publicKey, s.shortId].filter(Boolean));
    assert.ok(sec.length > 5);
    for (const s of sec) assert.ok(!dump.includes(s), 'утечка секрета в ответе');
    const before = app.store.data.servers.find((x) => x.proto === 'vless').uuid;
    assert.equal((await call('POST', '/api/import', { text: bundle() })).json.added, 0);   // тот же сервер: записи обновляются, а не дублируются
    assert.equal(app.store.data.servers.length, 8);
    assert.notEqual(app.store.data.servers.find((x) => x.proto === 'vless').uuid, before, 'ключи должны обновиться');
    assert.equal((await call('POST', '/api/import', { text: 'мусор' })).status, 400);
    assert.equal((await call('POST', '/api/import', { text: '' })).json.error, 'Пусто: вставь ссылку');
  } finally { await app.close(); }
});

test('пинг: для UDP-протоколов берётся TCP-порт соседа по тому же серверу', async () => {
  const { app, call } = await boot();
  const srv = net.createServer((s) => s.end());
  const tcpPort = await new Promise((r) => srv.listen(0, '127.0.0.1', () => r(srv.address().port)));
  try {
    const plan = M.buildServerPlan({ host: '127.0.0.1', ports: { vless: tcpPort } });
    app.store.addServers(M.buildItems(plan, 'AB'.repeat(32)).map((i) => (i.uri ? M.parseLink(i.uri) : i)), 'x');
    const r = await call('POST', '/api/ping', {});
    const by = Object.fromEntries(r.json.servers.map((s) => [s.proto, s]));
    assert.ok(by.vless.ping.ms >= 1);
    assert.ok(by.hysteria2.ping.ms >= 1, 'UDP-сервер должен получить пинг через TCP-соседа');
    assert.equal(by.hysteria2.ping.via, 'tcp:' + tcpPort);
  } finally { srv.close(); await app.close(); }
});

test('подключение: ядро стартует, настройки применяются перезапуском, трафик считается, отключение работает', async () => {
  const { app, call, dir } = await boot();
  try {
    const id = (await call('POST', '/api/import', { text: bundle() })).json.state.servers[0].id;
    const c = await call('POST', '/api/connect', { id });
    assert.equal(c.json.core.running, true);
    assert.equal(c.json.core.itemId, id);
    const cfg = JSON.parse(fs.readFileSync(path.join(dir, 'run.json'), 'utf8'));
    assert.equal(cfg.inbounds[0].listen, '127.0.0.1');
    const s = await call('POST', '/api/settings', { lan: true });
    assert.equal(s.json.restarted, true);
    const cfg2 = JSON.parse(fs.readFileSync(path.join(dir, 'run.json'), 'utf8'));
    assert.equal(cfg2.inbounds.find((i) => i.tag === 'lan-in').listen, '0.0.0.0');
    assert.ok(s.json.state.lan.pass && s.json.state.lan.user === 'quasar' && s.json.state.lan.port === 10810 && s.json.state.lan.auth === true);
    // режим для PS4: без пароля и только одна приставка; неверный IP — ошибка
    const s2 = await call('POST', '/api/settings', { lanAuth: false, lanDevice: '192.168.1.50' });
    assert.equal(s2.json.restarted, true);
    const cfg3 = JSON.parse(fs.readFileSync(path.join(dir, 'run.json'), 'utf8'));
    assert.equal(cfg3.inbounds.find((i) => i.tag === 'lan-in').users, undefined);
    assert.deepEqual(cfg3.route.rules[0].rules[1].source_ip_cidr, ['192.168.1.50/32']);
    assert.equal((await call('POST', '/api/settings', { lanDevice: '999.1.1.1' })).status, 400);
    assert.equal((await call('POST', '/api/settings', { lanPort: app.store.data.settings.mixedPort })).status, 400);
    await app.pollOnce();
    const st = (await call('GET', '/api/state')).json;
    assert.equal(st.usage.session.down, 5000);
    assert.equal(st.usage.today.up, 700);
    await app.pollOnce();   // те же накопительные итоги — повторно не прибавляется
    assert.equal((await call('GET', '/api/state')).json.usage.session.down, 5000);
    const t = (await call('GET', '/api/traffic')).json.connections;
    assert.deepEqual(t[0], { src: '192.168.137.12', dst: 'netflix.com:443', route: 'proxy', up: 10, down: 20, fromLan: false, blocked: false, out: 'proxy' });
    const d = await call('POST', '/api/disconnect');
    assert.equal(d.json.core.running, false);
    assert.equal((await call('POST', '/api/connect', { id: 'нет' })).status, 400);
  } finally { await app.close(); }
});

test('сайты для пинга: проверка адреса, добавление и удаление; скины из списка', async () => {
  const { app, call } = await boot();
  try {
    assert.equal((await call('POST', '/api/sites', { host: 'not a host' })).status, 400);
    const r = await call('POST', '/api/sites', { host: 'https://Example.com/path' });
    assert.ok(r.json.sites.includes('example.com'));
    assert.ok(!(await call('POST', '/api/sites/delete', { host: 'example.com' })).json.sites.includes('example.com'));
    assert.equal((await call('POST', '/api/settings', { skin: 'ocean' })).json.state.settings.skin, 'ocean');
    assert.equal((await call('POST', '/api/settings', { skin: 'rainbow' })).status, 400);
  } finally { await app.close(); }
});

test('установка на сервер: данные проверяются, ошибка и успех попадают в состояние, пароль нигде не остаётся', async () => {
  const { app, call, dir } = await boot();
  try {
    assert.equal((await call('POST', '/api/deploy', { host: 'bad host!', password: 'x' })).status, 400);
    assert.equal((await call('POST', '/api/deploy', { host: '203.0.113.5' })).status, 400);
    let seen;
    app.deps.deployServer = async (params, d) => { seen = params; d.onLog('шаг 1'); return { link: bundle() }; };
    await call('POST', '/api/deploy', { host: '203.0.113.5', port: 22, username: 'root', password: 'секретный-пароль' });
    await new Promise((r) => setTimeout(r, 50));
    const st = (await call('GET', '/api/state')).json;
    assert.equal(st.deploy.running, false);
    assert.equal(st.deploy.error, '');
    assert.ok(st.deploy.link.startsWith('quasar://'));
    assert.equal(st.servers.length, 8);
    assert.equal(seen.password, undefined, 'пароль должен быть обнулён после установки');
    app.store.save();
    for (const f of fs.readdirSync(dir)) assert.ok(!fs.readFileSync(path.join(dir, f), 'utf8').includes('секретный-пароль'));
    app.deps.deployServer = async () => { throw new Error('Порты заняты'); };
    await call('POST', '/api/deploy', { host: '203.0.113.5', password: 'x' });
    await new Promise((r) => setTimeout(r, 50));
    assert.match((await call('GET', '/api/state')).json.deploy.error, /Порты заняты/);
  } finally { await app.close(); }
});

test('прокси с логином: замер через него без логина отвергается, с логином проходит', async () => {
  const web = net.createServer((s) => s.end());
  const wp = await new Promise((r) => web.listen(0, '127.0.0.1', () => r(web.address().port)));
  const proxy = net.createServer((s) => { s.once('data', (d) => { const ok = /Proxy-Authorization: Basic cXVhc2FyOnB3/.test(d.toString()); s.write(ok ? 'HTTP/1.1 200 OK\r\n\r\n' : 'HTTP/1.1 407 Proxy Authentication Required\r\n\r\n'); if (!ok) s.end(); }); });
  const pp = await new Promise((r) => proxy.listen(0, '127.0.0.1', () => r(proxy.address().port)));
  try {
    await assert.rejects(NET.connectViaProxy(pp, 'x.example', wp), /407/);
    const sock = await NET.connectViaProxy(pp, 'x.example', wp, { auth: 'quasar:pw' });
    sock.destroy();
  } finally { web.close(); proxy.close(); }
});

// ---------- много серверов ----------
const bundleFor = (host, name, port) => {
  const plan = M.buildServerPlan({ host, name: name || host, ports: port ? { vless: port } : undefined });
  return M.packBundle({ name: name || host, host, items: M.buildItems(plan, 'AB'.repeat(32)) });
};
const waitDeploy = async (call) => { for (let i = 0; i < 80; i++) { const d = (await call('GET', '/api/state')).json.deploy; if (!d.running) return d; await new Promise((r) => setTimeout(r, 25)); } throw new Error('установка не завершилась'); };
const srv = (n, extra) => ({ host: `10.0.0.${n}`, port: 22, username: 'root', password: 'пароль' + n, name: 'Сервер ' + n, ...extra });

test('пакетная установка: до 10 серверов, сбой одного не мешает остальным, общая ссылка собирает удачные', async () => {
  const { app, call } = await boot();
  try {
    const seen = [];
    app.deps.deployServer = async (params, d) => {
      seen.push(params);
      await new Promise((r) => setTimeout(r, 10));
      if (params.host === '10.0.0.2') throw new Error('Порты заняты');
      d.onLog('ок ' + params.host);
      return { link: bundleFor(params.host, params.name) };
    };
    const r = await call('POST', '/api/deploy', { servers: [srv(1), srv(2), srv(3)] });
    assert.equal(r.status, 200);
    const d = await waitDeploy(call);
    assert.deepEqual(d.servers.map((x) => x.status), ['ok', 'error', 'ok']);
    assert.match(d.servers[1].error, /Порты заняты/);
    assert.equal(d.added, 16);
    const st = (await call('GET', '/api/state')).json;
    assert.equal(st.servers.length, 16);
    assert.deepEqual([...new Set(st.servers.map((x) => x.group))].sort(), ['Сервер 1', 'Сервер 3']);
    const all = M.importText(d.link);
    assert.equal(all.items.length, 16);
    assert.deepEqual([...new Set(all.items.map((x) => x.host))].sort(), ['10.0.0.1', '10.0.0.3']);
    for (const p of seen) assert.equal(p.password, undefined, 'пароль должен быть обнулён');
    for (const f of fs.readdirSync(app.store.dir)) assert.ok(!/пароль\d/.test(fs.readFileSync(path.join(app.store.dir, f), 'utf8')));
  } finally { await app.close(); }
});

test('пакетная установка: ровно 10 серверов проходит, 11 и повтор адреса отвергаются понятной ошибкой', async () => {
  const { app, call } = await boot();
  try {
    app.deps.deployServer = async (params) => ({ link: bundleFor(params.host, params.name) });
    const eleven = Array.from({ length: 11 }, (_, i) => srv(i + 1));
    assert.match((await call('POST', '/api/deploy', { servers: eleven })).json.error, /от 1 до 10/);
    assert.match((await call('POST', '/api/deploy', { servers: [srv(1), srv(1)] })).json.error, /Сервер 2.*дважды/);
    assert.match((await call('POST', '/api/deploy', { servers: [srv(1), srv(2, { password: '' })] })).json.error, /Сервер 2.*пароль/);
    assert.equal((await call('POST', '/api/deploy', { servers: [] })).status, 400);
    const ten = Array.from({ length: 10 }, (_, i) => srv(i + 1));
    assert.equal((await call('POST', '/api/deploy', { servers: ten })).status, 200);
    const d = await waitDeploy(call);
    assert.equal(d.servers.filter((x) => x.status === 'ok').length, 10);
    assert.equal((await call('GET', '/api/state')).json.servers.length, 80);
    // единая ссылка на все 10 серверов (70 протоколов) собирается и разбирается обратно, повторный импорт ничего не дублирует
    const ex = await call('POST', '/api/export', {});
    assert.equal(ex.json.count, 80); assert.equal(ex.json.hosts, 10);
    assert.equal(M.importText(ex.json.link).items.length, 80);
    assert.equal((await call('POST', '/api/import', { text: ex.json.link })).json.added, 0);
    const one = await call('POST', '/api/export', { host: '10.0.0.4' });
    assert.equal(one.json.count, 8);
    assert.equal((await call('POST', '/api/export', { host: 'нет-такого' })).status, 400);
  } finally { await app.close(); }
});

test('лимит 20 серверов в списке: 21-й не добавляется; установка не стартует, если лимит будет превышен', async () => {
  const { app, call } = await boot();
  try {
    for (let i = 1; i <= 20; i++) app.store.addServers(M.importText(bundleFor('10.1.0.' + i)).items, 'S' + i);
    assert.equal(app.store.hosts().length, 20);
    assert.throws(() => app.store.addServers(M.importText(bundleFor('10.1.0.99')).items, 'X'), /максимум 20/);
    assert.match((await call('POST', '/api/deploy', { servers: [srv(5)] })).json.error, /не больше 20/);
    assert.equal((await call('POST', '/api/import', { text: bundleFor('10.1.0.5') })).json.added, 0);   // уже известный сервер — можно
    assert.equal((await call('POST', '/api/import', { text: bundleFor('10.1.0.77') })).status, 400);
  } finally { await app.close(); }
});

test('удаление сервера целиком снимает все его протоколы и останавливает ядро, если оно подключено к нему', async () => {
  const { app, call } = await boot();
  try {
    await call('POST', '/api/import', { text: bundleFor('127.0.0.1', 'А') });
    await call('POST', '/api/import', { text: bundleFor('10.2.0.2', 'Б') });
    const id = app.store.data.servers.find((x) => x.host === '127.0.0.1' && x.proto === 'vless').id;
    await call('POST', '/api/connect', { id });
    assert.equal(app.core.running, true);
    const r = await call('POST', '/api/servers/delete-host', { host: '127.0.0.1' });
    assert.equal(r.json.servers.length, 8);
    assert.ok(r.json.servers.every((x) => x.host === '10.2.0.2'));
    assert.equal(app.core.running, false);
  } finally { await app.close(); }
});

test('лучший сервер: пингуются все, мёртвые пропускаются, подключается самый быстрый живой (VLESS в приоритете)', async () => {
  const { app, call } = await boot();
  const alive = [];
  try {
    for (const h of ['127.0.0.2', '127.0.0.3']) {
      const s = net.createServer((x) => x.end());
      const port = await new Promise((r) => s.listen(0, h, () => r(s.address().port)));
      alive.push(s);
      await call('POST', '/api/import', { text: bundleFor(h, 'Жив ' + h, port) });
    }
    await call('POST', '/api/import', { text: bundleFor('127.0.0.4', 'Мёртв', await freePort()) });
    const r = await call('POST', '/api/best', {});
    assert.equal(r.status, 200);
    assert.ok(['127.0.0.2', '127.0.0.3'].includes(r.json.chosen.host));
    assert.ok(r.json.chosen.ms >= 1);
    assert.equal(r.json.core.running, true);
    assert.equal(app.store.server(r.json.core.itemId).proto, 'vless');
    const dead = r.json.servers.filter((x) => x.host === '127.0.0.4');
    assert.ok(dead.length === 8 && dead.every((x) => x.ping.ms === null));
    await call('POST', '/api/disconnect');
    for (const s of alive) s.close();
    const none = await call('POST', '/api/servers/delete-host', { host: '127.0.0.2' });
    await call('POST', '/api/servers/delete-host', { host: '127.0.0.3' });
    assert.equal((await call('POST', '/api/best', {})).status, 400);   // остался только мёртвый
  } finally { for (const s of alive) s.close(); await app.close(); }
});

test('порты: стандартные, подряд с начального, случайные; проверки диапазона и порта SSH', async () => {
  const { portsFor, PORT_ORDER, buildServerPlan } = require('../lib/serverconf');
  assert.equal(portsFor('default').vless, 443);
  const b = portsFor('base', 54121);
  assert.deepEqual(PORT_ORDER.map((k) => b[k]), Array.from({ length: 20 }, (_, i) => 54121 + i));
  const r = portsFor('random'); const vals = Object.values(r);
  assert.equal(new Set(vals).size, 20); assert.ok(vals.every((p) => p >= 20000 && p <= 60999));
  assert.throws(() => portsFor('base', 80), /1024/); assert.throws(() => portsFor('base', 65530), /Начальный порт/);
  const plan = buildServerPlan({ host: 'h', ports: b });                                 // все части плана берут порты из одного места
  assert.equal(plan.xray.port, 54130); assert.equal(plan.photon.port, 54129); assert.equal(plan.shadowquic.port, 54133); assert.equal(plan.antohin.port, 54134); assert.equal(plan.mieru.port, 54135); assert.equal(plan.juicity.port, 54136); assert.equal(plan.brook.port, 54137); assert.equal(plan.restls.port, 54138); assert.equal(plan.snell.port, 54139); assert.equal(plan.tlsmirror.port, 54140);
  assert.ok(plan.config.inbounds.some((i) => i.listen_port === 54121 && i.type === 'vless'));

  const { app, call } = await boot();
  try {
    let seen;
    app.deps.deployServer = async (params) => { seen = params; return { link: bundle() }; };
    let res = await call('POST', '/api/deploy', { servers: [{ host: '203.0.113.9', password: 'x', portMode: 'base', basePort: 54121 }] });
    assert.equal(res.status, 200);
    for (let i = 0; i < 50 && app.store.data.servers.length === 0; i++) await new Promise((r2) => setTimeout(r2, 20));
    assert.equal(seen.ports.vless, 54121); assert.equal(seen.ports.shadowquic, 54133);
    res = await call('POST', '/api/deploy', { servers: [{ host: '203.0.113.10', port: 54125, password: 'x', portMode: 'base', basePort: 54121 }] });
    assert.equal(res.status, 400); assert.match(res.json.error, /порт SSH 54125/);
    res = await call('POST', '/api/deploy', { servers: [{ host: '203.0.113.11', password: 'x', portMode: 'base', basePort: 100 }] });
    assert.equal(res.status, 400); assert.match(res.json.error, /Сервер 1: Начальный порт/);
  } finally { await app.close(); }
});

test('установка: сайты маскировки проверяются с компьютера, заблокированные не уходят на сервер', async () => {
  const { app, call } = await boot();
  try {
    let seen;
    app.deps.realityProbe = async ({ host }) => { if (host === 'www.apple.com' || host === 'my.site.example') throw new Error('провайдер режет'); return 30; };
    app.deps.deployServer = async (params) => { seen = params; return { link: bundle() }; };
    const res = await call('POST', '/api/deploy', { servers: [{ host: '203.0.113.12', password: 'x', realitySni: 'my.site.example' }] });
    assert.equal(res.status, 200);
    for (let i = 0; i < 100 && !seen; i++) await new Promise((r) => setTimeout(r, 20));
    assert.ok(!seen.realityCandidates.includes('www.apple.com'));
    assert.equal(seen.realitySni, undefined);                     // свой сайт не открылся напрямую — его не берём
    const st = (await call('GET', '/api/state')).json;
    assert.ok(st.deploy.servers[0].logs.some((l) => /my\.site\.example не открывается/.test(l)));
    assert.equal((await call('POST', '/api/deploy', { servers: [{ host: '203.0.113.13', password: 'x', realitySni: 'not a host' }] })).status, 400);
  } finally { await app.close(); }
});

test('доступ для Тревоги и смена маскировки через API: в приложении и на сервере', async () => {
  const { app, call } = await boot();
  try {
    let seen = [];
    app.deps.realityProbe = async () => 30;
    app.deps.tcpPing = async () => 5;
    app.deps.deployServer = async (params, d) => {
      seen.push({ ...params });
      if (d.onHostKey) d.onHostKey('ff'.repeat(32));
      const plan = M.buildServerPlan({ host: params.host, name: 'Т', ports: params.ports, realitySni: params.realitySni, realityForce: params.realityForce, shadowtlsSni: params.shadowtlsSni });
      return { link: M.packBundle({ name: 'Т', host: params.host, items: M.buildItems(plan, 'AB'.repeat(32), undefined, { realitySni: params.realitySni }) }) };
    };
    // 1. установка с «запомнить доступ»
    await call('POST', '/api/deploy', { servers: [{ host: '203.0.113.20', password: 'секрет-123', remember: true }] });
    for (let i = 0; i < 100 && !app.store.data.access['203.0.113.20']; i++) await new Promise((r) => setTimeout(r, 20));
    const acc = app.store.data.access['203.0.113.20'];
    assert.ok(acc && acc.secret.startsWith('aes:') && !JSON.stringify(app.store.data).includes('секрет-123'));
    assert.equal(acc.fingerprint, 'ff'.repeat(32));
    let st = (await call('GET', '/api/state')).json;
    assert.deepEqual(st.access, ['203.0.113.20']);
    assert.ok(!JSON.stringify(st).includes(acc.secret));                                    // зашифрованный пароль в интерфейс тоже не уходит

    // 2. маскировка только в приложении (Hysteria2 с самоподписанным сертификатом)
    const hy = st.servers.find((x) => x.proto === 'hysteria2');
    assert.equal(hy.mask.where, 'client');
    st = (await call('POST', '/api/mask', { id: hy.id, value: 'www.amd.com' })).json;
    assert.equal(app.store.server(hy.id).sni, 'www.amd.com');
    assert.match(app.store.server(hy.id).uri, /sni=www\.amd\.com/);

    // 3. маскировка на сервере (VLESS Reality): переустановка с тем же набором портов и выбранным сайтом
    const vl = st.servers.find((x) => x.proto === 'vless' && !x.transport);
    const oldPorts = st.servers.map((x) => x.port).sort();
    const before = seen.length;
    const r = await call('POST', '/api/mask', { id: vl.id, value: 'www.nvidia.com' });
    assert.equal(r.status, 200);
    for (let i = 0; i < 100 && (r.json && (await call('GET', '/api/state')).json.maint.running); i++) await new Promise((x) => setTimeout(x, 20));
    st = (await call('GET', '/api/state')).json;
    assert.equal(st.maint.ok, true, st.maint.logs.join('\n'));
    const p = seen[before];
    assert.equal(p.realitySni, 'www.nvidia.com'); assert.equal(p.realityForce, true); assert.equal(p.password, 'секрет-123');
    assert.equal(p.expectedFingerprint, 'ff'.repeat(32));                                 // ключ сервера сверяется
    assert.equal(st.servers.find((x) => x.proto === 'vless' && !x.transport).mask.value, 'www.nvidia.com');
    assert.deepEqual(st.servers.map((x) => x.port).sort(), oldPorts);

    // 4. без сохранённого доступа серверную маскировку не меняем, неверный сайт — ошибка
    delete app.store.data.access['203.0.113.20'];
    const vl2 = st.servers.find((x) => x.proto === 'vless' && !x.transport);
    assert.match((await call('POST', '/api/mask', { id: vl2.id, value: 'www.amd.com' })).json.error, /Запомнить доступ/);
    assert.equal((await call('POST', '/api/mask', { id: hy.id, value: 'not a site' })).status, 400);
    // свои сайты маскировки
    assert.deepEqual((await call('POST', '/api/mask-sites', { add: 'https://My.Site.example/path' })).json.maskSites, ['my.site.example']);
    assert.deepEqual((await call('POST', '/api/mask-sites', { remove: 'my.site.example' })).json.maskSites, []);
  } finally { await app.close(); }
});

test('раздача как в NekoBox: TUN + точка доступа + общий доступ, после переподключения возвращается, при выключении снимается', async () => {
  const SHARE = require('../lib/share');
  // модуль: разбор ответов PowerShell и что уходит в скрипты
  const ran = [];
  const sh = new SHARE.Share({ platform: 'win32', run: async (scr) => {
    ran.push(scr);
    if (scr.includes('Get-NetIPConfiguration')) return JSON.stringify([{ Name: 'Ethernet', InterfaceDescription: 'Realtek PCIe GbE Family Controller', Status: 'Up', Internet: true }, { Name: 'Ethernet 2', InterfaceDescription: 'ASIX AX88179 USB 3.0 to Gigabit Ethernet', Status: 'Up', Internet: false }, { Name: 'quasar-tun', InterfaceDescription: 'sing-tun', Status: 'Up' }, { Name: 'Подключение по локальной сети* 3', InterfaceDescription: 'Microsoft Wi-Fi Direct Virtual Adapter #2', Status: 'Up' }]);
    if (scr.includes('StartTetheringAsync')) return JSON.stringify({ ssid: 'DESKTOP-1 1234', pass: 'p4ss', adapter: 'Подключение по локальной сети* 3' });
    return 'OK';
  } });
  assert.deepEqual((await sh.adapters()).map((a) => [a.name, a.internet]), [['Ethernet', true], ['Ethernet 2', false]]);   // ни TUN, ни сама точка доступа в списке не нужны; видно, где интернет ПК
  assert.equal((await sh.startWifi()).ssid, 'DESKTOP-1 1234');
  await sh.icsOn("Ethernet 'x'");
  assert.ok(ran.at(-1).includes("'quasar-tun'") && ran.at(-1).includes("'Ethernet ''x'''"));   // имена экранированы для PowerShell
  assert.ok(ran.at(-1).includes('EnableSharing(0)') && ran.at(-1).includes('EnableSharing(1)'));
  await assert.rejects(new SHARE.Share({ platform: 'linux', run: async () => '' }).icsOn('x'), /только в Windows/);

  // приложение целиком
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'quasar-share-'));
  const calls = [];
  const fakeShare = { supported: true,
    adapters: async () => [{ name: 'Ethernet 2', desc: 'Realtek', up: true }],
    startWifi: async () => { calls.push('wifi'); return { ssid: 'DESKTOP-1 1234', pass: 'p4ss', adapter: 'Подключение по локальной сети* 3' }; },
    stopWifi: async () => { calls.push('wifi-off'); }, icsOn: async (t, tn) => { calls.push('ics:' + t); icsTun = tn; }, icsOff: async () => { calls.push('ics-off'); } };
  let icsTun = null;
  const sysp = { isAdmin: async () => true, enable: async () => {}, restore: async () => false, active: false, supported: true };
  const app = createApp({ dataDir: dir, token: 't', core: new Core({ dataDir: dir, appDir: dir, exe: fakeSingbox(dir) }), pollMs: 100000, sysproxy: sysp, deps: { share: fakeShare } });
  const port = await app.listen(0);
  app.store.data.settings.mixedPort = await freePort(); app.store.data.settings.apiPort = await freePort();
  const call = async (m, p, b) => { const r = await fetch(`http://127.0.0.1:${port}${p}`, { method: m, headers: { 'X-Quasar-Token': 't', 'Content-Type': 'application/json' }, body: b ? JSON.stringify(b) : undefined }); return { status: r.status, json: await r.json().catch(() => null) }; };
  try {
    assert.match((await call('POST', '/api/share/start', { via: 'wifi' })).json.error, /подключись к серверу/);
    assert.equal(app.store.data.settings.share.on, false);
    await call('POST', '/api/import', { text: bundle() });
    const id = app.store.data.servers.find((x) => x.proto === 'trojan').id;
    await call('POST', '/api/connect', { id });
    calls.length = 0;
    const r = await call('POST', '/api/share/start', { via: 'wifi' });
    assert.equal(r.status, 200, JSON.stringify(r.json));
    assert.deepEqual(calls.slice(), ['wifi', 'ics:Подключение по локальной сети* 3']);   // раздачи ещё не было — снимать нечего
    assert.equal(r.json.share.on, true); assert.equal(r.json.share.ssid, 'DESKTOP-1 1234'); assert.equal(r.json.settings.tun, true);
    const cfg = JSON.parse(fs.readFileSync(path.join(dir, 'run.json'), 'utf8'));
    const tun = cfg.inbounds.find((i) => i.type === 'tun');
    assert.ok(SHARE.TUN_NAMES.includes(tun.interface_name)); assert.equal(tun.strict_route, false);   // имя чередуется при перезапуске туннеля
    assert.equal(icsTun, tun.interface_name);   // общий доступ включается на том адаптере, который сейчас работает
    // переподключение: туннель постоянный, адаптер не пересоздаётся — раздачу не трогаем, приставка не теряет сеть
    calls.length = 0;
    const pid0 = app.core.proc.pid;
    await call('POST', '/api/connect', { id });
    assert.deepEqual(calls.slice(), []);
    assert.equal(app.core.proc.pid, pid0);   // TUN-ядро то же самое
    // другой протокол того же сервера — тоже без перезапуска туннеля
    const id2 = app.store.data.servers.find((x) => x.proto === 'anytls').id;
    await call('POST', '/api/connect', { id: id2 });
    assert.equal(app.core.proc.pid, pid0); assert.equal(app.core.state.itemId, id2); assert.deepEqual(calls.slice(), []);
    await call('POST', '/api/connect', { id });
    // отключение VPN: раздачу снимаем, чтобы приставка не пошла мимо VPN (утечка neko-tun), настройка остаётся
    calls.length = 0;
    await call('POST', '/api/disconnect');
    assert.deepEqual(calls.slice(), ['ics-off', 'wifi-off']);
    assert.equal(app.store.data.settings.share.on, true);
    calls.length = 0;
    await call('POST', '/api/connect', { id });
    assert.deepEqual(calls.slice(), ['wifi', 'ics:Подключение по локальной сети* 3']);
    // ядро упало само — тоже снимаем
    calls.length = 0;
    app.core.proc.kill('SIGKILL');
    for (let i = 0; i < 100 && calls.length < 2; i++) await new Promise((x) => setTimeout(x, 20));
    assert.deepEqual(calls.slice(), ['ics-off', 'wifi-off']);
    await call('POST', '/api/connect', { id });
    // кабель: нужен адаптер
    assert.match((await call('POST', '/api/share/start', { via: 'cable' })).json.error, /адаптер/);
    calls.length = 0;
    const off = await call('POST', '/api/share/stop');
    assert.deepEqual(calls.slice(), ['ics-off', 'wifi-off']); assert.equal(off.json.share.on, false);
    const cfg2 = JSON.parse(fs.readFileSync(path.join(dir, 'run.json'), 'utf8'));
    assert.equal(cfg2.inbounds.find((i) => i.type === 'tun').strict_route, true);         // без раздачи — снова строгий режим
    assert.deepEqual((await call('GET', '/api/share/adapters')).json.adapters.map((a) => a.name), ['Ethernet 2']);
  } finally { await app.close(); }
});

test('раздача по кабелю через USB-карту: интернет-адаптер ПК выбрать нельзя, карту ждём и подхватываем, даже если её переименовали', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'quasar-usb-'));
  const calls = [];
  let list = [{ name: 'Ethernet', desc: 'Realtek PCIe GbE Family Controller', up: true, internet: true }, { name: 'Ethernet 2', desc: 'ASIX AX88179 USB 3.0', up: false, internet: false }];
  const fakeShare = { supported: true, adapters: async () => list.slice(), startWifi: async () => { throw new Error('не нужен'); }, stopWifi: async () => { calls.push('wifi-off'); },
    icsOn: async (t) => { calls.push('ics:' + t); }, icsOff: async () => { calls.push('ics-off'); } };
  const sysp = { isAdmin: async () => true, enable: async () => {}, restore: async () => false, active: false, supported: true };
  const app = createApp({ dataDir: dir, token: 't', core: new Core({ dataDir: dir, appDir: dir, exe: fakeSingbox(dir) }), pollMs: 100000, sysproxy: sysp, deps: { share: fakeShare, shareWatchMs: 50 } });
  const port = await app.listen(0);
  app.store.data.settings.mixedPort = await freePort(); app.store.data.settings.apiPort = await freePort();
  const call = async (m, p, b) => { const r = await fetch(`http://127.0.0.1:${port}${p}`, { method: m, headers: { 'X-Quasar-Token': 't', 'Content-Type': 'application/json' }, body: b ? JSON.stringify(b) : undefined }); return { status: r.status, json: await r.json().catch(() => null) }; };
  const until = async (f) => { for (let i = 0; i < 100 && !f(); i++) await new Promise((x) => setTimeout(x, 20)); };
  try {
    await call('POST', '/api/import', { text: bundle() });
    await call('POST', '/api/connect', { id: app.store.data.servers.find((x) => x.proto === 'trojan').id });
    // встроенный Ethernet, через который ПК в интернете, — отказ
    const bad = await call('POST', '/api/share/start', { via: 'cable', adapter: 'Ethernet' });
    assert.equal(bad.status, 400); assert.match(bad.json.error, /сам ПК выходит в интернет/);
    assert.ok(!calls.some((c) => c.startsWith('ics:')));
    // USB-карта есть — раздаём на неё
    const ok = await call('POST', '/api/share/start', { via: 'cable', adapter: 'Ethernet 2' });
    assert.equal(ok.status, 200, JSON.stringify(ok.json));
    assert.ok(calls.includes('ics:Ethernet 2')); assert.equal(app.store.data.settings.share.adapterDesc, 'ASIX AX88179 USB 3.0');
    // карту выдернули, отключились; подключаемся — раздача ждёт карту
    await call('POST', '/api/disconnect');
    list = list.filter((x) => x.name !== 'Ethernet 2'); calls.length = 0;
    await call('POST', '/api/connect', { id: app.store.data.servers.find((x) => x.proto === 'trojan').id });
    let st = (await call('GET', '/api/state')).json;
    assert.equal(st.share.waiting, true); assert.ok(!calls.some((c) => c.startsWith('ics:')));
    // вставили в другой порт — Windows назвала её «Ethernet 3»; сторож находит по описанию и включает раздачу сам
    list.push({ name: 'Ethernet 3', desc: 'ASIX AX88179 USB 3.0', up: true, internet: false });
    await until(() => calls.includes('ics:Ethernet 3'));
    assert.ok(calls.includes('ics:Ethernet 3'));
    st = (await call('GET', '/api/state')).json;
    assert.equal(st.share.waiting, false); assert.equal(st.share.adapter, 'Ethernet 3');
    assert.ok(!calls.includes('wifi-off'));                                                // при кабеле точку доступа не трогаем
  } finally { await app.close(); }
});

test('добавить вручную, как в NekoBox: каждый тип собирается в обычную ссылку, проверки полей', async () => {
  const { app, call } = await boot();
  try {
    const add = (proto, f) => call('POST', '/api/add-manual', { proto, f });
    let r = await add('vless', { name: 'Левый VLESS', host: '198.51.100.7', port: 443, uuid: '11111111-2222-4333-8444-555555555555', sni: 'www.apple.com', publicKey: 'pbkpbkpbk', shortId: 'ab12' });
    assert.equal(r.status, 200, JSON.stringify(r.json)); assert.equal(r.json.added, 1);
    const v = app.store.data.servers.find((x) => x.proto === 'vless');
    assert.equal(v.name, 'Левый VLESS'); assert.equal(v.publicKey, 'pbkpbkpbk'); assert.equal(v.flow, 'xtls-rprx-vision');
    r = await add('trojan', { host: 'tr.example.com', port: 443, password: 'p', sni: 'tr.example.com', insecure: true });
    assert.equal(app.store.data.servers.find((x) => x.proto === 'trojan').insecure, true);
    await add('shadowsocks', { host: '198.51.100.8', port: 8388, method: 'chacha20-ietf-poly1305', password: 'pw' });
    assert.equal(app.store.data.servers.find((x) => x.proto === 'shadowsocks').method, 'chacha20-ietf-poly1305');
    await add('http', { host: '198.51.100.9', port: 3128, username: 'u', password: 'p' });
    await add('http', { host: '198.51.100.10', port: 443, tls: true });
    await add('socks', { host: '198.51.100.11', port: 1080 });
    const st = (await call('GET', '/api/state')).json;
    assert.deepEqual(st.servers.map((x) => x.proto).sort(), ['http', 'http', 'shadowsocks', 'socks', 'trojan', 'vless']);
    assert.equal(st.servers.find((x) => x.host === '198.51.100.10').tls, true);
    // проверки
    assert.match((await add('vless', { host: 'h.example', port: 443, uuid: 'x' })).json.error, /publicKey/);
    assert.match((await add('trojan', { host: 'bad host', port: 443, password: 'p' })).json.error, /адрес/);
    assert.match((await add('trojan', { host: 'h.example', port: 70000, password: 'p' })).json.error, /порт/);
    assert.match((await add('naive', { host: 'h.example', port: 443 })).json.error, /Ядра/);
  } finally { await app.close(); }
});

test('закрыли окно крестиком — Квазар выключается; обновление страницы — нет; «Выйти» и простой тоже выключают', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'quasar-quit-'));
  let quits = 0;
  const app = createApp({ dataDir: dir, token: 'tq', pollMs: 100000, onQuit: () => { quits++; }, quitGraceMs: 150, idleQuitMs: 100000, appLog: () => ['строка 1', 'строка 2'] });
  const port = await app.listen(0);
  const base = `http://127.0.0.1:${port}`;
  const api = (p, m = 'GET') => fetch(base + p, { method: m, headers: { 'X-Quasar-Token': 'tq' } });
  const bye = (t) => fetch(base + '/api/bye', { method: 'POST', body: JSON.stringify({ t }), headers: { 'Content-Type': 'text/plain' } });
  const wait = (ms) => new Promise((r) => setTimeout(r, ms));
  try {
    assert.deepEqual((await (await api('/api/state')).json()).appLog, ['строка 1', 'строка 2']);
    assert.equal((await fetch(base + '/icon.png')).status, 200);
    // чужой токен — не выключаемся
    await bye('чужой'); await wait(250); assert.equal(quits, 0);
    // обновление страницы: прощание, но окно сразу вернулось с запросом
    await bye('tq'); await wait(50); await api('/api/state'); await wait(250); assert.equal(quits, 0);
    // настоящее закрытие
    await bye('tq'); await wait(250); assert.equal(quits, 1);
    // кнопка «Выйти»
    await api('/api/quit', 'POST'); await wait(120); assert.equal(quits, 2);
  } finally { await app.close(); }
  // окно пропало без прощания: тишина дольше порога
  let idle = 0;
  const app2 = createApp({ dataDir: fs.mkdtempSync(path.join(os.tmpdir(), 'quasar-idle-')), token: 'ti', pollMs: 100000, onQuit: () => { idle++; }, idleQuitMs: 200 });
  const p2 = await app2.listen(0);
  try {
    await fetch(`http://127.0.0.1:${p2}/api/state`, { headers: { 'X-Quasar-Token': 'ti' } });
    await wait(600); assert.ok(idle >= 1);
  } finally { await app2.close(); }
});

test('права администратора: состояние показывает admin, кнопка «Перезапустить от администратора» вызывает перезапуск только если прав нет', async () => {
  const mk = async (isAdmin) => {
    let elev = 0;
    const sysp = { isAdmin: async () => isAdmin, enable: async () => {}, restore: async () => false, active: false, supported: true };
    const app = createApp({ dataDir: fs.mkdtempSync(path.join(os.tmpdir(), 'quasar-adm-')), token: 'ta', pollMs: 100000, sysproxy: sysp, onElevate: () => { elev++; } });
    const port = await app.listen(0);
    const call = async (m, p) => (await fetch(`http://127.0.0.1:${port}${p}`, { method: m, headers: { 'X-Quasar-Token': 'ta' } })).json();
    await new Promise((r) => setTimeout(r, 30));
    return { app, call, n: () => elev };
  };
  let t = await mk(false);
  try {
    const st = await t.call('GET', '/api/state'); assert.equal(st.admin, false); assert.equal(st.canElevate, true);
    await t.call('POST', '/api/elevate'); await new Promise((r) => setTimeout(r, 250)); assert.equal(t.n(), 1);
  } finally { await t.app.close(); }
  t = await mk(true);
  try {
    assert.equal((await t.call('GET', '/api/state')).admin, true);
    assert.equal((await t.call('POST', '/api/elevate')).already, true); await new Promise((r) => setTimeout(r, 250)); assert.equal(t.n(), 0);
  } finally { await t.app.close(); }
});

test('пинг: TCP по умолчанию, URL-тест отдельно, ошибка одного протокола не ломает остальные', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'quasar-ping-'));
  const sysp = { isAdmin: async () => true, enable: async () => {}, restore: async () => false, active: false, supported: true };
  const app = createApp({ dataDir: dir, token: 'tp', pollMs: 100000, sysproxy: sysp });
  app.deps.urlTest = async (it) => { if (it.proto === 'trojan') throw new Error('не ответил'); return 123; };
  const port = await app.listen(0);
  const call = async (p, b) => (await fetch(`http://127.0.0.1:${port}${p}`, { method: b ? 'POST' : 'GET', headers: { 'X-Quasar-Token': 'tp', 'Content-Type': 'application/json' }, body: b ? JSON.stringify(b) : undefined })).json();
  try {
    await call('/api/import', { text: 'trojan://pw@127.0.0.1:1#T\nhysteria2://pw@127.0.0.1:2#H' });
    const r = await call('/api/ping', { mode: 'url' });
    const h = r.servers.find((x) => x.proto === 'hysteria2'), t = r.servers.find((x) => x.proto === 'trojan');
    assert.deepEqual([h.ping.ms, h.ping.mode], [123, 'url']);
    assert.equal(t.ping.ms, null); assert.match(t.ping.err, /не ответил/);
    const r2 = await call('/api/ping', { ids: [h.id] });
    assert.equal(r2.servers.find((x) => x.id === h.id).ping.mode, 'tcp');
  } finally { await app.close(); }
});

test('свои имена: переименование профиля и сервера, повторный импорт имя не затирает', async () => {
  const { app, call } = await boot();
  try {
    await call('POST', '/api/import', { text: 'trojan://pw@198.51.100.20:443#Исходное' });
    const id = (await call('GET', '/api/state')).json.servers[0].id;
    let r = await call('POST', '/api/rename', { id, name: '  Мой Trojan  ' });
    assert.equal(r.json.servers[0].name, 'Мой Trojan');
    await call('POST', '/api/import', { text: 'trojan://pw@198.51.100.20:443#Другое-имя' });
    assert.equal((await call('GET', '/api/state')).json.servers[0].name, 'Мой Trojan');
    r = await call('POST', '/api/rename', { host: '198.51.100.20', name: 'Дом' });
    assert.equal(r.json.servers[0].group, 'Дом');
    assert.equal((await call('POST', '/api/rename', { id, name: '   ' })).status, 400);
    // быстрое добавление с именем
    await call('POST', '/api/add-manual', { proto: 'http', f: { name: 'Рабочий', host: '198.51.100.21', port: 3128 } });
    assert.ok((await call('GET', '/api/state')).json.servers.some((x) => x.name === 'Рабочий'));
  } finally { await app.close(); }
});

test('трафик по профилям считается отдельно и показывается в списке', async () => {
  const { app, call } = await boot();
  try {
    await call('POST', '/api/add-manual', { proto: 'vless', f: { name: 'Мой VLESS', host: '198.51.100.30', port: 443, uuid: '11111111-2222-4333-8444-555555555555', publicKey: 'pbk', sni: 'www.apple.com' } });
    const id = (await call('GET', '/api/state')).json.servers[0].id;
    assert.equal((await call('GET', '/api/state')).json.servers[0].traffic, null);
    app.store.addServerUsage(id, 1000, 200); app.store.addServerUsage(id, 500, 50);
    const t = (await call('GET', '/api/state')).json.servers[0].traffic;
    assert.deepEqual(t, { down: 1500, up: 250 });
  } finally { await app.close(); }
});

test('после подключения идёт проверка: если через сервер ничего не открывается, об этом сказано с подсказкой (для UDP-протоколов про UDP)', async () => {
  const { app, call } = await boot();
  try {
    await call('POST', '/api/add-manual', { proto: 'tuic', f: { name: 'Мой TUIC', host: '198.51.100.40', port: 8444, uuid: '11111111-2222-4333-8444-555555555555', password: 'pw' } });
    const id = (await call('GET', '/api/state')).json.servers[0].id;
    const c = await call('POST', '/api/connect', { id });
    assert.equal(c.json.core.running, true);
    let st;
    for (let i = 0; i < 160; i++) { st = (await call('GET', '/api/state')).json; if (st.check && st.check.status !== 'run') break; await new Promise((r) => setTimeout(r, 250)); }
    assert.equal(st.check.status, 'fail');
    assert.match(st.check.hint, /UDP-порт 8444/);
    await call('POST', '/api/disconnect');
    assert.equal((await call('GET', '/api/state')).json.check, null);
  } finally { await app.close(); }
});

test('автопереключение: если протокол не открывает сайты, пробуются другие протоколы этого же сервера, TCP раньше UDP; можно выключить', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'quasar-fb-'));
  const app = createApp({ dataDir: dir, token: 'tf', core: new Core({ dataDir: dir, appDir: dir, exe: fakeSingbox(dir) }), pollMs: 100000, autoFallback: true });
  const port = await app.listen(0);
  app.store.data.settings.mixedPort = await freePort(); app.store.data.settings.apiPort = await freePort();
  const call = async (m, p, b) => (await fetch(`http://127.0.0.1:${port}${p}`, { method: m, headers: { 'X-Quasar-Token': 'tf', 'Content-Type': 'application/json' }, body: b ? JSON.stringify(b) : undefined })).json();
  try {
    await call('POST', '/api/import', { text: bundle() });
    const tuic = (await call('GET', '/api/state')).servers.find((x) => x.proto === 'tuic');
    await call('POST', '/api/connect', { id: tuic.id });
    let st;
    for (let i = 0; i < 120; i++) { st = await call('GET', '/api/state'); if (st.check && st.check.notes && st.check.notes.length >= 2) break; await new Promise((r) => setTimeout(r, 250)); }
    assert.ok(st.check.notes.length >= 2, JSON.stringify(st.check));
    assert.match(st.check.notes[0], /TUIC.*пробую/);
    assert.match(st.check.notes[0], /VLESS/);      // сначала TCP-протокол, а не соседний UDP
    assert.equal(st.settings.autoFallback, true);
    const off = await call('POST', '/api/settings', { autoFallback: false });
    assert.equal(off.state.settings.autoFallback, false);
  } finally { await app.close(); }
});

test('порты: режим «Ходовые» даёт 443/8443/2053…, TCP и UDP могут делить номер; проверка портов отличает закрытые от открытых', async () => {
  const sc = require('../lib/serverconf');
  const p = sc.portsFor('common');
  assert.deepEqual([p.vless, p.hysteria2, p.tuic, p.anytls, p.trojan, p.shadowsocks], [443, 8443, 443, 2053, 2083, 8880]);
  const plan = sc.buildServerPlan({ host: '198.51.100.50', name: 'Х', ports: p });
  assert.equal(plan.config.inbounds.find((i) => i.type === 'tuic').listen_port, 443);
  assert.ok(plan.firewall.some((f) => f.port === 443 && f.proto === 'udp') && plan.firewall.some((f) => f.port === 443 && f.proto === 'tcp'));
  const { app, call } = await boot();
  try {
    app.deps.tcpPing = async (h, port) => (port === 443 ? 20 : null);
    const items = sc.buildItems(plan, 'AB'.repeat(32));
    await call('POST', '/api/import', { text: M.packBundle({ name: 'Х', host: '198.51.100.50', items }) });
    const r = (await call('POST', '/api/ports-check', { host: '198.51.100.50' })).json;
    assert.ok(r.rows.find((x) => x.proto === 'vless').ok);
    assert.equal(r.rows.find((x) => x.proto === 'trojan').ok, false);
    assert.equal(r.rows.find((x) => x.proto === 'tuic').ok, null);
    assert.match(r.verdict, /Закрыты порты: .*2083.*443 открыты|Ходовые/);
  } finally { await app.close(); }
});

async function tuneBoot() {
  const { app, call } = await boot();
  const sc = require('../lib/serverconf');
  const plan = sc.buildServerPlan({ host: '198.51.100.60', name: 'Х', ports: { ...sc.portsFor('default'), anytls: 36681 } });
  await call('POST', '/api/import', { text: M.packBundle({ name: 'Х', host: '198.51.100.60', items: sc.buildItems(plan, 'AB'.repeat(32)) }) });
  app.store.data.access['198.51.100.60'] = { port: 22, username: 'root', secret: 'x' };
  const scripts = [];
  const server = { stop: null };
  app.deps.sshSession = async () => ({ async run(script) { scripts.push(script); if (server.onRun) await server.onRun(script); return ['QUASAR_LOG=ok', 'QUASAR_DONE=1']; }, close() {} });
  const waitMaint = async () => { let st; for (let i = 0; i < 100; i++) { st = (await call('GET', '/api/state')).json; if (!st.maint.running) return st; await new Promise((r) => setTimeout(r, 50)); } return st; };
  const anytls = () => app.store.data.servers.find((x) => x.proto === 'anytls');
  return { app, call, scripts, server, waitMaint, anytls };
}

test('автоподбор порта: пробует порты по очереди, оставляет первый рабочий, остальное на сервере не трогает', async () => {
  const t = await tuneBoot();
  try {
    t.app.deps.tcpPing = async (h, p) => (p === 2053 ? 15 : null);
    t.app.deps.urlTest = async () => 100;
    const id0 = t.anytls().id;
    await t.call('POST', '/api/port-auto', { id: id0 });
    const st = await t.waitMaint();
    assert.equal(st.maint.ok, true, st.maint.logs.join('\n'));
    assert.equal(t.anytls().port, 2053);
    assert.notEqual(t.anytls().id, id0);
    assert.ok(t.scripts.every((s) => /"tag":\\s\*"anytls"/.test(s) || /anytls/.test(s)));   // правится только вход AnyTLS
    assert.match(st.maint.logs.join('\n'), /Готово: порт 36681 → 2053/);
  } finally { await t.app.close(); }
});

test('автоподбор порта: ничего не нашлось или «Стоп» — прежний порт возвращается и на сервере, и в профиле', async () => {
  let t = await tuneBoot();
  try {
    t.app.deps.tcpPing = async () => null; t.app.deps.urlTest = async () => { throw new Error('нет'); };
    await t.call('POST', '/api/port-auto', { id: t.anytls().id });
    const st = await t.waitMaint();
    assert.equal(st.maint.ok, false); assert.equal(t.anytls().port, 36681);
    assert.match(t.scripts[t.scripts.length - 1], /36681/);          // последний скрипт — возврат на прежний порт
    assert.match(st.maint.logs.join('\n'), /Возвращаю прежний порт 36681/);
  } finally { await t.app.close(); }
  t = await tuneBoot();
  try {
    t.app.deps.tcpPing = async () => null; t.app.deps.urlTest = async () => { throw new Error('нет'); };
    let n = 0;
    t.server.onRun = async () => { if (++n === 1) await t.call('POST', '/api/maint/stop'); };
    await t.call('POST', '/api/port-auto', { id: t.anytls().id });
    const st = await t.waitMaint();
    assert.equal(t.anytls().port, 36681); assert.match(st.maint.logs.join('\n'), /Остановлено/);
    assert.ok(t.scripts.length <= 3, 'после «Стоп» новые порты не пробуются: ' + t.scripts.length);
  } finally { await t.app.close(); }
});

test('смена порта вручную: занятый другим протоколом и без сохранённого доступа отклоняются; нерабочий порт откатывается', async () => {
  const t = await tuneBoot();
  try {
    const id = t.anytls().id;
    const r = await t.call('POST', '/api/port', { id, port: 443 });
    assert.equal(r.status, 400); assert.match(r.json.error, /занят/);
    t.app.store.data.access = {};
    const r2 = await t.call('POST', '/api/port', { id, port: 2053 });
    assert.equal(r2.status, 400); assert.match(r2.json.error, /сохранённый доступ/);
  } finally { await t.app.close(); }
});

test('автоподбор маскировки VLESS: подбирает рабочий сайт, меняет у всех VLESS-профилей сервера, прежний возвращает при неудаче', async () => {
  let t = await tuneBoot();
  try {
    t.app.deps.realityProbe = async () => 50;
    t.app.deps.urlTest = async (it) => { if (it.sni === 'www.icloud.com') return 80; throw new Error('нет'); };
    t.app.deps.tcpPing = async () => 10;
    const vless = t.app.store.data.servers.find((x) => x.proto === 'vless');
    const was = vless.sni;
    await t.call('POST', '/api/mask-auto', { id: vless.id });
    const st = await t.waitMaint();
    assert.equal(st.maint.ok, true, st.maint.logs.join('\n'));
    assert.equal(t.app.store.data.servers.find((x) => x.proto === 'vless').sni, 'www.icloud.com');
    assert.ok(was !== 'www.icloud.com');
  } finally { await t.app.close(); }
  t = await tuneBoot();
  try {
    t.app.deps.realityProbe = async () => 50; t.app.deps.tcpPing = async () => 10;
    t.app.deps.urlTest = async () => { throw new Error('нет'); };
    const vless = t.app.store.data.servers.find((x) => x.proto === 'vless'); const was = vless.sni;
    await t.call('POST', '/api/mask-auto', { id: vless.id });
    const st = await t.waitMaint();
    assert.equal(st.maint.ok, false);
    assert.equal(t.app.store.data.servers.find((x) => x.proto === 'vless').sni, was);
    assert.match(st.maint.logs.join('\n'), /Возвращаю прежнюю маскировку/);
  } finally { await t.app.close(); }
});

// ---------- серверы по отдельности, удаление, WARP, пинг-шкала, сайты ----------
test('удаление сразу нескольких профилей и шкала пинга в состоянии', async () => {
  const { app, call } = await boot();
  try {
    for (const h of ['198.51.100.1', '198.51.100.2', '198.51.100.3']) await call('POST', '/api/add-manual', { proto: 'http', f: { host: h, port: 8080 } });
    let st = (await call('GET', '/api/state')).json; assert.equal(st.servers.length, 3);
    assert.deepEqual(st.pingProg, { running: false, total: 0, done: 0 });
    const ids = st.servers.map((x) => x.id);
    app.deps.tcpPing = async () => 5;
    st = (await call('POST', '/api/ping', { ids })).json;
    assert.equal(st.pingProg.running, false); assert.equal(st.pingProg.total, 9); assert.equal(st.pingProg.done, 9);   // 3 профиля × 3 замера
    st = (await call('POST', '/api/servers/delete', { ids: ids.slice(0, 2) })).json;
    assert.deepEqual(st.servers.map((x) => x.id), [ids[2]]);
  } finally { await app.close(); }
});

test('сайты: около 57 для маскировки, кнопка «добавить сайты» не затирает свои', async () => {
  const R = require('../lib/reality');
  assert.ok(R.REALITY_CANDIDATES.length >= 50); assert.equal(new Set(R.REALITY_CANDIDATES).size, R.REALITY_CANDIDATES.length);
  const { app, call } = await boot();
  try {
    await call('POST', '/api/sites', { host: 'my-own-site.example.org' });
    const r = await call('POST', '/api/sites/preset');
    assert.equal(r.status, 200); assert.ok(r.json.added >= 50);
    assert.ok(r.json.sites.includes('my-own-site.example.org') && r.json.sites.includes('www.apple.com') && r.json.sites.includes('google.com'));
    assert.equal((await call('POST', '/api/sites/preset')).json.added, 0);
    assert.ok((await call('GET', '/api/state')).json.maskList.length >= 50);
  } finally { await app.close(); }
});

test('выбор сайта маскировки учитывает пинг от компьютера пользователя', () => {
  const plan = M.buildServerPlan({ host: '203.0.113.5', realityCandidates: ['www.apple.com', 'www.sony.com'], realityTimings: { 'www.apple.com': 80.4, 'www.sony.com': 12, 'www.evil.com': 1 } });
  assert.deepEqual(plan.realityTimings, { 'www.apple.com': 80, 'www.sony.com': 12 });
  const sh = require('../lib/script').installScript(plan);
  assert.match(sh, /cms\(\)\{ case "\$1" in www\.apple\.com\) echo 80;; www\.sony\.com\) echo 12;; \*\) echo 0;; esac; \}/);
  assert.match(sh, /MS \+ PEN \+ CM/);
});

test('установка через WARP: без настроенного WARP — понятная ошибка и ни одного захода на сервер', async () => {
  const { app, call } = await boot();
  try {
    let called = 0; app.deps.deployServer = async () => { called++; return { link: bundle() }; };
    const r = await call('POST', '/api/deploy', { servers: [{ host: '203.0.113.9', password: 'x', useWarp: true }] });
    assert.equal(r.status, 200);
    for (let i = 0; i < 50 && (await call('GET', '/api/state')).json.deploy.running; i++) await new Promise((x) => setTimeout(x, 20));
    const d = (await call('GET', '/api/state')).json.deploy;
    assert.equal(d.servers[0].status, 'error'); assert.match(d.servers[0].error, /WARP не настроен/); assert.equal(called, 0);
  } finally { await app.close(); }
});

test('удаление с сервера: свой сервер снимается и пропадает из списка, чужой — отказ, панели не упоминаются в скрипте', async () => {
  const { app, call } = await boot();
  try {
    const { uninstallScript } = require('../lib/uninstall');
    const sh = uninstallScript(['443/tcp', '8443/udp', 'bad; rm -rf /']);
    assert.match(sh, /quasar-singbox/); assert.match(sh, /rm -rf -- "\$D"/); assert.ok(!/x-ui|3x-ui|nginx\s+stop|apt-get remove|apt remove|nodejs/.test(sh.replace(/Не тронуто[^\n]*/, '')));
    assert.ok(!/bad; rm/.test(sh));
    const imp = M.importText(bundle()); app.store.addServers(imp.items, imp.name);
    const host = imp.items[0].host;
    assert.equal((await call('POST', '/api/uninstall', { host })).status, 400);   // не помечен как поставленный Квазаром
    app.store.data.own = [host]; app.store.save();
    let script = '';
    app.deps.sshSession = async () => ({ async run(s) { script = s; return ['QUASAR_LOG=Служба quasar-singbox снята', 'QUASAR_DONE=1']; }, close() {} });
    assert.equal((await call('POST', '/api/uninstall', { host })).status, 200);
    for (let i = 0; i < 50 && (await call('GET', '/api/state')).json.maint.running; i++) await new Promise((x) => setTimeout(x, 20));
    const st = (await call('GET', '/api/state')).json;
    assert.equal(st.maint.ok, true); assert.equal(st.maint.kind, 'uninstall');
    assert.ok(!st.servers.some((x) => x.host === host)); assert.ok(!st.own.includes(host));
    assert.match(script, /\/opt\/quasar/);
    // сервер вернул ошибку — профили остаются
    const imp2 = M.importText(bundle()); app.store.addServers(imp2.items, imp2.name); app.store.data.own = [host]; app.store.save();
    app.deps.sshSession = async () => ({ async run() { return ['QUASAR_ERROR=Нужен root']; }, close() {} });
    await call('POST', '/api/uninstall', { host });
    for (let i = 0; i < 50 && (await call('GET', '/api/state')).json.maint.running; i++) await new Promise((x) => setTimeout(x, 20));
    const st2 = (await call('GET', '/api/state')).json; assert.equal(st2.maint.ok, false); assert.ok(st2.servers.some((x) => x.host === host));
  } finally { await app.close(); }
});

test('журнал соединений: что куда, через что и по какому правилу; история остаётся после остановки', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'quasar-cl-'));
  const app = createApp({ dataDir: dir, token: 'tok123', core: new Core({ dataDir: dir, appDir: dir, exe: fakeSingbox(dir) }), pollMs: 80 });
  const port = await app.listen(0);
  app.store.data.settings.mixedPort = await freePort(); app.store.data.settings.apiPort = await freePort();
  const call = async (m, p, b) => { const r = await fetch(`http://127.0.0.1:${port}${p}`, { method: m, headers: { 'X-Quasar-Token': 'tok123', 'Content-Type': 'application/json' }, body: b ? JSON.stringify(b) : undefined }); return { status: r.status, json: await r.json().catch(() => null) }; };
  try {
    assert.deepEqual((await call('GET', '/api/connlog')).json.items, []);
    const added = (await call('POST', '/api/add-manual', { proto: 'http', f: { host: '198.51.100.9', port: 8080 } })).json;
    await call('POST', '/api/connect', { id: added.state.servers[0].id });
    let items = [];
    for (let i = 0; i < 40 && !items.length; i++) { await new Promise((r) => setTimeout(r, 50)); items = (await call('GET', '/api/connlog')).json.items; }
    assert.equal(items.length, 1);
    const e = items[0];
    assert.equal(e.host, 'netflix.com'); assert.equal(e.port, 443); assert.equal(e.out, 'proxy'); assert.equal(e.inb, 'прокси');
    assert.match(e.why, /по умолчанию через сервер/); assert.equal(e.open, true); assert.equal(e.down, 20); assert.equal(e.up, 10);
    await call('POST', '/api/disconnect');
    const after = (await call('GET', '/api/connlog')).json;
    assert.equal(after.running, false); assert.equal(after.items.length, 1); assert.equal(after.items[0].open, false);
  } finally { await app.close(); }
});

test('переустановка сервера: старые профили с другими портами убираются, свои имена переходят к новым', async () => {
  const { app, call } = await boot();
  try {
    const mk = (ports) => { const plan = M.buildServerPlan({ host: '203.0.113.50', name: 'Сервер', ports }); return M.packBundle({ name: 'Сервер', host: '203.0.113.50', items: M.buildItems(plan, 'AB'.repeat(32)) }); };
    let n = 0; const link = [mk(require('../lib/serverconf').portsFor('base', 40000)), mk(require('../lib/serverconf').portsFor('base', 41000))];
    app.deps.deployServer = async () => ({ link: link[n++] });
    const run = async () => { await call('POST', '/api/deploy', { host: '203.0.113.50', password: 'x' }); for (let i = 0; i < 60 && (await call('GET', '/api/state')).json.deploy.running; i++) await new Promise((r) => setTimeout(r, 25)); return (await call('GET', '/api/state')).json; };
    let st = await run(); const first = st.servers.filter((x) => x.host === '203.0.113.50'); assert.ok(first.length >= 8);
    const hy = first.find((x) => x.proto === 'hysteria2'); await call('POST', '/api/rename', { id: hy.id, name: 'Мой Хистерия' });
    st = await run();
    const now = st.servers.filter((x) => x.host === '203.0.113.50');
    assert.equal(now.length, first.length);                                      // не вдвое больше
    assert.ok(now.every((x) => x.port >= 41000 && x.port < 41100), 'остались только новые порты');
    assert.equal(now.find((x) => x.proto === 'hysteria2').name, 'Мой Хистерия'); // своё имя переехало
    assert.match(st.deploy.servers[0].logs.join('\n'), /Старых профилей этого сервера убрано/);
  } finally { await app.close(); }
});

test('постоянный туннель: смена протокола не перезапускает TUN; перезапуск туннеля — с другим именем адаптера', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'quasar-tunname-'));
  const sysp = { isAdmin: async () => true, enable: async () => {}, restore: async () => false, active: false, supported: true };
  const app = createApp({ dataDir: dir, token: 't', core: new Core({ dataDir: dir, appDir: dir, exe: fakeSingbox(dir) }), pollMs: 100000, sysproxy: sysp });
  const port = await app.listen(0);
  app.store.data.settings.mixedPort = await freePort(); app.store.data.settings.apiPort = await freePort(); app.store.data.settings.tun = true;
  const call = async (p, b) => (await fetch(`http://127.0.0.1:${port}${p}`, { method: 'POST', headers: { 'X-Quasar-Token': 't', 'Content-Type': 'application/json' }, body: JSON.stringify(b || {}) })).json();
  const tunOf = () => JSON.parse(fs.readFileSync(path.join(dir, 'run.json'), 'utf8')).inbounds.find((i) => i.type === 'tun').interface_name;
  try {
    await call('/api/import', { text: bundle() });
    const ids = app.store.data.servers.map((x) => x.id);
    await call('/api/connect', { id: ids[0] });
    const pid = app.core.proc.pid, n1 = tunOf();
    for (const id of ids.slice(1, 4)) { await call('/api/connect', { id }); assert.equal(app.core.proc.pid, pid); }
    assert.equal(tunOf(), n1);
    await call('/api/disconnect'); await call('/api/connect', { id: ids[0] });
    assert.notEqual(tunOf(), n1);   // после «Отключить» прежний адаптер ещё не убран — новое имя
  } finally { await app.close(); }
});

test('проверка скачиванием: показывает скорость, а «замёрзший» поток — как ошибку с объяснением', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'quasar-deep-'));
  const sysp = { isAdmin: async () => true, enable: async () => {}, restore: async () => false, active: false, supported: true };
  const app = createApp({ dataDir: dir, token: 'td', pollMs: 100000, sysproxy: sysp });
  app.deps.urlTest = async (it, o) => { if (!o.deep) return 50; if (it.proto === 'trojan') throw new Error('поток замер на 16 КБ из 256 — похоже, провайдер «замораживает» такие соединения'); return { ms: 60, kbps: 900 }; };
  const port = await app.listen(0);
  const call = async (p, b) => (await fetch(`http://127.0.0.1:${port}${p}`, { method: 'POST', headers: { 'X-Quasar-Token': 'td', 'Content-Type': 'application/json' }, body: JSON.stringify(b || {}) })).json();
  try {
    await call('/api/import', { text: 'trojan://pw@127.0.0.1:1#T\nhysteria2://pw@127.0.0.1:2#H' });
    const r = await call('/api/ping', { mode: 'deep' });
    const by = Object.fromEntries(r.servers.map((x) => [x.proto, x.ping]));
    assert.equal(by.hysteria2.mode, 'deep'); assert.equal(by.hysteria2.kbps, 900); assert.equal(by.hysteria2.ms, 60);
    assert.equal(by.trojan.ms, null); assert.match(by.trojan.err, /замер на 16 КБ/);
  } finally { await app.close(); }
});

test('скачивание через прокси: поток, который замер после первых килобайт, ловится', async () => {
  const net = require('node:net'), NET = require('../lib/net');
  // «прокси», который принимает CONNECT, отдаёт пару килобайт мусора вместо TLS и молчит — как замороженное соединение
  const srv = net.createServer((c) => { c.once('data', () => { c.write('HTTP/1.1 200 OK\r\n\r\n'); }); });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  try {
    await assert.rejects(NET.downloadVia({ proxyPort: srv.address().port, timeout: 1500 }), /замер|не пошли|закрылось|TLS|socket/i);
  } finally { srv.close(); }
});

test('«Поиск доступа»: установка с найденными портами и маскировкой (custom), остальные — случайные; поиск идёт фоном', async () => {
  const { app, call } = await boot();
  try {
    let seen;
    app.deps.deployServer = async (params) => { seen = params; return { link: bundle() }; };
    let res = await call('POST', '/api/deploy', { servers: [{ host: '203.0.113.21', password: 'x', portMode: 'custom', ports: { vless: 443, xhttp: 8443, hysteria2: 443 }, realitySni: 'vk.com', certSni: 'vk.com', shadowtlsSni: 'vk.com' }] });
    assert.equal(res.status, 200);
    for (let i = 0; i < 100 && !seen; i++) await new Promise((r2) => setTimeout(r2, 20));
    assert.equal(seen.ports.vless, 443); assert.equal(seen.ports.xhttp, 8443); assert.equal(seen.ports.hysteria2, 443, 'TCP 443 и UDP 443 уживаются');
    assert.ok(seen.ports.trojan >= 20000 && seen.ports.trojan <= 60999);
    assert.equal(seen.avoidBusy, true); assert.equal(seen.certSni, 'vk.com'); assert.equal(seen.shadowtlsSni, 'vk.com');
    for (let i = 0; i < 100 && app.deps && (await call('GET', '/api/state')).json.job && (await call('GET', '/api/state')).json.job.running; i++) await new Promise((r2) => setTimeout(r2, 20));
    res = await call('POST', '/api/deploy', { servers: [{ host: '203.0.113.22', password: 'x', portMode: 'custom', ports: { vless: 70000 } }] });
    assert.equal(res.status, 400); assert.match(res.json.error, /порт для vless/);
    app.deps.findAccess = async ({ onLine }) => { onLine('строка'); return { text: 'строка', variants: [{ id: 'tcp', title: 'T', why: 'w', ports: { vless: 443 } }], found: { tcp: [443] } }; };
    res = await call('POST', '/api/access/scan');
    assert.equal(res.status, 200);
    let st; for (let i = 0; i < 50; i++) { st = (await call('GET', '/api/access/scan')).json; if (!st.running) break; await new Promise((r2) => setTimeout(r2, 20)); }
    assert.equal(st.variants[0].ports.vless, 443); assert.deepEqual(st.lines, ['строка']);
  } finally { await app.close(); }
});

test('«Проверить UDP до моего сервера»: нужен пароль или сохранённый доступ; проверка идёт фоном', async () => {
  const { app, call } = await boot();
  try {
    let res = await call('POST', '/api/access/udp', { host: '203.0.113.30' });
    assert.equal(res.status, 400); assert.match(res.json.error, /пароль SSH/);
    let closed = false;
    app.deps.sshSession = async () => ({ run: async () => 0, close() { closed = true; } });
    app.deps.checkUdpToServer = async (t, host, { onLine }) => { onLine('UDP 53 ✓'); t.close(); return { ok: [53], text: 'UDP 53 ✓' }; };
    res = await call('POST', '/api/access/udp', { host: '203.0.113.30', password: 'x' });
    assert.equal(res.status, 200);
    let st; for (let i = 0; i < 50; i++) { st = (await call('GET', '/api/access/udp')).json; if (!st.running) break; await new Promise((r) => setTimeout(r, 20)); }
    assert.deepEqual(st.ok, [53]); assert.deepEqual(st.lines, ['UDP 53 ✓']); assert.ok(closed);
  } finally { await app.close(); }
});

test('DNS-туннель: установка по SSH добавляет профиль «через Яндекс DNS» и говорит, какие записи вписать у домена', async () => {
  const { app, call } = await boot();
  try {
    let res = await call('POST', '/api/dnstt/install', { host: '203.0.113.40', domain: 'example.ru' });
    assert.equal(res.status, 400); assert.match(res.json.error, /пароль SSH/);
    res = await call('POST', '/api/dnstt/install', { host: '203.0.113.40', domain: 'не домен', password: 'x' });
    assert.equal(res.status, 400); assert.match(res.json.error, /домен/);
    let script = '';
    app.deps.sshSession = async () => ({ async run(s, onLine) { script = s; ['QUASAR_LOG=Ключи туннеля созданы', 'QUASAR_DNSTT_IP=203.0.113.40', 'QUASAR_DNSTT_PUB=' + 'cd'.repeat(32), 'QUASAR_DONE=1'].forEach(onLine); return 0; }, close() {} });
    res = await call('POST', '/api/dnstt/install', { host: '203.0.113.40', domain: 'https://Example.RU/', password: 'x' });
    assert.equal(res.status, 200); assert.equal(res.json.tunnel, 't.example.ru');
    let st; for (let i = 0; i < 50; i++) { st = (await call('GET', '/api/dnstt/install')).json; if (!st.running) break; await new Promise((r) => setTimeout(r, 20)); }
    assert.ok(st.ok, st.lines.join('\n'));
    assert.match(script, /t\.example\.ru 127\.0\.0\.1:1085/);
    assert.deepEqual(st.records, ['ns-t.example.ru.  A   203.0.113.40', 't.example.ru.  NS  ns-t.example.ru.']);
    const it = app.store.data.servers.find((x) => x.proto === 'dnstt');
    assert.equal(it.host, 't.example.ru'); assert.equal(it.x.pubkey, 'cd'.repeat(32)); assert.equal(it.x.resolver, 'udp:77.88.8.8:53');
    assert.ok(st.lines.some((l) => /добавь две записи/.test(l)));
  } finally { await app.close(); }
});
