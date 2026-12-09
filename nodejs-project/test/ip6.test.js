'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const IP6 = require('../lib/ip6');

test('IPv6: разбор ответа сервера и отсев непубличных адресов', () => {
  assert.deepEqual(IP6.parse(['QUASAR_IP6=2a01:4f9:c012::1', 'QUASAR_DONE=1']), { addr: '2a01:4f9:c012::1' });
  assert.deepEqual(IP6.parse(['QUASAR_IP6_NONE=1', 'QUASAR_DONE=1']), { none: true });
  assert.deepEqual(IP6.parse(['QUASAR_IP6=fd00::1', 'QUASAR_DONE=1']), { none: true });
  assert.throws(() => IP6.parse(['мусор']), /не ответил/);
  for (const a of ['::1', 'fe80::1', 'fc00::1', '2001:db8::1', 'ff02::1', '1.2.3.4']) assert.equal(IP6.isPublic6(a), false, a);
});

test('IPv6: двойники профилей только для IPv4-серверов, без вложенных двойников', () => {
  const items = [{ id: 'a', proto: 'vless', host: '1.2.3.4', port: 443, name: 'V', group: 'Г' }, { id: 'b', proto: 'nova', host: '1.2.3.4', port: 8470, name: 'N', group: 'Г' }, { id: 'c', proto: 'vless', host: 'a.example', port: 443, name: 'D' }];
  const t = IP6.twinItems(items, '1.2.3.4', '2a01::1');
  assert.equal(t.length, 2);
  assert.ok(t.every((x) => x.host === '2a01::1' && x.via6Of === '1.2.3.4' && !x.id && /IPv6$/.test(x.name)));
  assert.equal(IP6.twinItems(items, 'a.example', '2a01::1').length, 0);
});

const M = require('../index'); const fs = require('node:fs'); const os = require('node:os'); const path = require('node:path');
const { createApp } = require('../server'); const { Core } = require('../lib/core');
test('IPv6: кнопка добавляет двойников, повтор не дублирует, удаление сервера убирает и их', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'quasar-ip6-'));
  const app = createApp({ dataDir: dir, token: 't', core: new Core({ dataDir: dir, appDir: dir, exe: '/bin/false' }), pollMs: 100000 });
  const port = await app.listen(0);
  const call = async (m, p, b) => { const r = await fetch(`http://127.0.0.1:${port}${p}`, { method: m, headers: { 'X-Quasar-Token': 't', 'Content-Type': 'application/json' }, body: b ? JSON.stringify(b) : undefined }); return { status: r.status, json: await r.json().catch(() => null) }; };
  try {
    const plan = M.buildServerPlan({ host: '127.0.0.1', name: 'Т' });
    const imp = M.importText(M.packBundle({ name: 'Т', host: '127.0.0.1', items: M.buildItems(plan, 'AB'.repeat(32)) }));
    app.store.addServers(imp.items, imp.name);
    const n0 = app.store.data.servers.length;
    assert.equal((await call('POST', '/api/ip6/detect', { host: '127.0.0.1' })).status, 400);
    app.store.data.access['127.0.0.1'] = { port: 22, username: 'root', secret: 'x', at: 1 };
    app.deps.sshSession = async () => ({ async run() { return ['QUASAR_IP6=2a01:4f9::7', 'QUASAR_DONE=1']; }, close() {} });
    const wait = async () => { for (let i = 0; i < 200; i++) { const r = await call('POST', '/api/ip6/detect', {host: 'zz'}); if (!/идёт установка/.test(JSON.stringify(r.json))) break; await new Promise((q) => setTimeout(q, 30)); } };
    assert.equal((await call('POST', '/api/ip6/detect', { host: '127.0.0.1' })).status, 200); await wait();
    const tw = app.store.data.servers.filter((x) => x.via6Of);
    assert.equal(tw.length, n0); assert.equal(app.store.data.ip6['127.0.0.1'], '2a01:4f9::7');
    await call('POST', '/api/ip6/detect', { host: '127.0.0.1' }); await wait();
    assert.equal(app.store.data.servers.length, n0 * 2);
    await call('POST', '/api/servers/delete-host', { host: '127.0.0.1' });
    assert.equal(app.store.data.servers.length, 0); assert.equal(app.store.data.ip6['127.0.0.1'], undefined);
  } finally { await app.close(); }
});
