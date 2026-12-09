'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const A = require('../lib/alarm');
const { Secret } = require('../lib/secret');

const it = (host, proto, port, extra = {}) => ({ id: host + proto + port, host, proto, port, group: host, ...extra });

function fakeCtx({ servers, works, access = {}, reachable = () => true, redeploy, sshReach = reachable }) {
  const log = []; let cur = null; const calls = { connect: [], redeploy: [], disconnect: 0 };
  const ctx = {
    log: (l) => log.push(l), servers: () => servers, group: (h) => h, access: (h) => access[h] || null,
    connect: async (id) => { calls.connect.push(id); cur = id; }, disconnect: async () => { calls.disconnect++; cur = null; },
    works: async () => works(cur), tcpPing: async (h, p) => ((p === (access[h] && access[h].port) ? sshReach(h, p) : reachable(h, p)) ? 10 : null),
    viaProxySock: async (h, p) => ({ fake: `${h}:${p}` }), maskSites: () => ['my.mask.example'],
    redeploy: async (h, ov, route) => { calls.redeploy.push({ h, ov, route }); const got = await redeploy(h, ov, route); servers.push(...got); return got; },
  };
  return { ctx, log, calls };
}

test('маскировка: что меняется в приложении, что на сервере, что нельзя', () => {
  assert.equal(A.maskInfo(it('h', 'vless', 1, { sni: 'www.apple.com' })).where, 'server');
  assert.equal(A.maskInfo(it('h', 'shadowtls', 1, { sni: 'a' })).key, 'shadowtls');
  assert.equal(A.maskInfo(it('h', 'shadowquic', 1, { x: { sni: 'cloudflare.com' } })).value, 'cloudflare.com');
  assert.equal(A.maskInfo(it('h', 'hysteria2', 1, { sni: 'www.bing.com', insecure: true })).where, 'client');
  assert.equal(A.maskInfo(it('h', 'trojan', 1, { sni: 'vpn.my.com', insecure: false })).where, 'fixed');
  assert.equal(A.maskInfo(it('h', 'photon', 1, { x: { sni: '' } })).key, 'x.sni');
  assert.equal(A.maskInfo(it('h', 'shadowsocks', 1)), null);
  assert.throws(() => A.checkMask('not a site'), /адрес сайта/);
  assert.equal(A.checkMask(' WWW.Apple.com '), 'www.apple.com');
});

test('порты сервера сохраняются при смене маскировки, недостающие — случайные без совпадений', () => {
  const p = A.portsOf([it('h', 'vless', 443), it('h', 'vless', 8450, { transport: 'xhttp' }), it('h', 'hysteria2', 8443)]);
  assert.equal(p.vless, 443); assert.equal(p.xhttp, 8450); assert.equal(p.hysteria2, 8443);
  assert.equal(new Set(Object.values(p)).size, Object.keys(p).length);
});

test('тревога: перебирает протоколы и серверы, пока не пробьётся', async () => {
  const servers = [it('A', 'vless', 443), it('A', 'hysteria2', 8443), it('B', 'trojan', 8446), it('B', 'vless', 443)];
  const { ctx, log } = fakeCtx({ servers, works: (cur) => cur === 'Btrojan8446' });
  const r = await A.runAlarm(ctx, { current: 'A' });
  assert.equal(r.ok, true); assert.equal(r.how, 'protocol'); assert.equal(r.item.id, 'Btrojan8446');
  assert.ok(log.some((l) => /Пробую A · vless/.test(l)));
  // на B порядок: сначала vless, потом trojan
  assert.ok(log.findIndex((l) => /B · vless/.test(l)) < log.findIndex((l) => /B · trojan/.test(l)));
});

test('тревога: ничего не пробилось — меняет маскировку и порты на сервере с сохранённым доступом', async () => {
  const servers = [it('A', 'vless', 443, { sni: 'www.apple.com' }), it('A', 'shadowtls', 8447, { sni: 'www.apple.com' })];
  const { ctx, calls, log } = fakeCtx({
    servers, access: { A: { port: 22 } }, works: (cur) => cur === 'Avless31000',
    redeploy: async () => [it('A', 'vless', 31000, { sni: 'www.amd.com' })],
  });
  const r = await A.runAlarm(ctx, { current: 'A' });
  assert.equal(r.ok, true); assert.equal(r.how, 'rotate');
  const ov = calls.redeploy[0].ov;
  assert.equal(ov.portMode, 'random');
  assert.ok(!ov.realityCandidates.includes('www.apple.com') && ov.realityCandidates[0] === 'my.mask.example');   // свои сайты первыми, старый — исключён
  assert.notEqual(ov.shadowtlsSni, 'www.apple.com');
  assert.equal(calls.redeploy[0].route.kind, 'direct');
  assert.ok(log.some((l) => /Шаг 3/.test(l)));
});

test('тревога: IP не отвечает — идёт на сервер через WARP; без доступа честно говорит, что нужен новый IP', async () => {
  const servers = [it('A', 'vless', 443, { sni: 's' }), it('W', 'warp', 443)];
  const { ctx, calls } = fakeCtx({
    servers, access: { A: { port: 22 } }, reachable: (h) => h !== 'A', works: (cur) => cur === 'Wwarp443' || cur === 'Avless40000',
    redeploy: async () => [it('A', 'vless', 40000, { sni: 'x' })],
  });
  const r = await A.runAlarm(ctx, { current: 'A' });
  assert.equal(r.how, 'rotate'); assert.equal(calls.redeploy[0].route.kind, 'warp');
  assert.deepEqual(await calls.redeploy[0].route.sock(), { fake: 'A:22' });

  const s2 = [it('A', 'vless', 443)];
  const f2 = fakeCtx({ servers: s2, reachable: () => false, works: () => false, redeploy: async () => [] });
  const r2 = await A.runAlarm(f2.ctx, {});
  assert.equal(r2.ok, false); assert.equal(f2.calls.disconnect, 1);
  assert.ok(f2.log.some((l) => /доступ не сохранён/.test(l)));
  assert.ok(f2.log.some((l) => /нужен новый IP/.test(l)));
});

test('тревога: свои серверы мертвы, но WARP даёт выход', async () => {
  const servers = [it('A', 'vless', 443), it('W', 'warp', 443)];
  const { ctx } = fakeCtx({ servers, works: (cur) => cur === 'Wwarp443', redeploy: async () => [] });
  const r = await A.runAlarm(ctx, {});
  assert.equal(r.how, 'warp');
});

test('сохранённый доступ шифруется и расшифровывается, в файле нет пароля открытым текстом', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'q-'));
  const s = new Secret(dir, 'linux');
  const blob = await s.protect('пароль-root-123');
  assert.ok(blob.startsWith('aes:') && !blob.includes('пароль'));
  assert.equal(await s.unprotect(blob), 'пароль-root-123');
  const bad = 'aes:' + Buffer.from(Buffer.from(blob.slice(4), 'base64').map((b, i) => (i === 40 ? b ^ 1 : b))).toString('base64');
  await assert.rejects(s.unprotect(bad));
});

test('DPAPI в Windows: пароль с кириллицей уходит и возвращается в base64, не через кодировку консоли', async () => {
  const seen = [];
  // имитация PowerShell: «шифрует» реверсом байт; важно, что на вход и выход идёт только ASCII
  const fake = async (script, input) => { seen.push(input); assert.match(input, /^[A-Za-z0-9+/=]+$/); const b = Buffer.from(input, 'base64'); return Buffer.from(b).reverse().toString('base64'); };
  const s = new Secret(fs.mkdtempSync(path.join(os.tmpdir(), 'q-')), 'win32', fake);
  const blob = await s.protect('пароль-Ёж-123');
  assert.ok(blob.startsWith('dpapi:'));
  assert.equal(await s.unprotect(blob), 'пароль-Ёж-123');
});
