'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { buildClientConfig, ADS_URL } = require('../lib/clientconf');
const { SysProxy } = require('../lib/sysproxy');
const { Store } = require('../lib/store');

const item = { proto: 'trojan', host: '203.0.113.5', port: 8446, password: 'p' };

test('TUN: добавляется вход tun, DNS и перехват DNS', () => {
  const c = buildClientConfig(item, { tun: true });
  assert.ok(c.inbounds.some((i) => i.type === 'tun' && i.auto_route && i.strict_route));
  assert.ok(c.inbounds.some((i) => i.type === 'mixed'));
  assert.deepEqual(c.route.rules.slice(0, 2), [{ action: 'sniff' }, { protocol: 'dns', action: 'hijack-dns' }]);
  assert.equal(c.dns.final, 'dns-remote');
  assert.equal(c.route.default_domain_resolver, 'dns-local');
  assert.equal(buildClientConfig(item, {}).inbounds.length, 1);
});

test('свои правила идут первыми, большой список рекламы подключается как rule_set', () => {
  const c = buildClientConfig(item, { adblock: true, bigAds: true, rules: [{ kind: 'suffix', value: 'bank.ru', action: 'direct' }, { kind: 'domain', value: 'ads.example.com', action: 'block' }] });
  assert.deepEqual(c.route.rules[0], { domain_suffix: ['bank.ru'], outbound: 'direct' });
  assert.deepEqual(c.route.rules[1], { domain: ['ads.example.com'], action: 'reject' });
  assert.equal(c.route.rule_set[0].url, ADS_URL);
  assert.equal(c.route.rule_set[0].download_detour, 'proxy');
  assert.ok(!buildClientConfig(item, { adblock: true }).route.rule_set);
});

test('Store: правила проверяются, лимит принимает только число', () => {
  const s = new Store(fs.mkdtempSync(path.join(os.tmpdir(), 'q-')));
  s.addRule({ kind: 'suffix', value: 'https://Bank.ru/x', action: 'direct' });
  s.addRule({ kind: 'suffix', value: 'bank.ru', action: 'block' });   // заменяет, а не дублирует
  assert.deepEqual(s.data.settings.rules, [{ kind: 'suffix', value: 'bank.ru', action: 'block' }]);
  assert.throws(() => s.addRule({ kind: 'suffix', value: 'a b', action: 'direct' }), /домен/);
  assert.throws(() => s.addRule({ kind: 'suffix', value: 'a.ru', action: 'x' }), /Действие/);
  assert.throws(() => s.setSettings({ limitGb: -1 }), /Лимит/);
  s.setSettings({ limitGb: 150 }); assert.equal(s.data.settings.limitGb, 150);
  s.removeRule('suffix', 'bank.ru'); assert.equal(s.data.settings.rules.length, 0);
});

test('SysProxy: включает, запоминает прежнее и возвращает', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'q-'));
  const calls = [];
  const run = async (cmd, args) => {
    calls.push([cmd, ...args].join(' '));
    if (cmd === 'reg' && args[0] === 'query') return '    ProxyEnable    REG_DWORD    0x0\n    ProxyServer    REG_SZ    old:3128\n';
    return '';
  };
  const sp = new SysProxy({ dataDir: dir, run, platform: 'win32' });
  await sp.enable(10808);
  assert.ok(sp.active);
  assert.ok(calls.some((c) => c.includes('ProxyServer') && c.includes('127.0.0.1:10808')));
  await sp.enable(10808);                                        // повторное включение не затирает бэкап
  assert.equal(JSON.parse(fs.readFileSync(sp.file, 'utf8')).server, 'old:3128');
  assert.equal(await sp.restore(), true);
  assert.ok(calls.some((c) => c.includes('ProxyServer') && c.includes('old:3128')));
  assert.equal(sp.active, false);
  assert.equal(await sp.restore(), false);
  await assert.rejects(new SysProxy({ dataDir: dir, run, platform: 'linux' }).enable(1), /только в Windows/);
});
