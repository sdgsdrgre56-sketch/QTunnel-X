'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const crypto = require('node:crypto');
const M = require('../index');

const fixedRand = (() => { let c = 0; return (n) => Buffer.from(Array.from({ length: n }, () => (c++ * 37 + 11) & 255)); })();
const plan = () => M.buildServerPlan({ host: '203.0.113.5', name: 'Тест', rand: fixedRand });

test('ключи Reality: 32 байта, пара подходит друг к другу', () => {
  const k = M.genReality();
  assert.equal(M.fromB64(k.privateKey).length, 32);
  assert.equal(M.fromB64(k.publicKey).length, 32);
  const priv = crypto.createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b656e04220420', 'hex'), M.fromB64(k.privateKey)]), format: 'der', type: 'pkcs8' });
  const pub = crypto.createPublicKey(priv).export({ type: 'spki', format: 'der' }).subarray(-32);
  assert.equal(M.b64u(pub), k.publicKey);
});

test('конфиг: все протоколы на месте, порты разные, теги уникальны', () => {
  const p = plan();
  const types = p.config.inbounds.map((i) => i.type);
  for (const t of ['vless', 'hysteria2', 'tuic', 'anytls', 'trojan', 'shadowsocks', 'shadowtls']) assert.ok(types.includes(t), t);
  const tags = p.config.inbounds.map((i) => i.tag);
  assert.equal(new Set(tags).size, tags.length);
  const ports = p.config.inbounds.filter((i) => i.listen_port).map((i) => i.listen_port);
  assert.equal(new Set(ports).size, ports.length);
  JSON.parse(JSON.stringify(p.config));
  const st = p.config.inbounds.find((i) => i.type === 'shadowtls');
  assert.ok(p.config.inbounds.some((i) => i.tag === st.detour));
  const ss = p.config.inbounds.find((i) => i.tag === 'ss2022');
  assert.equal(Buffer.from(ss.password, 'base64').length, 16);
});

test('самоподписанный режим: сертификат с диска; режим с доменом: ACME и порт 80', () => {
  const a = plan();
  assert.equal(a.insecure, true);
  assert.equal(a.config.inbounds.find((i) => i.type === 'hysteria2').tls.certificate_path, '/etc/quasar/cert.pem');
  const b = M.buildServerPlan({ host: '203.0.113.5', domain: 'vpn.example.com', email: 'a@example.com', rand: fixedRand });
  assert.equal(b.insecure, false);
  assert.deepEqual(b.config.inbounds.find((i) => i.type === 'tuic').tls.acme.domain, ['vpn.example.com']);
  assert.ok(b.firewall.some((f) => f.port === 80));
});

test('одинаковые порты запрещены, кривые порты тоже', () => {
  assert.throws(() => M.buildServerPlan({ host: 'h', ports: { tuic: 8443 } }), /дважды/);
  assert.throws(() => M.buildServerPlan({ host: 'h', ports: { tuic: 70000 } }), /Неверный порт/);
  assert.throws(() => M.buildServerPlan({}), /адрес/);
});

test('ссылки: сборка и разбор туда-обратно для каждого протокола', () => {
  const p = plan();
  const items = M.buildItems(p, 'AB'.repeat(32));
  for (const it of items.filter((i) => i.proto !== 'shadowtls')) {
    const back = M.parseLink(it.uri);
    assert.equal(back.proto, it.proto);
    assert.equal(back.host, '203.0.113.5');
    assert.equal(back.port, it.port);
    assert.equal(back.name, it.name);
    if (it.uuid) assert.equal(back.uuid, it.uuid);
    if (it.proto !== 'vless' && it.password) assert.equal(back.password, it.password);
  }
  const vless = M.parseLink(items[0].uri);
  assert.equal(vless.publicKey, p.secrets.reality.publicKey);
  assert.equal(vless.shortId, p.secrets.shortId);
  const hy = M.parseLink(items[1].uri);
  assert.equal(hy.params.pinSHA256, 'AB'.repeat(32));
  assert.equal(hy.insecure, true);
});

test('IPv6-адрес и спецсимволы в пароле не ломают ссылку', () => {
  const uri = M.buildLink({ proto: 'trojan', name: 'v6 #1', host: '2001:db8::1', port: 8446, password: 'p@ss/w:rd?&', sni: 'x.com' });
  const back = M.parseLink(uri);
  assert.equal(back.host, '2001:db8::1');
  assert.equal(back.password, 'p@ss/w:rd?&');
  assert.equal(back.name, 'v6 #1');
});

test('единая ссылка: упаковка и распаковка даёт весь список, включая ShadowTLS', () => {
  const items = M.buildItems(plan(), 'CD'.repeat(32));
  const link = M.packBundle({ name: 'Тест', host: '203.0.113.5', items });
  assert.ok(link.startsWith('quasar://'));
  const r = M.importText(link);
  assert.equal(r.items.length, 8);
  assert.deepEqual(r.items.map((i) => i.proto).sort(), ['anytls', 'http', 'hysteria2', 'shadowsocks', 'shadowtls', 'trojan', 'tuic', 'vless']);
  assert.equal(r.skipped.length, 0);
  assert.equal(r.items.find((i) => i.proto === 'shadowtls').ss.method, '2022-blake3-aes-128-gcm');
});

test('подписка base64 и просто ссылки по строкам тоже принимаются', () => {
  const items = M.buildItems(plan(), 'EF'.repeat(32));
  const sub = M.toSubscription(items);
  assert.equal(M.importText(sub).items.length, 7);
  const lines = items.filter((i) => i.uri).map((i) => i.uri).join('\n');
  assert.equal(M.importText(lines).items.length, 7);
  const withBad = lines + '\nvmess://abcd';
  const r = M.importText(withBad);
  assert.equal(r.items.length, 7);
  assert.equal(r.skipped.length, 1);
});

test('мусор и чужие версии отвергаются понятной ошибкой', () => {
  assert.throws(() => M.importText(''), /Пусто/);
  assert.throws(() => M.importText('привет, как дела'), /Не похоже/);
  assert.throws(() => M.importText('quasar://@@@'), /повреждена/);
  const wrong = 'quasar://' + M.b64u(Buffer.from(JSON.stringify({ v: 9, items: [] })));
  assert.throws(() => M.importText(wrong), /другой версии/);
  assert.throws(() => M.importText('x'.repeat(300000)), /длинный/);
});

test('скрипт установки: синтаксис bash верный, секреты не лежат в нём открытым текстом', () => {
  const p = plan();
  const script = M.installScript(p);
  const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
  const f = path.join(os.tmpdir(), 'quasar-install-test.sh');
  fs.writeFileSync(f, script);
  execFileSync('bash', ['-n', f]);
  for (const secret of [p.secrets.uuid, p.secrets.hy2, p.secrets.reality.privateKey, p.secrets.ssKey]) assert.ok(!script.includes(secret), 'секрет открытым текстом');
  const cfg = JSON.parse(Buffer.from(/echo '([A-Za-z0-9+/=]+)' \| base64 -d/.exec(script)[1], 'base64').toString());
  assert.deepEqual(cfg, JSON.parse(JSON.stringify(p.config)));
  assert.ok(script.includes('sing-box check'));
  assert.ok(script.includes('/CN=' + p.certSni));
});

const fakeTransport = (lines, code = 0) => ({ closed: false, async run(script, onLine) { assert.ok(script.startsWith('#!/bin/bash')); lines.forEach(onLine); return code; }, close() { this.closed = true; } });

test('установка: успешный ответ сервера даёт одну ссылку и подписку', async () => {
  const logs = [];
  const t = fakeTransport(['QUASAR_LOG=Ставлю', 'шум', 'QUASAR_CERT_SHA256=' + 'AA'.repeat(32), 'QUASAR_DONE=1']);
  const r = await M.deployServer({ host: '203.0.113.5' }, { transport: t, onLog: (l) => logs.push(l) });
  assert.ok(t.closed);
  assert.deepEqual(logs.slice(-1), ['Ставлю']);
  assert.equal(M.importText(r.link).items.length, 8);
  assert.equal(M.parseLink(r.items[1].uri).params.pinSHA256, 'AA'.repeat(32));
});

test('установка: ошибка сервера и обрыв превращаются в понятные ошибки', async () => {
  await assert.rejects(M.deployServer({ host: 'h' }, { transport: fakeTransport(['QUASAR_ERROR=Порты заняты: 443/tcp']) }), /Порты заняты/);
  await assert.rejects(M.deployServer({ host: 'h' }, { transport: fakeTransport(['QUASAR_LOG=ок'], 1) }), /прервалась/);
  await assert.rejects(M.deployServer({ host: 'h' }, { transport: fakeTransport(['QUASAR_DONE=1']) }), /отпечаток/);
});

test('установка со случайными портами: порты чужих программ на сервере не занимаются, SSH и 80 тоже', async () => {
  const S = require('../lib/serverconf');
  const ports = S.portsFor('random');
  const firstTwo = Object.values(ports).slice(0, 2);
  const busy = [...firstTwo, 2019, 51820];
  const scripts = [];
  const t = { closed: false, async run(script, onLine) {
    scripts.push(script);
    if (scripts.length === 1) { busy.forEach((p) => onLine('QUASAR_USED=' + p)); onLine('QUASAR_USED=99999'); onLine('мусор'); onLine('QUASAR_PROBE_DONE=1'); return 0; }
    ['QUASAR_CERT_SHA256=' + 'AA'.repeat(32), 'QUASAR_DONE=1'].forEach(onLine); return 0;
  }, close() { this.closed = true; } };
  const logs = [];
  const r = await M.deployServer({ host: '203.0.113.7', port: 22, ports, avoidBusy: true }, { transport: t, onLog: (l) => logs.push(l) });
  assert.equal(scripts.length, 2);
  const used = Object.values(r.plan.ports);
  for (const p of [...busy, 22, 80]) assert.ok(!used.includes(p), 'занятый порт ' + p);
  assert.equal(new Set(used).size, used.length, 'порты не повторяются');
  assert.ok(used.every((p) => p >= 20000 && p <= 60999));
  assert.ok(logs.some((l) => /уже заняты порты: .*2019/.test(l)));
  assert.deepEqual(require('../lib/deploy').parseBusy(['QUASAR_USED=443/tcp', 'QUASAR_USED=443/tcp', 'QUASAR_USED=53/udp', 'QUASAR_USED=8080', 'QUASAR_USED=0/tcp', 'x QUASAR_USED=5']), ['443/tcp', '53/udp', '8080']);
  // TCP и UDP с одним номером — разные порты; занятый по TCP номер годится для UDP-протокола
  const fp = S.freeRandomPorts({ vless: 443, hysteria2: 443, trojan: 8443 }, ['8443/tcp', '443/udp'], [22]);
  assert.equal(fp.vless, 443); assert.notEqual(fp.hysteria2, 443); assert.notEqual(fp.trojan, 8443);
  const fp2 = S.freeRandomPorts({ vless: 443, hysteria2: 443 }, ['443/tcp']); assert.notEqual(fp2.vless, 443); assert.equal(fp2.hysteria2, 443);
  // без случайных портов сервер заранее не опрашивается (как раньше)
  const t2 = fakeTransport(['QUASAR_CERT_SHA256=' + 'AA'.repeat(32), 'QUASAR_DONE=1']);
  await M.deployServer({ host: '203.0.113.8' }, { transport: t2 });
});
