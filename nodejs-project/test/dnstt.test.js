'use strict';
// DNS-туннель (dnstt) через разрешённый DNS: установка на сервер, записи для домена, клиент через UDP / DoT / DoH
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const T = require('../lib/dnsttinstall');
const COREREG = require('../lib/cores');

const PUB = 'ab'.repeat(32);

test('dnstt: скрипт установки — только своё, UDP 53 на публичном адресе, стоп если 53 занят чужим DNS', () => {
  const s = T.installScript({ tunnel: 't.example.ru', mtu: 900 });
  assert.match(s, /-udp \$IP:53 -mtu 900 -privkey-file \/etc\/quasar\/dnstt\.key t\.example\.ru 127\.0\.0\.1:1085/);
  assert.match(s, /UDP 53 на сервере уже занят другой программой/);
  assert.match(s, /127\\\.0\\\.0\\\.5\[34\]:53/, 'systemd-resolved не считается занявшим порт');
  assert.match(s, /"listen":"127\.0\.0\.1","listen_port":1085/, 'SOCKS-выход только на localhost');
  assert.match(s, /releases\/download\/dnstt-bin\/dnstt-server-linux-\$A/);
  assert.throws(() => T.installScript({ tunnel: 'нет домена' }), /Домен туннеля/);
  assert.throws(() => T.installScript({ tunnel: 't.example.ru', mtu: 50 }), /MTU/);
  const o = T.parseOutput(['QUASAR_LOG=a', 'QUASAR_DNSTT_IP=203.0.113.5', 'QUASAR_DNSTT_PUB=' + PUB.toUpperCase(), 'QUASAR_DONE=1']);
  assert.equal(o.pub, PUB); assert.equal(o.ip, '203.0.113.5');
  assert.throws(() => T.parseOutput(['QUASAR_ERROR=UDP 53 занят']), /UDP 53 занят/);
  assert.throws(() => T.parseOutput(['QUASAR_DONE=1']), /не подтвердил/);
  const r = T.dnsRecords('Example.RU.', '203.0.113.5');
  assert.equal(r.tunnel, 't.example.ru');
  assert.deepEqual(r.records, ['ns-t.example.ru.  A   203.0.113.5', 't.example.ru.  NS  ns-t.example.ru.']);
});

test('dnstt: клиент — через обычный DNS (UDP 53), DNS поверх TLS или HTTPS; ключ и адрес проверяются', () => {
  const ad = COREREG.adapterFor({ proto: 'dnstt' });
  const mk = (resolver, pubkey = PUB) => ad.make({ proto: 'dnstt', host: 't.example.ru', port: 53, x: { pubkey, resolver } }, 41000, { dataDir: os.tmpdir(), appDir: path.join(__dirname, '..') });
  assert.deepEqual(mk('udp:77.88.8.8:53').args.slice(0, 2), ['-udp', '77.88.8.8:53']);
  assert.deepEqual(mk('77.88.8.8').args.slice(0, 2), ['-udp', '77.88.8.8:53']);
  assert.deepEqual(mk('dot:77.88.8.8:853').args.slice(0, 2), ['-dot', '77.88.8.8:853']);
  assert.deepEqual(mk('https://common.dot.dns.yandex.net/dns-query').args.slice(0, 2), ['-doh', 'https://common.dot.dns.yandex.net/dns-query']);
  const a = mk('udp:77.88.8.8:53');
  assert.deepEqual(a.args.slice(-2), ['t.example.ru', '127.0.0.1:41000']);
  assert.equal(a.files[0].content.trim(), PUB);
  assert.throws(() => mk('dns.yandex'), /udp:77\.88\.8\.8:53/);
  assert.throws(() => mk('udp:77.88.8.8:53', 'xyz'), /64 знака hex/);
});

test('dnstt: на Android клиент берётся из APK (libdnsttclient.so)', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nd-'));
  fs.writeFileSync(path.join(dir, 'libdnsttclient.so'), 'x');
  const prev = process.env.QUASAR_NATIVE_DIR; process.env.QUASAR_NATIVE_DIR = dir;
  try { assert.equal(COREREG.findExe(path.join(__dirname, '..'), 'dnstt'), path.join(dir, 'libdnsttclient.so')); }
  finally { if (prev === undefined) delete process.env.QUASAR_NATIVE_DIR; else process.env.QUASAR_NATIVE_DIR = prev; }
});
