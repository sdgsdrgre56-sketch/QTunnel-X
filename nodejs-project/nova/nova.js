#!/usr/bin/env node
'use strict';
// node nova.js keygen            — ключи и токен
// node nova.js server cfg.json   — сервер (на VPS)
// node nova.js client cfg.json   — локальный SOCKS5 (с "v2": true — Нова 2: «Созвездие» из нескольких линий и UDP)
const fs = require('fs');
const { createServer, NovaClient, NovaPool, createSocks, genConfig } = require('./transport');
const [cmd, file] = process.argv.slice(2);
if (cmd === 'keygen') {
  const c = genConfig();
  console.log(JSON.stringify({ server: { port: 8470, cert: '/etc/nova/cert.pem', key: '/etc/nova/key.pem', priv: c.priv, tokens: [c.token] }, client: { host: 'ВАШ_СЕРВЕР', port: 8470, pub: c.pub, token: c.token, pin: 'sha256 сертификата (hex)', listenPort: 1081, optimistic: true } }, null, 2));
} else if (cmd === 'server' && file) {
  const c = JSON.parse(fs.readFileSync(file, 'utf8'));
  createServer({ cert: fs.readFileSync(c.cert), key: fs.readFileSync(c.key), priv: c.priv, tokens: c.tokens, cover: c.cover, udp: c.udp, junk: c.junk, log: (l) => console.log(new Date().toISOString(), l) })
    .listen(c.port, c.listen || '0.0.0.0', () => console.log('Нова слушает порт ' + c.port));
} else if (cmd === 'client' && file) {
  const c = JSON.parse(fs.readFileSync(file, 'utf8'));
  const log = (l) => console.log(l);
  const cl = c.v2 ? new NovaPool({ ...c, log }) : new NovaClient(c);
  createSocks(cl, log).listen(c.listenPort, '127.0.0.1', () => {
    console.log((c.v2 ? 'Нова 2' : 'Нова') + '-клиент: SOCKS5 127.0.0.1:' + c.listenPort + (c.v2 ? ` (линий: ${cl.lanes.length}, UDP есть)` : ''));
    if (c.v2) cl.warmUp();
  });
} else { console.log('Использование: node nova.js keygen | server cfg.json | client cfg.json'); process.exit(1); }
