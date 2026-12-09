'use strict';
// Установка «Новы» на сервер по SSH (тем же сохранённым доступом, что и остальное в «Мои серверы»).
// Файлы уходят на сервер текстом (base64) вместе со скриптом; ставится только служба quasar-nova и папка /opt/quasar-nova,
// ключи в /etc/quasar/nova*. Остальные службы и порты не затрагиваются.
const fs = require('fs');
const path = require('path');
const FILES = ['proto.js', 'session.js', 'transport.js', 'mlkem.js', 'nova.js', 'setup-server.sh'];
const DEFAULT_PORT = 8470;

function installScript(port = DEFAULT_PORT, excl = [], dir = path.join(__dirname, '..', 'nova')) {
  const p = Number(port); if (!Number.isInteger(p) || p < 1 || p > 65535) throw new Error('Порт Новы: число от 1 до 65535');
  const ex = [...new Set(excl.map(Number).filter((n) => Number.isInteger(n) && n > 0 && n < 65536))].join(',');
  const put = FILES.map((f) => `echo '${fs.readFileSync(path.join(dir, f)).toString('base64')}' | base64 -d > "$D/${f}"`).join('\n');
  return `#!/bin/bash
D=/tmp/quasar-nova-src
rm -rf "$D"; mkdir -p "$D"
${put}
bash "$D/setup-server.sh" ${p} '${ex}'
RC=$?
rm -rf "$D"
exit $RC
`;
}
// Разбор строк QUASAR_* из ответа сервера → { port, pub, token, pin } или бросает ошибку
function parseOutput(lines) {
  const o = {}; let err = '', done = false; const logs = [];
  for (const l of lines) {
    const m = /^QUASAR_(LOG|ERROR|DONE|NOVA_PORT|NOVA_PUB|NOVA_TOKEN|NOVA_PIN)=(.*)$/.exec(l); if (!m) continue;
    const v = m[2].trim();
    if (m[1] === 'LOG') logs.push(v); else if (m[1] === 'ERROR') err = v; else if (m[1] === 'DONE') done = true;
    else o[m[1].slice(5).toLowerCase()] = v;
  }
  if (err) throw new Error(err);
  if (!done || !/^\d+$/.test(o.port || '') || !/^[A-Za-z0-9_-]{43}$/.test(o.pub || '') || !/^[A-Za-z0-9_-]{22}$/.test(o.token || '') || !/^[0-9A-Fa-f]{64}$/.test(o.pin || '')) throw new Error('Сервер не подтвердил установку «Новы»');
  return { port: Number(o.port), pub: o.pub, token: o.token, pin: o.pin.toUpperCase(), logs };
}
module.exports = { installScript, parseOutput, DEFAULT_PORT, FILES };
