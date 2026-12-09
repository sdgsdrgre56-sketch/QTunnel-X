'use strict';
// IPv6 сервера: Квазар сам спрашивает у сервера его публичный IPv6 (по SSH) и делает «двойники» профилей на этом адресе.
// Если IPv4 сервера заблокируют, «Лучший» и автопереключение возьмут двойника. Часть протоколов на сервере слушает только IPv4, их двойники просто не ответят на пинг.
const net = require('net');

const PROBE = `#!/bin/bash
A=$(ip -6 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | grep -viE '^(fc|fd|fe80)' | head -1)
if [ -n "$A" ]; then echo "QUASAR_IP6=$A"; else echo "QUASAR_IP6_NONE=1"; fi
echo "QUASAR_DONE=1"
`;

// Публичный ли это адрес (не петля, не link-local, не ULA, не документационный)
function isPublic6(a) {
  if (!net.isIPv6(a)) return false;
  const s = a.toLowerCase();
  return !(s === '::' || s === '::1' || /^fe[89ab]/.test(s) || /^f[cd]/.test(s) || s.startsWith('2001:db8') || s.startsWith('ff'));
}
const isV4 = (h) => net.isIPv4(h);

// → { addr } | { none: true }; бросает ошибку, если сервер не ответил
function parse(lines) {
  let addr = '', none = false, done = false;
  for (const l of lines) {
    const m = /^QUASAR_(IP6|IP6_NONE|DONE)=(.*)$/.exec(l); if (!m) continue;
    if (m[1] === 'IP6') addr = m[2].trim(); else if (m[1] === 'IP6_NONE') none = true; else done = true;
  }
  if (!done) throw new Error('Сервер не ответил на запрос IPv6');
  if (addr && isPublic6(addr)) return { addr };
  return { none: true };
}

// Двойники профилей на адресе IPv6. Берём только профили по IPv4-адресу (по домену сертификат привязан к имени, IPv6-адрес там не подойдёт)
function twinItems(items, host, addr) {
  if (!isV4(host)) return [];
  const grp = (items[0] && items[0].group) || host;
  return items.filter((x) => x.host === host && !x.via6Of).map((x) => {
    const { id, ping, ...rest } = x;
    return { ...rest, host: addr, via6Of: host, name: String(x.name || x.proto) + ' · IPv6', group: grp + ' · IPv6' };
  });
}

// Включить адрес на сервере: /128 на основной карточке + маршрут по умолчанию через шлюз (если IPv6-маршрута ещё нет), проверка пингом, автозапуск systemd.
// Только добавляет адрес и маршрут; IPv4 и SSH не трогает.
function enableScript(addr, gw) {
  const a = String(addr).replace(/[^0-9a-fA-F:]/g, ''), g = String(gw || '').replace(/[^0-9a-fA-F:%a-z0-9]/g, '');
  return `#!/bin/bash
A='${a}'; GW='${g}'
IF=$(ip -o -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* dev \\([^ ]*\\).*/\\1/p' | head -1)
[ -z "$IF" ] && IF=$(ip -o link show up | awk -F': ' '$2!="lo"{print $2; exit}')
[ -z "$IF" ] && { echo "QUASAR_ERROR=Не нашёл сетевую карту сервера"; echo "QUASAR_DONE=1"; exit 0; }
echo "QUASAR_LOG=Сетевая карта: $IF"
sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.$IF.disable_ipv6=0 2>/dev/null
ip -6 addr show dev "$IF" | grep -qF "$A/" || ip -6 addr add "$A/128" dev "$IF" 2>/dev/null
if ! ip -6 route show default 2>/dev/null | grep -q .; then
  [ -z "$GW" ] && GW=$(ip -6 neigh show dev "$IF" 2>/dev/null | awk '/router/{print $1; exit}')
  [ -z "$GW" ] && GW=$(echo "$A" | awk -F: '{printf "%s:%s:%s:%s::1", $1,$2,$3,$4}')
  echo "QUASAR_LOG=Маршрута IPv6 не было, шлюз: $GW"
  ip -6 route add "$GW" dev "$IF" 2>/dev/null
  ip -6 route add default via "$GW" dev "$IF" 2>/dev/null
else echo "QUASAR_LOG=Маршрут IPv6 уже есть"; fi
OK=0; for T in 2606:4700:4700::1111 2001:4860:4860::8888; do ping -6 -c2 -W3 -I "$A" $T >/dev/null 2>&1 && OK=1 && break; done
if [ $OK = 1 ]; then
  CMD="/bin/bash -c 'ip -6 addr add $A/128 dev $IF; ip -6 route show default | grep -q . || { ip -6 route add $GW dev $IF; ip -6 route add default via $GW dev $IF; }; true'"
  printf '[Unit]\\nDescription=Quasar IPv6\nAfter=network-online.target\\nWants=network-online.target\\n[Service]\\nType=oneshot\\nExecStart=%s\\n[Install]\\nWantedBy=multi-user.target\\n' "$CMD" > /etc/systemd/system/quasar-ip6.service
  systemctl daemon-reload 2>/dev/null; systemctl enable quasar-ip6.service >/dev/null 2>&1
  echo "QUASAR_IP6_PING=ok"
else
  echo "QUASAR_IP6_PING=fail"; echo "QUASAR_LOG=Адрес добавлен, но наружу по IPv6 не выходит: проверьте в панели хостера, что адрес и шлюз верные и IPv6 включён для сервера"
fi
echo "QUASAR_DONE=1"
`;
}
function parseEnable(lines) {
  let ping = '', err = '', done = false; const logs = [];
  for (const l of lines) { const m = /^QUASAR_(LOG|ERROR|IP6_PING|DONE)=(.*)$/.exec(l); if (!m) continue; if (m[1] === 'LOG') logs.push(m[2]); else if (m[1] === 'ERROR') err = m[2]; else if (m[1] === 'IP6_PING') ping = m[2]; else done = true; }
  if (!done) throw new Error('Сервер не ответил');
  if (err) throw new Error(err);
  return { ok: ping === 'ok', logs };
}
module.exports = { PROBE, parse, twinItems, isPublic6, isV4, enableScript, parseEnable };
