'use strict';
// DNS-туннель (dnstt) на сервере: когда у телефона открыт только разрешённый DNS (например, Яндекс 77.88.8.8),
// запросы вида <данные>.t.домен уходят через этот DNS к твоему серверу — он «DNS-сервер» поддомена t.
// Ставится только своё: /opt/quasar-dnstt, ключи в /etc/quasar/dnstt.*, службы quasar-dnstt и quasar-dnstt-socks
// (SOCKS-выход туннеля — отдельный sing-box только на 127.0.0.1). Слушает UDP 53 на публичном адресе сервера, чтобы
// не мешать systemd-resolved (127.0.0.53). Если на 53 уже работает другой DNS-сервер — установка останавливается.
const DNSTT_BIN = 'https://github.com/sdgsdrgre56-sketch/QTunnel-X/releases/download/dnstt-bin';
const SOCKS_PORT = 1085;
const DOMAIN_RE = /^(?=.{4,200}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

// tunnel — поддомен туннеля (t.example.ru); mtu — размер ответа (меньше — надёжнее через чужие DNS)
function installScript({ tunnel, mtu = 1000, socksPort = SOCKS_PORT, binBase = DNSTT_BIN }) {
  const t = String(tunnel || '').toLowerCase();
  if (!DOMAIN_RE.test(t)) throw new Error('Домен туннеля неверный (пример: t.example.ru)');
  const m = Number(mtu); if (!Number.isInteger(m) || m < 200 || m > 1400) throw new Error('MTU: от 200 до 1400');
  return String.raw`#!/bin/bash
say(){ echo "QUASAR_LOG=$*"; }
die(){ echo "QUASAR_ERROR=$*"; exit 1; }
[ "$(id -u)" = 0 ] || die "Нужен root"
command -v curl >/dev/null 2>&1 || { apt-get update -qq >/dev/null 2>&1; apt-get install -y -qq curl >/dev/null 2>&1; } || true
case "$(uname -m)" in x86_64|amd64) A=amd64;; aarch64|arm64) A=arm64;; *) die "Процессор $(uname -m) не поддерживается";; esac
IP=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -1)
[ -n "$IP" ] || die "Не нашёл публичный IPv4 сервера"
say "Публичный адрес сервера: $IP"
# порт 53: свой dnstt (переустановка) — можно; systemd-resolved на 127.0.0.53/54 — не мешает; что-то другое — стоп
systemctl stop quasar-dnstt >/dev/null 2>&1
BUSY=$(ss -Hlnup 2>/dev/null | awk '$4 ~ /:53$/ {print $4" "$0}' | grep -vE '^127\.0\.0\.5[34]:53 ' | grep -vE '^(127\.|\[::1\])' | head -1)
if [ -n "$BUSY" ]; then die "UDP 53 на сервере уже занят другой программой (DNS-сервер?): $BUSY — DNS-туннель не ставлю, чтобы её не сломать"; fi
mkdir -p /opt/quasar-dnstt /etc/quasar
say "Скачиваю dnstt-server ($A)"
curl -fsSL --retry 3 -o /opt/quasar-dnstt/dnstt-server.new "${binBase}/dnstt-server-linux-$A" || die "Не скачался dnstt-server"
chmod 755 /opt/quasar-dnstt/dnstt-server.new && mv -f /opt/quasar-dnstt/dnstt-server.new /opt/quasar-dnstt/dnstt-server
if [ ! -s /etc/quasar/dnstt.key ]; then
  /opt/quasar-dnstt/dnstt-server -gen-key -privkey-file /etc/quasar/dnstt.key -pubkey-file /etc/quasar/dnstt.pub >/dev/null 2>&1 || die "Не создался ключ dnstt"
  chmod 600 /etc/quasar/dnstt.key; say "Ключи туннеля созданы"
else say "Ключи туннеля уже есть — оставляю (старые профили продолжат работать)"; fi
[ -x /opt/quasar/bin/sing-box ] || die "Нет /opt/quasar/bin/sing-box — сначала поставь сервер Квазаром («Мои серверы»), потом DNS-туннель"
cat > /etc/quasar/dnstt-socks.json <<EOF
{"log":{"level":"warn"},"inbounds":[{"type":"socks","tag":"in","listen":"127.0.0.1","listen_port":${socksPort}}],"outbounds":[{"type":"direct","tag":"direct"}]}
EOF
/opt/quasar/bin/sing-box check -c /etc/quasar/dnstt-socks.json >/dev/null 2>&1 || die "Конфиг SOCKS-выхода не прошёл проверку"
cat > /etc/systemd/system/quasar-dnstt-socks.service <<EOF
[Unit]
Description=Quasar DNS tunnel SOCKS exit
After=network-online.target
[Service]
ExecStart=/opt/quasar/bin/sing-box run -c /etc/quasar/dnstt-socks.json
Restart=always
RestartSec=3
[Install]
WantedBy=multi-user.target
EOF
cat > /etc/systemd/system/quasar-dnstt.service <<EOF
[Unit]
Description=Quasar DNS tunnel (dnstt) for ${t}
After=network-online.target quasar-dnstt-socks.service
[Service]
ExecStart=/opt/quasar-dnstt/dnstt-server -udp $IP:53 -mtu ${m} -privkey-file /etc/quasar/dnstt.key ${t} 127.0.0.1:${socksPort}
Restart=always
RestartSec=3
AmbientCapabilities=CAP_NET_BIND_SERVICE
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now quasar-dnstt-socks >/dev/null 2>&1 || die "Не запустился SOCKS-выход"
systemctl enable --now quasar-dnstt >/dev/null 2>&1 || die "Не запустился dnstt-server"
sleep 2
systemctl is-active --quiet quasar-dnstt || die "dnstt-server упал: $(journalctl -u quasar-dnstt -n 3 --no-pager 2>/dev/null | tail -1)"
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then ufw allow 53/udp >/dev/null 2>&1 && say "Файрвол: открыт UDP 53"; fi
if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then firewall-cmd --add-port=53/udp >/dev/null 2>&1; firewall-cmd --permanent --add-port=53/udp >/dev/null 2>&1; fi
echo "QUASAR_DNSTT_IP=$IP"
echo "QUASAR_DNSTT_PUB=$(tr -d '\n ' < /etc/quasar/dnstt.pub)"
echo "QUASAR_DONE=1"
`;
}

function parseOutput(lines) {
  const o = { logs: [] }; let err = '', done = false;
  for (const l of lines) {
    const m = /^QUASAR_(LOG|ERROR|DONE|DNSTT_IP|DNSTT_PUB)=(.*)$/.exec(l); if (!m) continue;
    const v = m[2].trim();
    if (m[1] === 'LOG') o.logs.push(v); else if (m[1] === 'ERROR') err = v; else if (m[1] === 'DONE') done = true;
    else if (m[1] === 'DNSTT_IP') o.ip = v; else if (m[1] === 'DNSTT_PUB') o.pub = v.toLowerCase();
  }
  if (err) throw new Error(err);
  if (!done || !/^[0-9a-f]{64}$/.test(o.pub || '')) throw new Error('Сервер не подтвердил установку DNS-туннеля');
  return o;
}

// Что вписать у регистратора домена: поддомен t делегируется серверу
function dnsRecords(domain, ip, sub = 't') {
  const d = String(domain).toLowerCase().replace(/\.$/, '');
  return { tunnel: `${sub}.${d}`, ns: `ns-${sub}.${d}`, records: [`ns-${sub}.${d}.  A   ${ip}`, `${sub}.${d}.  NS  ns-${sub}.${d}.`] };
}

module.exports = { installScript, parseOutput, dnsRecords, DOMAIN_RE, SOCKS_PORT, DNSTT_BIN };
