'use strict';
// «Проверить UDP до моего сервера»: на пару минут ставим на сервер отражатель UDP (python3) на свободных портах
// (53, 123, 443, 500, 4500, 3478, 51820 и высокий), шлём с телефона пакеты с меткой и смотрим, вернулись ли.
// Отражатель отвечает только на пакеты с меткой, сам выключается через 3 минуты, после проверки снимается.
// На сервере ничего не трогается: занятые порты пропускаются, файрвол открывается на время и закрывается обратно.
const crypto = require('crypto');
const C = require('./carriers');

const UDP_TRY = [53, 123, 443, 500, 4500, 3478, 51820, 41641];

const PY = `import socket,sys,threading
tok=sys.argv[1].encode(); ip=sys.argv[2]; ports=[int(x) for x in sys.argv[3].split(',') if x]
ok=[]
def serve(s):
    while True:
        try:
            d,a=s.recvfrom(4096)
            if d.startswith(tok): s.sendto(b'R'+d,a)
        except Exception: pass
for p in ports:
    for fam,addr in ((socket.AF_INET,ip),):
        try:
            s=socket.socket(fam,socket.SOCK_DGRAM); s.bind((addr,p)); threading.Thread(target=serve,args=(s,),daemon=True).start(); ok.append(p)
        except Exception: pass
open('/tmp/quasar-udpprobe/bound','w').write(','.join(map(str,ok)))
threading.Event().wait()
`;

// Скрипт запуска: свободные UDP-порты, публичный адрес сервера, файрвол на время, отражатель на 3 минуты
function startScript(token, ports) {
  const py = Buffer.from(PY).toString('base64');
  return `set -u
D=/tmp/quasar-udpprobe
pkill -f "$D/probe.py" 2>/dev/null; rm -rf "$D"; mkdir -p "$D"; chmod 700 "$D"
command -v python3 >/dev/null 2>&1 || { echo "QUASAR_ERROR=На сервере нет python3 — отражатель не запустить"; exit 0; }
IP=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \\([0-9.]*\\).*/\\1/p' | head -1)
[ -n "$IP" ] || IP=0.0.0.0
FREE=""
for P in ${ports.join(' ')}; do
  if ss -Hlnu 2>/dev/null | awk '{print $4}' | grep -qE "(^|[:.])$P\$" && ! ss -Hlnu 2>/dev/null | awk '{print $4}' | grep -qE "^127\\.0\\.0\\.5[34]:$P\$"; then echo "QUASAR_LOG=UDP $P занят на сервере — пропускаю"; continue; fi
  FREE="$FREE,$P"
done
FREE=\${FREE#,}
echo '${py}' | base64 -d > "$D/probe.py"
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  for P in $(echo "$FREE" | tr ',' ' '); do ufw allow "$P/udp" >/dev/null 2>&1 && echo "$P" >> "$D/ufw"; done
fi
if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  for P in $(echo "$FREE" | tr ',' ' '); do firewall-cmd --add-port="$P/udp" >/dev/null 2>&1; done   # без --permanent: исчезнет само
fi
nohup timeout 180 python3 "$D/probe.py" "${token}" "$IP" "$FREE" >/dev/null 2>&1 &
for i in 1 2 3 4 5 6 7 8 9 10; do [ -s "$D/bound" ] && break; sleep 0.5; done
echo "QUASAR_PROBE_BOUND=$(cat "$D/bound" 2>/dev/null)"
echo "QUASAR_DONE=1"
`;
}

const stopScript = () => `D=/tmp/quasar-udpprobe
pkill -f "$D/probe.py" 2>/dev/null
if [ -f "$D/ufw" ]; then for P in $(cat "$D/ufw"); do ufw delete allow "$P/udp" >/dev/null 2>&1; done; fi
if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1 && [ -s "$D/bound" ]; then for P in $(tr ',' ' ' < "$D/bound"); do firewall-cmd --remove-port="$P/udp" >/dev/null 2>&1; done; fi
rm -rf "$D"
echo "QUASAR_DONE=1"
`;

/**
 * run(transport, host, { udp, onLine }) → { lines, ok:[порты], silent:[порты], skipped:[порты], text }
 * transport: { run(script, onLine), close() } — SSH до сервера
 */
async function checkUdpToServer(transport, host, opts = {}) {
  const udp = opts.udp || C.udpExchange, ports = opts.ports || UDP_TRY;
  const lines = [], say = (l) => { lines.push(l); if (opts.onLine) opts.onLine(l); };
  const token = 'Q' + crypto.randomBytes(8).toString('hex');
  say('Ставлю на сервер временный отражатель UDP (на 3 минуты)…');
  const out = [];
  try {
    await transport.run(startScript(token, ports), (l) => out.push(l));
    for (const l of out) { const m = /^QUASAR_(LOG|ERROR)=(.*)$/.exec(l); if (m) { if (m[1] === 'ERROR') throw new Error(m[2]); say('  ' + m[2]); } }
    const b = out.map((l) => /^QUASAR_PROBE_BOUND=([\d,]*)$/.exec(l)).find(Boolean);
    const bound = b && b[1] ? b[1].split(',').map(Number) : [];
    const skipped = ports.filter((p) => !bound.includes(p));
    if (!bound.length) throw new Error('отражатель не смог занять ни одного порта');
    say(`Отражатель слушает UDP: ${bound.join(', ')}. Шлю пакеты с этого устройства…`);
    const ok = [], silent = [];
    for (const p of bound) {
      let r = null;
      for (let i = 0; i < 3 && !(r && r.ok); i++) r = await udp(host, p, Buffer.from(token + ':' + p + ':' + i), 2500);
      const good = r && r.ok && r.reply && r.reply.toString().startsWith('R' + token);
      (good ? ok : silent).push(p);
      say(`  UDP ${String(p).padEnd(6)} ${good ? '✓ дошёл и вернулся, ' + r.ms + ' мс' : '✗ тишина'}`);
    }
    say('');
    if (ok.includes(53)) say('  • UDP 53 до твоего сервера ПРОХОДИТ. Можно ставить туннель на UDP 53 (Hysteria2 / TUIC на порту 53).');
    if (ok.length && !ok.includes(53)) say(`  • Проходят UDP: ${ok.join(', ')} — на них можно ставить Hysteria2 / TUIC.`);
    if (!ok.length) say('  • Ни один UDP-порт до сервера не прошёл: к этому IP закрыто всё (или хостер режет UDP).');
    return { lines, ok, silent, skipped, text: lines.join('\n') };
  } finally {
    try { await transport.run(stopScript(), () => {}); say('Отражатель снят с сервера.'); } catch { say('Отражатель снимется сам через 3 минуты.'); }
    try { transport.close(); } catch { /* уже закрыто */ }
  }
}

module.exports = { checkUdpToServer, startScript, stopScript, UDP_TRY };
