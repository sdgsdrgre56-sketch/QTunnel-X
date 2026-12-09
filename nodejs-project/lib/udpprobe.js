'use strict';
// «Проверить UDP до моего сервера»: на пару минут ставим на сервер отражатель UDP (python3) на свободных портах
// (53, 123, 443, 500, 4500, 3478, 51820 и высокий), шлём с телефона пакеты с меткой и смотрим, вернулись ли.
// Отражатель отвечает только на пакеты с меткой, сам выключается через 3 минуты, после проверки снимается.
// На сервере ничего не трогается: занятые порты пропускаются, файрвол открывается на время и закрывается обратно.
const crypto = require('crypto');
const C = require('./carriers');

const UDP_TRY = [53, 123, 443, 500, 4500, 3478, 51820, 41641];
// Широкий перебор: все порты 1–1024 и каждые 600 выше (≈1130 портов)
const UDP_WIDE = [...new Set([...UDP_TRY, ...Array.from({ length: 1024 }, (_, i) => i + 1), ...Array.from({ length: 108 }, (_, i) => 1100 + i * 600)])].filter((p) => p <= 65535);

// Отражатель: один поток, selectors; отвечает только на пакеты с меткой. Пишет занятые им порты и правила файрвола (до 15 в правиле)
const PY = `import socket,sys,selectors,resource
try:
    h=resource.getrlimit(resource.RLIMIT_NOFILE)[1]; resource.setrlimit(resource.RLIMIT_NOFILE,(min(h,65536),h))
except Exception: pass
tok=sys.argv[1].encode(); ip=sys.argv[2]; ports=[int(x) for x in open(sys.argv[3]).read().split(',') if x]
sel=selectors.DefaultSelector(); ok=[]
for p in ports:
    try:
        s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.setblocking(False); s.bind((ip,p)); sel.register(s,selectors.EVENT_READ); ok.append(p)
    except Exception:
        try: s.close()
        except Exception: pass
ok.sort(); rng=[]
for p in ok:
    if rng and rng[-1][1]==p-1: rng[-1][1]=p
    else: rng.append([p,p])
items=[str(a) if a==b else '%d:%d'%(a,b) for a,b in rng]
open('/tmp/quasar-udpprobe/rules','w').write('\\n'.join(','.join(items[i:i+15]) for i in range(0,len(items),15)))
open('/tmp/quasar-udpprobe/bound','w').write(','.join(map(str,ok)))
while True:
    for k,_ in sel.select():
        try:
            d,a=k.fileobj.recvfrom(4096)
            if d.startswith(tok): k.fileobj.sendto(b'R'+d,a)
        except Exception: pass
`;

// Скрипт запуска: публичный адрес сервера, отражатель на 3 минуты (занятые порты он сам пропустит — не сможет их занять),
// файрвол открывается только для занятых отражателем портов и закрывается после проверки
function startScript(token, ports) {
  const py = Buffer.from(PY).toString('base64');
  return `set -u
D=/tmp/quasar-udpprobe
pkill -f "$D/probe.py" 2>/dev/null; rm -rf "$D"; mkdir -p "$D"; chmod 700 "$D"
command -v python3 >/dev/null 2>&1 || { echo "QUASAR_ERROR=На сервере нет python3 — отражатель не запустить"; exit 0; }
IP=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \\([0-9.]*\\).*/\\1/p' | head -1)
[ -n "$IP" ] || IP=0.0.0.0
echo '${py}' | base64 -d > "$D/probe.py"
echo '${ports.join(',')}' > "$D/want"
nohup timeout 180 python3 "$D/probe.py" "${token}" "$IP" "$D/want" >/dev/null 2>&1 &
for i in $(seq 1 30); do [ -s "$D/bound" ] && break; sleep 0.5; done
if [ -s "$D/rules" ]; then
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
    while read -r R; do [ -n "$R" ] && ufw allow proto udp to any port "$R" >/dev/null 2>&1 && echo "$R" >> "$D/ufw"; done < "$D/rules"
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    tr ',' '\\n' < "$D/rules" | tr ':' '-' | while read -r R; do [ -n "$R" ] && firewall-cmd --add-port="$R/udp" >/dev/null 2>&1; done   # без --permanent
  fi
fi
echo "QUASAR_PROBE_BOUND=$(cat "$D/bound" 2>/dev/null)"
echo "QUASAR_DONE=1"
`;
}

const stopScript = () => `D=/tmp/quasar-udpprobe
pkill -f "$D/probe.py" 2>/dev/null
if [ -f "$D/ufw" ]; then while read -r R; do ufw delete allow proto udp to any port "$R" >/dev/null 2>&1; done < "$D/ufw"; fi
if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1 && [ -s "$D/rules" ]; then tr ',' '\\n' < "$D/rules" | tr ':' '-' | while read -r R; do [ -n "$R" ] && firewall-cmd --remove-port="$R/udp" >/dev/null 2>&1; done; fi
rm -rf "$D"
echo "QUASAR_DONE=1"
`;

async function pool(list, n, fn) { let i = 0; await Promise.all(Array.from({ length: Math.min(n, list.length) }, async () => { while (i < list.length) { const k = i++; await fn(list[k]); } })); }

/**
 * run(transport, host, { udp, onLine }) → { lines, ok:[порты], silent:[порты], skipped:[порты], text }
 * transport: { run(script, onLine), close() } — SSH до сервера
 */
async function checkUdpToServer(transport, host, opts = {}) {
  const udp = opts.udp || C.udpExchange, ports = opts.ports || (opts.wide ? UDP_WIDE : UDP_TRY);
  const lines = [], say = (l) => { lines.push(l); if (opts.onLine) opts.onLine(l); };
  const token = 'Q' + crypto.randomBytes(8).toString('hex');
  say(`Ставлю на сервер временный отражатель UDP на ${ports.length} портов (на 3 минуты)…`);
  const out = [];
  try {
    await transport.run(startScript(token, ports), (l) => out.push(l));
    for (const l of out) { const m = /^QUASAR_(LOG|ERROR)=(.*)$/.exec(l); if (m) { if (m[1] === 'ERROR') throw new Error(m[2]); say('  ' + m[2]); } }
    const b = out.map((l) => /^QUASAR_PROBE_BOUND=([\d,]*)$/.exec(l)).find(Boolean);
    const bound = b && b[1] ? b[1].split(',').map(Number) : [];
    const skipped = ports.filter((p) => !bound.includes(p));
    if (!bound.length) throw new Error('отражатель не смог занять ни одного порта');
    say(`Отражатель слушает UDP: ${bound.length > 40 ? bound.length + ' портов (' + bound[0] + '–' + bound[bound.length - 1] + ')' : bound.join(', ')}${skipped.length ? ` · заняты на сервере, пропущены: ${skipped.slice(0, 20).join(', ')}${skipped.length > 20 ? ' …' : ''}` : ''}. Шлю пакеты с этого устройства…`);
    const ok = [], silent = [], wide = bound.length > 20;
    let n = 0;
    await pool(bound, wide ? 64 : 4, async (p) => {
      let r = null;
      for (let i = 0; i < (wide ? 2 : 3) && !(r && r.ok); i++) r = await udp(host, p, Buffer.from(token + ':' + p + ':' + i), wide ? 2000 : 2500);
      const good = !!(r && r.ok && r.reply && r.reply.toString().startsWith('R' + token));
      (good ? ok : silent).push(p);
      if (!wide) say(`  UDP ${String(p).padEnd(6)} ${good ? '✓ дошёл и вернулся, ' + r.ms + ' мс' : '✗ тишина'}`);
      else if (++n % 200 === 0) say(`    … ${n} из ${bound.length}: прошло ${ok.length}`);
    });
    ok.sort((x, y) => x - y); silent.sort((x, y) => x - y);
    if (wide) say(`  ✓ проходят UDP (${ok.length} из ${bound.length}): ${ok.slice(0, 80).join(', ') || 'нет'}${ok.length > 80 ? ' …' : ''}`);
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

module.exports = { checkUdpToServer, startScript, stopScript, UDP_TRY, UDP_WIDE };
