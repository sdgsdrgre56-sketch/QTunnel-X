#!/bin/bash
# Установка сервера «Нова» / «Нова 2» на VPS (один сервер для обеих) (от root). Нужен Node.js 18+. Других служб не трогает.
# Запуск вручную: bash setup-server.sh [порт]   (по умолчанию 8470). Рядом должны лежать файлы nova.
# Строки QUASAR_* читает Квазар при установке кнопкой.
set -e
say(){ echo "QUASAR_LOG=$*"; }
die(){ echo "QUASAR_ERROR=$*"; echo "$*" >&2; exit 1; }
R="${QUASAR_TEST_ROOT:-}"   # только для проверок: корень-песочница без systemd
PORT="${1:-8470}"; EXCL=",${2:-},"; DIR="$R/opt/quasar-nova"; ETC="$R/etc/quasar"; SRC="$(cd "$(dirname "$0")" && pwd)"
[ "$(id -u)" = 0 ] || die "Нужен root"
NODE_BIN="$(command -v node || true)"; [ -n "$NODE_BIN" ] || { [ -x /opt/quasar/node/bin/node ] && NODE_BIN=/opt/quasar/node/bin/node; }
[ -n "$NODE_BIN" ] || die "На сервере нет Node.js 18+ (его ставит основная установка Квазара или apt install nodejs)"
[ "$("$NODE_BIN" -p 'process.versions.node.split(".")[0]')" -ge 18 ] || die "Нужен Node.js 18 или новее"
command -v openssl >/dev/null || die "Нужен openssl"
# Порт: свободный и не занятый другими протоколами Квазара; если нет — берём следующий (до +30)
busy(){ ss -ltn 2>/dev/null | awk '{print $4}' | grep -qE "[:.]$1$"; }
CUR=""; [ -f $ETC/nova.json ] && CUR=$("$NODE_BIN" -p "require('$ETC/nova.json').port" 2>/dev/null || true)
ok_port(){ [ "$1" = "$CUR" ] && return 0; case "$EXCL" in *",$1,"*) return 1;; esac; busy "$1" && return 1; return 0; }
WANT="$PORT"; N=0
while ! ok_port "$PORT"; do PORT=$((PORT+1)); N=$((N+1)); [ $N -le 30 ] && [ $PORT -le 65535 ] || die "Не нашёл свободный порт рядом с $WANT"; done
[ "$PORT" = "$WANT" ] || say "Порт $WANT занят, беру $PORT"
mkdir -p "$DIR" $ETC
for F in proto session transport mlkem nova; do cp "$SRC/$F.js" "$DIR/$F.js"; done
say "Файлы Новы на месте"
if [ ! -f $ETC/nova.json ]; then
  openssl req -x509 -newkey rsa:2048 -nodes -keyout $ETC/nova-key.pem -out $ETC/nova-cert.pem -days 3650 -subj "/CN=localhost" 2>/dev/null
  chmod 600 $ETC/nova-key.pem
  "$NODE_BIN" "$DIR/nova.js" keygen > /tmp/quasar-nova-keys.json
  "$NODE_BIN" -e "const g=require('/tmp/quasar-nova-keys.json');g.server.port=$PORT;g.server.cert='$ETC/nova-cert.pem';g.server.key='$ETC/nova-key.pem';const fs=require('fs');fs.writeFileSync('$ETC/nova.json',JSON.stringify(g.server,null,2));fs.writeFileSync('$ETC/nova-client.json',JSON.stringify({pub:g.client.pub,token:g.client.token}))"
  rm -f /tmp/quasar-nova-keys.json; chmod 600 $ETC/nova.json $ETC/nova-client.json
  say "Ключи созданы"
else
  say "Ключи уже есть, оставляю прежние"
  if [ -n "$CUR" ] && [ "$CUR" != "$PORT" ]; then
    "$NODE_BIN" -e "const f='$ETC/nova.json',c=require(f);c.port=$PORT;require('fs').writeFileSync(f,JSON.stringify(c,null,2))"
    if [ -z "$R" ] && command -v ufw >/dev/null 2>&1; then ufw delete allow "$CUR"/tcp >/dev/null 2>&1 || true; fi
    say "Порт сменён: $CUR → $PORT"
  fi
fi
# Нова 2: чужие соединения уходят на настоящий сайт (поле cover; пустая строка — прежняя страница 404). Прежнее значение не трогаем
"$NODE_BIN" -e "const f='$ETC/nova.json',c=require(f);if(c.cover===undefined){c.cover='www.bing.com';require('fs').writeFileSync(f,JSON.stringify(c,null,2))}"
say "Нова 2: UDP, шум в начале сеанса и сайт-прикрытие включены"
UNIT=/etc/systemd/system/quasar-nova.service; [ -n "$R" ] && UNIT="$R/unit"
cat > "$UNIT" <<U
[Unit]
Description=Quasar Nova
After=network-online.target
[Service]
ExecStart=$NODE_BIN $DIR/nova.js server $ETC/nova.json
Restart=always
RestartSec=3
[Install]
WantedBy=multi-user.target
U
[ -n "$R" ] || { systemctl daemon-reload; systemctl enable quasar-nova >/dev/null 2>&1; systemctl restart quasar-nova; }
PORT_NOW=$("$NODE_BIN" -p "require('$ETC/nova.json').port")
sleep 1
[ -n "$R" ] || systemctl is-active --quiet quasar-nova || die "Служба quasar-nova не запустилась (journalctl -u quasar-nova)"
if [ -z "$R" ] && command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then ufw allow "$PORT_NOW"/tcp >/dev/null 2>&1 || true; fi
if [ -z "$R" ] && command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld; then firewall-cmd --permanent --add-port="$PORT_NOW"/tcp >/dev/null 2>&1 && firewall-cmd --reload >/dev/null 2>&1 || true; fi
PIN=$(openssl x509 -in $ETC/nova-cert.pem -noout -fingerprint -sha256 | cut -d= -f2 | tr -d : )
echo "QUASAR_NOVA_PORT=$PORT_NOW"
"$NODE_BIN" -e "const c=require('"$ETC"/nova-client.json');console.log('QUASAR_NOVA_PUB='+c.pub);console.log('QUASAR_NOVA_TOKEN='+c.token)"
echo "QUASAR_NOVA_PIN=$PIN"
echo "QUASAR_DONE=1"
echo
echo "=== Данные для профиля «Нова» в Квазаре ==="
echo "Порт: $PORT_NOW   Отпечаток: $PIN   (ключ и токен — в $ETC/nova-client.json)"
