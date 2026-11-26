#!/bin/bash
# wifitest.sh — проверка Wi-Fi после прошивки: подключение, обнаружение
# разрыва, авто-переподключение, ручной разрыв, автозапуск при загрузке.
#
# ЗАЧЕМ ИМЕННО СКРИПТ. Проверяемая цепочка растянута во времени (разрыв ->
# событие -> пауза 2с -> join до 10с -> DHCP) и читается по журналу, а не
# по ответу команды. Глазами это каждый раз занимает минуты и половина
# строк пролистывается; здесь порядок зафиксирован, а в конце сводка.
#
# ПАРОЛЬ СЕТИ СКРИПТУ НЕ НУЖЕН И НЕ ДОЛЖЕН БЫТЬ ИЗВЕСТЕН. Один раз на
# плате выполняется руками:
#     wifi connect <ssid> <пароль> &&save
# после этого `wifi connect <ssid>` берёт пароль из /conf/wifi_conf/pqw.txt,
# и все проверки ниже идут без пароля. Сам файл pqw.txt скрипт НЕ читает —
# иначе пароль попал бы в журнал консоли.
#
# Запуск:  ./wifitest.sh <ssid>            — основная цепочка
#          ./wifitest.sh <ssid> --autostart — плюс проверка автозапуска
#                                             (создаёт /etc/wifi_auto.conf,
#                                              перезагружает плату, убирает)
# Либо имя сети в переменной WIFI_SSID.
# Журнал консоли (console.log) и fifo команд лежат НА УРОВЕНЬ ВЫШЕ: сами
# тесты переехали в tests/ 2026-11-26, а мост bridge.py и power.sh остались
# рядом с прошивкой шилда. Поэтому по умолчанию берём РОДИТЕЛЬСКИЙ каталог
# скрипта, а не его собственный.
S="${PSYCH_CONSOLE_DIR:-$(dirname "$(dirname "$(readlink -f "$0")")")}"
# ВАЖНО: $S — каталог ЖУРНАЛА И ФИФО (его можно переопределить снаружи), а
# соседние скрипты (power.sh) лежат рядом с этим файлом. Путать нельзя: при
# переопределённом PSYCH_CONSOLE_DIR "$S/power.sh" не существует, и проверка
# автозапуска молча не перезагружала плату (поймано прогоном 2026-11-20).
HERE="$(dirname "$(dirname "$(readlink -f "$0")")")"  # power.sh/bridge.py живут на уровень выше (tests/ с 2026-11-26)
SSID="${1:-$WIFI_SSID}"
WITH_AUTOSTART=0
[ "$2" = "--autostart" ] && WITH_AUTOSTART=1
PINGHOST="${PINGHOST:-8.8.8.8}"

if [ -z "$SSID" ]; then
    echo "использование: $0 <ssid> [--autostart]   (или WIFI_SSID=... $0)"
    exit 2
fi

pass=0; fail=0
say() { printf '[%s] %s\n' "$(date '+%H:%M:%S')" "$*"; }
ok()  { pass=$((pass+1)); say "  ПРОШЛО: $*"; }
no()  { fail=$((fail+1)); say "  НЕ ПРОШЛО: $*"; }

# ВАЖНО, стоило одного пустого прогона: нельзя искать приглашение СТРОГО В
# КОНЦЕ журнала. net_driver печатает свои строки асинхронно и спокойно делает
# это ПОСЛЕ приглашения — журнал перестаёт им заканчиваться, и ожидание
# впустую истекает при живом шелле. Признак готовности: журнал перестал расти
# И приглашение есть где-то в хвосте.
wait_prompt() {
    local n="${1:-60}" prev=-1 cur
    for _ in $(seq 1 "$n"); do
        cur=$(wc -c < "$S/console.log")
        if [ "$cur" = "$prev" ] && tail -c 400 "$S/console.log" | grep -qa 'sandbox@'; then return 0; fi
        prev="$cur"
        sleep 2
    done
    return 1
}
# Посылает команду и возвращает весь вывод до возврата приглашения. Приглашение
# ищем в том, что напечаталось ПОСЛЕ команды (см. выше, почему не в конце).
run() {
    local b limit; b=$(wc -c < "$S/console.log"); limit="${2:-40}"
    echo "$1" > "$S/cmd.fifo"
    for _ in $(seq 1 "$limit"); do
        sleep 2
        tail -c +$((b + 1)) "$S/console.log" | grep -qa 'sandbox@' && break
    done
    tail -c +$((b + 1)) "$S/console.log"
}
# Ждёт, пока в журнале (начиная с базы) появятся ВСЕ шаблоны. Нужен там, где
# интересное печатается ПОСЛЕ возврата приглашения — фоновым циклом драйвера.
watch_for() {
    local base="$1" limit="$2"; shift 2
    local deadline=$(( $(date +%s) + limit )) chunk all pat
    while [ "$(date +%s)" -lt "$deadline" ]; do
        chunk=$(tail -c +$((base + 1)) "$S/console.log")
        all=1
        for pat in "$@"; do grep -qa -- "$pat" <<<"$chunk" || all=0; done
        [ "$all" = 1 ] && return 0
        sleep 2
    done
    return 1
}

say "=== ждём приглашение шелла ==="
if ! wait_prompt 60; then
    say "ОСТАНОВ: приглашения нет. Питание подаётся ./power.sh on, окно U-Boot не трогаем."
    exit 1
fi

say "=== ТЕСТ 1: драйвер поднимается ==="
r=$(run "wifi start -l" 60)
if grep -qa 'wifi_driver ready' <<<"$r"; then ok "wifi_driver готов"
elif grep -qa 'already running' <<<"$r"; then ok "wifi_driver уже был запущен"
else no "wifi_driver не дошёл до готовности"; fi

say "=== ТЕСТ 2: состояние после старта ==="
r=$(run "wifi status" 30)
grep -qa 'SDIO probe: OK' <<<"$r" && ok "SDIO probe OK" || no "SDIO probe не OK"
grep -qa 'Firmware:   ALIVE' <<<"$r" && ok "прошивка жива" || no "прошивка не жива"
grep -qa 'sdpcm:      OK' <<<"$r" && ok "sdpcm OK" || no "sdpcm не OK"
grep -qa 'Auto-reconnect:' <<<"$r" && ok "status печатает состояние автомата" \
                                   || no "status без строки Auto-reconnect (старая сборка?)"
LINKUP=0
grep -qa 'Link:       UP' <<<"$r" && LINKUP=1

say "=== ТЕСТ 3: вход по знакомой сети (ключ PMK с карты, без пароля) ==="
if [ "$LINKUP" = 1 ]; then
    ok "уже подключены, connect не нужен"
else
    r=$(run "wifi connect $SSID" 40)
    if grep -qa 'Connected!' <<<"$r"; then ok "подключились без пароля (взят сохранённый ключ)"
    elif grep -qa 'Unknown network' <<<"$r"; then
        no "сеть не знакома — нужен ОДИН раз: wifi connect $SSID <пароль> &&save (сохранится КЛЮЧ, не пароль)"
        say "дальше идти бессмысленно, остальные проверки требуют связи"; exit 1
    else no "connect не удался (см. журнал)"; fi
fi

say "=== ТЕСТ 4: качество связи видно ==="
r=$(run "wifi status" 30)
grep -qa 'Link:       UP' <<<"$r" && ok "линк UP" || no "линк не UP"
grep -qa 'Signal:     -' <<<"$r" && ok "RSSI читается (отрицательные dBm)" || no "RSSI не прочитан"
grep -qa 'AP (BSSID): ' <<<"$r" && ok "BSSID точки доступа прочитан" || no "BSSID не прочитан"
grep -qa 'Channel:    ' <<<"$r" && ok "канал прочитан" || no "канал не прочитан"

say "=== ТЕСТ 5: трафик через Wi-Fi ходит ==="
r=$(run "ping -W $PINGHOST 3" 40)
grep -qa '3 packets transmitted, 3 received' <<<"$r" && ok "ping -W 3/3" \
    || { grep -qa ' received' <<<"$r" && no "ping -W с потерями" || no "ping -W не прошёл"; }

say "=== ТЕСТ 6: ГЛАВНОЕ — разрыв замечен и связь вернулась сама ==="
say "    (wifi disconnect -t: ассоциацию рвём, link-state не трогаем —"
say "     всё остальное обязан сделать сам драйвер)"
base=$(wc -c < "$S/console.log")
r=$(run "wifi disconnect -t" 30)
grep -qa 'link-state не трогаю' <<<"$r" && ok "команда принята в проверочном режиме" \
                                        || no "проверочный режим не отработал"
# ВАЖНО: 'связь потеряна, event_type=' печатается только под -l. Всегда
# печатается 'линк опущен' — по нему и проверяем (установлено на железе).
if watch_for "$base" 90 'линк опущен' 'Wi-Fi link down'; then
    ok "разрыв ЗАМЕЧЕН (событие прошивки разобрано, линк опущен)"
else
    no "разрыв НЕ замечен — линк остался UP при разорванной связи (это и есть дефект №4)"
fi
if watch_for "$base" 120 'авто-переподключение: попытка 1'; then
    ok "автомат начал попытки"
else
    no "автомат не начал попытки"
fi
if watch_for "$base" 180 'связь восстановлена сама' 'Wi-Fi link up'; then
    ok "СВЯЗЬ ВЕРНУЛАСЬ САМА, без участия человека"
else
    no "связь сама не вернулась за 3 минуты"
fi

say "=== ТЕСТ 7: после самовосстановления сеть работоспособна ==="
# ЖДЁМ АДРЕС, а не пингуем сразу: после переассоциации первый DHCP DISCOVER
# точка доступа вполне может не ответить (наблюдалось на железе), net_driver
# повторяет сам — и адрес приходит через несколько секунд. Без этого ожидания
# тест ловил законное "no IP address yet (DHCP pending)" и врал про дефект.
if watch_for "$base" 60 'DHCP: bound'; then ok "адрес получен заново (DHCP)"
else no "DHCP не выдал адрес за 60с после возврата связи"; fi
r=$(run "wifi status" 30)
grep -qa 'связь восстановлена сама, раз: ' <<<"$r" && ok "счётчик самовосстановлений вырос" \
                                                  || no "счётчик самовосстановлений пуст"
r=$(run "ping -W $PINGHOST 3" 40)
grep -qa '3 packets transmitted, 3 received' <<<"$r" && ok "ping -W 3/3 после возврата связи (DHCP взят заново)" \
                                                     || no "ping -W после возврата связи не прошёл"

say "=== ТЕСТ 8: ручной разрыв НЕ отменяется автоматом ==="
base=$(wc -c < "$S/console.log")
r=$(run "wifi disconnect" 30)
grep -qa 'Disconnected' <<<"$r" && ok "ушли по команде" || no "команда разрыва не отработала"
sleep 20
if watch_for "$base" 1 'связь восстановлена сама'; then
    no "драйвер вернул связь ПОСЛЕ ручного разрыва — автомат обязан был выключиться"
else
    ok "за 20с автомат не вернул связь (как и должен)"
fi
r=$(run "wifi status" 30)
grep -qa "Auto-reconnect: выключено" <<<"$r" && ok "status показывает автомат выключенным" \
                                             || no "status не показывает выключенный автомат"

say "=== ТЕСТ 9: ручной connect включает автомат заново ==="
r=$(run "wifi connect $SSID" 40)
grep -qa 'Connected!' <<<"$r" && ok "подключились снова" || no "повторный connect не удался"
r=$(run "wifi status" 30)
grep -qa 'Auto-reconnect: включено' <<<"$r" && ok "автомат снова включён" || no "автомат остался выключенным"

if [ "$WITH_AUTOSTART" = 1 ]; then
    say "=== ТЕСТ 10: автозапуск Wi-Fi при загрузке ==="
    r=$(run "echo $SSID > /etc/wifi_auto.conf" 30)
    r=$(run "cat /etc/wifi_auto.conf" 20)
    grep -qa "$SSID" <<<"$r" && ok "файл автозапуска создан" || { no "файл автозапуска не создан"; }
    say "    перезагружаю плату..."
    base=$(wc -c < "$S/console.log")
    "$HERE/power.sh" cycle || no "питание не поднялось"
    # Приглашение ждём по ВЫВОДУ ПОСЛЕ перезагрузки, иначе годится старое.
    if watch_for "$base" 90 'All modules online'; then ok "плата загрузилась"; else no "плата не загрузилась"; fi
    if watch_for "$base" 120 'автозапуск по' 'Connected!'; then
        ok "Wi-Fi поднялся САМ при загрузке, без единой команды"
    else
        no "автозапуск не отработал"
    fi
    r=$(run "rm /etc/wifi_auto.conf" 20)
    say "    файл автозапуска убран (поведение по умолчанию возвращено)"
fi

say "=== СВОДКА: прошло $pass, не прошло $fail ==="
[ "$fail" = 0 ] && say "ВСЁ ПРОШЛО" || say "ЕСТЬ ПРОВАЛЫ — смотреть строки НЕ ПРОШЛО выше"
exit 0
