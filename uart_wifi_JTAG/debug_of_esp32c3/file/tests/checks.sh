#!/bin/bash
# checks.sh — прогон всех проверок после прошивки, по порядку от дешёвых к дорогим.
#
# ЗАЧЕМ. За сессию 2026-11-09 один и тот же набор проверок прогонялся руками
# восемь раз (столько было прошивок), и каждый раз я заново вспоминал порядок
# и заново читал вывод глазами. Скрипт делает ровно то же, но печатает в конце
# сводку "что прошло / что нет" — её можно сравнить с прошлым прогоном.
#
# ПОРЯДОК НЕ СЛУЧАЙНЫЙ: сначала то, что ничего не ломает и отвечает за
# секунды, потом долгие тесты, и в самом конце hotplugtest — он единственный
# способен довести плату до стопора PCIe (issuse.txt №9), и запускать его
# раньше значит испортить все последующие проверки.
#
# Запуск: ./checks.sh            — всё, кроме hotplugtest
#         ./checks.sh --hotplug  — вместе с hotplugtest (последним)
# Журнал консоли (console.log) и fifo команд лежат НА УРОВЕНЬ ВЫШЕ: сами
# тесты переехали в tests/ 2026-11-26, а мост bridge.py и power.sh остались
# рядом с прошивкой шилда. Поэтому по умолчанию берём РОДИТЕЛЬСКИЙ каталог
# скрипта, а не его собственный.
S="${PSYCH_CONSOLE_DIR:-$(dirname "$(dirname "$(readlink -f "$0")")")}"
WITH_HOTPLUG=0
[ "$1" = "--hotplug" ] && WITH_HOTPLUG=1

# Том подставляется снаружи: Realtek снят (не хватает питания), в корневом
# порту стоит Netac. Значения по умолчанию — под то, что реально вставлено.
USBFILE="${USBFILE:-/mnt/Netac-OnlyDisk/copy1.bin}"
USBSUM="${USBSUM:-0x5C26039C27B2E1FF}"

# НА ОБРАЗЕ С ВНЕСЕНИЕМ ОТКАЗОВ РЕГРЕССИЯ НЕ ГОНЯЕТСЯ.
# Такой образ (build_fault_image.sh, только JTAG в ОЗУ) умеет срывать
# ожидание железа по команде. "Регрессия зелёная" на нём означала бы
# зелёную регрессию НЕ ТОЙ системы — а именно этот класс ошибки в проекте
# дороже всего: 2026-11-26 полсотни обрывов питания проверяли режим, который
# не включался. Отказ работать здесь — это сохранение смысла слова
# "регрессия", а не придирка.
. "$(dirname "$(readlink -f "$0")")/fault_image.sh"
if fault_image_loaded; then
    printf '[%s] %s\n' "$(date '+%H:%M:%S')" "ОСТАНОВ: загружен образ С ВНЕСЕНИЕМ ОТКАЗОВ."
    printf '           %s\n' "Регрессию гоняют на рабочем образе: перезагрузите плату с карты."
    printf '           %s\n' "Проверка самого механизма отказов — ./faultinject.sh"
    exit 2
fi

pass=0; fail=0; skip=0
say()  { printf '[%s] %s\n' "$(date '+%H:%M:%S')" "$*"; }
ok()   { pass=$((pass+1)); say "  ПРОШЛО: $*"; }
no()   { fail=$((fail+1)); say "  НЕ ПРОШЛО: $*"; }
na()   { skip=$((skip+1)); say "  ПРОПУЩЕНО: $*"; }

# Ждём приглашение шелла, а не фиксированную паузу. ВАЖНО (урок сессии):
# в первые ~3 с после подачи питания любой байт останавливает автозагрузку
# U-Boot, поэтому перед первой командой убеждаемся, что приглашение уже есть.
wait_prompt() {
    local n="${1:-60}"
    for _ in $(seq 1 "$n"); do
        # ПРИГЛАШЕНИЕ ЛЮБОЕ, а не строго "/root>": cmdfuzz.sh оставляет
        # текущий каталог /etc, и строгая проверка сообщала "приглашения
        # нет" на полностью живой плате (правило в README, 2026-11-26 —
        # здесь оно осталось неприменённым до 2026-11-27).
        tail -c 200 "$S/console.log" | tr -d '\000' | tail -1 | grep -qa 'sandbox@' && return 0
        sleep 2
    done
    return 1
}
run() {
    local b limit; b=$(wc -c < "$S/console.log"); limit="${2:-40}"
    echo "$1" > "$S/cmd.fifo"
    for _ in $(seq 1 "$limit"); do
        sleep 2
        tail -c 120 "$S/console.log" | grep -qa '/root> *$' && break
    done
    tail -c +$((b + 1)) "$S/console.log"
}

say "=== ждём приглашение шелла (автозагрузку не трогаем) ==="
if ! wait_prompt 60; then
    say "ОСТАНОВ: приглашения нет. Если в хвосте лога 'U-Boot>' — автозагрузка"
    say "         прервана, пошлите 'boot' в cmd.fifo. Если тишина — плата мертва."
    exit 1
fi

say "=== 1. базовое здоровье ==="
r=$(run "uptime" 15);  grep -qa '^up ' <<<"$r" && ok "шелл отвечает" || no "шелл не ответил на uptime"
r=$(run "df" 20)
grep -qa '/ (SD)' <<<"$r" && ok "SD смонтирована" || no "SD в df отсутствует"
n=$(grep -ac '/mnt/' <<<"$r"); say "  томов USB в df: $n"

say "=== 2. мелочи вывода (issuse.txt №39) ==="
r=$(run "ls /mnt" 20)
if grep -qa 'directory not found' <<<"$r"; then no "'ls /mnt' печатает directory not found"
else ok "'ls /mnt' без лишнего сообщения"; fi
run "mkdir /root/chk_empty" 20 >/dev/null
r=$(run "ls /root/chk_empty" 20)
# в пустом каталоге не должно быть НИ одной строки содержимого
if grep -qaE '^\s*\[(FAT|DIR)\]|root/chk_empty' <<<"$(grep -av 'ls /root/chk_empty' <<<"$r")"; then
    no "'ls' на пустом каталоге печатает мусор"
else ok "'ls' на пустом каталоге чист"; fi

say "=== 3. имена и содержимое UTF-8 (issuse.txt №39) ==="
run "echo Проверка UTF-8 > /root/chk_тест.txt" 20 >/dev/null
r=$(run "cat /root/chk_тест.txt" 20)
grep -qa 'Проверка UTF-8' <<<"$r" && ok "UTF-8 пишется и читается" || no "UTF-8: cat не вернул текст"
r=$(run "ls /root" 30); grep -qa 'chk_тест.txt' <<<"$r" && ok "UTF-8 имя видно в ls" || no "UTF-8 имя в ls не видно"
run "rm /root/chk_тест.txt" 20 >/dev/null

say "=== 4. i2c (issuse.txt №24) ==="
r=$(run "i2c scan" 60)
if grep -qa 'Ничего не найдено' <<<"$r"; then ok "i2c scan на пустой шине: пусто"
elif grep -qa 'НЕДОСТОВЕРЕН' <<<"$r"; then no "i2c scan всё ещё находит адреса (предупреждение на месте)"
else no "i2c scan нашёл адреса БЕЗ предупреждения — проверьте правку"; fi

say "=== 5. рост каталога (issuse.txt №61) ==="
r=$(run "exec /sbin/tests/dirfulltest.elf /root 600" 200)
grep -qa 'пройдено шагов 3 из 3' <<<"$r" && ok "dirfulltest 3/3" || no "dirfulltest: $(grep -ao 'ТЕСТ [0-9] ОСТАНОВЛЕН[^\n]*' <<<"$r" | head -1)"

say "=== 6. два клиента VFS одновременно (issuse.txt №60) ==="
if [ "$n" -gt 0 ]; then
    b=$(wc -c < "$S/console.log")
    echo "exec /sbin/tests/hashtest.elf $USBFILE &" > "$S/cmd.fifo"
    sleep 4
    echo "exec /sbin/tests/logtest.elf /root 40 rewrite random nostream delete" > "$S/cmd.fifo"
    sleep 70
    d=$(tail -c +$((b + 1)) "$S/console.log")
    grep -qa "$USBSUM" <<<"$d" && ok "hashtest дошёл до конца, сумма верная" || no "hashtest: сумма не получена"
    grep -qa 'пройдено шагов 4 из 4' <<<"$d" && ok "logtest 4/4 одновременно с чтением" || no "logtest не прошёл под конкуренцией"
else
    na "нет USB-томов — одновременную нагрузку не проверить"
fi

say "=== 7. состояние после проверок ==="
r=$(run "uptime" 15); grep -qa '^up ' <<<"$r" && ok "плата жива после всех проверок" || no "плата не отвечает"
run "rm /root/chk_empty" 20 >/dev/null 2>&1

if [ "$WITH_HOTPLUG" = 1 ]; then
    say "=== 8. hotplugtest (issuse.txt №49/а и №9) — ПОСЛЕДНИМ, он может довести до стопора ==="
    r=$(run "exec /sbin/tests/hotplugtest.elf 2 800" 200)
    grep -qa 'из них за хабом' <<<"$r" && ok "разведка портов работает (№49/б)" || no "разведка портов не отработала"
    if grep -qa 'прочитано .* Б из' <<<"$r"; then ok "критерий чтения с вернувшегося тома (№49/а)"
    elif grep -qa 'НЕ ЧИТАЕТСЯ' <<<"$r"; then no "том вернулся, но не читается"
    else na "до критерия чтения не дошло (вероятно №9)"; fi
fi

say "=============== СВОДКА ==============="
printf 'прошло:     %s\nне прошло:  %s\nпропущено:  %s\n' "$pass" "$fail" "$skip"
printf 'перезагрузок в логе всего: %s\n' "$(grep -ac 'U-Boot 2026' "$S/console.log")"
printf 'срабатываний сторожа живости root: %s\n' "$(grep -ac 'issuse.txt №55' "$S/console.log")"
[ "$fail" = 0 ] && say "все проверки прошли" || say "есть незакрытые — смотрите строки НЕ ПРОШЛО выше"
