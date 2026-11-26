#!/bin/bash
# nullcaptest.sh — issuse.txt №82: после смерти клиента, стоявшего в
# VFS-команде, ядро печатало от имени драйвера
#   "Attempted to invoke a null cap #27"
#
# МЕХАНИЗМ (разобран по коду и подтверждён опытом): драйвер откладывает
# reply-капу клиента в свой слот (SaveCaller, issuse №69). Когда УМИРАЕТ
# КЛИЕНТ, ядро само обнуляет эту капу вместе с его потоком. Драйвер об этом
# не знает, досчитывает команду и посылает ответ в пустой слот.
#
# ОКНО ДЕТЕРМИНИРОВАННОЕ, И ЭТО ГЛАВНОЕ. Случайный `kill` пишущего процесса
# попадает в него примерно один раз из семидесяти (измерено по журналу) —
# шесть промахов подряд ничего не доказывают. Поэтому используется готовый
# крючок: /sbin/tests/killwindow.elf посылает SYS_READ_FILE с сентинельным
# смещением, и blk_driver делает искусственную паузу 5 секунд ПОСЛЕ
# SaveCaller. Убиваем клиента внутри этой паузы — попадание гарантировано.
#
# ДВА РЕЖИМА, И ВТОРОЙ БЕЗ ПЕРВОГО НИЧЕГО НЕ ЗНАЧИТ:
#   ./nullcaptest.sh control  — на образе БЕЗ правки. Строка ОБЯЗАНА
#       появиться. Если её нет, значит сценарий не задевает окно, и
#       "строки нет" на исправленном образе будет пустым утешением.
#   ./nullcaptest.sh          — на образе С правкой. Строки быть не должно.
#
# Запуск: ./nullcaptest.sh [control]
S="${PSYCH_CONSOLE_DIR:-$(dirname "$(dirname "$(readlink -f "$0")")")}"
MODE="${1:-fixed}"
PROBE="${NULLCAP_PROBE:-/etc/init.conf}"   # любой существующий файл: читать его драйвер всё равно не будет
pass=0; fail=0
say(){ printf '[%s] %s\n' "$(date '+%H:%M:%S')" "$*"; }
ok(){ pass=$((pass+1)); say "  ПРОШЛО: $*"; }
no(){ fail=$((fail+1)); say "  НЕ ПРОШЛО: $*"; }
tell(){ timeout 3 bash -c 'echo "$2" > "$1"' _ "$S/cmd.fifo" "$1" 2>/dev/null; }

wait_idle() {
    local prev cur
    prev=$(wc -c < "$S/console.log")
    for _ in $(seq 1 40); do
        sleep 2
        cur=$(wc -c < "$S/console.log")
        [ "$cur" = "$prev" ] && tail -c 200 "$S/console.log" | tr -d '\000' | tail -1 | grep -qa 'sandbox@' && return 0
        prev=$cur
    done
    return 1
}

say "=== issuse №82, режим: $MODE ==="
wait_idle || { say "ОСТАНОВ: плата не на приглашении"; exit 1; }

base=$(wc -c < "$S/console.log")
tell "exec /sbin/tests/killwindow.elf $PROBE &"
pid=""
for _ in $(seq 1 10); do
    sleep 1
    chunk=$(tail -c +$((base + 1)) "$S/console.log" | tr -d '\000')
    pid=$(grep -ao 'Spawned process with PID: *[0-9]\+' <<<"$chunk" | tail -1 | grep -o '[0-9]\+')
    [ -n "$pid" ] && grep -qa 'SYS_READ_FILE' <<<"$chunk" && break
done
if [ -z "$pid" ]; then say "ОСТАНОВ: killwindow не запустился — проверять нечего"; exit 1; fi
ok "клиент в окне: pid $pid послал команду с сентинельным смещением"

# Внутри пятисекундной паузы драйвера. Полторы секунды — с запасом с обеих
# сторон: команда уже дошла, пауза ещё идёт.
sleep 1
mark=$(wc -c < "$S/console.log")
tell "kill $pid"
sleep 10   # 5 с паузы драйвера + запас на ответ и печать
after=$(tail -c +$((mark + 1)) "$S/console.log" | tr -d '\000')

if grep -qa "Emergency recovery initiated for PID: $pid\|Signal sent" <<<"$after"; then
    ok "kill состоялся"
else
    say "ОСТАНОВ: подтверждения kill нет — вердикт о строке был бы ни о чём"
    printf '%s\n' "$after" | tail -6
    exit 1
fi

if grep -qa 'null cap' <<<"$after"; then
    found=yes
    grep -a 'null cap' <<<"$after" | sed 's/^/      /'
else
    found=no
fi

if [ "$MODE" = control ]; then
    [ "$found" = yes ] && ok "КОНТРОЛЬ: строка появилась — сценарий действительно задевает окно" \
                       || no "КОНТРОЛЬ: строки нет. Сценарий окно НЕ задевает, проверять правку им нельзя"
else
    [ "$found" = no ] && ok "строки про null cap нет" \
                      || no "ядро печатает про null cap — правка не работает"
fi

# Том и шелл обязаны остаться живыми: мы убрали СТРОКУ, а не ответ клиенту.
b=$(wc -c < "$S/console.log")
tell "ls /etc"
sleep 4
tail -c +$((b + 1)) "$S/console.log" | tr -d '\000' | grep -qa 'init.conf' \
    && ok "ФС отвечает после опыта" || no "ФС не ответила — сломали путь ответа"

say "=== СВОДКА: прошло $pass, не прошло $fail ==="
[ "$fail" = 0 ] || exit 1
