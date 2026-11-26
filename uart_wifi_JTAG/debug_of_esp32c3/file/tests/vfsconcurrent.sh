#!/bin/bash
# vfsconcurrent.sh — несколько клиентов ФС одновременно.
#
# ЗАЧЕМ. 2026-11-26 плата встала наглухо (консоль перестала отвечать даже на
# Enter, сторож не перезагрузил) под такой нагрузкой: фоновый писатель
# дописывает файл, со стороны каждую секунду идёт `ls`, и в это же время
# запускается ещё одна проверка того же файла. Все три — клиенты ФС, и
# сериализовать их обязан общий мьютекс VFS, то есть сценарий штатный.
#
# ЧТО СЧИТАЕТСЯ ОТКАЗОМ. Ровно одно: плата перестала отвечать. Проверяется
# не по тишине (тишина бывает и от долгой операции), а запросом: раз в
# несколько секунд посылаем безобидную команду и ждём от неё ответ. Если
# ответа нет N раз подряд И журнал не растёт — зависла.
#
# Запуск: ./vfsconcurrent.sh [секунд_нагрузки]   (по умолчанию 120)
S="${PSYCH_CONSOLE_DIR:-$(dirname "$(dirname "$(readlink -f "$0")")")}"
FILE="${VFSC_FILE:-/root/vfsc.bin}"
DUR="${1:-120}"
pass=0; fail=0
say(){ printf '[%s] %s\n' "$(date '+%H:%M:%S')" "$*"; }
ok(){ pass=$((pass+1)); say "  ПРОШЛО: $*"; }
no(){ fail=$((fail+1)); say "  НЕ ПРОШЛО: $*"; }
tell(){ timeout 3 bash -c 'echo "$2" > "$1"' _ "$S/cmd.fifo" "$1" 2>/dev/null; }

say "=== несколько клиентов ФС одновременно, $DUR с ==="
tell ""; sleep 2
tail -c 200 "$S/console.log" | tr -d '\000' | tail -1 | grep -qa 'sandbox@' || { say "ОСТАНОВ: плата не на приглашении"; exit 1; }

tell "exec /sbin/tests/plosstest.elf $FILE reset"; sleep 6
base=$(wc -c < "$S/console.log")
tell "exec /sbin/tests/plosstest.elf $FILE write &"
# Дожидаемся, что писатель РЕАЛЬНО пошёл: нагружать не начавшего — проверка
# ни о чём (тот же урок, что в nullcaptest.sh).
started=0
for _ in $(seq 1 20); do
    sleep 1
    tail -c +$((base + 1)) "$S/console.log" | tr -d '\000' | grep -qa 'ПОДТВЕРЖДЕНО' && { started=1; break; }
done
[ "$started" = 1 ] || { say "ОСТАНОВ: писатель не начал писать"; exit 1; }
ok "писатель пошёл"

# Нагрузка: ls каждую секунду + вторая проверка того же файла каждые 20 с.
# Живость спрашиваем ОТДЕЛЬНОЙ командой (`free` — не трогает ФС вовсе),
# чтобы отличить "ФС занята" от "система встала".
dead=0
t=0
while [ "$t" -lt "$DUR" ]; do
    t=$((t + 1))
    sleep 1
    tell "ls /root"
    [ $((t % 20)) = 0 ] && tell "exec /sbin/tests/plosstest.elf $FILE check &"
    if [ $((t % 5)) = 0 ]; then
        b=$(wc -c < "$S/console.log")
        tell "free"
        sleep 3
        if [ "$(wc -c < "$S/console.log")" = "$b" ]; then
            dead=$((dead + 1))
            say "  тишина на запрос живости ($dead подряд), секунда $t"
            if [ "$dead" -ge 3 ]; then
                no "плата не отвечает — воспроизведено зависание на $t секунде"
                say "  последние строки консоли:"
                tail -c 400 "$S/console.log" | tr -d '\000' | sed 's/^/      /'
                say "=== СВОДКА: прошло $pass, не прошло $fail ==="
                exit 1
            fi
        else
            dead=0
        fi
    fi
done
ok "плата отвечала всю нагрузку ($DUR с)"
sleep 3
tell "kill 9"; sleep 5
tell "rm $FILE"; sleep 3
say "=== СВОДКА: прошло $pass, не прошло $fail ==="
[ "$fail" = 0 ] || exit 1
