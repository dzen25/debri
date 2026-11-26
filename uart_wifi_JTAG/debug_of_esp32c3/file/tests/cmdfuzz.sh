#!/bin/bash
# cmdfuzz.sh — каждая команда шелла с «неудобными» аргументами.
#
# ЗАЧЕМ. 2026-11-26 голый `fsck` (без аргументов) уронил шелл
# разыменованием нуля: команда делала `*arg` там, где arg == nullptr. Это
# класс, а не случай — так же был устроен `sync`. Поймать такое ручными
# проверками нельзя: никто не набирает все команды без аргументов подряд.
#
# ЧТО ДЕЛАЕТ. Берёт список команд У САМОЙ ПЛАТЫ (`help`), а не из
# документации — иначе проверка отстанет от системы, — и прогоняет каждую с
# набором аргументов: без них, мусор, очень длинная строка, обход пути,
# отрицательное число, кавычка. После каждой смотрит, не упал ли шелл
# (FATAL FAULT / respawn сторожем) и возвращается ли приглашение.
#
# ЧЕГО НЕ ТРОГАЕТ И ПОЧЕМУ. Команды, которые губят прогон или плату:
# reboot/usbreset (перезагрузка), kill/recover/driver (убивают процессы),
# rm/mv/cp/touch/mkdir/echo (пишут на диск — у них своя проверка в
# fstest.sh), exit (закрывает шелл), users (спрашивает пароль, своя
# проверка в usertest.sh), top (живой режим не отдаёт приглашение),
# balance/taskset (двигают процессы по ядрам), crash_* (это и есть
# намеренные падения).
#
# Запуск: ./cmdfuzz.sh
# Журнал консоли (console.log) и fifo команд лежат НА УРОВЕНЬ ВЫШЕ: сами
# тесты переехали в tests/ 2026-11-26, а мост bridge.py и power.sh остались
# рядом с прошивкой шилда. Поэтому по умолчанию берём РОДИТЕЛЬСКИЙ каталог
# скрипта, а не его собственный.
S="${PSYCH_CONSOLE_DIR:-$(dirname "$(dirname "$(readlink -f "$0")")")}"
SKIP=" reboot usbreset kill recover driver exit rm mv cp touch mkdir echo users top balance taskset crash_shell crash_disk shm sleep recv ping sendto send "

pass=0; fail=0; tested=0
say() { printf '[%s] %s\n' "$(date '+%H:%M:%S')" "$*"; }
ok()  { pass=$((pass+1)); say "  ПРОШЛО: $*"; }
no()  { fail=$((fail+1)); say "  НЕ ПРОШЛО: $*"; }

wait_prompt() {
    local n="${1:-40}" prev=-1 cur
    for _ in $(seq 1 "$n"); do
        cur=$(wc -c < "$S/console.log")
        if [ "$cur" = "$prev" ] && tail -c 400 "$S/console.log" | grep -qa 'sandbox@'; then return 0; fi
        prev="$cur"; sleep 2
    done
    return 1
}
# Отправить строку и дождаться либо приглашения, либо тайм-аута. Возвращает
# текст, появившийся после отправки.
send() {
    local b limit; b=$(wc -c < "$S/console.log"); limit="${2:-8}"
    echo "$1" > "$S/cmd.fifo"
    for _ in $(seq 1 "$limit"); do
        sleep 1
        tail -c +$((b + 1)) "$S/console.log" | grep -qa 'sandbox@' && break
    done
    # Пустая строка на случай, если команда ждёт ввода (пароль и прочее).
    tail -c +$((b + 1)) "$S/console.log" | grep -qa 'sandbox@' || { echo "" > "$S/cmd.fifo"; sleep 2; }
    tail -c +$((b + 1)) "$S/console.log"
}

say "=== ждём приглашение шелла ==="
wait_prompt 40 || { say "ОСТАНОВ: приглашения нет. Питание: ./power.sh on"; exit 1; }

say "=== берём список команд у самой платы ==="
out=$(send "help" 10)
# Имена идут столбцами после двоеточия группы; выкусываем слова из строк
# вида "Файлы:     ls [-l|-lh] cat ..." и из столбцов без двоеточия.
cmds=$(sed 's/\x1b\[[0-9;]*[A-Za-z]//g' <<<"$out" \
     | grep -av 'sandbox@' | grep -av 'Подробнее' \
     | sed 's/^[^:]*: *//' \
     | tr -c 'A-Za-z0-9_\n' ' ' \
     | tr ' ' '\n' | grep -aE '^[a-z][a-z0-9_]{1,15}$' | sort -u)
n=$(grep -c . <<<"$cmds")
[ "$n" -ge 20 ] && ok "список получен: команд $n" || { no "список команд не разобран ($n)"; exit 1; }

ARGS=( "" "мусор" "-" "--" "-zzz" "/" "/нет/такого/пути" "../../etc" "99999999999" "-1" "'" "ааааааааааааааааааааааааааааааааааааааааааааааааааааааааааааааааааааааааааааааа" )

say "=== прогон: каждая команда со всеми наборами аргументов ==="
for c in $cmds; do
    case "$SKIP" in *" $c "*) continue;; esac
    tested=$((tested+1))
    for a in "${ARGS[@]}"; do
        out=$(send "$c $a" 8)
        if grep -qa 'FATAL FAULT' <<<"$out"; then
            no "$c '$a' — ПАДЕНИЕ ШЕЛЛА (FATAL FAULT)"
            # Шелл сторож поднимет заново; дождёмся, иначе посыплется всё.
            wait_prompt 30 || { say "ОСТАНОВ: шелл не вернулся"; exit 1; }
            continue
        fi
        if grep -qa 'Emergency recovery' <<<"$out"; then
            no "$c '$a' — процесс пришлось восстанавливать сторожу"
            wait_prompt 30 || exit 1
        fi
    done
done
[ "$fail" = 0 ] && ok "ни одна из $tested команд не упала ни на одном наборе аргументов"

say "=== шелл жив и считает ==="
out=$(send "ps" 10)
grep -qa 'rootserver' <<<"$out" && ok "шелл отвечает после прогона" || no "шелл не отвечает"

say "=== СВОДКА: прошло $pass, не прошло $fail (команд проверено $tested) ==="
[ "$fail" = 0 ] || exit 1
