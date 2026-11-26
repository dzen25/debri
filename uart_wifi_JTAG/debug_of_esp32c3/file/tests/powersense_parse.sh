#!/bin/bash
# powersense_parse.sh — разбор замера питания. ЖЕЛЕЗО НЕ НУЖНО.
#
# ЗАЧЕМ ОТДЕЛЬНЫЙ ТЕСТ. Вся польза замера держится на одном: "не знаю" не
# должно превращаться в "выключено". Если протухшая или битая строка
# прочитается как off, харнесс снова начнёт выносить вердикты из пустоты —
# ровно то, от чего замер и спасает (issuse.txt №83).
#
# Берёт ЖИВУЮ функцию из powerlosstest.sh, а не её копию: иначе тест
# проверял бы свой собственный пересказ.
#
# Запуск: ./powersense_parse.sh
HERE="$(dirname "$(readlink -f "$0")")"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
sed -n '/^power_measured()/,/^}/p' "$HERE/powerlosstest.sh" > "$T/fn.sh"
[ -s "$T/fn.sh" ] || { echo "ОСТАНОВ: не нашёл power_measured() в powerlosstest.sh"; exit 1; }
S="$T"
. "$T/fn.sh"

pass=0; fail=0
check() {
    local got; got=$(power_measured)
    if [ "$got" = "$2" ]; then pass=$((pass+1)); echo "  ПРОШЛО: $1 -> $got"
    else fail=$((fail+1)); echo "  НЕ ПРОШЛО: $1 -> $got (ждали $2)"; fi
}

echo "=== разбор power.state ==="
rm -f "$T/power.state";                                                      check "файла нет"                 unknown
printf '%s state=unknown reason=HTTPError\n' "$(date +%s)"  > "$T/power.state"; check "старая прошивка шилда"      unknown
printf '%s state=on rail_mv=3290 trust=yes\n' "$(date +%s)" > "$T/power.state"; check "свежий замер on"            on
printf '%s state=off rail_mv=12 trust=yes\n' "$(date +%s)"  > "$T/power.state"; check "свежий замер off"           off
printf '%s state=sag rail_mv=1800 trust=yes\n' "$(date +%s)"> "$T/power.state"; check "просадка"                   sag
printf '%s state=on rail_mv=3290\n' "$(( $(date +%s) - 60 ))" > "$T/power.state"; check "замер минутной давности" unknown
printf 'мусор без времени\n'                                 > "$T/power.state"; check "битая строка"              unknown
printf '%s\n' "$(date +%s)"                                  > "$T/power.state"; check "только время, без state"   unknown

echo "=== СВОДКА: прошло $pass, не прошло $fail ==="
[ "$fail" = 0 ] || exit 1
