#!/bin/bash
# usbwrite_soak.sh [минут] — длительная НАГРУЗКА НА ЗАПИСЬ по USB.
#
# ЗАЧЕМ ИМЕННО ЗАПИСЬ. Прежний stress2.sh грузил чтение с USB и запись на
# SD; отказ, пойманный 2026-11-12, был на ЗАПИСИ по USB (Data-стадия
# SCSI-команды, xHCI completion code 0x13 Context State Error). Он
# перемежающийся: дважды пришёл на первом крупном дописывании после
# загрузки, а потом не воспроизводился ни разу подряд.
#
# ЧТО СЧИТАЕМ: сколько прогонов прошло целиком, сколько остановлено, и —
# главное — сколько раз сработал новый повтор после восстановления
# Bulk-Only. Если отказ случается, но повтор его чинит, в журнале будет
# "Отказ транспорта" + "повтор удался", а тест при этом НЕ упадёт. Это и
# есть проверка правки: не "отказов нет", а "отказ больше не доходит до
# клиента".
# Журнал консоли (console.log) и fifo команд лежат НА УРОВЕНЬ ВЫШЕ: сами
# тесты переехали в tests/ 2026-11-26, а мост bridge.py и power.sh остались
# рядом с прошивкой шилда. Поэтому по умолчанию берём РОДИТЕЛЬСКИЙ каталог
# скрипта, а не его собственный.
S="${PSYCH_CONSOLE_DIR:-$(dirname "$(dirname "$(readlink -f "$0")")")}"
MIN="${1:-40}"
VOL="${2:-/mnt/Netac-OnlyDisk}"
DEADLINE=$(( $(date +%s) + MIN * 60 ))
MARK=$(wc -c < "$S/console.log")
n=0; fail=0
say() { printf '[%s] %s\n' "$(date '+%H:%M:%S')" "$*"; }
run() {
    local b; b=$(wc -c < "$S/console.log")
    echo "$1" > "$S/cmd.fifo"
    for _ in $(seq 1 ${2:-200}); do sleep 2; tail -c 120 "$S/console.log" | grep -qa '/root> *$' && break; done
    tail -c +$((b + 1)) "$S/console.log"
}
say "=== нагрузка на запись по USB, $MIN мин, том $VOL ==="
while [ "$(date +%s)" -lt "$DEADLINE" ]; do
    n=$((n+1))
    r=$(run "exec /sbin/tests/logtest.elf $VOL 100 262144 append random nostream delete" 200)
    if grep -qa 'пройдено шагов 4 из 4' <<<"$r"; then
        say "прогон $n: ok"
    else
        fail=$((fail+1))
        say "прогон $n: НЕ ПРОШЁЛ  ($(grep -ao 'ТЕСТ [0-9] ОСТАНОВЛЕН[^\n]*' <<<"$r" | head -1))"
    fi
done
D=$(tail -c +$((MARK + 1)) "$S/console.log")
say "=============== ИТОГ ==============="
printf 'прогонов:                       %s\n' "$n"
printf 'не прошло:                      %s\n' "$fail"
printf 'отказов транспорта (поймано):   %s\n' "$(grep -ac 'Отказ транспорта' <<<"$D")"
printf '  из них вылечено повтором:     %s\n' "$(grep -ac 'повтор удался' <<<"$D")"
printf '  повтор не помог:              %s\n' "$(grep -ac 'повтор НЕ удался' <<<"$D")"
printf 'самоперезагрузок:               %s\n' "$(grep -ac 'U-Boot 2026' <<<"$D")"
