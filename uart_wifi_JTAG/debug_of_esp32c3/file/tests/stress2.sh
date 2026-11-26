#!/bin/bash
# stress2.sh "<файл на USB-томе>" [минут] — долгий прогон, ПОСЛЕДОВАТЕЛЬНЫЙ.
#
# ПОЧЕМУ НЕ ОДНОВРЕМЕННО (переделано 2026-11-08 после неудачи stress.sh):
# первая версия пускала чтение с USB в фоне через `&` и тут же делала
# `exec` второго теста. Это ломалось двумя способами сразу:
#   1) путь к файлу лежит в ОБЩЕЙ памяти, и hashtest пишет его ОДИН раз, а
#      дальше полагается на сохранность. `exec` заставляет root читать ELF
#      с диска в ту же общую память, причём VFS-мьютекс root НЕ берёт —
#      путь затирается, драйвер ищет файл с испорченным именем и честно
#      возвращает ошибку ("чтение оборвалось до конца файла", 11 мс после
#      запуска второго теста);
#   2) с фоновым процессом определение приглашения становится
#      неработоспособным, циклы отваливались по таймауту.
# Строгая одновременность нужна была для issuse.txt №54, но она требует
# правки на стороне тестов/системы, а не обвязки. Пока — последовательно:
# это всё равно даёт длинную непрерывную нагрузку на ОБА драйвера и ловит
# любое оставшееся зависание.
# Журнал консоли (console.log) и fifo команд лежат НА УРОВЕНЬ ВЫШЕ: сами
# тесты переехали в tests/ 2026-11-26, а мост bridge.py и power.sh остались
# рядом с прошивкой шилда. Поэтому по умолчанию берём РОДИТЕЛЬСКИЙ каталог
# скрипта, а не его собственный.
S="${PSYCH_CONSOLE_DIR:-$(dirname "$(dirname "$(readlink -f "$0")")")}"
USBFILE="${1:?нужен путь к файлу на USB-томе}"
MINUTES="${2:-80}"
DEADLINE=$(( $(date +%s) + MINUTES * 60 ))
MARK=$(wc -c < "$S/console.log")

say()  { printf '[%s] %s\n' "$(date '+%H:%M:%S')" "$*"; }
send() { echo "$1" > "$S/cmd.fifo"; }

# Ждём возврата приглашения. Фоновых процессов больше нет, так что признак
# надёжен.
run() {
  local b limit
  b=$(wc -c < "$S/console.log")
  limit="${2:-90}"
  send "$1"
  for _ in $(seq 1 "$limit"); do
    sleep 2
    tail -c 80 "$S/console.log" | grep -qa '/root> *$' && break
  done
  tail -c +$((b + 1)) "$S/console.log"
}
# Жив ли шелл: ждём именно строку "up ". Эхо приходит и от умирающего шелла.
alive() { run "uptime" 15 | grep -qa '^up '; }

cycle=0
fail_usb=0; fail_sd=0
while [ "$(date +%s)" -lt "$DEADLINE" ]; do
  cycle=$((cycle + 1))

  # --- чтение с USB: 162 МБ, проверка суммы внутри самого теста ---
  r=$(run "exec /sbin/tests/hashtest.elf $USBFILE" 90)
  if grep -qa 'КОНТРОЛЬНАЯ СУММА' <<< "$r"; then
    t=$(grep -ao 'за [0-9]* мс' <<< "$r" | head -1)
    sum=$(grep -ao '0x[0-9A-F]\{16\}' <<< "$r" | head -1)
    say "цикл $cycle USB: ok, $t, $sum"
  else
    fail_usb=$((fail_usb + 1))
    say "цикл $cycle USB: ОТКАЗ -> $(grep -a 'ОСТАНОВЛЕН\|ОШИБКА' <<< "$r" | head -1)"
  fi
  if ! alive; then say "ОСТАНОВ: плата не отвечает после чтения, цикл $cycle"; break; fi

  # --- запись на SD: нагрузка на blk_driver ---
  r=$(run "exec /sbin/tests/logtest.elf /root 60 rewrite random nostream delete" 120)
  if grep -qa 'ИТОГ: пройдено' <<< "$r"; then
    say "цикл $cycle SD:  ok, $(grep -ao 'пройдено шагов [0-9]* из [0-9]*' <<< "$r" | head -1)"
  else
    fail_sd=$((fail_sd + 1))
    say "цикл $cycle SD:  ОТКАЗ -> $(grep -a 'ОСТАНОВЛЕН\|ОШИБКА' <<< "$r" | head -1)"
  fi
  if ! alive; then say "ОСТАНОВ: плата не отвечает после записи, цикл $cycle"; break; fi
done

say "=============== ИТОГ ЗА ПРОГОН ==============="
D=$(tail -c +$((MARK + 1)) "$S/console.log")
printf 'циклов:                     %s\n' "$cycle"
printf 'отказов чтения с USB:       %s\n' "$fail_usb"
printf 'отказов записи на SD:       %s\n' "$fail_sd"
printf 'самоперезагрузок (PM_WDOG): %s\n' "$(grep -ac 'U-Boot 2026' <<< "$D")"
printf 'клинов usb_driver:          %s\n' "$(grep -ac 'Heartbeat timeout for is_driver=6' <<< "$D")"
printf 'отказов от попыток:         %s\n' "$(grep -ac 'прекращаю автоматические попытки' <<< "$D")"
echo   '--- искомые критерии ---'
printf 'Нашёл VFS-клиента (№41):    %s\n' "$(grep -ac 'Нашёл VFS-клиента' <<< "$D")"
printf 'ОТМЕНЕНО (№54):             %s\n' "$(grep -ac 'ОТМЕНЕНО' <<< "$D")"
echo   '--- должно быть НОЛЬ ---'
printf 'пустой слот капы:           %s\n' "$(grep -ac 'Source slot invalid' <<< "$D")"
printf 'фантомные тома:             %s\n' "$(grep -ac 'ФАНТОМЫ' <<< "$D")"
printf 'расхождение суммы:          %s\n' "$(grep -ac 'не совпал\|РАСХОЖДЕНИЕ' <<< "$D")"
