#!/bin/bash
# build_fault_image.sh — собрать ОБРАЗ С ВНЕСЕНИЕМ ОТКАЗОВ (НЕ для карты).
#
# ЗАЧЕМ ОТДЕЛЬНЫЙ СКРИПТ И ОТДЕЛЬНЫЙ КАТАЛОГ. Полное обоснование —
# projects/sel4test/apps/sel4test-driver/src/h/fault_inject.h. Коротко:
# примитивы "сорвать ожидание железа" и "подменить ответ драйвера"
# позволяют заставить драйвер соврать root'у, то есть сильнее любой калитки
# полномочий, которая их охраняла бы. Поэтому в рабочем образе их НЕТ, а
# этот образ:
#   * собирается в build-rpi4-fault, чтобы не смешаться с рабочим;
#   * НЕ подписывается и НЕ попадает в load_chain/ (то есть на карту);
#   * заливается только в ОЗУ по JTAG и исчезает при перезагрузке.
#
# Запуск: ./build_fault_image.sh
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROD="$ROOT/build-rpi4"
FAULT="$ROOT/build-rpi4-fault"
say() { printf '%s\n' "$*"; }

[ -f "$PROD/CMakeCache.txt" ] || { say "ОСТАНОВ: нет рабочей сборки $PROD — сначала обычный build_and_sign.sh"; exit 1; }

# НАСТРОЙКИ БЕРУТСЯ ИЗ РАБОЧЕГО КЭША, А НЕ ПЕРЕЧИСЛЯЮТСЯ ЗДЕСЬ. Первая
# версия перечисляла их руками и забыла две (KernelBenchmarks и SMP) —
# получился образ с ОДНИМ ядром вместо четырёх, то есть другая система.
# Пересказ настроек устаревает молча; кэш — нет.
CFG_KEYS="SIMULATION RELEASE VERIFICATION BAMBOO DOMAINS SMP NUM_NODES PLATFORM ARM_HYP MCS
          KernelSel4Arch KernelArmExportVCNTUser KernelArmExportPTMRUser KernelBenchmarks
          AARCH64 RPI4_MEMORY"
cfg_args=""
for k in $CFG_KEYS; do
    v="$(sed -n "s/^$k:[A-Z]*=\\(.*\\)/\\1/p" "$PROD/CMakeCache.txt" | head -1)"
    [ -n "$v" ] && cfg_args="$cfg_args -D$k=$v"
done
[ -n "$cfg_args" ] || { say "ОСТАНОВ: не вычитал настройки из $PROD/CMakeCache.txt"; exit 1; }

if [ ! -f "$FAULT/CMakeCache.txt" ]; then
    say "[1/4] Конфигурирую $FAULT как рабочую сборку + флаг врезок (первый раз это долго) ..."
    say "   настройки из рабочего кэша:$cfg_args"
    mkdir -p "$FAULT"
    # shellcheck disable=SC2086
    ( cd "$FAULT" && "$ROOT/init-build.sh" $cfg_args -DPSYCH_FAULT_INJECT=ON >/dev/null )
else
    say "[1/4] $FAULT уже сконфигурирован."
    grep -q '^PSYCH_FAULT_INJECT:BOOL=ON' "$FAULT/CMakeCache.txt" || {
        say "   флаг в кэше не ON — переставляю"; ( cd "$FAULT" && cmake -DPSYCH_FAULT_INJECT=ON . >/dev/null ); }
fi

say "[2/4] Сверяю настройки ядра с рабочей сборкой (ДО сборки: иначе расхождение прилетает ошибками компилятора — так и вышло в первый прогон, когда разошёлся KernelBenchmarks) ..."
# Путь самого каталога сборки встречается в INTERNAL-записях (KernelDTBPath)
# и, разумеется, отличается — его гасим. Всё остальное, включая INTERNAL,
# сверяем: именно INTERNAL-запись KernelEnableSMPSupport=OFF поймала
# потерянный SMP, когда STRING-переменные уже выглядели похоже.
keys() { grep -E '^(Kernel[A-Za-z0-9_]*|PLATFORM|AARCH64|RELEASE|SIMULATION|RPI4_MEMORY|SMP|NUM_NODES|MCS|DOMAINS|ARM_HYP):' "$1" \
         | sed -e "s|$FAULT|@BUILD@|g" -e "s|$PROD|@BUILD@|g" | sort; }
# ПОРЯДОК ЗАМЕН ВАЖЕН: $FAULT начинается с $PROD ("build-rpi4-fault" против
# "build-rpi4"), поэтому сначала гасим более длинный путь. В обратном
# порядке от пути оставался хвост "-fault", и сверка показывала ложное
# расхождение в KernelDTBPath.
if ! diff <(keys "$PROD/CMakeCache.txt") <(keys "$FAULT/CMakeCache.txt") > /tmp/.psych_fault_cfg_diff; then
    say "ОСТАНОВ: настройки расходятся с рабочей сборкой — вывод кампании нельзя будет перенести:"
    sed 's/^/      /' /tmp/.psych_fault_cfg_diff
    rm -f /tmp/.psych_fault_cfg_diff
    exit 1
fi
rm -f /tmp/.psych_fault_cfg_diff
say "   совпадает (отличие только во флаге врезок)"

# ninja БЕЗ >/dev/null: в первый прогон я спрятал так вывод компилятора и
# получил "rc=1" без единой строки о причине.
say "[3/4] ninja ..."
( cd "$FAULT" && ninja )

IMG="$FAULT/images/sel4test-driver-image-arm-bcm2711"
[ -f "$IMG" ] || { say "ОСТАНОВ: образ не собрался: $IMG"; exit 1; }
# Маркер ОБЯЗАН быть: если его нет, значит флаг не доехал до компилятора, и
# кампания "ничего не нашла" означала бы лишь, что отказы не вносились.
grep -qa "ОБРАЗ С ВНЕСЕНИЕМ ОТКАЗОВ" "$IMG" || {
    say "ОСТАНОВ: в образе нет маркера врезок — флаг не доехал, вносить отказы нечем"; exit 1; }

say "[4/4] Готово: $IMG"
say ""
say "Заливка ТОЛЬКО в ОЗУ по JTAG (на карту этот образ попасть не должен):"
say ""
say "    PSYCH_IMAGE=$IMG \\"
say "    PSYCH_ELFLOADER=$FAULT/elfloader/elfloader \\"
say "        uart_wifi_JTAG/load_over_JTAG/file/jtagload.sh"
say ""
say "ОБЕ переменные обязательны. PSYCH_IMAGE — что грузится, PSYCH_ELFLOADER —"
say "с чем сверяется свежесть. Задать только вторую (моя ошибка 2026-11-27)"
say "значит залить РАБОЧИЙ образ и проверять на нём отказы, которых там нет."
say "jtagload.sh теперь такое расхождение сам останавливает."
say ""
say "Плата при загрузке напечатает '[FAULT] ОБРАЗ С ВНЕСЕНИЕМ ОТКАЗОВ' — харнесс"
say "внесения отказов этой строки ТРЕБУЕТ, а регрессионные при ней обязаны"
say "отказываться работать."
