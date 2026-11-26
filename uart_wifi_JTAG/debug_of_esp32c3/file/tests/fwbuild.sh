#!/bin/bash
# fwbuild.sh — сборка и проверка логики прошивки шилда. ЖЕЛЕЗО НЕ НУЖНО.
#
# ЗАЧЕМ. Прошивку в ESP32-C3 заливает человек, руками, с другой машины.
# Значит любая опечатка стоит круга "залил -> не работает -> правка ->
# залил", и узнаём мы о ней позже всех. Собрать прошивку заглушками можно
# тут же, за секунду.
#
# Три части:
#   1. СБОРКА — настоящий main_v2.cpp компилируется и ЛИНКУЕТСЯ с заглушками
#      Arduino (линковка обязательна: опечатка в ИМЕНИ вызова до неё не
#      видна).
#   2. ЛОГИКА — behavior.cpp дёргает функции замера питания из прошивки,
#      подменяя время и АЦП. Проверяется главный инвариант: "не знаю" не
#      выдаётся за "выключено".
#   3. КОНТРОЛЬ — в копию прошивки вносится поломка, и сборка ОБЯЗАНА
#      провалиться. Без этого "ошибок нет" ничего не значило бы: оно так же
#      выглядит, когда заглушки слишком снисходительны.
#
# Запуск: ./fwbuild.sh
set -u
HERE="$(dirname "$(readlink -f "$0")")"
FW="$HERE/../main_v2.cpp"
ST="$HERE/fw_stubs"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
pass=0; fail=0
ok()   { pass=$((pass+1)); echo "  ПРОШЛО: $1"; }
bad()  { fail=$((fail+1)); echo "  НЕ ПРОШЛО: $1"; }
stop() { echo "  ОСТАНОВ: $1"; echo "=== СВОДКА: прошло $pass, не прошло $fail (проверка не состоялась) ==="; exit 2; }

[ -f "$FW" ] || stop "не нашёл прошивку $FW"
command -v g++ >/dev/null || stop "нет g++"

CXX="g++ -std=gnu++17 -Wall -Wextra -Wno-unused-parameter -I $ST"

# Значения из самой прошивки, чтобы тест не держал их копию.
pin=$(sed -n 's/^const int POWER_CTRL_PIN *= *\([0-9]\+\).*/\1/p' "$FW" | head -1)
onmv=$(sed -n 's/^const int RAIL_ON_MV *= *\([0-9]\+\).*/\1/p' "$FW" | head -1)
[ -n "$pin" ] && [ -n "$onmv" ] || stop "не вычитал POWER_CTRL_PIN/RAIL_ON_MV из прошивки"
echo "=== прошивка: вывод ключа $pin, порог 'подано' $onmv мВ ==="

echo "=== ЧАСТЬ 1: сборка прошивки ==="
if $CXX -o "$T/fw" "$FW" "$ST/stubs.cpp" "$ST/main_compile.cpp" 2>"$T/build.log"; then
    if [ -s "$T/build.log" ]; then
        bad "собралось, но с замечаниями:"; sed 's/^/      /' "$T/build.log"
    else
        ok "собирается и линкуется без замечаний"
    fi
else
    bad "НЕ собирается:"; sed 's/^/      /' "$T/build.log" | head -30
fi

echo "=== ЧАСТЬ 2: логика замера питания ==="
if $CXX -DFW_POWER_CTRL_PIN="$pin" -DFW_RAIL_ON_MV="$onmv" \
        -o "$T/beh" "$FW" "$ST/stubs.cpp" "$ST/behavior.cpp" 2>"$T/beh.log"; then
    if "$T/beh"; then ok "логика: все проверки прошли"; else bad "логика: см. строки выше"; fi
else
    bad "тест логики не собрался:"; sed 's/^/      /' "$T/beh.log" | head -30
fi

echo "=== ЧАСТЬ 3: контроль — поломка обязана быть замечена ==="
# 3a: несуществующий идентификатор (ловится компилятором).
sed 's/triggerLed(txLed, TX_LED_PIN);/triggerLed(txLedНЕТ, TX_LED_PIN);/' "$FW" > "$T/b1.cpp"
if $CXX -o /dev/null "$T/b1.cpp" "$ST/stubs.cpp" "$ST/main_compile.cpp" 2>/dev/null; then
    bad "битый идентификатор собрался — заглушки слишком снисходительны, часть 1 ничего не доказывает"
else
    ok "битый идентификатор отвергнут"
fi
# 3b: переименованная функция (ловится линковщиком, если не вызовом).
sed 's/^void updateLeds() {/void updateLedsПЕРЕИМЕНОВАНА() {/' "$FW" > "$T/b2.cpp"
if $CXX -o /dev/null "$T/b2.cpp" "$ST/stubs.cpp" "$ST/main_compile.cpp" 2>/dev/null; then
    bad "пропавшая функция собралась — проверка не держит переименования"
else
    ok "пропавшая функция отвергнута"
fi
# 3c: убран делитель (логика ОБЯЗАНА заметить: 3.3 В перестанут узнаваться).
sed 's|\* (SENSE_R_TOP_OHM + SENSE_R_BOT_OHM) / SENSE_R_BOT_OHM)|* 1)|' "$FW" > "$T/b3.cpp"
if $CXX -DFW_POWER_CTRL_PIN="$pin" -DFW_RAIL_ON_MV="$onmv" \
        -o "$T/b3" "$T/b3.cpp" "$ST/stubs.cpp" "$ST/behavior.cpp" 2>/dev/null \
   && "$T/b3" >/dev/null 2>&1; then
    bad "прошивка без пересчёта делителя прошла проверку логики"
else
    ok "прошивка без пересчёта делителя не проходит логику"
fi

echo "=== СВОДКА: прошло $pass, не прошло $fail ==="
[ "$fail" = 0 ] || exit 1
