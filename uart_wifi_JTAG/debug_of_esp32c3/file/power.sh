#!/bin/bash
# power.sh {on|off|cycle|uboot} — питание платы через отладочный шилд.
#
# ПОЧЕМУ ОТДЕЛЬНЫЙ СКРИПТ, А НЕ ПРОСТО curl. Шилд иногда принимает команду
# с задержкой или не принимает вовсе: 2026-11-12 питание поднялось только
# с ЧЕТВЁРТОЙ и с ШЕСТОЙ попытки, а один `/off` + один `/on` оставляли
# плату выключенной. Снаружи это выглядит как "плата зависла": консоль
# молчит, команды не доходят, и легко уйти искать несуществующий дефект в
# прошивке. Правило пользователя: ОБРАТНАЯ СВЯЗЬ ПО КОНСОЛИ — нет
# сообщений, повторяй команду питания.
#
# Поэтому здесь не "послать и надеяться", а цикл: шлём, ждём байты в
# console.log, не пришли — шлём снова.
S="${PSYCH_CONSOLE_DIR:-$(dirname "$(readlink -f "$0")")}"
IP="${PSYCH_SHIELD_IP:-192.168.1.41}"
say() { printf '[%s] %s\n' "$(date '+%H:%M:%S')" "$*"; }

# ждём, пока в журнале прибавится байт (признак, что плата реально ожила)
wait_output() { # wait_output <база> <секунд>
    local base="$1" limit="${2:-12}"
    for _ in $(seq 1 "$limit"); do
        sleep 1
        [ "$(wc -c < "$S/console.log")" -gt $((base + 50)) ] && return 0
    done
    return 1
}

power_on() {
    local base; base=$(wc -c < "$S/console.log")
    for try in $(seq 1 10); do
        curl -s -m 10 "http://$IP/on" >/dev/null
        if wait_output "$base" 12; then say "питание пошло (попытка $try)"; return 0; fi
        say "вывода нет, повторяю /on (попытка $try)"
    done
    say "ОШИБКА: плата не ожила за 10 попыток — смотреть шилд физически"
    return 1
}

case "${1:-}" in
  off)   curl -s -m 10 "http://$IP/off" >/dev/null; say "питание снято"; ;;
  on)    power_on ;;
  cycle) curl -s -m 10 "http://$IP/off" >/dev/null; sleep 5; power_on ;;
  uboot) # цикл питания и ПЕРЕХВАТ окна автозагрузки (нужно для заливки по JTAG)
         curl -s -m 10 "http://$IP/off" >/dev/null; sleep 5
         power_on || exit 1
         # U-Boot останавливается ЛЮБЫМ байтом в первые ~2 с; шлём поток
         for _ in $(seq 1 120); do echo "" > "$S/cmd.fifo"; sleep 0.2; done
         if tail -c 60 "$S/console.log" | grep -qa 'U-Boot>'; then say "в приглашении U-Boot"; else say "ВНИМАНИЕ: окно не поймано, плата, вероятно, загрузилась"; fi ;;
  *)     echo "использование: $0 {on|off|cycle|uboot}"; exit 2 ;;
esac
