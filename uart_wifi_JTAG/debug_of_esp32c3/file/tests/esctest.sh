#!/bin/bash
# esctest.sh — issuse.txt №30: ни один байт escape-последовательности не
# должен утечь в командную строку.
#
# ПОЧЕМУ ЭТО ЗАКОННАЯ ПРОВЕРКА, А НЕ ПОДМЕНА. В пункте написано
# "проверять и с USB-клавиатуры, и из minicom". Половину про minicom можно
# сделать отсюда целиком: редактор строки в shell.cpp получает байты из
# одного и того же места независимо от того, пришли они с UART или через
# SYS_KBD_INJECT из uart_driver, и разбор CSI живёт ровно там. Что эта
# проверка НЕ покрывает — трансляцию HID-кодов в kbd_translate (её можно
# проверить только нажатием на живой клавиатуре).
#
# ПРИЁМ. Посылаем `echo <метка>=a<последовательность>b`. Если разбор верен,
# в журнале появляется "<метка>=ab". Если хоть один байт утёк, появится
# "<метка>=a~b" / "<метка>=aEb" / "<метка>=aPb" — то есть строки
# "<метка>=ab" не будет вовсе. Поэтому критерий двойной: искомая строка
# есть И нет "<метка>=a" с чем-то кроме b после.
# Журнал консоли (console.log) и fifo команд лежат НА УРОВЕНЬ ВЫШЕ: сами
# тесты переехали в tests/ 2026-11-26, а мост bridge.py и power.sh остались
# рядом с прошивкой шилда. Поэтому по умолчанию берём РОДИТЕЛЬСКИЙ каталог
# скрипта, а не его собственный.
S="${PSYCH_CONSOLE_DIR:-$(dirname "$(dirname "$(readlink -f "$0")")")}"
pass=0; fail=0
say() { printf '[%s] %s\n' "$(date '+%H:%M:%S')" "$*"; }

waitp() { for _ in $(seq 1 15); do sleep 1; tail -c 120 "$S/console.log" | grep -qa '/root> *$' && return 0; done; return 1; }

# send_raw <байты в формате printf>
send_raw() { printf "$1" > "$S/cmd.fifo"; }

# ВАЖНО ПРО КРИТЕРИЙ. Охранное условие "после <метка>=a не должно быть
# ничего кроме b" годится ТОЛЬКО для группы А, где любой лишний символ и
# есть искомый дефект. В группе Б лишний символ ожидается по условию
# (курсор сдвинули и вставили X), и то же условие ложно браковало верный
# вывод платы — проверено 2026-11-10, первые три "не прошло" были дефектом
# скрипта, а не системы. Поэтому охранное условие включается флагом.
check() { # check <метка> <ожидаемый результат> [strict]
    local tag="$1" want="$2" strict="${3:-}" d
    d=$(tail -c +$((MARK + 1)) "$S/console.log")
    if grep -qa "$tag=$want" <<<"$d" &&
       { [ -z "$strict" ] || ! grep -qaE "$tag=a[^b$(printf '\r')]" <<<"$d"; }; then
        pass=$((pass+1)); printf '  ПРОШЛО:     %s\n' "$tag"
    else
        fail=$((fail+1)); printf '  НЕ ПРОШЛО:  %s -> %s\n' "$tag" "$(grep -ao "$tag=[^ ]*" <<<"$d" | tail -1 | cat -v)"
    fi
}

one() { # one <метка> <последовательность> <ожидание>
    MARK=$(wc -c < "$S/console.log")
    send_raw "echo $1=a$2b\n"
    waitp || { say "  нет приглашения после $1"; fail=$((fail+1)); return; }
    check "$1" "$3" strict
}

say "=== А: последовательности, которые не должны ни вставлять, ни двигать ==="
one A1F5xterm  '\033[15~'   ab
one A2F5linux  '\033[[E'    ab
one A3F5mod    '\033[15;2~' ab
one A4SS3F1    '\033OP'     ab
one A5Delete   '\033[3~'    ab
one A6Insert   '\033[2~'    ab
one A7PgUp     '\033[5~'    ab
one A8PgDn     '\033[6~'    ab
one A9F12      '\033[24~'   ab
one A10inter   '\033[1;2 q' ab
one A11CSIlong '\033[1;2;3;4;5;6~' ab

say "=== Б: перемещение курсора (обязано работать, а не игнорироваться) ==="
MARK=$(wc -c < "$S/console.log"); send_raw 'echo B1Left=ab\033[DX\n'; waitp; check B1Left aXb
MARK=$(wc -c < "$S/console.log"); send_raw 'cho B2HomeEnd=a\033[He\033[Fb\n'; waitp; check B2HomeEnd ab
MARK=$(wc -c < "$S/console.log"); send_raw 'echo B3Right=ab\033[D\033[D\033[CX\n'; waitp; check B3Right aXb

say "=============== СВОДКА ==============="
printf 'прошло:    %s\nне прошло: %s\n' "$pass" "$fail"
