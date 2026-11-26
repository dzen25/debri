#!/bin/bash
# run.sh — собрать и прогнать хостовой тест разбора метаданных exFAT.
# Железо не нужно. Запускать из любого каталога.
set -e
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$HERE/../../projects/sel4test/apps/sel4test-driver/src"
OUT="${TMPDIR:-/tmp}/exfat_meta_test"
g++ -std=c++17 -O1 -Wall -Wextra -Wno-unused-parameter \
    -I"$HERE/stubs" -I"$SRC" \
    -o "$OUT" "$HERE/test_meta.cpp"
"$OUT"
