#!/usr/bin/env python3
# gen_help.py — перегенерировать справку шелла из MD/COMMANDS.md.
#
# ЗАЧЕМ ГЕНЕРАТОР, А НЕ ВТОРАЯ ТАБЛИЦА РУКАМИ. Описания команд уже есть в
# документации, и держать их второй копией в коде значит однажды получить
# два расходящихся источника правды — ровно так в этом проекте отстала копия
# константы раскладки SHM, и на диск уехали чужие байты верной длины.
#
# Запуск из корня репозитория:
#   python3 tools/gen_help.py
# Перезаписывает projects/sel4test/apps/sel4test-driver/src/h/help_table.h.
import io, re, textwrap, sys, os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC  = os.path.join(ROOT, 'MD/COMMANDS.md')
DST  = os.path.join(ROOT, 'projects/sel4test/apps/sel4test-driver/src/h/help_table.h')

src = io.open(SRC, encoding='utf-8').read()
rows = []
for line in src.split('\n'):
    if not line.startswith('|') or line.startswith('|--') or line.startswith('| ---'):
        continue
    guarded = line.replace('\\|', '\x00')
    cells = [c.replace('\x00', '|').strip() for c in guarded.strip('|').split('|')]
    if len(cells) < 3:
        continue
    m = re.match(r'^`([^`]+)`$', cells[0])
    if m:
        rows.append((m.group(1).strip(), cells[1], cells[2]))

def clean(t):
    t = re.sub(r'\*\*(.+?)\*\*', r'\1', t)
    t = re.sub(r'\[([^\]]+)\]\([^)]+\)', r'\1', t)
    return ' '.join(t.replace('`', '').split())

entries, seen = [], set()
for name, args, desc in rows:
    key = name.split()[0]
    if key in seen:
        continue
    seen.add(key)
    a = clean(args)
    if a in ('—', '-'):
        a = ''
    head = key + (' ' + a if a else '')
    entries.append((key, head, textwrap.wrap(clean(desc), 72) or ['']))

esc = lambda x: x.replace('\\', '\\\\').replace('"', '\\"')
out = ['// СГЕНЕРИРОВАНО tools/gen_help.py из MD/COMMANDS.md — РУКАМИ НЕ ПРАВИТЬ.',
       '// Правьте таблицу команд в документации и перегенерируйте:',
       '//   python3 tools/gen_help.py',
       '// Иначе появятся два расходящихся источника правды.',
       '#pragma once',
       'struct HelpEntry { const char *name; const char *head; const char *text; };',
       'static const HelpEntry HELP_TABLE[] = {']
for key, head, wrapped in entries:
    body = ''.join('        "   %s\\n"\n' % esc(w) for w in wrapped)
    out.append('    { "%s", "%s",\n%s    },' % (esc(key), esc(head), body))
out.append('};')
out.append('constexpr int HELP_TABLE_N = (int)(sizeof(HELP_TABLE) / sizeof(HELP_TABLE[0]));')
io.open(DST, 'w', encoding='utf-8').write('\n'.join(out) + '\n')
print('help_table.h: команд %d' % len(entries))
