#include <sel4/sel4.h>
#include "h/exfat.h"
#include "h/fs_policy.h" // FS_QUOTA_UNLIMITED (шаг 4 модели доступа)

uint32_t g_exfat_io_tag = EXFAT_IO_OTHER;
// issuse.txt №63 — ТЕГ ОБЯЗАН ВОССТАНАВЛИВАТЬСЯ НА ВЫХОДЕ.
// Раньше каждый путь просто присваивал g_exfat_io_tag и не возвращал
// прежнее значение, поэтому вложенные вызовы крали атрибуцию друг у
// друга: в цикле "дописать -> прочитать для сверки" записи следующего
// дописывания приписывались чтению, потому что тег оставался с посверки.
// Прибор врал арифметически: сумма по тегам 30885 команд при 30854
// командах всего, а тег "чтение экстента" насчитал 23284 при 15732
// чтениях вообще. Оптимизация по таким цифрам была бы оптимизацией не
// того (см. №62).
// Образец взят из usb_driver (StepScope для шагов сторожа): ставим на
// входе, возвращаем прежний на выходе, в том числе при раннем return.
struct ExfatIoTagScope {
    uint32_t prev;
    explicit ExfatIoTagScope(uint32_t t) : prev(g_exfat_io_tag) { g_exfat_io_tag = t; }
    ~ExfatIoTagScope() { g_exfat_io_tag = prev; }
};

// Прямые счётчики входа — тег по функции может быть неточен (разметчик
// держит имя до следующей распознанной функции), а это считает факт.
uint32_t g_exfat_copy_extent_calls = 0;
uint32_t g_exfat_append_slow_calls = 0;
uint32_t g_exfat_append_calls = 0;
uint32_t g_exfat_stream_write_calls = 0;
// Тег ставится ПРЯМО ПЕРЕД блочной операцией, а не на входе в функцию:
// RAII с деструктором тянет за собой C++-раскрутку стека, а драйверы
// собираются без неё (__gxx_personality_v0 при линковке).

// Этап A (см. ROADMAP.md/issuse.txt, план ухода от FAT32/8.3): монтирование +
// чтение (list/cat/exec-загрузка/cd). Запись (touch/echo>/mkdir/rm/mv) — Этап
// B, ниже пока только заглушки. Работает ИСКЛЮЧИТЕЛЬНО со второй партицией
// карты (exFAT) — первая (FAT32, для прошивки RPi/U-Boot) этим кодом не
// монтируется и не трогается никогда, см. find_exfat_partition() в
// blk_driver.cpp.

// Вспомогательные функции (замена libc, тот же набор, что в fat32.cpp)
static int my_strlen(const char* s) { int l = 0; while (s[l]) l++; return l; }
static void my_strcpy(char* dest, const char* src) { while (*src) { *dest++ = *src++; } *dest = '\0'; }
static int my_strcmp(const char* s1, const char* s2) {
    while (*s1 && (*s1 == *s2)) { s1++; s2++; }
    return *(const unsigned char*)s1 - *(const unsigned char*)s2;
}
static void my_memcpy(void* dest, const void* src, int n) {
    char* d = (char*)dest; const char* s = (const char*)src;
    for (int i = 0; i < n; i++) d[i] = s[i];
}
static bool mem_eq(const void* a, const void* b, int n) {
    const uint8_t* pa = (const uint8_t*)a; const uint8_t* pb = (const uint8_t*)b;
    for (int i = 0; i < n; i++) if (pa[i] != pb[i]) return false;
    return true;
}
static inline char ascii_upcase(char c) { return (c >= 'a' && c <= 'z') ? (char)(c - 32) : c; }

// ============================================================================
// === ИМЕНА: UTF-16 НА ДИСКЕ, UTF-8 В ПАМЯТИ (issuse.txt №39) ===
// ============================================================================
// Раньше имя декодировалось как Latin-1: код > 0xFF заменялся на '?', и
// каталог с кириллицей показывался как "?????". Хуже того, разные имена
// схлопывались в одну '?'-строку, поэтому такие записи приходилось вообще
// исключать из сопоставления (has_lossy_chars) — то есть файл с не-ASCII
// именем нельзя было ни показать, ни открыть, ни удалить.
// Теперь обе стороны честные: на диске exFAT хранит UTF-16LE, в памяти мы
// держим UTF-8. Сопоставление имён — побайтное по UTF-8 (регистр
// складывается только для ASCII, как и раньше: таблицы upcase тома мы не
// читаем, и это записано в комментарии у exfat_dir_scan).
// ГРАНИЦА, КОТОРУЮ ДЕРЖИМ ЧЕСТНО: буферы имён по всему проекту — 256 байт,
// а 255 UTF-16-юнитов в UTF-8 могут занять до 765 байт. Поэтому имя, чья
// UTF-8-форма не влезает в 255 байт, считается непредставимым: при чтении
// помечается has_lossy_chars (в сопоставлении не участвует, но в ls
// виден), при создании — честный отказ. Для латиницы это ровно прежние
// 255 символов, для кириллицы — 127, для CJK — 85.
// Рост каталога (issuse.txt №61) — событие редкое, но если оно случилось,
// это обязано быть видно в логе драйвера. Сам exfat.cpp в консоль не
// пишет (у него нет console_ep), поэтому выставляем признак, а печатает
// его драйвер после завершения операции.
bool     g_exfat_log_dir_grow = false;
uint32_t g_exfat_log_dir_grow_clusters = 0;
bool     g_exfat_log_dir_grow_chain = false;
// ЗАПИСЬ НА НОСИТЕЛЬ НЕ ДОШЛА, и потеря НЕ ВОССТАНОВИМА. Взводится там,
// где отказ записи раньше проглатывался молча: отложенная длина файла
// (file_loc_invalidate) и хвостовой сектор (tail_cache_flush). В обоих
// случаях часть уже записанных данных остаётся недоступной. Печатает
// драйвер — у exfat.cpp нет console_ep.
bool     g_exfat_log_write_lost = false;

constexpr int EXFAT_NAME_MAX_BYTES = 255;  // UTF-8, без нуля
constexpr int EXFAT_NAME_MAX_UNITS = 255;  // UTF-16, предел самой спеки

// === СТРОГАЯ ПРОВЕРКА МЕТАДАННЫХ ПРИ ЧТЕНИИ (2026-11-26) ===
//
// Зачем. До этого разбор записи каталога принимал на веру ВСЁ, что лежит на
// диске: FirstCluster, DataLength, NameLength, SecondaryCount. Защита была
// только на уровне доступа к носителю — cluster_to_sector() и fat_get_entry()
// подменяют кластер вне кучи на корневой (issuse.txt №39), то есть за том не
// уходят. Но это значит, что ИСПОРЧЕННАЯ запись каталога не отвергалась, а
// молча отдавала ЧУЖИЕ данные как содержимое файла. Для системы, где по
// содержимому файла решается, чей это файл и что исполнять, это хуже отказа.
//
// Что теперь. Набор записей проверяется целиком, и у exFAT для этого есть
// штатное средство — SetChecksum в самой записи 0x85 (его считает и наш
// писатель, см. exfat_write_entry_set_at). Плюс согласованность полей между
// собой и с геометрией тома. Запись, не прошедшая проверку, НЕ исчезает —
// она помечается подозрительной: ls её показывает, fsck считает, но открыть,
// прочитать, дописать или переименовать её нельзя (exfat_dir_scan её не
// отдаёт), а rm помечает её удалённой БЕЗ освобождения данных — освобождать
// по испорченному FirstCluster значило бы отдать чужие кластеры.
enum ExfatSuspect : uint8_t {
    EXFAT_SUSPECT_OK        = 0,
    EXFAT_SUSPECT_CHECKSUM  = 1, // SetChecksum не сошёлся — набор порван
    EXFAT_SUSPECT_SECONDARY = 2, // SecondaryCount вне 1..18
    EXFAT_SUSPECT_NAMELEN   = 3, // NameLength не бьётся с числом записей 0xC1
    EXFAT_SUSPECT_CLUSTER   = 4, // FirstCluster вне кучи (или 0 при непустой длине)
    EXFAT_SUSPECT_EXTENT    = 5, // смежный пробег по длине выходит за том
    EXFAT_SUSPECT_DIRLEN    = 6, // длина каталога не кратна кластеру либо нулевая
};
// Наборы, которые не удалось разобрать ВООБЩЕ (0x85 без 0xC0, обрыв на
// 0xC1, SecondaryCount-мусор). Такой набор пропускается — он и раньше
// пропускался (issuse.txt №40), но молча. Считает их fsck: кластеры такого
// набора при обходе не помечаются и выглядят висящими, поэтому освобождать
// место при ненулевом счётчике НЕЛЬЗЯ.
uint32_t g_exfat_bad_entry_sets = 0;

// Один код-поинт в UTF-8. Возвращает число байт или 0, если не влезает.
static int utf8_put(uint32_t cp, char* out, int space) {
    if (cp < 0x80)        { if (space < 1) return 0; out[0] = (char)cp; return 1; }
    if (cp < 0x800)       { if (space < 2) return 0;
                            out[0] = (char)(0xC0 | (cp >> 6));
                            out[1] = (char)(0x80 | (cp & 0x3F)); return 2; }
    if (cp < 0x10000)     { if (space < 3) return 0;
                            out[0] = (char)(0xE0 | (cp >> 12));
                            out[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
                            out[2] = (char)(0x80 | (cp & 0x3F)); return 3; }
    if (cp <= 0x10FFFF)   { if (space < 4) return 0;
                            out[0] = (char)(0xF0 | (cp >> 18));
                            out[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
                            out[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
                            out[3] = (char)(0x80 | (cp & 0x3F)); return 4; }
    return 0;
}

// UTF-16LE-юниты -> UTF-8. Суррогатные пары склеиваются; одинокий суррогат
// (битое имя) заменяется на U+FFFD, и это честно считается потерей.
// Возвращает число байт, или -1 если не влезло в out_max.
static int utf16_to_utf8(const uint16_t* units, int n, char* out, int out_max, bool* lossy) {
    int off = 0;
    for (int i = 0; i < n; i++) {
        uint32_t cp = units[i];
        if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < n && units[i + 1] >= 0xDC00 && units[i + 1] <= 0xDFFF) {
            cp = 0x10000u + ((cp - 0xD800u) << 10) + (units[i + 1] - 0xDC00u);
            i++;
        } else if (cp >= 0xD800 && cp <= 0xDFFF) {
            cp = 0xFFFDu;
            if (lossy) *lossy = true;
        }
        int k = utf8_put(cp, out + off, out_max - off);
        if (k == 0) return -1;
        off += k;
    }
    out[off] = '\0';
    return off;
}

// UTF-8 -> UTF-16LE-юниты. Возвращает число юнитов, или -1 при битой
// последовательности / переполнении. Отказ здесь означает "такое имя мы
// создавать не станем", а не молчаливую порчу.
static int utf8_to_utf16(const char* s, uint16_t* units, int max_units) {
    int n = 0;
    const unsigned char* p = (const unsigned char*)s;
    while (*p) {
        uint32_t cp; int need;
        if      (*p < 0x80)        { cp = *p;        need = 0; }
        else if ((*p & 0xE0) == 0xC0) { cp = *p & 0x1Fu; need = 1; }
        else if ((*p & 0xF0) == 0xE0) { cp = *p & 0x0Fu; need = 2; }
        else if ((*p & 0xF8) == 0xF0) { cp = *p & 0x07u; need = 3; }
        else return -1; // продолжающий байт на месте ведущего
        p++;
        for (int k = 0; k < need; k++) {
            if ((*p & 0xC0) != 0x80) return -1;
            cp = (cp << 6) | (uint32_t)(*p & 0x3F);
            p++;
        }
        if (cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) return -1;
        if (cp >= 0x10000) {
            if (n + 2 > max_units) return -1;
            cp -= 0x10000u;
            units[n++] = (uint16_t)(0xD800u + (cp >> 10));
            units[n++] = (uint16_t)(0xDC00u + (cp & 0x3FFu));
        } else {
            if (n + 1 > max_units) return -1;
            units[n++] = (uint16_t)cp;
        }
    }
    return n;
}

// Драйвер жёстко требует 512-байтные логические секторы (см. exfat_init) —
// все остальные вычисления в файле опираются на эту константу напрямую,
// вместо отдельного поля в EXFAT_Instance.
static const uint32_t EXFAT_SECTOR_SIZE = 512;

// Сколько секторов влезает в ЛОКАЛЬНЫЕ (стековые/статические) буферы этого
// файла. Это НЕ то же самое, что fs->max_sectors_per_io: тот говорит,
// сколько драйвер способен перенести за один вызов, а этот — сколько мы
// physически можем принять. Смешивать нельзя.
//
// hw 2026-09-06: после подъёма max_sectors_per_io до 128 (bounce-буфер USB
// вырос до 64 КБ) count_free_clusters() попросила 128 секторов в
// sector_buf[512*8] НА СТЕКЕ — 64 КБ в 4 КБ. usb_driver упал с обращением
// по 0x502000, за верхушкой собственного стека (0x501000). Буферы, которые
// раньше молча совпадали с прежним лимитом 8, теперь ограничены явно.
constexpr uint32_t EXFAT_LOCAL_BUF_SECTORS = 8;

// Отдельный, БОЛЬШОЙ потолок для копирования экстента. Буфер там не
// стековый, а статический, и ограничение в 8 секторов (4 КБ) к нему
// отношения не имело — просто досталось по инерции. Замер на железе
// 2026-09-07: перенос файла на новый экстент (медленный путь дописывания)
// гнал 16.5 МБ кусками по 4 КБ — 4032 блочные команды из 7540 за прогон.
// 128 КБ — ровно потолок ОДНОЙ команды для НЕ-SHM источника (буфер здесь
// свой, не в SHM, поэтому едет через bounce драйвера: USB_BOUNCE_SECTORS).
// Брать больше бессмысленно — драйвер всё равно разложит на куски по
// размеру bounce; брать меньше значит платить лишние команды на переезде.
constexpr uint32_t EXFAT_COPY_BUF_SECTORS = 256; // 128 КБ
static inline uint32_t exfat_copy_chunk(EXFAT_Instance* fs, uint32_t want) {
    uint32_t cap = fs->max_sectors_per_io < EXFAT_COPY_BUF_SECTORS
                 ? fs->max_sectors_per_io : EXFAT_COPY_BUF_SECTORS;
    return want > cap ? cap : want;
}

// min(что может драйвер, что влезает к нам) — для мест с локальным буфером.
static inline uint32_t exfat_local_chunk(EXFAT_Instance* fs, uint32_t want) {
    uint32_t cap = fs->max_sectors_per_io < EXFAT_LOCAL_BUF_SECTORS
                 ? fs->max_sectors_per_io : EXFAT_LOCAL_BUF_SECTORS;
    return want > cap ? cap : want;
}
static const uint32_t EXFAT_MAX_IO_CHUNK = 4096;

#pragma pack(push, 1)
struct ExfatBootSector {
    uint8_t  jump_boot[3];
    char     fs_name[8];
    uint8_t  must_be_zero[53];
    uint64_t partition_offset;
    uint64_t volume_length;
    uint32_t fat_offset;
    uint32_t fat_length;
    uint32_t cluster_heap_offset;
    uint32_t cluster_count;
    uint32_t first_cluster_of_root_directory;
    uint32_t volume_serial_number;
    uint16_t filesystem_revision;
    uint16_t volume_flags;
    uint8_t  bytes_per_sector_shift;
    uint8_t  sectors_per_cluster_shift;
    uint8_t  number_of_fats;
    uint8_t  drive_select;
    uint8_t  percent_in_use;
    uint8_t  reserved[7];
    uint8_t  boot_code[390];
    uint16_t boot_signature;
};
#pragma pack(pop)

static uint32_t cluster_to_sector(EXFAT_Instance* fs, uint32_t clus) {
    // issuse.txt №39: clus за пределами реальной кучи (испорченное
    // FirstCluster/запись FAT с диска) раньше уходило прямо в
    // (clus-2)*sectors_per_cluster без проверки — на переполнении 32-бит
    // это заворачивается в произвольный маленький сектор, который потом
    // используется как есть в hardware_emmc_read/write. Тот же fallback,
    // что уже применяется ниже для clus<2 — на root_cluster.
    if (clus < 2 || clus - 2 >= fs->cluster_count) clus = (fs->root_cluster >= 2) ? fs->root_cluster : 2;
    return fs->cluster_heap_offset + (clus - 2) * (1u << fs->sectors_per_cluster_shift);
}

// В отличие от FAT32 (значения-ПОРОГИ), у exFAT метки цепочки — ТОЧНЫЕ
// значения: 0xFFFFFFFF = конец цепочки, 0xFFFFFFF7 = битый кластер. Записи
// FAT НЕ маскируются (32 полных бита, не 28, как в FAT32).
static bool exfat_cluster_has_next(uint32_t v) { return v >= 2 && v != 0xFFFFFFFF && v != 0xFFFFFFF7; }

static uint32_t fat_get_entry(EXFAT_Instance* fs, uint32_t cluster) {
    // issuse.txt №39: cluster с диска (не своё вычисленное значение) может
    // быть испорчено — без проверки byte_offset = cluster*4 может уйти
    // сколь угодно далеко за реальную FAT-область. 0xFFFFFFFF — тот же
    // сентинел, что уже возвращается на сбое чтения ниже, безопасно
    // трактуется exfat_cluster_has_next() как "нет продолжения".
    if (cluster < 2 || cluster - 2 >= fs->cluster_count) return 0xFFFFFFFF;
    uint32_t byte_offset = cluster * 4;
    uint32_t fat_sector = fs->fat_offset_sectors + (byte_offset / EXFAT_SECTOR_SIZE);
    uint32_t sector_offset = byte_offset % EXFAT_SECTOR_SIZE;
    char buf[512];
    ExfatIoTagScope io_tag_1(EXFAT_IO_FAT); // issuse.txt №63: ставим и ВОЗВРАЩАЕМ
    if (!fs->read_blocks(fat_sector, 1, buf)) return 0xFFFFFFFF;
    uint32_t* entries = (uint32_t*)buf;
    return entries[sector_offset / 4];
}

// Этап B: нужна только для освобождения ЧУЖЕРОДНЫХ фрагментированных файлов/
// папок (NoFatChain=0, например созданных Finder'ом ДО первой загрузки) —
// свои собственные экстенты (NoFatChain=1) в FAT не участвуют вообще, см.
// bitmap_alloc_run ниже.
static bool fat_set_entry(EXFAT_Instance* fs, uint32_t cluster, uint32_t value) {
    if (cluster < 2 || cluster - 2 >= fs->cluster_count) return false; // issuse.txt №39
    uint32_t byte_offset = cluster * 4;
    uint32_t fat_sector = fs->fat_offset_sectors + (byte_offset / EXFAT_SECTOR_SIZE);
    uint32_t sector_offset = byte_offset % EXFAT_SECTOR_SIZE;
    char buf[512];
    ExfatIoTagScope io_tag_2(EXFAT_IO_FAT); // issuse.txt №63: ставим и ВОЗВРАЩАЕМ
    if (!fs->read_blocks(fat_sector, 1, buf)) return false;
    uint32_t* entries = (uint32_t*)buf;
    entries[sector_offset / 4] = value;
    ExfatIoTagScope io_tag_3(EXFAT_IO_FAT); // issuse.txt №63: ставим и ВОЗВРАЩАЕМ
    return fs->write_blocks(fat_sector, 1, buf);
}

// Алгоритм Флойда ("черепаха и заяц") — тот же приём, что в fat32.cpp,
// применяется только к РЕАЛЬНЫМ цепочкам (root, либо чужеродные
// фрагментированные файлы/папки с NoFatChain=0) — собственные экстенты
// (NoFatChain=1) в FAT не ходят вообще, там циклов быть не может.
static bool fat_chain_has_cycle(EXFAT_Instance* fs, uint32_t start_cluster) {
    if (start_cluster < 2) return false;
    uint32_t slow = start_cluster, fast = start_cluster;
    // issuse.txt №15 — НАЙДЕНО НА ЖИВОМ ЖЕЛЕЗЕ (полное зависание системы,
    // без срабатывания watchdog'а, детерминированно на 5-й подряд
    // перемонтировании флешки за хабом): алгоритм Флойда математически
    // гарантированно завершается для ЛЮБОЙ конечной цепочки (либо цикл
    // найден, либо кто-то из курсоров упирается в конец), НО не даёт
    // НИКАКОЙ практической верхней границы по РЕАЛЬНОМУ времени/числу
    // аппаратных чтений — каждое успешное чтение сигналит usb-watchdog'у
    // "жив" (см. g_usb_liveness_ntfn в hardware_usb_rw_generic_read()),
    // поэтому по-настоящему длинный или испорченный проход не ловится
    // watchdog'ом вообще, просто крутится. Соседний цикл ниже (обход
    // корня после этой проверки) уже защищён guard++ < 65536 — здесь
    // такого потолка не было ни разу, хотя комментарий на месте вызова
    // прямо предполагал двойную защиту. Добавлен тот же приём.
    //
    // Второй, более точный фактор той же живой находки (второе мнение,
    // независимо проверено против исходников seL4 — handleYield/schedule):
    // на non-MCS seL4 seL4_Yield() честно ставит вызывающего в конец
    // очереди готовности своего приоритета — НО примитивы ожидания завершения
    // передачи (wait_transfer_completion() и т.п., см. usb_driver.cpp)
    // зовут seL4_Yield() ТОЛЬКО если совпадение не нашлось с первой
    // попытки — быстрый (обычный!) путь при живом устройстве возвращается
    // сразу, ни разу не отдав квант. Длинная цепочка из МНОГИХ подряд
    // быстрых чтений (типичный случай, не редкий) может не отдавать CPU
    // вообще ни разу за весь проход — другой процесс той же приоритетности
    // на том же ядре (blk_driver, ждущий свой 20мс liveness-тик) реально
    // может не получить квант секундами, это НЕ придумка, а прямое
    // следствие round-robin без принудительного yield в хот-пути. Explicit
    // yield здесь — тот же дешёвый приём, что уже применяется в
    // wait_transfer_completion() на медленном пути, просто безусловно.
    int guard = 0;
    while (guard++ < 65536) {
        uint32_t f1 = fat_get_entry(fs, fast);
        if (!exfat_cluster_has_next(f1)) return false;
        uint32_t f2 = fat_get_entry(fs, f1);
        if (!exfat_cluster_has_next(f2)) return false;
        slow = fat_get_entry(fs, slow);
        fast = f2;
        if (slow == fast) return true;
        seL4_Yield();
    }
    return true; // потолок исчерпан — не доверяем цепочке, ведём себя как при обнаруженном цикле
}

// ============================================================================
// === КУРСОР ПО 32-БАЙТНЫМ СЛОТАМ КАТАЛОГА (пересекает границы секторов и
// кластеров, работает одинаково для NoFatChain=1 (свои каталоги, подряд
// идущие кластеры) и NoFatChain=0 (root; чужеродные фрагментированные) ===
// ============================================================================

// Единственная точка, с которой начинается ЛЮБОЙ обход каталога, — здесь и
// стоит сброс отложенной длины (см. FileLocCache::entry_dirty). Иначе `ls`,
// поиск файла или создание соседа увидели бы на диске устаревший размер
// того файла, в который сейчас идёт дописывание. Флаг рекурсии нужен
// потому, что сам сброс пишет через курсор (копию, не через init).
static bool g_file_loc_flushing = false;
static bool file_loc_flush_entry(void);

static void dir_cursor_init(DirCursor* c, EXFAT_Instance* fs, uint32_t first_cluster, bool no_fat_chain, uint64_t byte_length) {
    file_loc_flush_entry();
    c->fs = fs;
    c->first_cluster = first_cluster;
    c->no_fat_chain = no_fat_chain;
    uint32_t bytes_per_cluster = EXFAT_SECTOR_SIZE << fs->sectors_per_cluster_shift;
    c->max_clusters = no_fat_chain ? (uint32_t)((byte_length + bytes_per_cluster - 1) / bytes_per_cluster) : 0xFFFFFFFF;
    c->cur_cluster = first_cluster;
    c->clusters_visited = 0;
    c->sector_in_cluster = 0;
    c->slot_in_sector = 0;
    c->sector_loaded = false;
    c->dirty = false;
    c->fat_chain_steps = 0;
}

// Сброс изменённого сектора на носитель. Вызывается перед тем, как курсор
// покинет сектор, и явно в конце записи набора записей.
static bool dir_cursor_flush(DirCursor* c) {
    if (!c->dirty) return true;
    uint32_t sector = cluster_to_sector(c->fs, c->cur_cluster) + c->sector_in_cluster;
    ExfatIoTagScope io_tag_4(EXFAT_IO_DIR_CURSOR); // issuse.txt №63: ставим и ВОЗВРАЩАЕМ
    if (!c->fs->write_blocks(sector, 1, c->sector_buf)) return false;
    c->dirty = false;
    return true;
}

// Указатель на текущий 32-байтный слот (внутри c->sector_buf) или nullptr,
// если каталог исчерпан. Курсор не продвигает.
static uint8_t* dir_cursor_current(DirCursor* c) {
    if (c->cur_cluster < 2) return nullptr;
    if (c->no_fat_chain && c->clusters_visited >= c->max_clusters) return nullptr;
    if (!c->sector_loaded) {
        uint32_t sector = cluster_to_sector(c->fs, c->cur_cluster) + c->sector_in_cluster;
        ExfatIoTagScope io_tag_5(EXFAT_IO_DIR_CURSOR); // issuse.txt №63: ставим и ВОЗВРАЩАЕМ
        if (!c->fs->read_blocks(sector, 1, c->sector_buf)) return nullptr;
        c->sector_loaded = true;
    }
    return (uint8_t*)c->sector_buf + c->slot_in_sector * 32;
}

static bool dir_cursor_advance(DirCursor* c) {
    c->slot_in_sector++;
    if (c->slot_in_sector < 16) return true;
    // Уходим из сектора — незаписанные правки обязаны уехать на носитель
    // здесь, иначе они потеряются вместе с буфером.
    if (!dir_cursor_flush(c)) return false;
    c->slot_in_sector = 0;
    c->sector_in_cluster++;
    c->sector_loaded = false;

    uint32_t sectors_per_cluster = 1u << c->fs->sectors_per_cluster_shift;
    if (c->sector_in_cluster < sectors_per_cluster) return true;
    c->sector_in_cluster = 0;
    c->clusters_visited++;

    if (c->no_fat_chain) {
        c->cur_cluster = c->first_cluster + c->clusters_visited;
        return c->clusters_visited < c->max_clusters;
    }
    // issuse.txt №38: цепочка корня проверяется на цикл ОДИН раз при
    // монтировании (fat_chain_has_cycle), но любой другой NoFatChain=0
    // каталог (фрагментированный, например созданный чужой ОС) никогда не
    // проверялся — а полноценный fat_chain_has_cycle() на КАЖДЫЙ advance()
    // был бы O(n²) на весь скан каталога. Дешёвая альтернатива — просто
    // ограничить общее число шагов по цепочке (тот же приём, что уже есть
    // в free_fat_chain/fat_chain_has_cycle): зацикленная/чрезмерно длинная
    // цепочка обрывает скан как честный конец каталога вместо зависания
    // blk_driver навсегда.
    if (++c->fat_chain_steps > 65536) { c->cur_cluster = 0; return false; }
    uint32_t next = fat_get_entry(c->fs, c->cur_cluster);
    if (!exfat_cluster_has_next(next)) { c->cur_cluster = 0; return false; }
    c->cur_cluster = next;
    return true;
}

// Этап B: правит ТЕКУЩИЙ слот на месте (dir_cursor_current уже гарантирует
// c->sector_buf загружен и валиден) и сразу сбрасывает изменённый сектор на
// диск — по одной записи за раз, без батчинга (метаданные каталогов пишутся
// нечасто, простота важнее).
// Правит текущий слот ТОЛЬКО В ПАМЯТИ, помечая сектор изменённым. Сброс —
// отдельно (dir_cursor_flush), автоматически при уходе из сектора.
static bool dir_cursor_set_current(DirCursor* c, const uint8_t entry[32]) {
    uint8_t* slot = dir_cursor_current(c);
    if (!slot) return false;
    my_memcpy(slot, entry, 32);
    c->dirty = true;
    return true;
}

// Правка одиночной записи с немедленным сбросом — для мест, где пишется
// ровно одна запись и батчить нечего.
static bool dir_cursor_write_current(DirCursor* c, const uint8_t entry[32]) {
    if (!dir_cursor_set_current(c, entry)) return false;
    return dir_cursor_flush(c);
}

// ============================================================================
// === КЭШ "ПОСЛЕДНЕГО РАЗРЕШЁННОГО КАТАЛОГА" ===
// exFAT не хранит записи "."/".." — узнать NoFatChain/DataLength каталога по
// одному только номеру кластера НЕЛЬЗЯ (в отличие от FAT32, где для обхода
// каталога достаточно кластера, всё остальное — реальная FAT-цепочка).
// blk_driver.cpp всегда вызывает exfat_resolve_parent(), а ЗАТЕМ
// exfat_find_in_dir()/exfat_format_dir_listing() на его результате — этот
// кэш переносит NoFatChain/DataLength между такими двумя вызовами. Корень и
// текущий CWD (EXFAT_Instance::current_dir_*) разрешаются без кэша, отдельным
// путём. Резервный случай (кэш-промах на чужом кластере) — см.
// resolve_dir_extent(), считается цепочкой (безопасный дефолт).
// ============================================================================
struct DirExtentCache { EXFAT_Instance* fs; uint32_t cluster; bool no_fat_chain; uint64_t byte_length; };
static DirExtentCache g_dir_extent_cache = {nullptr, 0, false, 0};

static void cache_dir_extent(EXFAT_Instance* fs, uint32_t cluster, bool no_fat_chain, uint64_t byte_length) {
    g_dir_extent_cache.fs = fs;
    g_dir_extent_cache.cluster = cluster;
    g_dir_extent_cache.no_fat_chain = no_fat_chain;
    g_dir_extent_cache.byte_length = byte_length;
}

static void resolve_dir_extent(EXFAT_Instance* fs, uint32_t cluster, bool* out_no_chain, uint64_t* out_len) {
    if (cluster == fs->root_cluster) { *out_no_chain = false; *out_len = 0; return; }
    if (cluster == fs->current_dir_cluster) { *out_no_chain = fs->current_dir_no_fat_chain; *out_len = fs->current_dir_byte_length; return; }
    if (g_dir_extent_cache.fs == fs && g_dir_extent_cache.cluster == cluster) {
        *out_no_chain = g_dir_extent_cache.no_fat_chain; *out_len = g_dir_extent_cache.byte_length; return;
    }
    *out_no_chain = false; *out_len = 0; // см. комментарий у DirExtentCache
}

// ============================================================================
// === ОБХОД ЗАПИСЕЙ КАТАЛОГА (0x85 File + 0xC0 Stream Extension + 0xC1... Filename) ===
// ============================================================================
struct ExfatDirEntry {
    bool got_entry;
    bool end_of_dir;
    char name[256];
    int name_len;
    // issuse.txt №39/№41: true, только если имя НЕ ПРЕДСТАВИМО у нас
    // честно — его UTF-8-форма длиннее 255 байт, либо в UTF-16 попался
    // одинокий суррогат (битая запись). Обычные не-ASCII имена теперь
    // переводятся в UTF-8 полностью и в сопоставлении участвуют наравне с
    // латиницей: '?'-замены, из-за которой разные имена схлопывались в
    // одну строку и cat/rm/mv могли попасть не в тот файл, больше нет.
    // Непредставимое имя ls всё равно показывает (урезанным), но поиск по
    // нему не ведётся — см. exfat_dir_scan().
    bool has_lossy_chars;
    bool is_dir;
    // Полные атрибуты записи 0x85, а не только признак каталога. Нужны,
    // чтобы дописывание не затирало биты, выставленные другой ОС: раньше
    // exfat_write_entry_set_at() звалась с жёстко зашитым 0x20, и файл,
    // помеченный скрытым или read-only, после первого же `>>` становился
    // обычным.
    uint16_t attrs;
    // Шаг 2 модели доступа (`ls -l`): метка времени ИЗМЕНЕНИЯ из записи
    // 0x85, смещение 12. Формат как у DOS: биты 0-4 секунды/2, 5-10 минуты,
    // 11-15 часы, 16-20 день, 21-24 месяц, 25-31 год минус 1980. До этого
    // шага метки времени не читались вовсе — отсюда требование "добавить
    // ls -lh" и тянуло за собой новую работу.
    uint32_t mtime;
    uint32_t first_cluster;
    uint64_t data_length;
    bool no_fat_chain;
    int secondary_count;
    // 0 = запись прошла все проверки; иначе код ExfatSuspect (см. выше).
    // Поле заполняется ВСЕГДА, got_entry при подозрении тоже true — чтобы ls
    // показал испорченную запись, а не сделал вид, что файла нет.
    uint8_t suspect;
    // Курсор, указывающий на ПЕРВУЮ (0x85) запись набора — снимок ДО каких-
    // либо продвижений для этой записи. Нужен Этапу B (delete/rename/
    // перезапись на месте), чтобы физически найти и отредактировать/
    // пометить удалённым весь набор записей файла на диске.
    DirCursor entry_start;
};

// Продвигает cur к следующей записи файла/папки, пропуская служебные
// 0x81 (битмап)/0x82 (upcase table)/0x83 (метка тома) и любой прочий мусор.
// false означает "каталог исчерпан" (реальный конец 0x00 ИЛИ пробег/цепочка
// кластеров кончились) — end_of_dir всегда true в обоих случаях, разница
// (испорченная структура vs честный конец) для Этапа A не принципиальна.
static bool exfat_next_dir_entry(DirCursor* cur, ExfatDirEntry* out) {
    out->got_entry = false;
    out->end_of_dir = false;
    out->has_lossy_chars = false;
    out->suspect = EXFAT_SUSPECT_OK;
    while (true) {
        uint8_t* slot = dir_cursor_current(cur);
        if (!slot) { out->end_of_dir = true; return false; }
        uint8_t entry_type = slot[0];
        if (entry_type == 0x00) { out->end_of_dir = true; return false; }

        if (entry_type != 0x85) {
            if (!dir_cursor_advance(cur)) { out->end_of_dir = true; return false; }
            continue;
        }

        DirCursor entry_start_snapshot = *cur; // cur ещё указывает НА эту 0x85-запись
        uint8_t secondary_count = slot[1];
        // SetChecksum считаем по ХОДУ обхода набора: держать весь набор в
        // памяти не нужно, а другого способа заметить порванный набор у
        // exFAT нет (журнала нет, дублей записи нет).
        uint16_t sum_stored = (uint16_t)(slot[2] | (slot[3] << 8));
        uint16_t sum_calc = 0;
        for (int i = 0; i < 32; i++) {
            if (i == 2 || i == 3) continue; // само поле в сумму не входит
            sum_calc = (uint16_t)(((sum_calc << 15) | (sum_calc >> 1)) + slot[i]);
        }
        // SecondaryCount-мусор отвергаем ДО продвижения курсора: иначе обход
        // пошёл бы вперёд на 254 слота по заведомо испорченному числу.
        if (secondary_count < 1 || secondary_count > 18) {
            g_exfat_bad_entry_sets++;
            if (!dir_cursor_advance(cur)) { out->end_of_dir = true; return false; }
            continue;
        }
        uint16_t attrs = (uint16_t)(slot[4] | (slot[5] << 8));
        uint32_t mtime_raw = (uint32_t)slot[12] | ((uint32_t)slot[13] << 8)
                           | ((uint32_t)slot[14] << 16) | ((uint32_t)slot[15] << 24);

        if (!dir_cursor_advance(cur)) { out->end_of_dir = true; return false; }
        uint8_t* se = dir_cursor_current(cur);
        // issuse.txt №40: раньше один испорченный набор записей (0x85 без
        // ожидаемого 0xC0 следом) трактовался как конец ВСЕГО каталога —
        // все валидные файлы дальше в сыром потоке байт становились
        // невидимыми. Теперь просто пропускаем этот единственный слот и
        // продолжаем поиск следующей 0x85-записи (внешний while(true) сам
        // досканирует вперёд байт за байтом — тот же путь, что уже
        // обрабатывает entry_type != 0x85 ниже).
        if (!se) { out->end_of_dir = true; return false; } // курсор реально кончился — это честный конец
        if (se[0] != 0xC0) { g_exfat_bad_entry_sets++; continue; } // повреждённый набор записей — пропускаем, не конец каталога
        for (int i = 0; i < 32; i++) sum_calc = (uint16_t)(((sum_calc << 15) | (sum_calc >> 1)) + se[i]);

        uint8_t name_length = se[3];
        uint32_t first_cluster = (uint32_t)se[20] | ((uint32_t)se[21] << 8) | ((uint32_t)se[22] << 16) | ((uint32_t)se[23] << 24);
        uint64_t data_length = 0;
        for (int b = 0; b < 8; b++) data_length |= ((uint64_t)se[24 + b]) << (8 * b);
        bool no_chain = (se[1] & 0x02) != 0;

        int name_len_out = 0;
        int remaining_name_entries = secondary_count - 1;
        // issuse.txt №40: различаем "курсор реально кончился" (exhausted —
        // честный конец каталога) от "запись continuation битая/не 0xC1"
        // (corrupted — пропускаем только этот набор, каталог не кончился).
        bool exhausted = false;
        bool corrupted = false;
        // issuse.txt №39 — юниты UTF-16 собираем ЦЕЛИКОМ и только потом
        // переводим в UTF-8: суррогатная пара может лечь на границу двух
        // записей 0xC1, и побайтный перевод на лету её бы разорвал.
        uint16_t u16[EXFAT_NAME_MAX_UNITS];
        int u16n = 0;
        for (int k = 0; k < remaining_name_entries; k++) {
            if (!dir_cursor_advance(cur)) { exhausted = true; break; }
            uint8_t* ne = dir_cursor_current(cur);
            if (!ne) { exhausted = true; break; }
            if (ne[0] != 0xC1) { corrupted = true; break; }
            for (int i = 0; i < 32; i++) sum_calc = (uint16_t)(((sum_calc << 15) | (sum_calc >> 1)) + ne[i]);
            for (int ci = 0; ci < 15 && u16n < (int)name_length && u16n < EXFAT_NAME_MAX_UNITS; ci++) {
                uint16_t code = (uint16_t)(ne[2 + ci * 2] | (ne[2 + ci * 2 + 1] << 8));
                if (code == 0) continue; // хвостовое заполнение записи нулями
                u16[u16n++] = code;
            }
        }
        {
            bool lossy = false;
            int bytes = utf16_to_utf8(u16, u16n, out->name, EXFAT_NAME_MAX_BYTES, &lossy);
            if (bytes < 0) {
                // UTF-8-форма не влезает в наши 255 байт. Имя показываем
                // урезанным, но в сопоставлении не участвуем — иначе
                // рискуем попасть не в тот файл (та же причина, что была у
                // '?'-замены).
                int fit = 0;
                for (int i = 0; i < u16n; i++) {
                    char tmp[4];
                    int k2 = utf8_put(u16[i], tmp, 4);
                    if (k2 == 0 || fit + k2 > EXFAT_NAME_MAX_BYTES) break;
                    for (int q = 0; q < k2; q++) out->name[fit + q] = tmp[q];
                    fit += k2;
                }
                out->name[fit] = '\0';
                name_len_out = fit;
                out->has_lossy_chars = true;
            } else {
                name_len_out = bytes;
                out->has_lossy_chars = lossy; // одинокий суррогат = битое имя
            }
        }
        out->name_len = name_len_out;

        if (exhausted) { out->end_of_dir = true; return false; }
        if (corrupted) { g_exfat_bad_entry_sets++; continue; } // issuse.txt №40 — пропускаем битый набор записей, не конец каталога

        bool advanced = dir_cursor_advance(cur); // не критично, если false — следующий вызов увидит end_of_dir

        (void)advanced;

        // === ПРОВЕРКИ. Порядок от самой общей к частной: сумма накрывает
        // любое расхождение в наборе, остальные объясняют, ЧТО именно не
        // сходится, когда сумма случайно совпала (один шанс на 65536) или
        // когда запись записана целиком, но с бессмысленными полями.
        EXFAT_Instance* vfs = cur->fs;
        uint32_t bpc = vfs ? (EXFAT_SECTOR_SIZE << vfs->sectors_per_cluster_shift) : 0;
        uint32_t last_clus = (vfs && vfs->cluster_count) ? vfs->cluster_count + 1 : 0;
        uint8_t suspect = EXFAT_SUSPECT_OK;
        if (sum_calc != sum_stored) {
            suspect = EXFAT_SUSPECT_CHECKSUM;
        } else if (name_length == 0 || (int)name_length > 15 * (secondary_count - 1)
                   || u16n != (int)name_length) {
            // Имя короче или длиннее заявленного — набор собран не из тех
            // записей, которым он принадлежит.
            suspect = EXFAT_SUSPECT_NAMELEN;
        } else if (data_length == 0) {
            // Пустой файл: по спеке FirstCluster обязан быть нулём. Непустой
            // кластер при нулевой длине — признак недописанной правки.
            if (first_cluster != 0) suspect = EXFAT_SUSPECT_CLUSTER;
        } else if (first_cluster < 2 || last_clus == 0 || first_cluster > last_clus) {
            suspect = EXFAT_SUSPECT_CLUSTER;
        } else if (no_chain && bpc) {
            // Смежный пробег считаем по длине и требуем, чтобы он целиком
            // лежал в куче: иначе чтение хвоста такого файла упёрлось бы в
            // подмену кластера на корневой и отдало чужое.
            uint64_t need = (data_length + bpc - 1) / bpc;
            if (need == 0 || need > (uint64_t)(last_clus - first_cluster + 1)) suspect = EXFAT_SUSPECT_EXTENT;
        }
        if (suspect == EXFAT_SUSPECT_OK && (attrs & 0x10) != 0 && bpc) {
            // Каталог занимает целое число кластеров — ровно это и означает
            // его DataLength. Дробная длина сломала бы обход слотов.
            if (data_length == 0 || (data_length % bpc) != 0) suspect = EXFAT_SUSPECT_DIRLEN;
        }
        out->suspect = suspect;

        out->got_entry = true;
        out->is_dir = (attrs & 0x10) != 0;
        out->attrs = attrs;
        out->mtime = mtime_raw;
        out->first_cluster = first_cluster;
        out->data_length = data_length;
        out->no_fat_chain = no_chain;
        out->secondary_count = secondary_count;
        out->entry_start = entry_start_snapshot;
        return true;
    }
}

struct ExfatSlot {
    bool found;
    bool is_dir;
    uint16_t attrs;      // см. ExfatDirEntry::attrs
    uint32_t first_cluster;
    uint64_t data_length;
    bool no_fat_chain;
    int secondary_count;
    uint8_t suspect;       // код ExfatSuspect; обычный поиск такие не отдаёт
    DirCursor entry_start; // см. комментарий у ExfatDirEntry::entry_start
};

// --- Кэш расположения последнего файла ---
//
// Зачем: exfat_append_file() на КАЖДЫЙ вызов заново разбирала путь
// (exfat_resolve_parent — скан каталога на каждый компонент) и сканировала
// родительский каталог в поисках самой записи. Для журнала, куда пишут
// тысячи раз подряд по одному и тому же пути, это чистая потеря: файл
// никуда не переезжает между двумя дописываниями. На железе замер показал
// ~7 мс на дописывание при ~7 блочных операциях, из которых полезную
// нагрузку несла ОДНА — остальные были поиском.
//
// Кэш на одну запись: больше не нужно, характерная нагрузка — поток в один
// файл. Инвалидация — из всех функций, меняющих структуру ФС (создание,
// удаление, переименование, mkdir, полная перезапись), плюс при монтировании.
// Правило простое: если операция может сдвинуть или уничтожить запись
// каталога, кэш сбрасывается. Дописывание запись НЕ двигает (пишет на
// месте, см. exfat_write_entry_set_at), поэтому само себя не инвалидирует —
// только обновляет длину и первый кластер.
struct FileLocCache {
    EXFAT_Instance* fs;
    char path[256];
    uint32_t parent_clus;
    bool parent_no_chain;
    uint64_t parent_len;
    char basename[256];
    ExfatSlot slot;
    bool valid;
    // Запись каталога отстаёт от g_file_loc.slot.data_length и ждёт сброса.
    // Зачем: измерение на железе (200 дописываний по 128 КБ) показало ТРИ
    // блочные команды на обход каталога в КАЖДОМ дописывании — набор
    // записей этого файла лёг через границу сектора, и на каждую правку
    // длины приходилось поднимать и записывать второй сектор. Эталон
    // (fs/exfat в Linux) запись каталога на каждое дописывание не пишет
    // вовсе: mark_inode_dirty(), а до диска доходит на writeback. Здесь то
    // же самое, только точки сброса явные (см. file_loc_flush_entry).
    bool entry_dirty;
    // Сколько кластеров РЕАЛЬНО помечено занятыми в битмапе под этот файл.
    // Обычно ровно столько, сколько требует длина; больше — после
    // упреждающей аллокации (см. EXFAT_APPEND_RESERVE_BYTES ниже).
    uint32_t alloc_clusters;
};
static FileLocCache g_file_loc = {nullptr, {0}, 0, false, 0, {0}, {}, false, false, 0};

// --- Упреждающая аллокация кластеров при дописывании ---
//
// Замер на живом железе: дописывание 128 КБ стоило ШЕСТИ блочных команд,
// из которых полезной была ОДНА. Три уходили в битмап (проверить, что за
// файлом свободно; прочитать сектор битмапа; записать его обратно) — и так
// на КАЖДОЕ дописывание, хотя занимался всего один кластер.
//
// Эталон (fs/exfat в ядре Linux) спекулятивно кластеры НЕ занимает вообще:
// exfat_alloc_cluster() берёт ровно num_alloc. Дешёвым дописывание там
// делает не резерв, а то, что сектор битмапа не доезжает до диска на
// каждую аллокацию — exfat_update_bh(bh, sync=false) просто помечает буфер
// грязным, а запись откладывается до writeback. У нас кэша буферов нет,
// поэтому тот же эффект достигается с другой стороны: занимать кластеры
// пачкой ВПЕРЁД, чтобы битмап трогался раз в EXFAT_APPEND_RESERVE_BYTES,
// а не на каждое дописывание.
//
// Резерв держится ТОЛЬКО в памяти (в g_file_loc.alloc_clusters) и на диске
// нигде не отражается: DataLength в записи каталога всегда равна реально
// записанным байтам, иначе `ls`/`cp`/hashtest увидели бы размер больше
// настоящего. Отсюда единственная плата: при пропадании питания посреди
// серии дописываний зарезервированный хвост останется помеченным занятым,
// хотя его никто не claim'ит — потеря места, ограниченная сверху этой
// константой, и только до переформатирования. Целостность ФС не страдает:
// лишний занятый кластер безопасен, в отличие от обратной ошибки (кластер
// свободен в битмапе, но уже отдан файлу).
constexpr uint32_t EXFAT_APPEND_RESERVE_MIN_BYTES = 4u * 1024u * 1024u;
constexpr uint32_t EXFAT_APPEND_RESERVE_MAX_BYTES = 64u * 1024u * 1024u;

// Сколько кластеров занимать ВПЕРЁД. Запас растёт вместе с файлом
// (удвоение), а не фиксирован: постоянные 4 МБ на журнале в сотни
// мегабайт означали бы упор в соседа каждые 4 МБ — то есть переезд с
// полным копированием, и снова O(размер^2). Тот же приём, что
// speculative preallocation в XFS: запас пропорционален уже занятому,
// с потолком, чтобы один растущий файл не отъедал полтома.
static uint32_t append_reserve_clusters(uint32_t bpc, uint32_t alloc_clusters) {
    uint32_t lo = EXFAT_APPEND_RESERVE_MIN_BYTES / bpc; if (lo == 0) lo = 1;
    uint32_t hi = EXFAT_APPEND_RESERVE_MAX_BYTES / bpc; if (hi < lo) hi = lo;
    uint32_t r = alloc_clusters;
    if (r < lo) r = lo;
    if (r > hi) r = hi;
    return r;
}

// bitmap_free_run() объявлена ниже (ей нужны bitmap_sector_for_byte и
// таблица секторов битмапа), а нужна уже здесь — освобождение резерва
// живёт рядом с самим кэшем, чтобы ни один путь инвалидации его не забыл.
static bool bitmap_free_run(EXFAT_Instance* fs, uint32_t first_cluster, uint32_t num_clusters);
static bool exfat_write_entry_set_at(DirCursor start_cursor, const char* name, uint16_t attrs,
                                     uint32_t first_cluster, uint64_t data_length, bool no_fat_chain);

// Ограниченное копирование: в exfat.cpp есть только неограниченный
// my_strcpy, а сюда приходят пути из IPC — обрезать безопаснее, чем
// надеяться на длину у вызывающего.
static void loc_copy(char* dst, const char* src, int cap) {
    int i = 0;
    while (src[i] && i < cap - 1) { dst[i] = src[i]; i++; }
    dst[i] = '\0';
}

// Отдать зарезервированный хвост обратно в битмап. Вызывается из КАЖДОГО
// пути инвалидации кэша: пока кэш описывает файл, резерв принадлежит ему,
// а как только кэш перестал быть верным — резерв больше некому вернуть.
static void file_loc_release_reserve(void) {
    EXFAT_Instance* fs = g_file_loc.fs;
    uint32_t alloc = g_file_loc.alloc_clusters;
    g_file_loc.alloc_clusters = 0;
    if (!g_file_loc.valid || fs == nullptr || alloc == 0) return;
    if (g_file_loc.slot.first_cluster < 2 || !g_file_loc.slot.no_fat_chain) return;
    uint32_t bpc = EXFAT_SECTOR_SIZE << fs->sectors_per_cluster_shift;
    uint32_t used = (uint32_t)((g_file_loc.slot.data_length + bpc - 1) / bpc);
    if (alloc > used) bitmap_free_run(fs, g_file_loc.slot.first_cluster + used, alloc - used);
}

// Дописать отложенную длину в запись каталога. Возвращает false, если
// сброс не прошёл — флаг при этом НЕ снимается, чтобы следующая точка
// сброса попробовала снова, а не потеряла длину молча.
static bool file_loc_flush_entry(void) {
    if (!g_file_loc.valid || !g_file_loc.entry_dirty || g_file_loc_flushing) return true;
    g_file_loc_flushing = true; // exfat_write_entry_set_at() курсоров не создаёт, но страховка дешевле разбирательства
    bool ok = exfat_write_entry_set_at(g_file_loc.slot.entry_start, g_file_loc.basename,
                                       (uint16_t)(g_file_loc.slot.attrs | 0x20),
                                       g_file_loc.slot.first_cluster, g_file_loc.slot.data_length, true);
    g_file_loc_flushing = false;
    if (ok) g_file_loc.entry_dirty = false;
    return ok;
}

// Забыть кэш БЕЗ обращения к диску. Нужен ровно в одном месте — при
// монтировании: там кэш описывает ПРОШЛЫЙ том, и попытка вернуть резерв
// пошла бы записью в битмап устройства, которого может уже не быть.
static void file_loc_forget(void) { g_file_loc.alloc_clusters = 0; g_file_loc.entry_dirty = false; g_file_loc.valid = false; }

// --- Кэш ХВОСТОВОГО сектора файла ---
//
// write_extent_at() при невыровненном смещении обязана прочитать сектор,
// вписать в него кусок и записать обратно — две блочные команды. Для
// `echo >>` и вообще для журнала, куда пишут по строке, это ВСЯ стоимость
// операции: сами данные в сектор влезают целиком. А следующая дописка
// почти всегда идёт в ТОТ ЖЕ сектор.
//
// Держим один сектор в памяти. Попадание — ноль команд. Тот же приём и та
// же плата, что у отложенной записи каталога (FileLocCache::entry_dirty):
// при обрыве питания теряется несброшенный хвост, целостность ФС не
// страдает. Сброс — в каждой точке, где кто-то может увидеть устаревший
// сектор: любое чтение данных, любое копирование, любое освобождение
// кластеров и любая инвалидация кэша файла.
struct TailSectorCache {
    EXFAT_Instance* fs;
    uint32_t sector;
    bool dirty;
    char buf[EXFAT_SECTOR_SIZE];
};
static TailSectorCache g_tail = {nullptr, 0, false, {0}};

static bool tail_cache_flush(void) {
    if (!g_tail.dirty || g_tail.fs == nullptr) { g_tail.dirty = false; return true; }
    ExfatIoTagScope io_tag_6(EXFAT_IO_STREAM_WRITE); // issuse.txt №63: ставим и ВОЗВРАЩАЕМ
    bool ok = g_tail.fs->write_blocks(g_tail.sector, 1, g_tail.buf);
    if (!ok) {
        // НАЙДЕНО АУДИТОМ 2026-11-09, тот же класс, что у отложенной длины
        // (см. file_loc_invalidate): прежний код снимал dirty и возвращал
        // false с объяснением "повторять нечем: сектор уже не наш". Это
        // неверно — и буфер, и номер сектора на месте, повторить можно, —
        // а главное, почти все вызывающие результат игнорируют, то есть
        // последняя запись в файл терялась МОЛЧА.
        // Один повтор: отказ записи одного сектора часто разовый
        // (переходный сбой шины), а два подряд уже говорят о носителе.
        ExfatIoTagScope io_tag_7(EXFAT_IO_STREAM_WRITE); // issuse.txt №63: ставим и ВОЗВРАЩАЕМ
        ok = g_tail.fs->write_blocks(g_tail.sector, 1, g_tail.buf);
        if (!ok) g_exfat_log_write_lost = true; // молчать нельзя, печатает драйвер
    }
    g_tail.dirty = false; // держать грязный буфер дальше нельзя: он относится к ЭТОМУ файлу
    return ok;
}

// Буфер сектора, готовый к правке на месте. Если сектор уже в кэше —
// без единой блочной команды.
// need_existing=false означает "в этом секторе заведомо нет данных файла":
// все вызывающие write_extent_at() пишут РОВНО с конца файла, поэтому
// сектор, начинающийся за прежней длиной, ещё никем не читался и хранит
// мусор от прошлого владельца кластера. Читать его перед перезаписью
// незачем — это ровно половина команд при дописывании по строке.
static char* tail_cache_get(EXFAT_Instance* fs, uint32_t sector, bool need_existing) {
    if (g_tail.dirty && g_tail.fs == fs && g_tail.sector == sector) return g_tail.buf;
    if (!tail_cache_flush()) return nullptr;
    if (need_existing) {
        ExfatIoTagScope io_tag_8(EXFAT_IO_STREAM_WRITE); // issuse.txt №63: ставим и ВОЗВРАЩАЕМ
        if (!fs->read_blocks(sector, 1, g_tail.buf)) return nullptr;
    } else {
        for (uint32_t i = 0; i < EXFAT_SECTOR_SIZE; i++) g_tail.buf[i] = 0;
    }
    g_tail.fs = fs;
    g_tail.sector = sector;
    return g_tail.buf;
}

static void file_loc_invalidate(void) {
    tail_cache_flush(); // несброшенный хвост принадлежит ЭТОМУ файлу — см. TailSectorCache
    // Порядок обязателен: длина сначала уезжает на диск, и только потом
    // хвост возвращается в битмап. Наоборот — освободить кластеры, в
    // которых лежат ещё не учтённые записью каталога данные.
    //
    // НАЙДЕНО АУДИТОМ 2026-11-09 — РЕЗУЛЬТАТ СБРОСА ИГНОРИРОВАЛСЯ, и это
    // была молчаливая потеря данных. file_loc_flush_entry() намеренно НЕ
    // снимает entry_dirty при отказе записи ("чтобы следующая точка
    // сброса попробовала снова" — её собственный комментарий), но здесь
    // сразу после неё стояло g_file_loc.valid = false, а flush_entry
    // выходит немедленно при !valid. То есть следующей попытки не
    // случалось НИКОГДА: длина оставалась на диске старой, а
    // file_loc_release_reserve() ниже освобождал хвост по НОВОЙ длине из
    // кэша — то есть возвращал в битмап кластеры, в которых уже лежат
    // данные. Пользователь не узнавал об этом ничего.
    bool length_lost = !file_loc_flush_entry();
    if (length_lost) {
        // Резерв НЕ освобождаем: в хвосте лежат данные, которые запись
        // каталога не учла, и отдать эти кластеры другому файлу значит
        // испортить ФС. Лишние занятые кластеры безопасны — обратная
        // ошибка нет.
        g_exfat_log_write_lost = true;
    } else {
        file_loc_release_reserve();
    }
    // valid гасим в ЛЮБОМ случае: вызывающий сейчас переходит к другому
    // файлу, и оставленный кэш описывал бы уже не его.
    g_file_loc.valid = false;
}

static bool file_loc_same_path(EXFAT_Instance* fs, const char* path) {
    if (!g_file_loc.valid || g_file_loc.fs != fs) return false;
    const char* a = g_file_loc.path;
    while (*a && *path && *a == *path) { a++; path++; }
    return *a == '\0' && *path == '\0';
}

static void file_loc_store(EXFAT_Instance* fs, const char* path, uint32_t parent_clus,
                           bool parent_no_chain, uint64_t parent_len,
                           const char* basename, const ExfatSlot& slot) {
    tail_cache_flush();         // и несброшенный хвостовой сектор — см. TailSectorCache
    file_loc_flush_entry();     // у прошлого файла могла остаться неотданная длина
    file_loc_release_reserve(); // кэш переезжает на другой файл — хвост прошлого больше не наш
    g_file_loc.fs = fs;
    loc_copy(g_file_loc.path, path, (int)sizeof(g_file_loc.path));
    g_file_loc.parent_clus = parent_clus;
    g_file_loc.parent_no_chain = parent_no_chain;
    g_file_loc.parent_len = parent_len;
    loc_copy(g_file_loc.basename, basename, (int)sizeof(g_file_loc.basename));
    g_file_loc.slot = slot;
    g_file_loc.alloc_clusters = 0; // пока не знаем — посчитается при первом дописывании
    g_file_loc.entry_dirty = false;
    g_file_loc.valid = true;
}


// Ищет запись с именем target_name в каталоге dir_cluster.
// Сравнение побайтное по UTF-8 (issuse.txt №39 — имена теперь переводятся
// из UTF-16 целиком), регистр складывается ТОЛЬКО для ASCII: таблицу
// upcase тома мы не читаем, поэтому "Файл.txt" и "файл.txt" для нас
// разные имена. Это осознанное ограничение, а не недосмотр — тот же
// фолд применяет и exfat_name_hash_u16(), так что поиск и хеш согласованы.
// allow_suspect: по умолчанию подозрительные записи (см. ExfatSuspect) НЕ
// отдаются — для всех путей, которые потом читают или пишут данные, это
// отказ "файла нет", и он правильный: отдать чужие кластеры хуже. true
// передаёт ТОЛЬКО удаление: иначе испорченную запись было бы нечем убрать.
static bool exfat_dir_scan(EXFAT_Instance* fs, uint32_t dir_cluster, bool dir_no_chain, uint64_t dir_len,
                            const char* target_name, ExfatSlot* out, bool allow_suspect = false) {
    out->found = false;
    int target_len = my_strlen(target_name);

    DirCursor cur;
    dir_cursor_init(&cur, fs, dir_cluster, dir_no_chain, dir_len);

    ExfatDirEntry e;
    while (exfat_next_dir_entry(&cur, &e)) {
        if (e.name_len != target_len) continue;
        // issuse.txt №41: имя с потерянными (не-Latin-1) символами не
        // может достоверно сопоставляться ни с каким запросом — разные
        // исходные Unicode-имена могут схлопнуться в одинаковую '?'-
        // строку, совпадение по ней рискует попасть не в тот файл.
        if (e.has_lossy_chars) continue;
        if (e.suspect != EXFAT_SUSPECT_OK && !allow_suspect) continue;
        bool match = true;
        for (int i = 0; i < target_len; i++) {
            if (ascii_upcase(e.name[i]) != ascii_upcase(target_name[i])) { match = false; break; }
        }
        if (match) {
            out->found = true;
            out->is_dir = e.is_dir;
            out->attrs = e.attrs;
            out->first_cluster = e.first_cluster;
            out->data_length = e.data_length;
            out->no_fat_chain = e.no_fat_chain;
            out->secondary_count = e.secondary_count;
            out->suspect = e.suspect;
            out->entry_start = e.entry_start;
            return true;
        }
    }
    return false;
}

// ============================================================================
// === НОРМАЛИЗАЦИЯ ПУТИ ===
// exFAT не хранит "."/".." — резолвим их ТЕКСТОМ (стек компонентов) ДО
// обхода диска; сам обход диска после этого идёт только вперёд, как в FAT32.
// ============================================================================
// issuse.txt №43: возвращает false, если путь глубже MAX_COMPONENTS
// уровней вложенности — раньше лишние компоненты молча отбрасывались,
// и вызывающий получал ДРУГОЙ (более короткий) нормализованный путь без
// единой ошибки, рискуя выполнить операцию не над тем файлом/каталогом.
static bool exfat_normalize_path(EXFAT_Instance* fs, const char* input_path, char* out_normalized, int out_size) {
    char raw[256];
    int rp = 0;
    if (input_path[0] != '/') {
        int cl = my_strlen(fs->current_dir_path);
        for (int i = 0; i < cl && rp < 254; i++) raw[rp++] = fs->current_dir_path[i];
        if (rp == 0 || raw[rp - 1] != '/') { if (rp < 254) raw[rp++] = '/'; }
    }
    for (int i = 0; input_path[i] && rp < 254; i++) raw[rp++] = input_path[i];
    raw[rp] = '\0';

    constexpr int MAX_COMPONENTS = 16;
    // issuse.txt №66 (расследование) — было [64]: comp[] ниже принимает до
    // 255 символов (issuse.txt №42), my_strcpy(components[depth], comp) без
    // проверки границы — перезапись стека для ЛЮБОГО компонента пути
    // длиннее 63 символов. Не подтверждено как причина №66 (тестовое имя —
    // 52 символа, короче 64), но это реальное переполнение независимо от
    // этого — исправляем на тот же лимит, что и остальные exFAT-имена.
    char components[MAX_COMPONENTS][256];
    int depth = 0;
    const char* p = raw;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        char comp[256]; // issuse.txt №42: exFAT-имя до 255 символов, был 64
        int clen = 0;
        while (*p && *p != '/' && clen < 255) comp[clen++] = *p++;
        comp[clen] = '\0';
        // Обрезаем пробелы В КОНЦЕ компонента (issuse.txt п.1): под FAT32/8.3
        // конечный пробел в имени незаметно проглатывался space-padding'ом
        // короткого имени, под exFAT "foo.txt"/"foo.txt " — разные имена.
        // Уже исправлено в shell.cpp (там обрезается общий arg), но здесь —
        // тот же фикс на уровне ФС, единая точка для ЛЮБОГО клиента
        // blk_driver (не только шелла) и всех операций (create/write/mkdir/
        // delete/rename/cd) разом, раз все они идут через resolve_parent.
        while (clen > 0 && comp[clen - 1] == ' ') comp[--clen] = '\0';
        if (clen == 0) continue;
        if (my_strcmp(comp, ".") == 0) continue;
        if (my_strcmp(comp, "..") == 0) { if (depth > 0) depth--; continue; }
        if (depth >= MAX_COMPONENTS) return false; // issuse.txt №43: путь слишком глубокий — ошибка, не тихая обрезка
        my_strcpy(components[depth], comp); depth++;
    }

    int pos = 0;
    out_normalized[pos++] = '/';
    for (int i = 0; i < depth; i++) {
        if (i > 0 && pos < out_size - 1) out_normalized[pos++] = '/';
        for (int j = 0; components[i][j] && pos < out_size - 1; j++) out_normalized[pos++] = components[i][j];
    }
    out_normalized[pos] = '\0';
    return true;
}

uint32_t exfat_resolve_parent(EXFAT_Instance* fs, const char* full_path, char* out_basename) {
    char normalized[256];
    if (!exfat_normalize_path(fs, full_path, normalized, sizeof(normalized))) return 0xFFFFFFFF; // issuse.txt №43

    uint32_t current_clus = fs->root_cluster;
    bool current_no_chain = false;
    uint64_t current_len = 0;

    const char* p = normalized;
    while (*p == '/') p++;

    out_basename[0] = '\0';
    char token[256]; // issuse.txt №42
    while (*p) {
        int i = 0;
        while (*p && *p != '/' && i < 255) token[i++] = *p++;
        token[i] = '\0';
        while (*p == '/') p++;

        if (*p == '\0') {
            my_strcpy(out_basename, token);
            cache_dir_extent(fs, current_clus, current_no_chain, current_len);
            return current_clus;
        }

        ExfatSlot slot;
        if (!exfat_dir_scan(fs, current_clus, current_no_chain, current_len, token, &slot) || !slot.found || !slot.is_dir) {
            return 0xFFFFFFFF;
        }
        current_clus = slot.first_cluster;
        current_no_chain = slot.no_fat_chain;
        current_len = slot.data_length;
    }

    // normalized был просто "/" — путь есть сам корень
    cache_dir_extent(fs, current_clus, current_no_chain, current_len);
    return current_clus;
}

uint32_t exfat_find_in_dir(EXFAT_Instance* fs, uint32_t dir_cluster, const char* target_name, bool* out_is_dir) {
    bool no_chain; uint64_t len;
    resolve_dir_extent(fs, dir_cluster, &no_chain, &len);

    ExfatSlot slot;
    if (!exfat_dir_scan(fs, dir_cluster, no_chain, len, target_name, &slot) || !slot.found) return 0xFFFFFFFF;

    if (out_is_dir) *out_is_dir = slot.is_dir;
    if (slot.is_dir) cache_dir_extent(fs, slot.first_cluster, slot.no_fat_chain, slot.data_length);
    return slot.first_cluster;
}

// Размер по-человечески: 7B, 643K, 12.4M, 1.2G. Два знака после точки не
// нужны — в листинге важен порядок величины, а не байты (их показывает
// короткий формат).
static int exfat_fmt_human(uint64_t sz, char* out) {
    const char* suf = "BKMGT";
    int si = 0;
    uint64_t whole = sz, frac10 = 0;
    while (whole >= 1024 && si < 4) {
        frac10 = ((whole % 1024) * 10) / 1024;
        whole /= 1024;
        si++;
    }
    int n = 0;
    char rev[24]; int r = 0;
    uint64_t w = whole;
    if (w == 0) rev[r++] = '0';
    while (w > 0) { rev[r++] = (char)('0' + (w % 10)); w /= 10; }
    while (r > 0) out[n++] = rev[--r];
    // Дробную часть показываем только когда она что-то значит: "12.4M"
    // полезно, "12.0M" — шум.
    if (si > 0 && frac10 > 0 && whole < 10) {
        out[n++] = '.';
        out[n++] = (char)('0' + frac10);
    }
    out[n++] = suf[si];
    out[n] = '\0';
    return n;
}

static int exfat_fmt_dec2(uint32_t v, char* out) {
    out[0] = (char)('0' + (v / 10) % 10);
    out[1] = (char)('0' + v % 10);
    return 2;
}

// Метка времени exFAT -> "ГГГГ-ММ-ДД ЧЧ:ММ". Ноль значит "метки нет"
// (например запись создана тем, кто её не ставит) — печатаем прочерки,
// а не 1980 год: выдуманная дата хуже честного "неизвестно".
static int exfat_fmt_mtime(uint32_t ts, char* out) {
    // ВНИМАНИЕ: возвращаем ДЛИНУ СТРОКИ, без нулевого байта. Первая версия
    // возвращала 16 при 15 символах, и лишний ноль уезжал в середину
    // буфера листинга — обрывал вывод на первой же записи без метки
    // времени (поймано на железе сразу). Ширина подогнана под реальную
    // дату "2026-09-05 13:49" (16 знаков), чтобы столбцы не разъезжались.
    if (ts == 0) { my_strcpy(out, "---------- --:--"); return 16; }
    uint32_t sec2 = ts & 0x1F, mn = (ts >> 5) & 0x3F, hh = (ts >> 11) & 0x1F;
    uint32_t dd = (ts >> 16) & 0x1F, mo = (ts >> 21) & 0x0F, yr = ((ts >> 25) & 0x7F) + 1980;
    (void)sec2;
    int n = 0;
    char rev[8]; int r = 0; uint32_t y = yr;
    while (y > 0) { rev[r++] = (char)('0' + (y % 10)); y /= 10; }
    while (r > 0) out[n++] = rev[--r];
    out[n++] = '-'; n += exfat_fmt_dec2(mo, out + n);
    out[n++] = '-'; n += exfat_fmt_dec2(dd, out + n);
    out[n++] = ' '; n += exfat_fmt_dec2(hh, out + n);
    out[n++] = ':'; n += exfat_fmt_dec2(mn, out + n);
    out[n] = '\0';
    return n;
}

// Метка в листинге для записи, не прошедшей строгую проверку. Такую запись
// НЕЛЬЗЯ ни открыть, ни прочитать (exfat_dir_scan её не отдаёт), но скрывать
// её из ls нельзя тем более: иначе файл просто "исчезает" без объяснения.
// cap — РАЗМЕР БУФЕРА, и он тут не для красоты. Первая версия принимала
// только указатель, а вызывающие объявляли char[24] — тогда как самая
// длинная метка " <битая:кластер>" занимает 28 байт: кириллица в UTF-8 по
// два байта на знак. То есть код, написанный ДЛЯ испорченного тома, сам
// переполнял стек ровно на испорченном томе, где его и зовут. Теперь длина
// ограничивается явно, а вызывающие передают sizeof().
static int exfat_fmt_suspect(uint8_t suspect, char* out, int cap) {
    const char* w = nullptr;
    switch (suspect) {
        case EXFAT_SUSPECT_CHECKSUM:  w = " <битая:сумма>";   break;
        case EXFAT_SUSPECT_SECONDARY: w = " <битая:состав>";  break;
        case EXFAT_SUSPECT_NAMELEN:   w = " <битая:имя>";     break;
        case EXFAT_SUSPECT_CLUSTER:   w = " <битая:кластер>"; break;
        case EXFAT_SUSPECT_EXTENT:    w = " <битая:пробег>";  break;
        case EXFAT_SUSPECT_DIRLEN:    w = " <битая:длина>";   break;
        default: break;
    }
    if (cap <= 0) return 0;
    out[0] = '\0';
    if (w == nullptr) return 0;
    int n = 0;
    while (w[n] != '\0' && n < cap - 1) { out[n] = w[n]; n++; }
    out[n] = '\0';
    return n;
}

bool exfat_format_dir_listing(EXFAT_Instance* fs, uint32_t dir_cluster, char* out_buffer, uint32_t max_len,
                              const ExfatListOpts* opts) {
    out_buffer[0] = '\0';
    // Запас 400, а не 300: к самому длинному имени (255 Б) теперь может
    // добавиться метка битой записи, и прежнего запаса хватало впритык.
    if (max_len < 400) return false;
    if (max_len > EXFAT_MAX_IO_CHUNK) max_len = EXFAT_MAX_IO_CHUNK;

    bool no_chain; uint64_t len;
    resolve_dir_extent(fs, dir_cluster, &no_chain, &len);

    DirCursor cur;
    dir_cursor_init(&cur, fs, dir_cluster, no_chain, len);

    // ВАЖНО (та же причина, что в fat32.cpp): накапливаем в приватном
    // статическом буфере, не в out_buffer напрямую — тот часто указывает на
    // SHM, а read_blocks() использует ТУ ЖЕ страницу как DMA-скретч.
    static char staging[EXFAT_MAX_IO_CHUNK];
    uint32_t offset = 0;
    bool truncated = false;

    ExfatDirEntry e;
    while (exfat_next_dir_entry(&cur, &e)) {
        if (offset > max_len - 400) { truncated = true; break; }

        if (opts != nullptr && opts->long_format) {
            // Формат: "d rw- 12.4M 2026-11-20 16:30 имя". Права первыми —
            // в длинном листинге их и ищут глазами в первую очередь.
            staging[offset++] = e.is_dir ? 'd' : '-';
            staging[offset++] = ' ';
            char rights[4] = {'-', '-', '-', '\0'};
            if (opts->rights_cb && !opts->rights_cb(opts->ctx, e.name, e.is_dir, rights)) {
                // Запись скрыта целиком: откатываем два уже записанных
                // символа (тип и пробел) и идём дальше, как будто её нет.
                offset -= 2;
                continue;
            }
            my_strcpy(staging + offset, rights); offset += 3;
            staging[offset++] = ' ';
            char sz[24];
            int szn = opts->human_size ? exfat_fmt_human(e.is_dir ? 0 : e.data_length, sz) : 0;
            if (!opts->human_size) {
                uint64_t v = e.is_dir ? 0 : e.data_length;
                char rev[24]; int r = 0;
                if (v == 0) rev[r++] = '0';
                while (v > 0) { rev[r++] = (char)('0' + (v % 10)); v /= 10; }
                szn = 0; while (r > 0) sz[szn++] = rev[--r];
                sz[szn] = '\0';
            }
            // Выравниваем размер по правому краю в 8 колонок — иначе
            // читать столбец глазами невозможно.
            for (int pad = szn; pad < 8; pad++) staging[offset++] = ' ';
            my_strcpy(staging + offset, sz); offset += szn;
            staging[offset++] = ' ';
            char ts[20];
            int tn = exfat_fmt_mtime(e.mtime, ts);
            my_strcpy(staging + offset, ts); offset += tn;
            staging[offset++] = ' ';
            my_strcpy(staging + offset, e.name); offset += my_strlen(e.name);
            { char mk[48]; int mkn = exfat_fmt_suspect(e.suspect, mk, (int)sizeof(mk));
              if (mkn > 0) { my_strcpy(staging + offset, mk); offset += (uint32_t)mkn; } }
            my_strcpy(staging + offset, "\n"); offset += 1;
            continue;
        }

        // Короткий формат: секретное прячем так же, как в длинном — иначе
        // достаточно было бы `ls` без флагов, чтобы увидеть имена.
        if (opts != nullptr && opts->rights_cb != nullptr) {
            char probe[4];
            if (!opts->rights_cb(opts->ctx, e.name, e.is_dir, probe)) continue;
        }
        const char* type_str = e.is_dir ? " [DIR] " : " [FAT] ";
        my_strcpy(staging + offset, type_str); offset += my_strlen(type_str);
        my_strcpy(staging + offset, e.name); offset += my_strlen(e.name);

        if (!e.is_dir) {
            char size_str[20]; int idx = 0;
            uint64_t sz = e.data_length;
            if (sz == 0) { size_str[idx++] = '0'; }
            else {
                char rev[20]; int r = 0;
                while (sz > 0) { rev[r++] = (char)('0' + (sz % 10)); sz /= 10; }
                while (r > 0) size_str[idx++] = rev[--r];
            }
            size_str[idx] = '\0';
            my_strcpy(staging + offset, " \t("); offset += 3;
            my_strcpy(staging + offset, size_str); offset += my_strlen(size_str);
            my_strcpy(staging + offset, " bytes)"); offset += 7;
        }
        { char mk[48]; int mkn = exfat_fmt_suspect(e.suspect, mk, (int)sizeof(mk));
          if (mkn > 0) { my_strcpy(staging + offset, mk); offset += (uint32_t)mkn; } }
        my_strcpy(staging + offset, "\n"); offset += 1;
    }

    if (truncated) { my_strcpy(staging + offset, "...\n"); offset += 4; }
    // НАЙДЕНО НА ЖЕЛЕЗЕ 2026-11-09: `ls` на ПУСТОМ каталоге печатал мусор
    // (" root/d1" вместо ничего). Причина — staging СТАТИЧЕСКИЙ, и при
    // offset == 0 (пустой каталог) memcpy копировал ровно один байт, а это
    // был первый байт ПРЕДЫДУЩЕГО листинга (' ' от " [FAT] ..."). Дальше в
    // SHM лежал путь, который туда положил вызывающий, — он и дочитывался
    // как продолжение строки. Терминатор обязан стоять явно: my_strcpy
    // выше ставит его только там, где что-то дописал.
    staging[offset] = '\0';
    my_memcpy(out_buffer, staging, offset + 1);
    return true;
}

// ============================================================================
// === ЧТЕНИЕ ДАННЫХ ФАЙЛА ===
// ============================================================================
// issuse.txt №66/№63(a) — кэш последней позиции обхода FAT-цепочки (см.
// read_extent() ниже). Живой тест: chunked-чтение (SYS_READ_FILE, offset
// растёт монотонно на каждый вызов — так читают cat.cpp и timedread.elf)
// 120МиБ фрагментированного файла ПОВИСЛО на 10+ минут без единого чанка.
// Причина: для файла БЕЗ NoFatChain-бита (реальная цепочка, не один
// сплошной run) read_extent() КАЖДЫЙ раз шёл по цепочке кластеров с самого
// начала (first_cluster), чтобы найти нужный cluster_index — O(индекс) на
// вызов, а раз offset растёт линейно с каждым чанком — O(N^2) на весь файл
// целиком. Единственный клиент этой функции — здесь, в этом же файле, и
// вызывается всегда последовательно (chunked-протокол только вперёд) —
// кэш валиден, только если это ТОТ ЖЕ файл (совпадает first_cluster) И
// запрошенный cluster_index >= кэшированного (иначе — честно с начала, как
// раньше, ничего не ломаем для произвольного/обратного доступа).
static uint32_t g_extent_cache_first_cluster = 0; // 0 = кэш пуст/невалиден (first_cluster всегда >= 2)
static uint32_t g_extent_cache_cluster_index = 0;
static uint32_t g_extent_cache_cluster = 0;

static uint32_t read_extent(EXFAT_Instance* fs, uint32_t first_cluster, bool no_fat_chain, uint32_t offset, char* out_buffer, uint32_t max_len) {
    tail_cache_flush(); // читатель обязан увидеть то, что ещё лежит в кэше хвоста
    uint32_t bytes_per_cluster = EXFAT_SECTOR_SIZE << fs->sectors_per_cluster_shift;
    if (bytes_per_cluster == 0 || first_cluster < 2) return 0;
    // Внутреннего потолка больше нет: размер куска задаёт вызывающий
    // (exfat_read_file/max_chunk), а данные теперь читаются ПРЯМО в его
    // буфер, а не через промежуточный staging фиксированного размера.

    uint32_t cluster_index = offset / bytes_per_cluster;
    uint32_t offset_in_cluster = offset % bytes_per_cluster;

    uint32_t cluster;
    uint32_t running_cluster_index = cluster_index; // индекс ТЕКУЩЕГО cluster — для кэша на выходе
    if (no_fat_chain) {
        cluster = first_cluster + cluster_index;
    } else {
        // issuse.txt №68 (продолжение) — сам кэш позиции (start_index) не
        // помог по-настоящему: fat_chain_has_cycle() двумя строками выше
        // ходит по ВСЕЙ цепочке целиком (алгоритм Флойда, O(длина цепочки))
        // БЕЗУСЛОВНО на каждый вызов, независимо от того, что мы уже кэшируем
        // позицию — оказалась доминирующей стоимостью (константные ~3с на
        // чанк на живом железе, 154МиБ файл, не зависит от offset — именно
        // так и выглядит "не растущая, но постоянная" стоимость O(N) на
        // каждый вызов). Раз цепочка для ЭТОГО first_cluster уже была
        // проверена раньше (кэш непуст и совпадает) — цикла в ней физически
        // не могло появиться с прошлого раза без изменения ФС (а любое
        // изменение ФС уже инвалидирует кэш в bitmap_free_run()) —
        // повторная проверка того же самого не нужна.
        bool already_verified = (g_extent_cache_first_cluster == first_cluster);
        if (!already_verified && fat_chain_has_cycle(fs, first_cluster)) return 0;

        uint32_t start_index = 0;
        if (already_verified && g_extent_cache_cluster_index <= cluster_index) {
            cluster = g_extent_cache_cluster;
            start_index = g_extent_cache_cluster_index;
        } else {
            cluster = first_cluster;
            start_index = 0;
        }
        for (uint32_t i = start_index; i < cluster_index; i++) {
            uint32_t next = fat_get_entry(fs, cluster);
            if (!exfat_cluster_has_next(next)) return 0;
            cluster = next;
        }
    }

    uint32_t copied = 0;
    char sbuf[512];
    uint32_t sectors_per_cluster = 1u << fs->sectors_per_cluster_shift;

    while (copied < max_len && cluster >= 2) {
        uint32_t sector_in_cluster = offset_in_cluster / EXFAT_SECTOR_SIZE;
        uint32_t byte_in_sector = offset_in_cluster % EXFAT_SECTOR_SIZE;
        uint32_t sector = cluster_to_sector(fs, cluster) + sector_in_cluster;
        uint32_t need = max_len - copied;
        uint32_t take;

        // Быстрый путь: читаем сразу НЕСКОЛЬКО секторов ПРЯМО в буфер
        // вызывающего. Раньше здесь всегда читался ровно один сектор в
        // sbuf, оттуда копировался в staging, а staging в конце копировался
        // в out_buffer — три прохода и по 512 байт на SCSI-команду. На
        // железе это давало "макс секторов в чтении: 1", то есть худший
        // возможный режим: команда на каждые полкилобайта.
        if (byte_in_sector == 0 && need >= EXFAT_SECTOR_SIZE) {
            uint32_t whole = need / EXFAT_SECTOR_SIZE;
            // Границу кластера соблюдаем ТОЛЬКО для файлов с FAT-цепочкой:
            // там следующий кластер может лежать где угодно. У непрерывного
            // экстента (no_fat_chain) кластеры идут подряд физически, и
            // упираться в границу значило бы резать чтение на куски размером
            // с кластер — при кластере 4 КБ это вернуло бы команды по 4 КБ,
            // ровно то, от чего уходим.
            if (!no_fat_chain) {
                uint32_t left_in_cluster = sectors_per_cluster - sector_in_cluster;
                if (whole > left_in_cluster) whole = left_in_cluster;
            }
            if (whole > fs->max_sectors_per_io) whole = fs->max_sectors_per_io;
            ExfatIoTagScope io_tag_9(EXFAT_IO_READ_EXTENT); // issuse.txt №63: ставим и ВОЗВРАЩАЕМ
            if (!fs->read_blocks(sector, whole, out_buffer + copied)) break;
            take = whole * EXFAT_SECTOR_SIZE;
            copied += take;
            offset_in_cluster += take;
            // Могли перешагнуть сразу НЕСКОЛЬКО кластеров — отсюда цикл,
            // а не одна проверка.
            while (offset_in_cluster >= bytes_per_cluster) {
                offset_in_cluster -= bytes_per_cluster;
                running_cluster_index++;
                if (no_fat_chain) {
                    cluster = cluster + 1;
                } else {
                    uint32_t next = fat_get_entry(fs, cluster);
                    cluster = exfat_cluster_has_next(next) ? next : 0;
                    if (cluster < 2) break;
                }
            }
            continue;
        }

        // Медленный путь — только для неполного начала/хвоста сектора.
        ExfatIoTagScope io_tag_10(EXFAT_IO_READ_EXTENT); // issuse.txt №63: ставим и ВОЗВРАЩАЕМ
        if (!fs->read_blocks(sector, 1, sbuf)) break;
        uint32_t avail = EXFAT_SECTOR_SIZE - byte_in_sector;
        take = need < avail ? need : avail;
        my_memcpy(out_buffer + copied, sbuf + byte_in_sector, take);
        copied += take;

        offset_in_cluster += take;
        if (offset_in_cluster >= bytes_per_cluster) {
            offset_in_cluster = 0;
            running_cluster_index++;
            if (no_fat_chain) {
                cluster = cluster + 1; // предел общей длины проверяет вызывающий (remaining/chunk)
            } else {
                uint32_t next = fat_get_entry(fs, cluster);
                cluster = exfat_cluster_has_next(next) ? next : 0;
            }
        }
    }

    if (!no_fat_chain && cluster >= 2) {
        g_extent_cache_first_cluster = first_cluster;
        g_extent_cache_cluster_index = running_cluster_index;
        g_extent_cache_cluster = cluster;
    }

    return copied; // данные уже лежат в буфере вызывающего
}

bool exfat_read_file(EXFAT_Instance* fs, const char* filename, char* out_buffer, uint32_t offset, uint32_t* bytes_read, uint32_t max_chunk) {
    *bytes_read = 0;
    ExfatSlot slot;

    // Тот же кэш места файла, что у записи (FileLocCache). Чтение шло мимо
    // него и каждый раз заново разрешало путь и сканировало каталог: на
    // замере 2026-09-07 это давало 2200 блочных команд обхода каталога за
    // 200 чтений — по 11 на каждое, при одной полезной. Доверять кэшу
    // чтению можно: КАЖДАЯ операция, меняющая размещение или длину файла,
    // либо сбрасывает кэш (создание, перезапись, поток, удаление,
    // переименование, mkdir, монтирование), либо обновляет длину в нём
    // (дописывание) — см. file_loc_invalidate/file_loc_store.
    if (file_loc_same_path(fs, filename)) {
        slot = g_file_loc.slot;
    } else {
        char basename[256]; // issuse.txt №42
        uint32_t parent_clus = exfat_resolve_parent(fs, filename, basename);
        if (parent_clus == 0xFFFFFFFF || basename[0] == '\0') return false;

        bool parent_no_chain; uint64_t parent_len;
        resolve_dir_extent(fs, parent_clus, &parent_no_chain, &parent_len);

        if (!exfat_dir_scan(fs, parent_clus, parent_no_chain, parent_len, basename, &slot) || !slot.found || slot.is_dir) return false;
        if (slot.first_cluster != 0 && slot.no_fat_chain) {
            file_loc_store(fs, filename, parent_clus, parent_no_chain, parent_len, basename, slot);
        }
    }
    if (slot.is_dir) return false;

    if (offset >= slot.data_length) return true; // EOF
    uint32_t remaining = (uint32_t)(slot.data_length - offset);
    if (max_chunk == 0) max_chunk = 4096;
    uint32_t chunk = remaining > max_chunk ? max_chunk : remaining;

    uint32_t copied = read_extent(fs, slot.first_cluster, slot.no_fat_chain, offset, out_buffer, chunk);
    if (copied == 0) return false;
    *bytes_read = copied;
    return true;
}

// Размер файла, признак каталога и сам факт существования — одним
// вызовом, без чтения данных.
//
// Зачем понадобился: потоковая запись (самый быстрый режим, впятеро
// быстрее дописывания) обязана знать размер ЗАРАНЕЕ, чтобы зарезервировать
// непрерывный экстент. Узнать размер файла в системе было нечем, и из-за
// этого `cp` приходилось гнать через перезапись+дописывание. Тот же
// примитив нужен любому будущему автовыбору режима.
//
// Пользуется тем же кэшем места файла, что чтение и дописывание, поэтому
// повторный stat того же пути каталог не сканирует.
bool exfat_stat(EXFAT_Instance* fs, const char* path, uint64_t* out_size, bool* out_is_dir) {
    ExfatSlot slot;
    if (file_loc_same_path(fs, path)) {
        slot = g_file_loc.slot;
    } else {
        char basename[256]; // issuse.txt №42
        uint32_t parent_clus = exfat_resolve_parent(fs, path, basename);
        if (parent_clus == 0xFFFFFFFF || basename[0] == '\0') return false;

        bool parent_no_chain; uint64_t parent_len;
        resolve_dir_extent(fs, parent_clus, &parent_no_chain, &parent_len);

        if (!exfat_dir_scan(fs, parent_clus, parent_no_chain, parent_len, basename, &slot) || !slot.found) return false;
        if (!slot.is_dir && slot.first_cluster != 0 && slot.no_fat_chain) {
            file_loc_store(fs, path, parent_clus, parent_no_chain, parent_len, basename, slot);
        }
    }
    if (out_size)   *out_size = slot.data_length;
    if (out_is_dir) *out_is_dir = slot.is_dir;
    return true;
}

// max_len — размер буфера ВМЕСТЕ с местом под завершающий ноль.
//
// Раньше здесь стоял зашитый потолок 4000 байт, и файл длиннее молча
// обрезался: вызывающий получал успех и укороченное содержимое, не имея
// возможности отличить это от короткого файла. На файле знакомых сетей
// Wi-Fi это означало бы тихую потерю сетей. Потолок теперь задаёт
// вызывающий (драйверы передают размер области полезной нагрузки), а
// признак обрезания возвращается отдельно.
bool exfat_read_text_file(EXFAT_Instance* fs, const char* path, char* out_buffer, uint32_t* out_copied,
                          uint32_t max_len, bool* out_truncated) {
    char basename[256]; // issuse.txt №42
    uint32_t parent_clus = exfat_resolve_parent(fs, path, basename);
    if (parent_clus == 0xFFFFFFFF || basename[0] == '\0') return false;

    bool parent_no_chain; uint64_t parent_len;
    resolve_dir_extent(fs, parent_clus, &parent_no_chain, &parent_len);

    ExfatSlot slot;
    if (!exfat_dir_scan(fs, parent_clus, parent_no_chain, parent_len, basename, &slot) || !slot.found || slot.is_dir) return false;

    if (slot.data_length == 0 || slot.first_cluster < 2) {
        out_buffer[0] = '\0';
        if (out_copied) *out_copied = 0;
        return true;
    }
    if (max_len < 2) return false;
    uint32_t size = (uint32_t)slot.data_length;
    // Место под завершающий ноль резервируется ЗДЕСЬ. Запись ноля на
    // границе области нагрузки уже приводила в этом проекте к FATAL FAULT
    // (см. историю с dst[g_chunk] = 0), повторять нельзя.
    uint32_t cap = max_len - 1;
    bool truncated = false;
    if (size > cap) { size = cap; truncated = true; }
    if (out_truncated) *out_truncated = truncated;

    uint32_t copied = read_extent(fs, slot.first_cluster, slot.no_fat_chain, 0, out_buffer, size);
    out_buffer[copied] = '\0';
    if (out_copied) *out_copied = copied;
    return true;
}

bool exfat_cd(EXFAT_Instance* fs, const char* path) {
    if (my_strcmp(path, "/") == 0) {
        fs->current_dir_cluster = fs->root_cluster;
        fs->current_dir_no_fat_chain = false;
        fs->current_dir_byte_length = 0;
        my_strcpy(fs->current_dir_path, "/");
        return true;
    }

    char normalized[256];
    if (!exfat_normalize_path(fs, path, normalized, sizeof(normalized))) return false; // issuse.txt №43

    uint32_t current_clus = fs->root_cluster;
    bool current_no_chain = false;
    uint64_t current_len = 0;

    const char* p = normalized;
    while (*p == '/') p++;
    char token[256]; // issuse.txt №42
    while (*p) {
        int i = 0;
        while (*p && *p != '/' && i < 255) token[i++] = *p++;
        token[i] = '\0';
        while (*p == '/') p++;

        ExfatSlot slot;
        if (!exfat_dir_scan(fs, current_clus, current_no_chain, current_len, token, &slot) || !slot.found || !slot.is_dir) return false;
        current_clus = slot.first_cluster;
        current_no_chain = slot.no_fat_chain;
        current_len = slot.data_length;
    }

    fs->current_dir_cluster = current_clus;
    fs->current_dir_no_fat_chain = current_no_chain;
    fs->current_dir_byte_length = current_len;
    my_strcpy(fs->current_dir_path, normalized);
    return true;
}

// Фаза 8 (`df`) — определена ниже (Этап B, рядом с остальным битовым
// аллокатором), нужна уже здесь в exfat_init() для одноразового скана
// при монтировании.
static uint32_t count_free_clusters(EXFAT_Instance* fs);
static void bitmap_sector_table_build(EXFAT_Instance* fs); // см. таблицу секторов битмапа ниже

// ============================================================================
// === МОНТИРОВАНИЕ ===
// ============================================================================
bool exfat_init(EXFAT_Instance* fs, block_read_fn read_func, block_write_fn write_func) {
    file_loc_forget(); // монтирование — кэш от ПРОШЛОГО тома, освобождать его резерв на ЭТОМ диске нельзя (см. file_loc_forget)
    fs->read_blocks = read_func;
    fs->write_blocks = write_func;

    char sector_buf[512];
    ExfatIoTagScope io_tag_11(EXFAT_IO_READ_EXTENT); // issuse.txt №63: ставим и ВОЗВРАЩАЕМ
    if (!fs->read_blocks(0, 1, sector_buf)) return false;
    ExfatBootSector* bs = (ExfatBootSector*)sector_buf;

    // Валидация (см. issuse.txt/ROADMAP.md): партиция уже отобрана по типу
    // MBR 0x07 в blk_driver.cpp, но этот байт делится с NTFS — обязательно
    // проверяем реальную сигнатуру exFAT перед тем, как доверять содержимому
    // и тем более писать на этот раздел.
    if (bs->jump_boot[0] != 0xEB) return false;
    if (!mem_eq(bs->fs_name, "EXFAT   ", 8)) return false;
    if (bs->boot_signature != 0xAA55) return false;
    // Жёсткий отказ (не тихая подстановка дефолта, как раньше в FAT32-коде
    // для bytes_per_sector) — весь остальной код файла считает размер
    // сектора буквально 512 байт, а не читает его из тома.
    if (bs->bytes_per_sector_shift != 9) return false;
    // ТОТ ЖЕ ОТКАЗ ДЛЯ ВТОРОГО СДВИГА. Поле тоже однобайтное и тоже с
    // диска, а используется в `1u << shift` и `512u << shift` в восьми
    // местах этого файла (размер кластера, адрес кластера в секторах,
    // длина цепочки). Значение >= 32 — сдвиг на величину, не меньшую
    // ширины типа, то есть неопределённое поведение; значения чуть меньше
    // переполняют 32-битную арифметику и дают НЕВЕРНЫЕ адреса секторов,
    // по которым потом идёт и чтение, и запись. Спецификация exFAT
    // ограничивает сумму сдвигов: bytes_per_sector_shift +
    // sectors_per_cluster_shift <= 25, а первый у нас жёстко равен 9 —
    // значит второй не может быть больше 16.
    if (bs->sectors_per_cluster_shift > 16) return false;

    fs->fat_offset_sectors = bs->fat_offset;
    fs->fat_length_sectors = bs->fat_length;
    fs->cluster_heap_offset = bs->cluster_heap_offset;
    fs->cluster_count = bs->cluster_count;
    fs->sectors_per_cluster_shift = bs->sectors_per_cluster_shift;
    fs->root_cluster = bs->first_cluster_of_root_directory;

    fs->current_dir_cluster = fs->root_cluster;
    fs->current_dir_no_fat_chain = false;
    fs->current_dir_byte_length = 0;
    my_strcpy(fs->current_dir_path, "/");

    fs->bitmap_cluster = 0;
    fs->bitmap_size_bytes = 0;

    // Находим Allocation Bitmap (0x81) в корне — нужен для Этапа B
    // (аллокатор). Корень всегда честная FAT-цепочка (см. DirCursor).
    //
    // НАЙДЕНО НА ЖИВОМ ЖЕЛЕЗЕ (Milestone 11, повторное монтирование при
    // hot-plug) — этот `while (true)` (и вообще `dir_cursor_advance()` в
    // ветке настоящей FAT-цепочки) НЕ был защищён от цикла, в отличие от
    // free_fat_chain()/read_extent() в этом же файле (см.
    // fat_chain_has_cycle()) — при повторном монтировании (в отличие от
    // самого первого, boot-time) зависание случилось именно здесь.
    // Подозрение: сразу после переподключения устройство/шина ещё не
    // полностью "устаканились", и хотя бы одно чтение FAT вернуло не то,
    // что должно — двойная защита: сначала честная проверка на цикл (как
    // у остальных обходов FAT в этом файле), и жёсткий потолок итераций
    // (тот же приём, что guard++ < 65536 у free_fat_chain) на случай ЛЮБОЙ
    // другой причины, не только цикла — цикл здесь физически невозможен
    // (return false вместо зависания), даже если гипотеза неверна.
    if (fat_chain_has_cycle(fs, fs->root_cluster)) return false;

    DirCursor cur;
    dir_cursor_init(&cur, fs, fs->root_cluster, false, 0);
    int guard = 0;
    while (guard++ < 65536) {
        uint8_t* slot = dir_cursor_current(&cur);
        if (!slot) break;
        if (slot[0] == 0x00) break;
        if (slot[0] == 0x81) {
            fs->bitmap_cluster = (uint32_t)slot[20] | ((uint32_t)slot[21] << 8) | ((uint32_t)slot[22] << 16) | ((uint32_t)slot[23] << 24);
            uint64_t dl = 0;
            for (int b = 0; b < 8; b++) dl |= ((uint64_t)slot[24 + b]) << (8 * b);
            fs->bitmap_size_bytes = (uint32_t)dl;
            break;
        }
        if (!dir_cursor_advance(&cur)) break;
        seL4_Yield(); // issuse.txt №15 — см. комментарий у fat_chain_has_cycle() выше
    }

    // Фаза 8 (`df`) — единственный ПОЛНЫЙ проход по битмапу за всю жизнь
    // монтирования, см. free_clusters_hint в h/exfat.h. Только если битмап
    // вообще найден (bitmap_cluster!=0) — иначе (не должно случаться на
    // валидном exFAT) hint остаётся 0, как и cluster_count-независимые поля.
    // Таблица секторов битмапа строится ДО первого прохода по нему —
    // иначе count_free_clusters() ниже сама пойдёт по медленному пути.
    bitmap_sector_table_build(fs);
    fs->free_clusters_hint = (fs->bitmap_cluster >= 2) ? count_free_clusters(fs) : 0;

    return true;
}

// ============================================================================
// === ЭТАП B: БИТОВЫЙ АЛЛОКАТОР ===
// Allocation Bitmap (запись 0x81 в корне) — 1 бит на кластер начиная с
// кластера 2, найдена при монтировании (EXFAT_Instance::bitmap_cluster/
// bitmap_size_bytes). У самой этой записи, в отличие от файлов, НЕТ поля
// NoFatChain вообще (см. план/агент-сверку) — как и корневой каталог, битмап
// читается ТОЛЬКО обходом настоящей FAT-цепочки от bitmap_cluster.
// ============================================================================
// --- Таблица секторов битмапа (строится один раз при монтировании) ---
//
// ПРИЧИНА (найдена по замеру на железе 2026-09-06 и подтверждена чтением
// референса — fs/exfat/balloc.c в ядре Linux): bitmap_sector_for_byte()
// ниже шла по FAT-цепочке от НАЧАЛА битмапа на КАЖДЫЙ вызов, и каждый шаг
// цепочки — отдельное чтение сектора. Стоимость одного вызова O(k), где
// k — насколько далеко в битмап мы залезли, а суммарная стоимость прохода
// по битмапу получалась КВАДРАТИЧНОЙ. Для битмапа в 1 МБ это около 260
// тысяч чтений. Отсюда и наблюдение "команд становится всё больше": чем
// дальше уходит поиск свободного места, тем дороже каждый следующий шаг.
//
// Linux решает это тем, что при монтировании читает все секторы битмапа в
// массив sbi->vol_amap[] и дальше обращается по индексу, без единого
// прохода по цепочке. Здесь то же самое, но экономнее: кэшируются не
// данные, а НОМЕРА секторов — для битмапа в 1 МБ это 2048 записей по 4
// байта, 8 КБ, вместо мегабайта.
//
// Если битмап окажется больше таблицы (очень большой том), таблица просто
// не строится и работает прежний медленный путь — корректность не зависит
// от кэша.
constexpr uint32_t EXFAT_BITMAP_SECTORS_MAX = 8192; // до 4 МБ битмапа = 32M кластеров
static uint32_t g_bitmap_sectors[EXFAT_BITMAP_SECTORS_MAX];
static EXFAT_Instance* g_bitmap_owner = nullptr;
static uint32_t g_bitmap_sectors_count = 0;

static void bitmap_sector_table_invalidate(void) {
    g_bitmap_owner = nullptr;
    g_bitmap_sectors_count = 0;
}

// Строит таблицу ОДНИМ проходом по цепочке. Вызывается из exfat_init().
static void bitmap_sector_table_build(EXFAT_Instance* fs) {
    bitmap_sector_table_invalidate();
    if (fs->bitmap_cluster < 2 || fs->bitmap_size_bytes == 0) return;

    uint32_t sectors_per_cluster = 1u << fs->sectors_per_cluster_shift;
    uint32_t need = (fs->bitmap_size_bytes + EXFAT_SECTOR_SIZE - 1) / EXFAT_SECTOR_SIZE;
    if (need > EXFAT_BITMAP_SECTORS_MAX) return; // слишком большой том — остаёмся на прежнем пути

    uint32_t cluster = fs->bitmap_cluster;
    uint32_t filled = 0;
    while (filled < need) {
        uint32_t base = cluster_to_sector(fs, cluster);
        for (uint32_t i = 0; i < sectors_per_cluster && filled < need; i++) {
            g_bitmap_sectors[filled++] = base + i;
        }
        if (filled >= need) break;
        uint32_t next = fat_get_entry(fs, cluster);
        if (!exfat_cluster_has_next(next)) return; // цепочка короче ожидаемого — таблицу не публикуем
        cluster = next;
    }
    g_bitmap_sectors_count = need;
    g_bitmap_owner = fs;
}

static bool bitmap_sector_for_byte(EXFAT_Instance* fs, uint32_t byte_offset, uint32_t* out_sector, uint32_t* out_byte_in_sector) {
    // Быстрый путь: таблица секторов построена при монтировании (см. выше).
    if (g_bitmap_owner == fs && g_bitmap_sectors_count > 0) {
        uint32_t sec_index = byte_offset / EXFAT_SECTOR_SIZE;
        if (sec_index < g_bitmap_sectors_count) {
            *out_sector = g_bitmap_sectors[sec_index];
            *out_byte_in_sector = byte_offset % EXFAT_SECTOR_SIZE;
            return true;
        }
        return false; // за пределами битмапа — честный отказ
    }

    uint32_t bytes_per_cluster = EXFAT_SECTOR_SIZE << fs->sectors_per_cluster_shift;
    uint32_t cluster_index = byte_offset / bytes_per_cluster;
    uint32_t offset_in_cluster = byte_offset % bytes_per_cluster;

    uint32_t cluster = fs->bitmap_cluster;
    for (uint32_t i = 0; i < cluster_index; i++) {
        uint32_t next = fat_get_entry(fs, cluster);
        if (!exfat_cluster_has_next(next)) return false;
        cluster = next;
    }
    *out_sector = cluster_to_sector(fs, cluster) + offset_in_cluster / EXFAT_SECTOR_SIZE;
    *out_byte_in_sector = offset_in_cluster % EXFAT_SECTOR_SIZE;
    return true;
}

// Пометить ПРОГОН кластеров одним проходом.
//
// Зачем отдельно от bitmap_set_bit(): та читает и пишет сектор битмапа на
// КАЖДЫЙ кластер. Один сектор битмапа описывает 4096 кластеров, поэтому
// разметка большого прогона превращалась в тысячи round-trip'ов по 512
// байт. Измерено на железе 2026-09-06: резервирование 12.5 МБ (3200
// кластеров по 4 КБ) стоило 3203 односекторных SCSI-команды — больше, чем
// вся полезная передача данных, и съело всю экономию потоковой записи.
//
// Здесь сектор читается один раз, в нём выставляются ВСЕ попавшие в него
// биты, и он пишется один раз. Для типичного прогона это 1 чтение + 1
// запись вместо тысяч.
static bool bitmap_set_run(EXFAT_Instance* fs, uint32_t first_cluster, uint32_t count, bool value) {
    if (fs->bitmap_cluster < 2 || first_cluster < 2 || count == 0) return false;
    char buf[512];
    uint32_t i = 0;
    while (i < count) {
        uint32_t bit_index  = (first_cluster + i) - 2;
        uint32_t byte_index = bit_index / 8;
        if (byte_index >= fs->bitmap_size_bytes) return false;

        // bitmap_sector_for_byte() НЕЛЬЗЯ звать на каждый кластер: она на
        // каждый вызов заново идёт по FAT-цепочке от fs->bitmap_cluster,
        // а это дисковые чтения. Первая версия батчинга звала её во
        // внутреннем цикле и на 3200 кластерах дала 40 МБ лишнего трафика
        // при файле в 12.5 МБ (hw 2026-09-06) — то есть «батчинг», который
        // сделал хуже. Зовём РОВНО ОДИН раз на сектор, а границу сектора
        // считаем арифметически: сектор битмапа описывает 512*8 кластеров.
        uint32_t sector, byte_in_sector;
        if (!bitmap_sector_for_byte(fs, byte_index, &sector, &byte_in_sector)) return false;
        ExfatIoTagScope io_tag_12(EXFAT_IO_BITMAP_SET); // issuse.txt №63: ставим и ВОЗВРАЩАЕМ
        if (!fs->read_blocks(sector, 1, buf)) return false;

        // Сколько кластеров прогона попадает в ЭТОТ сектор: до его конца
        // остаётся (512 - byte_in_sector) байт, то есть столько же*8 бит,
        // минус смещение внутри первого байта.
        uint32_t bits_left_in_sector = (512u - byte_in_sector) * 8u - (bit_index % 8u);
        uint32_t take = count - i;
        if (take > bits_left_in_sector) take = bits_left_in_sector;

        for (uint32_t k = 0; k < take; k++) {
            uint32_t bi  = bit_index + k;
            uint32_t off = byte_in_sector + (bi / 8) - (bit_index / 8);
            if (off >= 512u) return false; // защита от арифметической ошибки выше
            bool was_set = (buf[off] & (1 << (bi % 8))) != 0;
            if (value) buf[off] = (char)(buf[off] | (1 << (bi % 8)));
            else       buf[off] = (char)(buf[off] & ~(1 << (bi % 8)));
            // free_clusters_hint — по РЕАЛЬНОМУ прошлому значению бита, как
            // и в bitmap_set_bit(), иначе счётчик df уедет.
            if (value && !was_set) { if (fs->free_clusters_hint > 0) fs->free_clusters_hint--; }
            else if (!value && was_set) { fs->free_clusters_hint++; }
        }
        ExfatIoTagScope io_tag_13(EXFAT_IO_BITMAP_SET); // issuse.txt №63: ставим и ВОЗВРАЩАЕМ
        if (!fs->write_blocks(sector, 1, buf)) return false;
        i += take;
    }
    return true;
}

static bool bitmap_set_bit(EXFAT_Instance* fs, uint32_t cluster, bool value) {
    if (fs->bitmap_cluster < 2 || cluster < 2) return false;
    uint32_t bit_index = cluster - 2;
    uint32_t byte_index = bit_index / 8;
    if (byte_index >= fs->bitmap_size_bytes) return false;

    uint32_t sector, byte_in_sector;
    if (!bitmap_sector_for_byte(fs, byte_index, &sector, &byte_in_sector)) return false;
    char buf[512];
    ExfatIoTagScope io_tag_14(EXFAT_IO_BITMAP_SET); // issuse.txt №63: ставим и ВОЗВРАЩАЕМ
    if (!fs->read_blocks(sector, 1, buf)) return false;
    // Фаза 8 (`df`) — free_clusters_hint поддерживается инкрементально
    // ИМЕННО здесь: это единственная точка, через которую проходят ВСЕ
    // аллокации/освобождения кластеров (bitmap_alloc_run/bitmap_free_run/
    // free_fat_chain). Сверяем с РЕАЛЬНЫМ предыдущим значением бита (не
    // слепо -1/+1 на каждый вызов) — устойчиво к теоретическому повторному
    // set/clear уже установленного бита.
    bool was_set = (buf[byte_in_sector] & (1 << (bit_index % 8))) != 0;
    if (value) buf[byte_in_sector] = (char)(buf[byte_in_sector] | (1 << (bit_index % 8)));
    else buf[byte_in_sector] = (char)(buf[byte_in_sector] & ~(1 << (bit_index % 8)));
    ExfatIoTagScope io_tag_15(EXFAT_IO_BITMAP_SET); // issuse.txt №63: ставим и ВОЗВРАЩАЕМ
    if (!fs->write_blocks(sector, 1, buf)) return false;
    if (value && !was_set) { if (fs->free_clusters_hint > 0) fs->free_clusters_hint--; }
    else if (!value && was_set) { fs->free_clusters_hint++; }
    return true;
}

// ============================================================================
// === ПРИНУДИТЕЛЬНАЯ ФИКСАЦИЯ НА НОСИТЕЛЬ (issuse.txt №76) ==================
// ЗАЧЕМ. Длина файла в записи каталога пишется НЕ на каждое дописывание: она
// помечается грязной и доходит до диска на границе резерва кластеров (резерв
// адаптивный, 4-64 МБ) либо при любой операции с каталогом. Это сделано ради
// скорости и соответствует эталону (в Linux fs/exfat тоже только
// mark_inode_dirty, а до диска доходит на writeback).
// Цена этого решения: при обрыве — а у нас аппаратный сторож перезагружает
// плату при залипании шины — файл покажет длину от последнего сброса. Хвост
// лежит на носителе физически, но из файла не виден, и его кластеры
// становятся висящими (их возвращает fsck — как МЕСТО, не как данные).
// До сих пор механизм сброса существовал, но вызвать его клиент не мог:
// процесс, который пишет лог, был вынужден либо ждать границы резерва, либо
// делать бессмысленный `ls` ради побочного эффекта. Теперь может сказать
// прямо.
// ПОРЯДОК ВНУТРИ ОБЯЗАТЕЛЕН: сначала данные (хвостовой сектор), потом длина.
// Наоборот — значит на мгновение объявить длину, покрывающую байты, которых
// на носителе ещё нет; обрыв в этот момент дал бы в файле мусор вместо
// честной потери хвоста.
bool exfat_sync(EXFAT_Instance* fs) {
    bool ok = tail_cache_flush();          // 1. данные
    if (g_file_loc.fs != nullptr && fs != nullptr && g_file_loc.fs != fs) {
        // Кэш принадлежит ДРУГОМУ тому: его длину сбрасываем всё равно (иначе
        // она осталась бы грязной неизвестно сколько), но честно скажем, что
        // запрос пришёл не по адресу — вызывающий просил другой том.
        if (!file_loc_flush_entry()) ok = false;
        return ok;
    }
    if (!file_loc_flush_entry()) ok = false; // 2. длина
    return ok;
}

// === ПРОХОД ВОЗВРАТА ВИСЯЩИХ КЛАСТЕРОВ (issuse.txt №76) =====================
// ============================================================================
// ЗАЧЕМ. Каждый сброс платы посреди записи оставляет кластеры помеченными
// занятыми, но без записи в каталоге: exFAT журнала не имеет, а порядок
// операций у нас намеренно выбран так, что при обрыве теряется МЕСТО, а не
// данные (лишние занятые кластеры безопасны, обратная ошибка — нет). Вернуть
// это место до сих пор было нечем: за 7 сбросов на 59-ГБ томе "занято"
// выросло с 54 до 222 МБ при 12.4 МБ реальных файлов.
//
// ЧТО ДЕЛАЕТ. Строит множество ДОСТИЖИМЫХ кластеров (обход дерева каталогов от
// корня плюс системные файлы) и сравнивает с битовой картой. Занято, но
// недостижимо — сирота.
//
// ПОЧЕМУ ОКНАМИ. Полное множество достижимых кластеров для 59-ГБ тома это
// 1.8 млн бит = 230 КБ в ОЗУ драйвера. Вместо этого идём окнами по 32 КБ
// битовой карты (262144 кластера за окно) и повторяем обход дерева на каждое
// окно. Обход читает только МЕТАДАННЫЕ, поэтому цена повтора невелика, а
// потолок памяти фиксирован.
//
// ГЛАВНОЕ ПРАВИЛО БЕЗОПАСНОСТИ. Ошибка здесь не теряет место, а УНИЧТОЖАЕТ
// ДАННЫЕ: освобождённый достижимый кластер будет выдан другому файлу. Поэтому
// при ЛЮБОЙ аномалии обхода (отказ чтения, цикл в цепочке, переполнение стека
// каталогов, обрыв каталога не по концу) результат объявляется НЕПОЛНЫМ и не
// освобождается НИ ОДИН кластер, сколько бы сирот ни нашлось.
// Отдельно: системные файлы (0x81 битовая карта, 0x82 таблица upcase) в обходе
// записей НЕ ВСТРЕЧАЮТСЯ — exfat_next_dir_entry() отдаёт только наборы 0x85.
// Их цепочки помечаются отдельным проходом по сырым записям корня; без этого
// проход освободил бы саму битовую карту.
constexpr uint32_t EXFAT_FSCK_WINDOW_BYTES = 32768;
constexpr uint32_t EXFAT_FSCK_WINDOW_CLUSTERS = EXFAT_FSCK_WINDOW_BYTES * 8;
constexpr int EXFAT_FSCK_DIR_STACK = 64;

static uint8_t g_fsck_window[EXFAT_FSCK_WINDOW_BYTES];

// ВТОРОЕ ОКНО: «этот кластер обход уже отмечал». Нужно, чтобы различить три
// разных случая, которые в одном окне выглядят одинаково (бит погашен):
//   * бит был занят и мы его погасили — норма;
//   * бит УЖЕ был погашен нами — кластер достижим ДВАЖДЫ, то есть
//     ПЕРЕКРЁСТНАЯ ССЫЛКА: два файла делят одни данные. Запись в один
//     портит другой, а удаление одного с возвратом места убивает живой
//     файл. Самое опасное, что бывает с exFAT без журнала, и именно это
//     оставляет обрыв питания на переименовании (порядок «новая запись ->
//     удалить старую» ничего не теряет, но даёт два имени на одни кластеры);
//   * бит не был занят вовсе, а запись каталога на него ссылается — значит
//     файл указывает на СВОБОДНЫЙ кластер, который любая следующая запись
//     выдаст другому файлу. Тоже порча, только отложенная.
static uint8_t g_fsck_seen[EXFAT_FSCK_WINDOW_BYTES];

struct FsckWalkCtx {
    EXFAT_Instance* fs;
    uint32_t lo, hi;
    bool complete;
    uint32_t reachable;
    uint32_t cross_links;   // кластер достижим больше одного раза
    uint32_t free_refs;     // ссылка на кластер, не занятый в битовой карте
    uint32_t chain_mismatch;// длина цепочки не совпала с длиной файла
    uint32_t bad_entries;   // записи, не прошедшие строгую проверку (ExfatSuspect)
};

static void fsck_mark(FsckWalkCtx* w, uint32_t cluster) {
    w->reachable++;
    if (cluster < w->lo || cluster >= w->hi) return;
    uint32_t bit = cluster - w->lo;
    uint8_t mask = (uint8_t)(1u << (bit % 8));
    if (g_fsck_seen[bit / 8] & mask) { w->cross_links++; return; }
    g_fsck_seen[bit / 8] = (uint8_t)(g_fsck_seen[bit / 8] | mask);
    if ((g_fsck_window[bit / 8] & mask) == 0) { w->free_refs++; return; }
    g_fsck_window[bit / 8] = (uint8_t)(g_fsck_window[bit / 8] & ~mask);
}

static void fsck_mark_chain(FsckWalkCtx* w, uint32_t first, bool no_fat_chain, uint64_t data_length) {
    EXFAT_Instance* fs = w->fs;
    if (first < 2 || first >= fs->cluster_count + 2) { w->complete = false; return; }
    uint32_t bytes_per_cluster = EXFAT_SECTOR_SIZE << fs->sectors_per_cluster_shift;
    if (no_fat_chain) {
        uint64_t n = (data_length + bytes_per_cluster - 1) / bytes_per_cluster;
        if (n == 0) n = 1;
        if (first + n > (uint64_t)fs->cluster_count + 2) { w->complete = false; return; }
        for (uint64_t i = 0; i < n; i++) fsck_mark(w, first + (uint32_t)i);
        return;
    }
    uint32_t c = first;
    uint32_t steps = 0;
    while (true) {
        fsck_mark(w, c);
        if (++steps > fs->cluster_count) { w->complete = false; return; }
        uint32_t next = fat_get_entry(fs, c);
        if (!exfat_cluster_has_next(next)) break;
        if (next >= fs->cluster_count + 2) { w->complete = false; return; }
        c = next;
    }
    // ДЛИНА ЦЕПОЧКИ ПРОТИВ ДЛИНЫ ФАЙЛА. Цепочка короче — файл «читается» за
    // пределы своих данных; длиннее — хвост занят никем не используемым
    // местом, которое при этом достижимо и потому не считается висящим.
    // Сверять надо здесь: только тут известны оба числа.
    {
        uint64_t want = (data_length + bytes_per_cluster - 1) / bytes_per_cluster;
        if (want == 0) want = 1;
        if ((uint64_t)steps != want) w->chain_mismatch++;
    }
}

static void fsck_mark_system_files(FsckWalkCtx* w) {
    DirCursor c;
    dir_cursor_init(&c, w->fs, w->fs->root_cluster, false, 0);
    uint32_t guard = 0;
    while (true) {
        uint8_t* slot = dir_cursor_current(&c);
        if (!slot) return;
        uint8_t t = slot[0];
        if (t == 0x00) return;
        if (t == 0x81 || t == 0x82) {
            uint32_t fc = (uint32_t)slot[20] | ((uint32_t)slot[21] << 8)
                        | ((uint32_t)slot[22] << 16) | ((uint32_t)slot[23] << 24);
            uint64_t dl = 0;
            for (int b = 0; b < 8; b++) dl |= ((uint64_t)slot[24 + b]) << (8 * b);
            if (fc >= 2) fsck_mark_chain(w, fc, false, dl);
        }
        if (++guard > (1u << 20)) { w->complete = false; return; }
        if (!dir_cursor_advance(&c)) return;
    }
}

static void fsck_walk_tree(FsckWalkCtx* w) {
    struct DirRef { uint32_t cluster; bool no_chain; uint64_t len; };
    DirRef stack[EXFAT_FSCK_DIR_STACK];
    int sp = 0;
    fsck_mark_chain(w, w->fs->root_cluster, false, 0);
    stack[sp].cluster = w->fs->root_cluster; stack[sp].no_chain = false; stack[sp].len = 0; sp++;
    fsck_mark_system_files(w);

    while (sp > 0) {
        DirRef d = stack[--sp];
        DirCursor cur;
        dir_cursor_init(&cur, w->fs, d.cluster, d.no_chain, d.len);
        ExfatDirEntry e;
        e.end_of_dir = false;
        while (exfat_next_dir_entry(&cur, &e)) {
            if (!e.got_entry) break;
            if (e.suspect != EXFAT_SUSPECT_OK) {
                // Цепочку подозрительной записи всё равно помечаем: её
                // кластеры заняты в битмапе, и без пометки они выглядели бы
                // висящими — а освобождать их нельзя, пока не ясно, чьи они.
                w->bad_entries++;
            }
            if (e.first_cluster >= 2) fsck_mark_chain(w, e.first_cluster, e.no_fat_chain, e.data_length);
            if (e.is_dir && e.first_cluster >= 2) {
                if (sp >= EXFAT_FSCK_DIR_STACK) { w->complete = false; continue; }
                stack[sp].cluster = e.first_cluster; stack[sp].no_chain = e.no_fat_chain; stack[sp].len = e.data_length; sp++;
            }
        }
        if (!e.end_of_dir) w->complete = false;
    }
}

bool exfat_fsck(EXFAT_Instance* fs, bool do_free, ExfatFsckReport* rep) {
    if (!fs || !rep) return false;
    for (int i = 0; i < (int)sizeof(ExfatFsckReport); i++) ((char*)rep)[i] = 0;
    if (fs->bitmap_cluster < 2 || fs->bitmap_size_bytes == 0) return false;
    rep->bytes_per_cluster = EXFAT_SECTOR_SIZE << fs->sectors_per_cluster_shift;

    tail_cache_flush();

    bool complete = true;
    for (uint32_t lo = 2; lo < fs->cluster_count + 2 && complete; lo += EXFAT_FSCK_WINDOW_CLUSTERS) {
        uint32_t hi = lo + EXFAT_FSCK_WINDOW_CLUSTERS;
        if (hi > fs->cluster_count + 2) hi = fs->cluster_count + 2;

        uint32_t first_byte = (lo - 2) / 8;
        uint32_t need_bytes = (hi - lo + 7) / 8;
        for (uint32_t off = 0; off < need_bytes; off += EXFAT_SECTOR_SIZE) {
            uint32_t sector, byte_in_sector;
            if (!bitmap_sector_for_byte(fs, first_byte + off, &sector, &byte_in_sector)) { complete = false; break; }
            char sbuf[EXFAT_SECTOR_SIZE];
            ExfatIoTagScope io_tag_fsck(EXFAT_IO_BITMAP_SCAN);
            if (!fs->read_blocks(sector, 1, sbuf)) { complete = false; break; }
            uint32_t chunk = EXFAT_SECTOR_SIZE - byte_in_sector;
            if (off + chunk > need_bytes) chunk = need_bytes - off;
            for (uint32_t i = 0; i < chunk; i++) g_fsck_window[off + i] = (uint8_t)sbuf[byte_in_sector + i];
        }
        if (!complete) break;
        for (uint32_t i = need_bytes; i < EXFAT_FSCK_WINDOW_BYTES; i++) g_fsck_window[i] = 0;

        for (uint32_t i = 0; i < EXFAT_FSCK_WINDOW_BYTES; i++) g_fsck_seen[i] = 0;

        FsckWalkCtx w;
        w.fs = fs; w.lo = lo; w.hi = hi; w.complete = true; w.reachable = 0;
        w.cross_links = 0; w.free_refs = 0; w.chain_mismatch = 0; w.bad_entries = 0;
        if (lo == 2) g_exfat_bad_entry_sets = 0; // дерево обходится заново на КАЖДОЕ окно битмапа
        fsck_walk_tree(&w);
        if (!w.complete) complete = false;
        rep->cross_links    += w.cross_links;
        rep->free_refs      += w.free_refs;
        rep->chain_mismatch += w.chain_mismatch;
        // Записи каталога, в отличие от кластеров, не делятся по окнам: дерево
        // обходится ЦЕЛИКОМ на каждое окно, поэтому берём счёт одного обхода,
        // а не сумму — иначе число умножилось бы на количество окон.
        if (lo == 2) { rep->bad_entries = w.bad_entries; rep->bad_entry_sets = g_exfat_bad_entry_sets; }

        // ОСВОБОЖДАТЬ ПРИ ЛЮБОЙ НАЙДЕННОЙ АНОМАЛИИ НЕЛЬЗЯ, и это правило
        // шире, чем «обход полный». Перекрёстная ссылка или ссылка на
        // свободный кластер означают, что картина достижимости уже не та,
        // которой можно верить: висящим может оказаться кластер, который
        // на самом деле нужен живому файлу. Сначала человек разбирается,
        // потом освобождает.
        bool sane = (rep->cross_links == 0 && rep->free_refs == 0 && rep->chain_mismatch == 0
                     && rep->bad_entries == 0 && rep->bad_entry_sets == 0);

        for (uint32_t bit = 0; bit < hi - lo; bit++) {
            if ((g_fsck_window[bit / 8] & (1u << (bit % 8))) == 0) continue;
            rep->orphan_clusters++;
            if (do_free && complete && sane) {
                if (bitmap_set_bit(fs, lo + bit, false)) rep->freed_clusters++;
                else complete = false;
            }
        }
        rep->scanned_clusters += hi - lo;
    }
    rep->complete = complete;
    return complete;
}


// issuse.txt №45: возвращает false, если хотя бы один bitmap_set_bit()
// провалился (сбой чтения/записи сектора битмапа) — раньше возврат
// bitmap_set_bit() полностью игнорировался, вызывающий не мог узнать,
// что часть кластеров осталась помечена занятой навсегда.
static bool bitmap_free_run(EXFAT_Instance* fs, uint32_t first_cluster, uint32_t num_clusters) {
    // Единственная точка, через которую кластеры возвращаются в общий пул.
    // Если в кэше висит сектор из освобождаемого пробега, сбросить его
    // ПОСЛЕ переиспользования кластера значило бы затереть чужой файл.
    tail_cache_flush();
    bool ok = bitmap_set_run(fs, first_cluster, num_clusters, false); // см. bitmap_set_run()
    // issuse.txt №66 — освобождённые кластеры могут быть переиспользованы
    // ДРУГИМ файлом (bitmap_alloc_run), потенциально с тем же самым
    // first_cluster, что и у только что удалённого — кэш read_extent()
    // хранит позицию по одному лишь first_cluster, так что должен стать
    // невалидным здесь, иначе отдаст позицию из чужой, уже не существующей
    // цепочки.
    g_extent_cache_first_cluster = 0;
    return ok;
}

// Занять КОНКРЕТНЫЙ пробег кластеров, если он целиком свободен. В отличие
// от bitmap_alloc_run() ниже (та ищет место где угодно), здесь адрес задан:
// нужно продлить уже существующий экстент ВПРАВО, не сдвигая файл.
//
// Ради чего: без этого exfat_append_file() на каждой границе кластера
// выделяла новый пробег и КОПИРОВАЛА файл целиком — рост журнала стоил
// O(размер^2 / размер_кластера). На железе это выглядело парадоксом:
// запись по 2048 байт оказалась МЕДЛЕННЕЕ записи по 256 (27 КБ/с против
// 37), потому что дело было не в размере записи, а в размере файла —
// 3 МБ журнала means около сотни перевыделений со средней копией в 1.5 МБ,
// то есть больше сотни мегабайт лишнего I/O. С этой функцией типичный
// случай (за файлом свободно) обходится вообще без копирования.
//
// Возвращает true, ТОЛЬКО если заняты все num_clusters — при частичной
// свободе не занимает ничего, чтобы вызывающему не пришлось разбирать
// половинчатое состояние.
static bool bitmap_try_alloc_at(EXFAT_Instance* fs, uint32_t first_cluster, uint32_t num_clusters) {
    if (num_clusters == 0 || fs->bitmap_cluster < 2 || first_cluster < 2) return false;

    uint32_t cached_sector = 0xFFFFFFFF;
    char sector_buf[512];

    // Проход 1 — убедиться, что весь пробег свободен и лежит в пределах кучи.
    for (uint32_t i = 0; i < num_clusters; i++) {
        uint32_t bit_index = (first_cluster + i) - 2;
        if (bit_index >= fs->cluster_count) return false;
        uint32_t byte_index = bit_index / 8;
        if (byte_index >= fs->bitmap_size_bytes) return false;

        uint32_t sector, byte_in_sector;
        if (!bitmap_sector_for_byte(fs, byte_index, &sector, &byte_in_sector)) return false;
        if (sector != cached_sector) {
            ExfatIoTagScope io_tag_16(EXFAT_IO_BITMAP_SET); // issuse.txt №63: ставим и ВОЗВРАЩАЕМ
            if (!fs->read_blocks(sector, 1, sector_buf)) return false;
            cached_sector = sector;
        }
        if ((sector_buf[byte_in_sector] & (1 << (bit_index % 8))) != 0) return false; // занято
    }

    // Проход 2 — занять. Раздельные проходы: занимать по ходу проверки
    // значило бы при отказе на середине оставить часть битов занятыми
    // навсегда (утечка места, которую никто потом не найдёт).
    if (!bitmap_set_run(fs, first_cluster, num_clusters, true)) {
        bitmap_free_run(fs, first_cluster, num_clusters); // откат
        return false;
    }
    return true;
}

// Ищет и резервирует пробег из num_clusters подряд идущих свободных
// кластеров. Кэширует последний прочитанный сектор битмапа (иначе на каждый
// ИЗ ТЫСЯЧ битов пришлось бы заново читать один и тот же сектор — see план,
// "не пере-оптимизировать раньше времени": сам обход FAT-цепочки битмапа
// внутри bitmap_sector_for_byte остаётся простым, потому что сам битмап на
// практике укладывается в 1-2 кластера — кэш сектора убирает единственную
// реально дорогую часть). Возвращает первый кластер пробега или 0 (диск
// заполнен / пробега такой длины нет).
// Шаг 1 модели доступа — см. h/exfat.h. Хранится здесь, а не в драйвере,
// потому что проверять надо в САМОЙ точке выделения: обходных путей к
// кластерам несколько (дописывание, поток, создание каталога), и проверка
// "перед командой" пропустила бы часть из них.
static bool g_request_privileged = true;
bool g_exfat_log_space_leak = false;
bool g_exfat_log_reserve_hit = false;

void exfat_set_request_privileged(bool privileged) { g_request_privileged = privileged; }

// Шаг 4: остаток предела ТЕКУЩЕГО звонящего. Указатель, а не копия: списать
// надо в саму страницу учёта, которую читает root и видит пользователь.
static volatile uint64_t* g_request_quota = nullptr;
bool g_exfat_log_quota_hit = false;
void exfat_set_request_quota(volatile uint64_t* remaining_slot) { g_request_quota = remaining_slot; }

static uint32_t bitmap_alloc_run(EXFAT_Instance* fs, uint32_t num_clusters) {
    if (num_clusters == 0 || fs->bitmap_cluster < 2) return 0;

    // ПРЕДЕЛ НА ПРОЦЕСС (шаг 4). Проверяем ДО резерва: человеку полезнее
    // узнать "ты исчерпал свои 10 МБ", чем "на томе мало места" — это
    // разные причины и разные действия.
    if (g_request_quota != nullptr) {
        uint64_t remaining = *g_request_quota;
        if (remaining != FS_QUOTA_UNLIMITED) {
            uint64_t need = (uint64_t)num_clusters * ((uint64_t)EXFAT_SECTOR_SIZE << fs->sectors_per_cluster_shift);
            if (remaining < need) {
                g_exfat_log_quota_hit = true;
                return 0;
            }
            *g_request_quota = remaining - need;
        }
    }

    // РЕЗЕРВ ПОД ROOT. Дешёво ровно потому, что счётчик свободных
    // кластеров уже ведётся инкрементально (free_clusters_hint,
    // поддерживается в bitmap_set_bit) — полный обход битмапа тут не нужен.
    if (!g_request_privileged && fs->cluster_count > 0) {
        uint64_t reserve = ((uint64_t)fs->cluster_count * EXFAT_ROOT_RESERVE_PERCENT) / 100u;
        if ((uint64_t)fs->free_clusters_hint < reserve + (uint64_t)num_clusters) {
            g_exfat_log_reserve_hit = true;
            return 0;
        }
    }

    // bitmap_sector_for_byte() НЕЛЬЗЯ звать на каждый кластер: она на каждый
    // вызов заново идёт по FAT-цепочке от fs->bitmap_cluster, то есть делает
    // дисковые чтения. Раньше это сходило с рук, потому что поиск почти
    // всегда останавливался в первых байтах битмапа — так и написано в
    // старом комментарии здесь. Как только понадобился БОЛЬШОЙ непрерывный
    // прогон (резерв под журнал), поиск пошёл далеко, и на 3200 кластерах
    // это дало 27 МБ лишнего трафика при файле в 12.5 МБ (hw 2026-09-06).
    // Теперь адрес сектора берётся РОВНО ОДИН РАЗ на сектор: один сектор
    // битмапа описывает 512*8 = 4096 кластеров.
    constexpr uint32_t CLUSTERS_PER_BITMAP_SECTOR = 512u * 8u;

    uint32_t run_start = 0;
    uint32_t run_len = 0;
    char sector_buf[512];

    uint32_t c = 2;
    while (true) {
        uint32_t bit_index = c - 2;
        if (bit_index >= fs->cluster_count) break;
        uint32_t byte_index = bit_index / 8;
        // issuse.txt №37: паддинг-биты последнего байта не соответствуют
        // реальным кластерам — граница обязательна, иначе аллокатор мог бы
        // выдать кластер за пределами кучи.
        if (byte_index >= fs->bitmap_size_bytes) break;

        uint32_t sector, byte_in_sector;
        if (!bitmap_sector_for_byte(fs, byte_index, &sector, &byte_in_sector)) break;
        ExfatIoTagScope io_tag_17(EXFAT_IO_BITMAP_SCAN); // issuse.txt №63: ставим и ВОЗВРАЩАЕМ
        if (!fs->read_blocks(sector, 1, sector_buf)) break;

        // Сколько кластеров описывает ОСТАТОК этого сектора.
        uint32_t in_sector = bit_index % CLUSTERS_PER_BITMAP_SECTOR;
        uint32_t left_here = CLUSTERS_PER_BITMAP_SECTOR - in_sector;

        for (uint32_t k = 0; k < left_here; k++) {
            uint32_t bi = bit_index + k;
            if (bi >= fs->cluster_count) { left_here = k; break; }
            uint32_t byi = bi / 8;
            if (byi >= fs->bitmap_size_bytes) { left_here = k; break; }
            uint32_t off = byte_in_sector + (byi - byte_index);
            if (off >= 512u) { left_here = k; break; }

            bool occupied = (sector_buf[off] & (1 << (bi % 8))) != 0;
            if (!occupied) {
                if (run_len == 0) run_start = bi + 2;
                run_len++;
                if (run_len >= num_clusters) {
                    if (!bitmap_set_run(fs, run_start, num_clusters, true)) return 0;
                    return run_start;
                }
            } else {
                run_len = 0;
            }
        }
        if (left_here == 0) break;
        c += left_here;
    }
    return 0;
}

// Фаза 8 (`df`) — read-only обход, считает occupied-биты по всему
// битмапу. НЕ переиспользует bitmap_sector_for_byte() (та на КАЖДЫЙ вызов
// заново идёт по цепочке FAT от fs->bitmap_cluster — O(k) на вызов, где k —
// номер кластера битмапа; сходит с рук bitmap_alloc_run() выше только
// потому, что тот почти всегда останавливается в первых же байтах —
// свободный кластер на не заполненном диске находится сразу). Здесь нужен
// ПОЛНЫЙ проход до конца битмапа — тот же O(k) на КАЖДЫЙ байт даёт
// O(k^2) суммарно, на живом железе это оказалось настоящим зависанием
// (весь root заблокирован в seL4_Call к blk_driver, пока тот крутится в
// этом цикле). Курсор ниже продвигается по цепочке ИНКРЕМЕНТАЛЬНО, тот же
// приём, что уже использует DirCursor выше — O(1) амортизированно на байт.
//
// Читает батчами по 8 секторов (4КБ), а не по одному — на живом железе
// одиночные USB bulk round-trip'ы подряд на КАЖДЫЙ сектор битмапа
// (для крупной флешки — сотни подряд) валили "USB Transaction Error"/
// таймауты; тот же класс проблемы уже чинили для write_blocks() при записи
// каталогов (см. комментарий у USB_MAX_SECTORS_PER_IO ниже по файлу,
// Milestone 10) — read_blocks() у обоих бэкендов (EMMC/USB) точно так же
// поддерживает count>1 за вызов, просто не был использован здесь.
// Вызывается РОВНО ОДИН РАЗ за жизнь монтирования — из exfat_init(), см.
// forward-декларацию выше и free_clusters_hint в h/exfat.h. Дальше счётчик
// поддерживается инкрементально в bitmap_set_bit(), сюда обход битмапа
// больше не возвращается.
static uint32_t count_free_clusters(EXFAT_Instance* fs) {
    uint32_t sectors_per_cluster = 1u << fs->sectors_per_cluster_shift;
    uint32_t occupied = 0;

    uint32_t cur_cluster = fs->bitmap_cluster;
    uint32_t sector_in_cluster = 0;
    char sector_buf[512 * 8]; // тот же батч, что USB_MAX_SECTORS_PER_IO
    uint32_t sectors_loaded = 0; // сколько СЕКТОРОВ валидно лежит в sector_buf
    uint32_t sector_base_byte = 0; // byte_index, соответствующий началу sector_buf

    for (uint32_t byte_index = 0; byte_index < fs->bitmap_size_bytes; byte_index++) {
        if (byte_index >= sector_base_byte + sectors_loaded * EXFAT_SECTOR_SIZE) {
            sector_in_cluster += sectors_loaded;
            sector_base_byte += sectors_loaded * EXFAT_SECTOR_SIZE;
            while (sector_in_cluster >= sectors_per_cluster) {
                sector_in_cluster -= sectors_per_cluster;
                uint32_t next = fat_get_entry(fs, cur_cluster);
                if (!exfat_cluster_has_next(next)) { sectors_loaded = 0; goto done; } // цепочка кончилась раньше bitmap_size_bytes — не должно случаться, честно останавливаемся
                cur_cluster = next;
            }

            uint32_t remaining_bytes = fs->bitmap_size_bytes - sector_base_byte;
            uint32_t chunk = (remaining_bytes + EXFAT_SECTOR_SIZE - 1) / EXFAT_SECTOR_SIZE;
            chunk = exfat_local_chunk(fs, chunk); // sector_buf локальный, см. EXFAT_LOCAL_BUF_SECTORS
            if (chunk > sectors_per_cluster - sector_in_cluster) chunk = sectors_per_cluster - sector_in_cluster;
            ExfatIoTagScope io_tag_18(EXFAT_IO_COUNT_FREE); // issuse.txt №63: ставим и ВОЗВРАЩАЕМ
            if (chunk == 0 || !fs->read_blocks(cluster_to_sector(fs, cur_cluster) + sector_in_cluster, chunk, sector_buf)) {
                sectors_loaded = 0;
                goto done;
            }
            sectors_loaded = chunk;
            seL4_Yield(); // issuse.txt №15 — см. комментарий у fat_chain_has_cycle() выше, тот же приём
        }
        uint8_t byte_val = (uint8_t)sector_buf[byte_index - sector_base_byte];
        for (int b = 0; b < 8; b++) {
            if (byte_index * 8u + (uint32_t)b >= fs->cluster_count) break; // паддинг-биты за реальным числом кластеров не считаем
            if (byte_val & (1 << b)) occupied++;
        }
    }
done:
    return (fs->cluster_count > occupied) ? (fs->cluster_count - occupied) : 0;
}

// Фаза 8 (`df`) — БЕЗ дискового I/O: total/free берутся из cluster_count
// (известен с монтирования) и free_clusters_hint (см. h/exfat.h — считан
// один раз в exfat_init(), дальше инкрементально поддерживается в
// bitmap_set_bit()). Раньше здесь был полный проход по битмапу НА КАЖДЫЙ
// вызов — см. count_free_clusters() выше и историю в issuse.txt/ROADMAP.md
// про USB-таймауты после нескольких `df` подряд.
bool exfat_free_space(EXFAT_Instance* fs, uint64_t* out_total_bytes, uint64_t* out_free_bytes) {
    if (!fs || fs->bitmap_cluster < 2) return false;
    uint64_t bytes_per_cluster = (uint64_t)EXFAT_SECTOR_SIZE << fs->sectors_per_cluster_shift;
    *out_total_bytes = (uint64_t)fs->cluster_count * bytes_per_cluster;
    *out_free_bytes = (uint64_t)fs->free_clusters_hint * bytes_per_cluster;
    return true;
}

// Освобождает ЧУЖЕРОДНУЮ (NoFatChain=0) цепочку по-старому — обходом FAT,
// снимая и запись FAT, и бит в битмапе для каждого кластера. Собственные
// (NoFatChain=1) экстенты освобождаются напрямую через bitmap_free_run —
// в FAT они не участвуют вообще, трогать там нечего.
// issuse.txt №45: возвращает false, если хотя бы один bitmap_set_bit()
// в цепочке провалился — раньше результат bitmap_set_bit() тут вообще не
// проверялся.
static bool free_fat_chain(EXFAT_Instance* fs, uint32_t start_cluster) {
    if (fat_chain_has_cycle(fs, start_cluster)) return false;
    uint32_t cluster = start_cluster;
    int guard = 0;
    bool ok = true;
    while (cluster >= 2 && guard++ < 65536) {
        uint32_t next = fat_get_entry(fs, cluster);
        // Отказ обнуления FAT учитываем так же, как отказ битмапа (найдено
        // аудитом 2026-11-09 — он единственный тут не учитывался). Если
        // запись FAT осталась, а кластер в битмапе уже свободен, его отдадут
        // другому файлу, а стухшая цепочка продолжит на него ссылаться. Нам
        // она не нужна (запись каталога помечена удалённой), но чужая ОС или
        // восстановление данных пойдут по ней и прочитают чужое.
        if (!fat_set_entry(fs, cluster, 0)) ok = false;
        if (!bitmap_set_bit(fs, cluster, false)) ok = false;
        if (!exfat_cluster_has_next(next)) break;
        cluster = next;
    }
    return ok;
}

// Освобождает данные существующей записи (файла или каталога) — общий шаг
// для перезаписи/удаления/переименования поверх существующего имени.
// issuse.txt №45: теперь возвращает bool (было void) — false означает,
// что часть кластеров НЕ была реально освобождена на диске (сбой I/O),
// то есть навсегда останется занятой/недоступной. Сама запись каталога
// при этом уже удалена/переписана вызывающим ДО или ПОСЛЕ этого вызова
// независимо от результата — здесь только учёт кластеров, откатывать
// операцию уже поздно и незачем (см. вызывающих ниже).
static bool free_slot_data(EXFAT_Instance* fs, const ExfatSlot& slot) {
    if (slot.first_cluster < 2) return true;
    if (slot.no_fat_chain) {
        uint32_t bpc = EXFAT_SECTOR_SIZE << fs->sectors_per_cluster_shift;
        uint32_t n = (uint32_t)((slot.data_length + bpc - 1) / bpc);
        if (n == 0) n = 1; // директории хранят размер СВОЕГО аллоцированного экстента, см. exfat_mkdir
        return bitmap_free_run(fs, slot.first_cluster, n);
    } else {
        return free_fat_chain(fs, slot.first_cluster);
    }
}

// ============================================================================
// === ЭТАП B: ЗАПИСЬ ДАННЫХ ФАЙЛА ===
// Собственные экстенты всегда смежные (NoFatChain=1, см. bitmap_alloc_run) —
// в отличие от read_extent/FAT32 здесь не нужно ходить по цепочке вообще,
// сектора просто идут подряд.
// ============================================================================
// Батчинг по 8 секторов (4КБ) за вызов write_blocks() — тот же фикс и по
// той же причине, что в exfat_mkdir() (см. комментарий там, Milestone 10,
// найдено на живом железе с USB) — раньше по сектору за раз, что на
// файле в несколько КБ означало соответствующее число отдельных
// SCSI-транзакций подряд. Полные сектора пишутся ПРЯМО из буфера
// вызывающего (без копирования — `data`/`len` у обоих бэкендов всегда
// это whole-buffer staging-страница, см. exfat_write_file), паддинг
// нулями нужен только для ПОСЛЕДНЕГО неполного сектора.
static bool write_extent_data(EXFAT_Instance* fs, uint32_t first_cluster, const char* data, uint32_t len) {
    uint32_t sector = cluster_to_sector(fs, first_cluster);
    uint32_t remaining = len;
    const char* p = data;
    static char pad_buf[512 * 8];
    while (remaining > 0) {
        uint32_t full_sectors = remaining / EXFAT_SECTOR_SIZE;
        if (full_sectors > 0) {
            uint32_t chunk_sectors = full_sectors > fs->max_sectors_per_io ? fs->max_sectors_per_io : full_sectors;
            ExfatIoTagScope io_tag_19(EXFAT_IO_STREAM_WRITE); // issuse.txt №63: ставим и ВОЗВРАЩАЕМ
            if (!fs->write_blocks(sector, chunk_sectors, p)) return false;
            uint32_t chunk_bytes = chunk_sectors * EXFAT_SECTOR_SIZE;
            p += chunk_bytes;
            remaining -= chunk_bytes;
            sector += chunk_sectors;
            continue;
        }
        for (uint32_t i = 0; i < remaining; i++) pad_buf[i] = p[i];
        for (uint32_t i = remaining; i < EXFAT_SECTOR_SIZE; i++) pad_buf[i] = 0;
        ExfatIoTagScope io_tag_20(EXFAT_IO_STREAM_WRITE); // issuse.txt №63: ставим и ВОЗВРАЩАЕМ
        if (!fs->write_blocks(sector, 1, pad_buf)) return false;
        remaining = 0;
    }
    return true;
}

// Запись в НЕПРЕРЫВНЫЙ экстент по произвольному байтовому смещению
// (write_extent_data умеет только с начала). Нужна для exfat_append_file():
// дописывание почти всегда начинается посреди сектора, и затирать его
// начало нулями нельзя — поэтому первый и последний неполные секторы
// читаются, правятся и пишутся обратно.
static bool write_extent_at(EXFAT_Instance* fs, uint32_t first_cluster, uint64_t offset,
                            const char* data, uint32_t len) {
    // issuse.txt №63: главный путь записи при дописывании НЕ СТАВИЛ тега
    // вовсе и попадал под STREAM_WRITE лишь случайно — если перед ним
    // успевал сработать tail_cache_get/tail_cache_flush.
    ExfatIoTagScope io_tag_write_extent(EXFAT_IO_STREAM_WRITE);
    uint32_t sector = cluster_to_sector(fs, first_cluster) + (uint32_t)(offset / EXFAT_SECTOR_SIZE);
    uint32_t in_sec = (uint32_t)(offset % EXFAT_SECTOR_SIZE);
    const char* p = data;
    uint32_t remaining = len;

    if (in_sec != 0) {
        char* sb = tail_cache_get(fs, sector, true); // начало файла в этом секторе есть — читаем
        if (!sb) return false;
        uint32_t n = EXFAT_SECTOR_SIZE - in_sec;
        if (n > remaining) n = remaining;
        for (uint32_t i = 0; i < n; i++) sb[in_sec + i] = p[i];
        g_tail.dirty = true;
        p += n; remaining -= n; sector++;
    }
    while (remaining >= EXFAT_SECTOR_SIZE) {
        uint32_t chunk = remaining / EXFAT_SECTOR_SIZE;
        if (chunk > fs->max_sectors_per_io) chunk = fs->max_sectors_per_io;
        ExfatIoTagScope io_tag_21(EXFAT_IO_STREAM_WRITE); // issuse.txt №63: ставим и ВОЗВРАЩАЕМ
        if (!fs->write_blocks(sector, chunk, p)) return false;
        uint32_t b = chunk * EXFAT_SECTOR_SIZE;
        p += b; remaining -= b; sector += chunk;
    }
    if (remaining > 0) {
        // Этот сектор начинается ЗА прежним концом файла — читать нечего.
        char* sb = tail_cache_get(fs, sector, false);
        if (!sb) return false;
        for (uint32_t i = 0; i < remaining; i++) sb[i] = p[i];
        g_tail.dirty = true;
    }
    return true;
}

// Посекторное копирование непрерывного экстента. Буфер статический и
// маленький — файл может быть сильно больше любой разумной локальной
// переменной, а копировать надо целиком.
static bool copy_extent(EXFAT_Instance* fs, uint32_t src_first, uint32_t dst_first, uint64_t bytes) {
    tail_cache_flush(); // копируем с НОСИТЕЛЯ — хвост обязан быть уже там
    g_exfat_copy_extent_calls++;
    static char cp_buf[EXFAT_SECTOR_SIZE * EXFAT_COPY_BUF_SECTORS]; // статический, не стек — см. EXFAT_COPY_BUF_SECTORS
    uint32_t src = cluster_to_sector(fs, src_first);
    uint32_t dst = cluster_to_sector(fs, dst_first);
    uint64_t sectors = (bytes + EXFAT_SECTOR_SIZE - 1) / EXFAT_SECTOR_SIZE;
    while (sectors > 0) {
        uint32_t chunk = exfat_copy_chunk(fs, sectors > 0xFFFFFFFFull ? 0xFFFFFFFFu : (uint32_t)sectors); // cp_buf статический, см. EXFAT_COPY_BUF_SECTORS
        ExfatIoTagScope io_tag_22(EXFAT_IO_READ_EXTENT); // issuse.txt №63: ставим и ВОЗВРАЩАЕМ
        if (!fs->read_blocks(src, chunk, cp_buf)) return false;
        ExfatIoTagScope io_tag_23(EXFAT_IO_READ_EXTENT); // issuse.txt №63: ставим и ВОЗВРАЩАЕМ
        if (!fs->write_blocks(dst, chunk, cp_buf)) return false;
        src += chunk; dst += chunk; sectors -= chunk;
    }
    return true;
}

// ============================================================================
// === ЭТАП B: NameHash/SetChecksum + ЗАПИСЬ НАБОРА DIRECTORY ENTRIES ===
// ============================================================================
// issuse.txt №39 — хеш считается по UTF-16-юнитам, как требует спека
// (NameHash берётся от Up-cased имени в UTF-16LE, байт за байтом).
// Регистр складываем только для ASCII: таблицу upcase тома мы не читаем,
// и для не-ASCII юнит идёт как есть. Это то же допущение, что и в
// сопоставлении имён (exfat_dir_scan), и оно согласовано с ним — наши
// собственные поиски всегда находят наши собственные файлы.
static uint16_t exfat_name_hash_u16(const uint16_t* units, int n) {
    uint16_t hash = 0;
    for (int i = 0; i < n; i++) {
        uint16_t u = units[i];
        if (u < 0x80) u = (uint16_t)ascii_upcase((char)u);
        hash = (uint16_t)(((hash << 15) | (hash >> 1)) + (u & 0xFF));
        hash = (uint16_t)(((hash << 15) | (hash >> 1)) + (u >> 8));
    }
    return hash;
}

// Собирает набор записей (0x85 + 0xC0 + 0xC1...) в памяти, считает
// SetChecksum и пишет их подряд начиная С УЖЕ НАЙДЕННОЙ позиции
// start_cursor (копия — сама функция её продвигает, оригинал вызывающего не
// трогает). Не ищет место сама — см. exfat_write_entry_set (поиск) и вызовы
// "на месте" (перезапись существующей записи без изменения имени).
static bool exfat_write_entry_set_at(DirCursor start_cursor, const char* name, uint16_t attrs,
                                      uint32_t first_cluster, uint64_t data_length, bool no_fat_chain) {
    // === БАРЬЕР «ДАННЫЕ ПЕРЕД ДЛИНОЙ» ===
    //
    // НАЙДЕНО ТЕСТОМ ВНЕЗАПНОГО ОТКЛЮЧЕНИЯ 2026-11-26 (цикл 2, блок 7680):
    // после обрыва ВНУТРИ видимой длины файла оказался чужой блок — целый,
    // с верной суммой, но с номером другой позиции. То есть длина дошла до
    // носителя раньше данных, которые она покрывает.
    //
    // Как это получалось. Последний, неполный сектор данных живёт в ОЗУ
    // (TailSectorCache), а длина в записи каталога — отложенная
    // (FileLocCache::entry_dirty). Сброс длины делает file_loc_flush_entry(),
    // и его зовёт dir_cursor_init() — то есть ЛЮБОЙ обход каталога (ls,
    // открытие соседнего файла, поиск) во время дописывания. Хвостовой
    // сектор при этом не сбрасывался: на носителе оставались старые байты
    // того же физического сектора — от предыдущего файла или предыдущего
    // прогона.
    //
    // Почему барьер именно здесь. Это ЕДИНСТВЕННАЯ точка, через которую
    // проходит любая запись длины в каталог, — значит, инвариант
    // «на носителе длина никогда не покрывает ненаписанные данные»
    // держится одним условием, а не договорённостью между пятью путями.
    // Отказ сброса хвоста — отказ и всей правки записи: записать большую
    // длину поверх потерянного сектора значило бы узаконить порчу.
    if (!tail_cache_flush()) return false;

    // issuse.txt №39 — на диск имя едет в UTF-16LE, а длина в поле
    // NameLength и число записей 0xC1 считаются в ЮНИТАХ, не в байтах
    // UTF-8. Для латиницы это ровно прежние числа; для не-ASCII прежний
    // код записал бы байты UTF-8 как отдельные юниты, и имя на диске
    // получилось бы мусором.
    if (my_strlen(name) > EXFAT_NAME_MAX_BYTES) return false;
    uint16_t u16[EXFAT_NAME_MAX_UNITS];
    int name_len = utf8_to_utf16(name, u16, EXFAT_NAME_MAX_UNITS);
    if (name_len <= 0) return false; // пустое или битая UTF-8-последовательность
    int name_entries = (name_len + 14) / 15;
    int secondary_count = 1 + name_entries;
    int total_entries = 1 + secondary_count;
    if (total_entries > 19) return false; // 255 юнитов имени — потолок самой спеки

    uint8_t entries[19 * 32];
    for (int i = 0; i < total_entries * 32; i++) entries[i] = 0;

    // 0x85 File Directory Entry
    entries[0] = 0x85;
    entries[1] = (uint8_t)secondary_count;
    entries[4] = (uint8_t)(attrs & 0xFF);
    entries[5] = (uint8_t)(attrs >> 8);
    // Реальное время не отслеживается (нет RTC на плате, см. ROADMAP.md про
    // NTP) — таймстампы оставляем нулевыми, UtcOffset-байты (смещения 22/23/
    // 24) = 0x80 ("нет информации о часовом поясе", бит7 — спека это прямо
    // разрешает вместо выдумывания несуществующего offset'а).
    entries[22] = 0x80; entries[23] = 0x80; entries[24] = 0x80;

    // 0xC0 Stream Extension Entry
    uint8_t* se = entries + 32;
    se[0] = 0xC0;
    se[1] = (uint8_t)(0x01 | (no_fat_chain ? 0x02 : 0x00)); // AllocationPossible=1 всегда + NoFatChain
    se[3] = (uint8_t)name_len;
    uint16_t hash = exfat_name_hash_u16(u16, name_len);
    se[4] = (uint8_t)(hash & 0xFF);
    se[5] = (uint8_t)(hash >> 8);
    for (int b = 0; b < 8; b++) se[8 + b] = (uint8_t)((data_length >> (8 * b)) & 0xFF);  // ValidDataLength
    se[20] = (uint8_t)(first_cluster & 0xFF);
    se[21] = (uint8_t)((first_cluster >> 8) & 0xFF);
    se[22] = (uint8_t)((first_cluster >> 16) & 0xFF);
    se[23] = (uint8_t)((first_cluster >> 24) & 0xFF);
    for (int b = 0; b < 8; b++) se[24 + b] = (uint8_t)((data_length >> (8 * b)) & 0xFF); // DataLength

    // 0xC1 File Name Entries
    for (int e = 0; e < name_entries; e++) {
        uint8_t* ne = entries + 32 * (2 + e);
        ne[0] = 0xC1;
        for (int ci = 0; ci < 15; ci++) {
            int name_idx = e * 15 + ci;
            uint16_t code = (name_idx < name_len) ? u16[name_idx] : 0x0000;
            ne[2 + ci * 2] = (uint8_t)(code & 0xFF);
            ne[2 + ci * 2 + 1] = (uint8_t)(code >> 8);
        }
    }

    // SetChecksum — по всему набору, пропуская байты 2-3 ПЕРВОЙ записи (это и есть само поле).
    uint16_t checksum = 0;
    int total_bytes = total_entries * 32;
    for (int i = 0; i < total_bytes; i++) {
        if (i == 2 || i == 3) continue;
        checksum = (uint16_t)(((checksum << 15) | (checksum >> 1)) + entries[i]);
    }
    entries[2] = (uint8_t)(checksum & 0xFF);
    entries[3] = (uint8_t)(checksum >> 8);

    // Весь набор правится в памяти, а сектор сбрасывается один раз — при
    // уходе из него (dir_cursor_advance) и в конце. Записи набора почти
    // всегда лежат в одном секторе, поэтому вместо шести блочных команд
    // (чтение+запись на каждую из трёх записей) выходит две.
    DirCursor cur = start_cursor;
    for (int e = 0; e < total_entries; e++) {
        if (!dir_cursor_set_current(&cur, entries + 32 * e)) return false;
        if (e < total_entries - 1) { if (!dir_cursor_advance(&cur)) return false; }
    }
    return dir_cursor_flush(&cur);
}

// Ищет slots_needed подряд идущих свободных 32-байтных слотов, начиная с
// ПЕРВОГО настоящего конца каталога (0x00) — спецификация гарантирует, что
// всё после него свободно. Дырки от УДАЛЁННЫХ (не терминальных) записей до
// конца НЕ переиспользуются в этой реализации (см. план/ограничения Этапа
// B) — единственное исключение сделано отдельно в exfat_write_file для
// перезаписи БЕЗ смены имени (see exfat_write_entry_set_at, вызывается
// напрямую на месте старой записи). Каталог должен быть уже создан НАШИМ
// кодом как один смежный (NoFatChain=1) кластер — рост каталога за пределы
// одного кластера не реализован.
// issuse.txt №61 — НАЙДЕНО ДОЛГИМ ПРОГОНОМ НА ЖЕЛЕЗЕ 2026-11-08.
// Удалённая запись каталога ПЕРЕИСПОЛЬЗУЕМА. В exFAT удаление сбрасывает
// старший бит поля EntryType (InUse, spec 6.2): файл 0x85 -> 0x05, Stream
// 0xC0 -> 0x40, Name 0xC1 -> 0x41. То есть запись НЕ НОЛЬ, и прежний
// поиск, принимавший только 0x00 (маркер конца каталога), её пропускал.
// Следствие: каждое создание съедало НОВЫЕ слоты, удаление их не
// возвращало, и каталог расходовался монотонно. После 224 циклов
// создания/удаления ОДНОГО файла `touch` начал отказывать при пяти
// видимых файлах и 27 ГБ свободного места — а `ls` этого не показывал,
// потому что удалённые записи он скрывает.
static inline bool dir_slot_is_reusable(const uint8_t* slot) {
    return slot[0] == 0x00 || (slot[0] & 0x80) == 0;
}

static bool find_free_slot_run(EXFAT_Instance* fs, uint32_t dir_cluster, bool dir_no_chain, uint64_t dir_len,
                                int slots_needed, DirCursor* out_cur) {
    dir_cursor_init(out_cur, fs, dir_cluster, dir_no_chain, dir_len);
    while (true) {
        uint8_t* slot = dir_cursor_current(out_cur);
        if (!slot) return false;
        if (slot[0] == 0x00) {
            // Конец каталога: всё за ним не использовано. Ветка оставлена
            // БЕЗ изменений — она работала, и трогать её незачем.
            DirCursor probe = *out_cur;
            bool fits = true;
            for (int i = 1; i < slots_needed; i++) {
                if (!dir_cursor_advance(&probe) || !dir_cursor_current(&probe)) { fits = false; break; }
            }
            return fits;
        }
        if ((slot[0] & 0x80) == 0) {
            // Удалённая запись. В отличие от ветки выше, "дальше тоже
            // свободно" НЕ ГАРАНТИРОВАНО: за дырой может стоять живой
            // набор. Поэтому проверяем КАЖДЫЙ слот прогона, и если не
            // влезло — продолжаем искать, а не отказываем.
            DirCursor probe = *out_cur;
            bool fits = true;
            for (int i = 1; i < slots_needed; i++) {
                if (!dir_cursor_advance(&probe)) { fits = false; break; }
                uint8_t* s2 = dir_cursor_current(&probe);
                if (!s2 || !dir_slot_is_reusable(s2)) { fits = false; break; }
            }
            if (fits) return true;
        }
        if (!dir_cursor_advance(out_cur)) return false;
    }
}

// ============================================================================
// === РОСТ КАТАЛОГА (issuse.txt №61) ===
// ============================================================================
// Каталог создавался РОВНО В ОДИН кластер и больше не рос. Потолок —
// sectors_per_cluster * 16 слотов по 32 байта, а на один файл уходит 3
// слота (0x85 + 0xC0 + 0xC1): при 32-килобайтном кластере это ~340 файлов,
// при 4-килобайтном — ~42. Переиспользование удалённых записей (см. ниже,
// dir_slot_is_reusable) потолок отодвигает, но не снимает: каталог,
// забитый ЖИВЫМИ записями, отказывал в создании файла, хотя на томе
// свободны гигабайты. Отказ выглядел как "место кончилось", а место было.
//
// Растим на ОДИН кластер за раз — по требованию, из точки, где место
// реально не нашлось. Два случая, и они разные:
//   * КОРЕНЬ. У него нет своей записи в каталоге, и длины его нигде не
//     записано: обход идёт по FAT-цепочке до конца (NoFatChain=0,
//     max_clusters=0xFFFFFFFF у курсора). Значит достаточно продлить
//     цепочку — новый кластер может лежать где угодно.
//   * СВОЙ каталог (NoFatChain=1). Экстент смежный, цепочки у него нет
//     вовсе, поэтому новый кластер обязан лечь ВПЛОТНУЮ за прежним, и
//     его длину надо дописать в его СОБСТВЕННУЮ запись у родителя.
//     Если вплотную занято — честный отказ: переезд каталога целиком это
//     отдельная работа, и делать её молча внутри создания файла нельзя.

// Занулить кластер. Новые слоты обязаны читаться как 0x00 — это маркер
// конца каталога, на него опирается весь поиск места. Батчами, а не по
// сектору: на кластере в 128 КБ посекторная запись это 256 round-trip'ов
// (та же причина, что в exfat_create_dir).
static bool exfat_zero_cluster(EXFAT_Instance* fs, uint32_t cluster) {
    uint32_t sectors_per_cluster = 1u << fs->sectors_per_cluster_shift;
    static char zero_buf[512 * 8] = {0};
    uint32_t sec = cluster_to_sector(fs, cluster);
    uint32_t remaining = sectors_per_cluster;
    while (remaining > 0) {
        uint32_t chunk = exfat_local_chunk(fs, remaining); // zero_buf локальный
        ExfatIoTagScope io_tag_24(EXFAT_IO_ENTRY_WRITE); // issuse.txt №63: ставим и ВОЗВРАЩАЕМ
        if (!fs->write_blocks(sec, chunk, zero_buf)) return false;
        sec += chunk;
        remaining -= chunk;
    }
    return true;
}

// Путь САМОГО каталога из полного пути создаваемого в нём объекта:
// "/root/a.txt" -> "/root", "/a.txt" -> "/". Путь сначала нормализуется —
// тем же вызовом, что и в exfat_resolve_parent(), иначе относительный путь
// и cwd разъехались бы с тем, куда реально пошла запись.
static bool exfat_dir_path_of(EXFAT_Instance* fs, const char* path, char* out, int cap) {
    char normalized[256];
    if (!exfat_normalize_path(fs, path, normalized, sizeof(normalized))) return false;
    int last = -1;
    for (int i = 0; normalized[i]; i++) if (normalized[i] == '/') last = i;
    if (last < 0) return false;            // нормализованный путь обязан начинаться с '/'
    if (last == 0) { if (cap < 2) return false; out[0] = '/'; out[1] = '\0'; return true; }
    if (last >= cap) return false;
    for (int i = 0; i < last; i++) out[i] = normalized[i];
    out[last] = '\0';
    return true;
}

// Дописать УЖЕ ВЫДЕЛЕННЫЙ кластер в конец FAT-цепочки каталога.
// Применимо к корню и к чужеродным фрагментированным каталогам
// (NoFatChain=0) — у своих (NoFatChain=1) цепочки нет вовсе.
// out_len_clusters — сколько кластеров БЫЛО в цепочке до добавления.
// Нужен, потому что для цепочечного каталога длина из его записи может
// расходиться с фактической цепочкой (её писала чужая ОС), а писать в
// запись заведомо неверную длину нельзя: обход у нас её игнорирует, но
// другие ОС на неё опираются.
static bool exfat_chain_append_cluster(EXFAT_Instance* fs, uint32_t chain_start, uint32_t fresh,
                                        uint32_t* out_len_clusters = nullptr) {
    // Последний кластер цепочки. Потолок шагов — тот же приём, что в
    // dir_cursor_advance(): зацикленная цепочка не должна висеть вечно.
    uint32_t last = chain_start;
    int guard = 0;
    while (guard < 65536) {
        uint32_t next = fat_get_entry(fs, last);
        if (!exfat_cluster_has_next(next)) break;
        last = next;
        guard++;
    }
    if (guard >= 65536) return false; // цепочке не доверяем
    if (out_len_clusters) *out_len_clusters = (uint32_t)guard + 1; // сам chain_start тоже кластер
    // ПОРЯДОК ОБЯЗАТЕЛЕН: сначала новый кластер получает признак конца
    // цепочки, и только потом прежний последний начинает на него
    // указывать. Наоборот — обрыв питания между двумя записями оставил бы
    // цепочку, уходящую в кластер без терминатора.
    if (!fat_set_entry(fs, fresh, 0xFFFFFFFFu)) return false;
    return fat_set_entry(fs, last, fresh);
}

// Вырастить каталог на один кластер. out_new_len — новая длина для
// курсора (у корня длины нет, остаётся прежней).
// io_no_chain — ВХОД И ВЫХОД: если смежный экстент продлить не удалось,
// каталог переводится на FAT-цепочку, и вызывающий обязан узнать новый
// формат, иначе его следующий обход пойдёт по смежным кластерам, которых
// уже нет.
static bool exfat_dir_grow(EXFAT_Instance* fs, const char* dir_path,
                            uint32_t dir_cluster, bool* io_no_chain, uint64_t dir_len,
                            uint64_t* out_new_len) {
    bool dir_no_chain = *io_no_chain;
    *out_new_len = dir_len;
    uint32_t bpc = EXFAT_SECTOR_SIZE << fs->sectors_per_cluster_shift;
    if (bpc == 0 || dir_cluster < 2) return false;

    // --- КОРЕНЬ: своей записи в каталоге у него нет, длины нигде не
    // записано, обход идёт по цепочке до конца. Значит вся работа — выдать
    // кластер, занулить и продлить цепочку.
    if (dir_cluster == fs->root_cluster) {
        uint32_t fresh = bitmap_alloc_run(fs, 1);
        if (fresh == 0) return false;
        if (!exfat_zero_cluster(fs, fresh) || !exfat_chain_append_cluster(fs, dir_cluster, fresh)) {
            bitmap_free_run(fs, fresh, 1);
            return false;
        }
        return true;
    }

    // --- ЛЮБОЙ ДРУГОЙ каталог: длину придётся дописать в его СОБСТВЕННУЮ
    // запись у родителя, поэтому находим её ПЕРВЫМ делом — до того, как
    // что-то занято и надо откатывать.
    char dir_base[256];
    uint32_t gp = exfat_resolve_parent(fs, dir_path, dir_base);
    if (gp == 0xFFFFFFFF || dir_base[0] == '\0') return false;
    bool gp_no_chain; uint64_t gp_len;
    resolve_dir_extent(fs, gp, &gp_no_chain, &gp_len);
    ExfatSlot self;
    if (!exfat_dir_scan(fs, gp, gp_no_chain, gp_len, dir_base, &self) || !self.found || !self.is_dir) return false;
    if (self.first_cluster != dir_cluster) return false; // не тот каталог — лучше отказать, чем править чужую запись

    uint32_t used = (uint32_t)((dir_len + bpc - 1) / bpc);
    if (used == 0) used = 1; // mkdir пишет bpc, нуля здесь быть не должно

    uint32_t fresh;
    bool to_chain = false; // каталог придётся перевести со смежного экстента на цепочку
    if (dir_no_chain) {
        // Свой каталог: экстент смежный, цепочки нет — проще всего положить
        // новый кластер ВПЛОТНУЮ, тогда формат не меняется вовсе.
        if (bitmap_try_alloc_at(fs, dir_cluster + used, 1)) {
            fresh = dir_cluster + used;
        } else {
            // ЖИВОЙ ФАКТ 2026-11-09: вплотную почти всегда занято — сразу за
            // каталогом лежат данные файлов, которые в нём же и созданы.
            // Первая версия здесь честно отказывала, и каталог не рос НИ
            // РАЗУ: dirfulltest упёрся ровно в ёмкость одного кластера
            // (335 файлов при 32 КБ). Поэтому вместо отказа переводим
            // каталог на FAT-цепочку — это штатный формат exFAT
            // (NoFatChain = 0), его читает любая ОС, и после перевода
            // кластер можно брать где угодно.
            fresh = bitmap_alloc_run(fs, 1);
            if (fresh == 0) return false;
            to_chain = true;
        }
    } else {
        // Чужеродный фрагментированный каталог: место подойдёт любое.
        fresh = bitmap_alloc_run(fs, 1);
        if (fresh == 0) return false;
    }

    if (!exfat_zero_cluster(fs, fresh)) { bitmap_free_run(fs, fresh, 1); return false; }

    if (to_chain) {
        // ПОРЯДОК ВАЖЕН И ОН БЕЗОПАСЕН: пока в записи каталога стоит
        // NoFatChain = 1, записи FAT для него не значат НИЧЕГО — их никто
        // не читает. Поэтому сначала выкладываем на диск ВСЮ цепочку
        // (смежные кластеры 0..used-1, затем новый, затем терминатор), и
        // только после этого ОДНОЙ записью каталога меняем флаг и длину.
        // Обрыв питания до этой записи оставляет каталог прежним — лишние
        // записи FAT безвредны; обрыв после неё оставляет корректную
        // цепочку. Промежуточного состояния, в котором каталог испорчен,
        // не существует.
        for (uint32_t k = 0; k + 1 < used; k++) {
            if (!fat_set_entry(fs, dir_cluster + k, dir_cluster + k + 1)) { bitmap_free_run(fs, fresh, 1); return false; }
        }
        if (!fat_set_entry(fs, fresh, 0xFFFFFFFFu))            { bitmap_free_run(fs, fresh, 1); return false; }
        if (!fat_set_entry(fs, dir_cluster + used - 1, fresh)) { bitmap_free_run(fs, fresh, 1); return false; }
    } else if (!dir_no_chain) {
        // Длину берём по ФАКТИЧЕСКОЙ цепочке, а не из записи каталога: для
        // чужеродного каталога запись писала другая ОС, и верить ей как
        // источнику числа кластеров нельзя.
        uint32_t chain_had = 0;
        if (!exfat_chain_append_cluster(fs, dir_cluster, fresh, &chain_had)) { bitmap_free_run(fs, fresh, 1); return false; }
        if (chain_had > 0) used = chain_had;
    }

    bool new_no_chain = dir_no_chain && !to_chain;
    uint64_t grown = (uint64_t)(used + 1) * bpc;
    if (!exfat_write_entry_set_at(self.entry_start, dir_base, self.attrs, dir_cluster, grown, new_no_chain)) {
        if (dir_no_chain && !to_chain) {
            bitmap_free_run(fs, fresh, 1);
        }
        // В цепочечных случаях кластер НЕ освобождаем намеренно: он уже
        // вшит в цепочку (или цепочка уже выложена), и освободить его в
        // битмапе значит отдать кому-то другому кластер, на который
        // каталог может начать ссылаться. Лишний занятый пустой кластер
        // безопасен — он занулён, то есть читается как конец каталога;
        // обратная ошибка фатальна.
        return false;
    }
    // НАЙДЕНО НА ЖЕЛЕЗЕ 2026-11-09, И БЕЗ ЭТОГО РОСТ БЕСПОЛЕЗЕН.
    // resolve_dir_extent() проверяет fs->current_dir_cluster РАНЬШЕ, чем
    // DirExtentCache, и отдаёт снимок, снятый при `cd` в этот каталог. Для
    // выросшего текущего каталога снимок устарел: он говорит "один смежный
    // кластер". Живой прогон dirfulltest: все 600 файлов СОЗДАЛИСЬ (каждое
    // создание не находило места, растило каталог ещё на кластер и
    // укладывалось в него), а поиском находились только первые 333 — то
    // есть ровно первый кластер. Каталог при этом разросся на 267 лишних
    // кластеров, и df показал 60 МБ занятого вместо ожидаемых 19.
    // Обновляем снимок здесь же: он часть того же состояния, что и запись
    // каталога, и обновлять его обязан тот, кто меняет каталог.
    if (dir_cluster == fs->current_dir_cluster) {
        fs->current_dir_no_fat_chain = new_no_chain;
        fs->current_dir_byte_length  = grown;
    }
    *io_no_chain = new_no_chain;
    *out_new_len = grown;
    // Рост каталога — редкое и важное событие: печатаем всегда, иначе
    // такие расхождения снова придётся искать по косвенным признакам.
    g_exfat_log_dir_grow = true;
    g_exfat_log_dir_grow_clusters = used + 1;
    g_exfat_log_dir_grow_chain = !new_no_chain;
    return true;
}

// dir_no_chain и dir_len — ПО ССЫЛКЕ: если каталогу пришлось вырасти,
// вызывающий обязан увидеть и новую длину, и новый формат размещения —
// рост со смежного экстента может перевести каталог на FAT-цепочку.
// Без этого он продолжил бы работать с прежними значениями, его следующий
// поиск пошёл бы не по тем кластерам и не нашёл запись, которую мы только
// что положили (ровно этим кончается file_loc_store в exfat_write_file).
// dir_path — путь САМОГО каталога, нужен только для роста (issuse.txt №61).
// nullptr означает "расти нельзя": отказ, как было раньше.
static bool exfat_write_entry_set(EXFAT_Instance* fs, uint32_t dir_cluster, bool& dir_no_chain, uint64_t& dir_len,
                                   const char* name, uint16_t attrs, uint32_t first_cluster, uint64_t data_length, bool no_fat_chain,
                                   const char* dir_path = nullptr) {
    // issuse.txt №39 — сколько записей 0xC1 понадобится, зависит от числа
    // UTF-16-юнитов, а не байт UTF-8: иначе место искали бы с запасом или,
    // хуже, с недостатком.
    uint16_t u16_probe[EXFAT_NAME_MAX_UNITS];
    int name_len = utf8_to_utf16(name, u16_probe, EXFAT_NAME_MAX_UNITS);
    if (name_len <= 0) return false;
    int name_entries = (name_len + 14) / 15;
    int total_entries = 2 + name_entries;

    DirCursor cur;
    if (!find_free_slot_run(fs, dir_cluster, dir_no_chain, dir_len, total_entries, &cur)) {
        // issuse.txt №61 — места в каталоге нет. Это НЕ значит, что места
        // нет на томе: каталог просто упёрся в свой единственный кластер.
        // Растим на один кластер и ищем заново — ровно один раз, чтобы
        // отказ по другой причине не превратился в цикл роста.
        if (dir_path == nullptr) return false;
        uint64_t grown = 0;
        // dir_no_chain тоже может измениться: если вплотную занято, каталог
        // переводится на FAT-цепочку, и дальше его надо обходить именно так.
        if (!exfat_dir_grow(fs, dir_path, dir_cluster, &dir_no_chain, dir_len, &grown)) return false;
        dir_len = grown;
        // exfat_dir_grow() ходила к РОДИТЕЛЮ каталога и этим вытеснила из
        // DirExtentCache запись про сам каталог — вернуть её обязаны здесь,
        // иначе следующий resolve_dir_extent() получит небезопасный откат
        // {цепочка, длина 0} и увидит каталог одним кластером.
        cache_dir_extent(fs, dir_cluster, dir_no_chain, dir_len);
        if (!find_free_slot_run(fs, dir_cluster, dir_no_chain, dir_len, total_entries, &cur)) return false;
    }
    return exfat_write_entry_set_at(cur, name, attrs, first_cluster, data_length, no_fat_chain);
}

// Сбрасывает бит7 (InUse) у КАЖДОЙ записи набора — спецификация сanкционирует
// именно так помечать записи удалёнными (0x85->0x05, 0xC0->0x40, 0xC1->0x41).
static bool exfat_mark_entry_deleted(DirCursor entry_cursor, int secondary_count) {
    DirCursor cur = entry_cursor;
    int total = 1 + secondary_count;
    for (int i = 0; i < total; i++) {
        uint8_t* slot = dir_cursor_current(&cur);
        if (!slot) return false;
        uint8_t entry[32];
        my_memcpy(entry, slot, 32);
        entry[0] = (uint8_t)(entry[0] & 0x7F);
        if (!dir_cursor_write_current(&cur, entry)) return false;
        if (i < total - 1) { if (!dir_cursor_advance(&cur)) return false; }
    }
    return true;
}

// ============================================================================
// === ЭТАП B: ПУБЛИЧНЫЙ API ЗАПИСИ ===
// ============================================================================
bool exfat_create_file(EXFAT_Instance* fs, const char* path, bool* out_existed) {
    file_loc_invalidate(); // создание файла может добавить запись в каталог и сдвинуть соседние (см. FileLocCache)
    if (out_existed) *out_existed = false;
    char basename[256]; // issuse.txt №42
    uint32_t parent_clus = exfat_resolve_parent(fs, path, basename);
    if (parent_clus == 0xFFFFFFFF || basename[0] == '\0') return false;

    bool parent_no_chain; uint64_t parent_len;
    resolve_dir_extent(fs, parent_clus, &parent_no_chain, &parent_len);

    ExfatSlot existing;
    if (exfat_dir_scan(fs, parent_clus, parent_no_chain, parent_len, basename, &existing) && existing.found) {
        if (out_existed) *out_existed = true;
        return true; // уже существует
    }

    // issuse.txt №61 — путь самого каталога: нужен, чтобы при нехватке
    // слотов его можно было вырастить (запись о длине лежит у родителя).
    char dir_path[256];
    const char* grow_path = exfat_dir_path_of(fs, path, dir_path, sizeof(dir_path)) ? dir_path : nullptr;
    return exfat_write_entry_set(fs, parent_clus, parent_no_chain, parent_len, basename, 0x20 /* ARCHIVE */, 0, 0, true, grow_path);
}

bool exfat_write_file(EXFAT_Instance* fs, const char* path, const char* text, uint32_t len) {
    file_loc_invalidate(); // полная перезапись меняет first_cluster и длину (см. FileLocCache)
    char basename[256]; // issuse.txt №42
    uint32_t parent_clus;
    bool parent_no_chain; uint64_t parent_len;
    ExfatSlot slot;
    bool exists;

    // issuse.txt №44 — кэш места файла здесь НЕ читается и НЕ заполняется.
    // Раньше тут стояла развилка "if (file_loc_same_path(...)) взять всё из
    // кэша", но file_loc_invalidate() строкой выше только что снял признак
    // годности, так что ветка была недостижима — мёртвый код, создававший
    // ложное впечатление, что перезапись кэшем пользуется.
    parent_clus = exfat_resolve_parent(fs, path, basename);
    if (parent_clus == 0xFFFFFFFF || basename[0] == '\0') return false;
    resolve_dir_extent(fs, parent_clus, &parent_no_chain, &parent_len);
    exists = exfat_dir_scan(fs, parent_clus, parent_no_chain, parent_len, basename, &slot) && slot.found;
    if (exists && slot.is_dir) return false; // нельзя echo> в каталог

    uint32_t bpc = EXFAT_SECTOR_SIZE << fs->sectors_per_cluster_shift;
    uint32_t new_clus = 0;
    if (len > 0) {
        uint32_t need_clusters = (len + bpc - 1) / bpc;
        new_clus = bitmap_alloc_run(fs, need_clusters);
        if (new_clus == 0) return false;
        if (!write_extent_data(fs, new_clus, text, len)) {
            bitmap_free_run(fs, new_clus, need_clusters);
            return false;
        }
    }

    bool written;
    if (exists) {
        // Имя не меняется — перезаписываем ТОТ ЖЕ физический набор записей на
        // месте (не ищем новое, иначе каждый повторный echo> в один и тот же
        // файл плодил бы дыры в каталоге — see find_free_slot_run).
        written = exfat_write_entry_set_at(slot.entry_start, basename, 0x20, new_clus, len, true);
    } else {
        char dir_path[256]; // issuse.txt №61 — см. тот же приём в exfat_create_file
        const char* grow_path = exfat_dir_path_of(fs, path, dir_path, sizeof(dir_path)) ? dir_path : nullptr;
        written = exfat_write_entry_set(fs, parent_clus, parent_no_chain, parent_len, basename, 0x20, new_clus, len, true, grow_path);
    }

    if (!written) {
        if (new_clus != 0) bitmap_free_run(fs, new_clus, (len + bpc - 1) / bpc);
        return false;
    }

    if (exists) free_slot_data(fs, slot); // старые данные — только ПОСЛЕ успешной перезаписи записи

    // issuse.txt №44 — кэш заполняется ТОЛЬКО ЗДЕСЬ и только новой правдой.
    //
    // ЧТО БЫЛО СЛОМАНО. file_loc_store() звалась ВЫШЕ, до записи, со СТАРЫМ
    // слотом, и кэш оставался годным (valid=true), но врущим: в нём лежали
    // длина и первый кластер ДО перезаписи, а free_slot_data() строкой выше
    // эти самые кластеры уже отдал в битмап. Дальше:
    //   * exfat_read_file() берёт длину из кэша и возвращает старую, вплоть
    //     до EOF на непустом файле (обнулили в 0, записали 256 — чтение
    //     отвечало 0, потому что в кэше ещё 0);
    //   * exfat_append_file() берёт из кэша old_len и first_cluster, считает
    //     new_len = старая + новая (после обнуления файла с 256 байт
    //     дописывание 256 давало 512) и пишет данные в ОСВОБОЖДЁННЫЕ
    //     кластеры, а отложенный сброс (entry_dirty) потом заносит эту
    //     ложную пару {длина, первый кластер} в саму запись каталога — то
    //     есть портит том, а не только отвечает неверным числом.
    //
    // Условие new_clus != 0 — та же оговорка, что в exfat_read_file() и
    // exfat_append_file(): пустой файл кэшировать нечем (кластера нет),
    // следующая операция один раз обойдёт каталог и заполнит кэш сама.
    if (exists && new_clus != 0) {
        ExfatSlot fresh = slot;      // entry_start/secondary_count/имя не менялись — запись правилась НА МЕСТЕ
        fresh.first_cluster = new_clus;
        fresh.data_length   = len;
        fresh.attrs         = 0x20;  // ровно то, что ушло в exfat_write_entry_set_at выше
        fresh.no_fat_chain  = true;
        fresh.is_dir        = false;
        file_loc_store(fs, path, parent_clus, parent_no_chain, parent_len, basename, fresh);
    }
    return true;
}

// Дописывание в конец файла. Раньше в системе его НЕ БЫЛО вовсе: единственной
// записью была exfat_write_file(), перезаписывающая файл целиком, поэтому
// журнал/бортовой самописец приходилось эмулировать циклом
// "прочитать всё -> дописать -> записать всё", с квадратичной стоимостью и
// потолком 4096 байт на файл (лимит транспорта cmd 113).
//
// Два пути:
//  - БЫСТРЫЙ: новые данные помещаются в уже выделенные кластеры. Пишем
//    только в хвост и обновляем длину в записи каталога. Для журнала это
//    подавляющее большинство вызовов (кластер 32КБ, запись 256Б — 127 из 128).
//  - МЕДЛЕННЫЙ: нужен экстент больше. Выделяем новый непрерывный прогон,
//    копируем старое, дописываем новое, переписываем запись каталога,
//    освобождаем старый прогон. Срабатывает только на границе кластера.
//
// ЧЕСТНО ПРО СТОИМОСТЬ: медленный путь копирует файл целиком, поэтому рост
// журнала стоит O(размер / размер_кластера) копирований. Для настоящего
// долгоживущего самописца правильнее наращивать цепочку кластеров на месте
// (FAT-chain или запас в ValidDataLength) — здесь этого сознательно нет,
// чтобы не трогать формат размещения, на который завязан весь остальной код.
bool exfat_append_file(EXFAT_Instance* fs, const char* path, const char* text, uint32_t len) {
    g_exfat_append_calls++;
    if (len == 0) return true;

    char basename[256]; // issuse.txt №42
    uint32_t parent_clus;
    bool parent_no_chain; uint64_t parent_len;
    ExfatSlot slot;
    bool exists;

    // Кэш места файла (FileLocCache) здесь РАНЬШЕ ТОЛЬКО ОБНОВЛЯЛСЯ, но не
    // читался: exfat_write_file() им пользуется, а дописывание каждый раз
    // заново разрешало путь и сканировало ВЕСЬ каталог. На живом замере это
    // давало 4200 блочных команд обхода каталога на 200 дописываний — по 21
    // команде на каждую запись в 128 КБ, при одной полезной. Логика проверки
    // та же, что в exfat_write_file(): совпал путь — поиск не нужен.
    if (file_loc_same_path(fs, path)) {
        parent_clus     = g_file_loc.parent_clus;
        parent_no_chain = g_file_loc.parent_no_chain;
        parent_len      = g_file_loc.parent_len;
        loc_copy(basename, g_file_loc.basename, (int)sizeof(basename));
        slot            = g_file_loc.slot;
        exists          = true;
    } else {
        parent_clus = exfat_resolve_parent(fs, path, basename);
        if (parent_clus == 0xFFFFFFFF || basename[0] == '\0') return false;
        resolve_dir_extent(fs, parent_clus, &parent_no_chain, &parent_len);
        exists = exfat_dir_scan(fs, parent_clus, parent_no_chain, parent_len, basename, &slot) && slot.found;
        if (exists && !slot.is_dir && slot.first_cluster != 0 && slot.no_fat_chain) {
            file_loc_store(fs, path, parent_clus, parent_no_chain, parent_len, basename, slot);
        }
    }
    // Файла нет — дописывание в несуществующий файл это просто создание.
    if (!exists) return exfat_write_file(fs, path, text, len);
    if (slot.is_dir) return false;
    // Чужой формат размещения (цепочка FAT) — отказываем, а не портим файл.
    if (slot.first_cluster != 0 && !slot.no_fat_chain) return false;

    // Атрибуты берём у самой записи и лишь взводим Archive (0x20) — файл
    // изменён. Раньше сюда шла голая константа 0x20, и дописывание снимало
    // hidden/read-only/system, выставленные другой ОС.
    uint16_t append_attrs = (uint16_t)(slot.attrs | 0x20);

    uint32_t bpc = EXFAT_SECTOR_SIZE << fs->sectors_per_cluster_shift;
    uint64_t old_len = slot.data_length;
    uint64_t new_len = old_len + len;
    uint32_t old_clusters = (uint32_t)((old_len + bpc - 1) / bpc);
    uint32_t need_clusters = (uint32_t)((new_len + bpc - 1) / bpc);

    // Резерв виден только через кэш: если файла в нём нет, занимать
    // вперёд нельзя — хвост будет некому вернуть (file_loc_release_reserve).
    bool cached = file_loc_same_path(fs, path);
    uint32_t alloc_clusters = old_clusters;
    if (cached && g_file_loc.alloc_clusters > old_clusters) alloc_clusters = g_file_loc.alloc_clusters;

    // Данные помещаются в уже занятые кластеры — битмап не трогается
    // вообще. Раньше сюда попадали только дописывания внутри последнего
    // кластера; с упреждающей аллокацией — и все те, что легли в резерв.
    if (slot.first_cluster != 0 && need_clusters <= alloc_clusters) {
        if (!write_extent_at(fs, slot.first_cluster, old_len, text, len)) return false;
        // Запись каталога здесь НЕ пишется: длина обновляется в кэше, а
        // сброс откладывается (см. FileLocCache::entry_dirty). Это и есть
        // основной выигрыш — три блочные команды на КАЖДОЕ дописывание
        // превращаются в три на резерв. Без кэша откладывать негде.
        if (cached) { g_file_loc.slot.data_length = new_len; g_file_loc.entry_dirty = true; return true; }
        return exfat_write_entry_set_at(slot.entry_start, basename, append_attrs, slot.first_cluster, new_len, true);
    }

    // СНАЧАЛА пробуем продлить экстент НА МЕСТЕ — за концом файла обычно
    // свободно, и тогда дописывание не стоит вообще ничего сверх записи
    // самих данных. Именно отсутствие этой ветки делало рост журнала
    // квадратичным (см. bitmap_try_alloc_at выше).
    if (slot.first_cluster != 0 && old_clusters > 0) {
        uint32_t want = need_clusters - alloc_clusters;          // строго >= 1: ветка выше уже отсекла равенство
        uint32_t reserve = append_reserve_clusters(bpc, alloc_clusters);
        uint32_t grab = (!cached || want > reserve) ? want : reserve;
        uint32_t got = 0;
        if (bitmap_try_alloc_at(fs, slot.first_cluster + alloc_clusters, grab)) got = grab;
        // За файлом не хватило места под ЦЕЛЫЙ резерв — это не повод гнать
        // файл на переезд с копированием: пробуем ровно то, что нужно сейчас.
        else if (grab != want && bitmap_try_alloc_at(fs, slot.first_cluster + alloc_clusters, want)) got = want;
        if (got > 0) {
            if (!write_extent_at(fs, slot.first_cluster, old_len, text, len)) {
                bitmap_free_run(fs, slot.first_cluster + alloc_clusters, got);
                return false;
            }
            if (cached) {
                g_file_loc.slot.data_length = new_len;
                g_file_loc.alloc_clusters = alloc_clusters + got;
                g_file_loc.entry_dirty = true;
                // Граница резерва — естественная точка сброса: длина на диске
                // догоняет реальность раз в резерв, а не раз в дописывание.
                // При обрыве питания теряется хвост от последнего расширения,
                // а не весь прогон.
                return file_loc_flush_entry();
            }
            if (!exfat_write_entry_set_at(slot.entry_start, basename, append_attrs, slot.first_cluster, new_len, true)) {
                // Длина в каталоге не изменилась — только что занятые кластеры
                // никто не claim'ит, вернуть их обязаны здесь (раньше этот
                // путь их терял; с резервом потеря была бы уже не в один кластер).
                bitmap_free_run(fs, slot.first_cluster + alloc_clusters, got);
                return false;
            }
            return true;
        }
    }

    // Файл переезжает целиком. Упреждающий хвост отпускаем ДО поиска
    // нового места: free_slot_data() ниже освобождает только то, что
    // покрыто длиной файла, и хвост остался бы занятым навсегда — а заодно
    // это расширяет выбор для bitmap_alloc_run().
    if (cached) file_loc_release_reserve();

    g_exfat_append_slow_calls++;
    // Не вышло (за файлом занято) — новый пробег + копирование. Пробег
    // берётся С ЗАПАСОМ: раньше здесь запрашивалось РОВНО need_clusters,
    // и файл снова оказывался впритык к соседу — следующему же
    // дописыванию опять не хватало одного кластера, и оно снова гнало
    // файл на переезд. На живом замере (26 МБ журнала, 200 дописываний,
    // hw 2026-09-08) это дало 7 переездов и 66% всего времени блочных
    // операций, ушедших в копирование, — при том что сам битмап стоил 2%.
    uint32_t slow_reserve = cached ? append_reserve_clusters(bpc, need_clusters) : 0;
    uint32_t grabbed = need_clusters + slow_reserve;
    uint32_t new_clus = bitmap_alloc_run(fs, grabbed);
    if (new_clus == 0 && slow_reserve > 0) { // непрерывного места с запасом нет — берём впритык
        grabbed = need_clusters;
        new_clus = bitmap_alloc_run(fs, grabbed);
    }
    if (new_clus == 0) return false;
    if (old_len > 0 && slot.first_cluster != 0) {
        if (!copy_extent(fs, slot.first_cluster, new_clus, old_len)) {
            bitmap_free_run(fs, new_clus, grabbed);
            return false;
        }
    }
    if (!write_extent_at(fs, new_clus, old_len, text, len)) {
        bitmap_free_run(fs, new_clus, grabbed);
        return false;
    }
    // Запись каталога переписывается ПОСЛЕ того, как новые данные легли —
    // тот же порядок, что в exfat_write_file(): при обрыве питания посреди
    // операции файл остаётся прежним, а не половинчатым.
    if (!exfat_write_entry_set_at(slot.entry_start, basename, append_attrs, new_clus, new_len, true)) {
        bitmap_free_run(fs, new_clus, grabbed);
        return false;
    }
    if (old_len > 0 && slot.first_cluster != 0) free_slot_data(fs, slot);
    // Файл переехал на другой экстент — кэш обязан узнать новое место,
    // иначе следующее дописывание пойдёт по освобождённым кластерам.
    if (file_loc_same_path(fs, path)) {
        g_file_loc.slot.first_cluster = new_clus;
        g_file_loc.slot.data_length = new_len;
        g_file_loc.alloc_clusters = grabbed; // включая упреждающий хвост, см. slow_reserve
        g_file_loc.entry_dirty = false;      // переезд пишет запись каталога сразу — на диске уже правда
    }
    return true;
}

// ============================================================================
// === ПОТОКОВАЯ ЗАПИСЬ (см. подробное "зачем" в h/exfat.h) ===
// ============================================================================

bool exfat_stream_open(EXFAT_Instance* fs, const char* path, uint64_t reserve_bytes, ExfatStream* out) {
    if (!out) return false;
    out->active = false;
    file_loc_invalidate(); // поток меняет размещение файла — кэш обычного пути недействителен

    char basename[256]; // issuse.txt №42
    uint32_t parent_clus = exfat_resolve_parent(fs, path, basename);
    if (parent_clus == 0xFFFFFFFF || basename[0] == '\0') return false;

    bool parent_no_chain; uint64_t parent_len;
    resolve_dir_extent(fs, parent_clus, &parent_no_chain, &parent_len);

    ExfatSlot slot;
    bool exists = exfat_dir_scan(fs, parent_clus, parent_no_chain, parent_len, basename, &slot) && slot.found;
    if (exists && slot.is_dir) return false;

    uint32_t bpc = EXFAT_SECTOR_SIZE << fs->sectors_per_cluster_shift;
    if (bpc == 0) return false;
    if (reserve_bytes == 0) reserve_bytes = bpc;
    uint32_t need = (uint32_t)((reserve_bytes + bpc - 1) / bpc);

    uint32_t clus = bitmap_alloc_run(fs, need);
    if (clus == 0) return false; // нет непрерывного места нужного размера — честный отказ

    // Запись каталога СРАЗУ учитывает ВЕСЬ резерв, а не нулевую длину.
    //
    // Так задумано не ради удобства: если процесс умрёт между открытием и
    // закрытием (а это уже случалось на железе — тест падал на закрытии),
    // при нулевой длине зарезервированные кластеры остаются занятыми в
    // битмапе, но не принадлежат никакому файлу. Освободить их нечем: rm
    // удаляет то, что числится за записью каталога, а там ноль. Диск
    // необратимо теряет место — на 12.5 МБ прогоне это заметили сразу,
    // второй запуск уже не нашёл непрерывного участка.
    // С полным резервом в длине крах оставляет файл с мусорным хвостом —
    // некрасиво, но rm вернёт всё место до байта.
    uint64_t reserved_bytes = (uint64_t)need * bpc;
    char dir_path[256]; // issuse.txt №61 — см. тот же приём в exfat_create_file
    const char* grow_path = exfat_dir_path_of(fs, path, dir_path, sizeof(dir_path)) ? dir_path : nullptr;
    bool ok = exists
        ? exfat_write_entry_set_at(slot.entry_start, basename, 0x20, clus, reserved_bytes, true)
        : exfat_write_entry_set(fs, parent_clus, parent_no_chain, parent_len, basename, 0x20, clus, reserved_bytes, true, grow_path);
    if (!ok) { bitmap_free_run(fs, clus, need); return false; }

    // Старые данные освобождаем только ПОСЛЕ успешной перезаписи записи —
    // тот же порядок, что в exfat_write_file().
    if (exists && slot.first_cluster >= 2 && slot.data_length > 0) free_slot_data(fs, slot);

    // Проверяем, что запись каталога действительно приняла новый экстент.
    // На железе дважды было так, что открытие/закрытие рапортовали успех, а
    // файл потом читался пустым — значит писали не туда, куда думали.
    {
        ExfatSlot chk;
        if (!exfat_dir_scan(fs, parent_clus, parent_no_chain, parent_len, basename, &chk)
            || !chk.found || chk.first_cluster != clus) {
            bitmap_free_run(fs, clus, need);
            return false;
        }
    }

    out->parent_cluster  = parent_clus;
    out->parent_no_chain = parent_no_chain;
    out->parent_len      = parent_len;

    for (int i = 0; i < 256; i++) out->basename[i] = basename[i];
    out->first_cluster     = clus;
    out->reserved_clusters = need;
    out->length            = 0;
    out->flushed_length    = 0;
    out->active            = true;
    return true;
}

bool exfat_stream_write(EXFAT_Instance* fs, ExfatStream* st, const char* data, uint32_t len) {
    g_exfat_stream_write_calls++;
    if (!st || !st->active || len == 0) return st && st->active;
    uint32_t bpc = EXFAT_SECTOR_SIZE << fs->sectors_per_cluster_shift;
    uint64_t capacity = (uint64_t)st->reserved_clusters * bpc;
    // Молча оборвать запись хуже, чем отказать: вызывающий должен узнать,
    // что зарезервированное место кончилось, а не досчитывать до конца с
    // потерянным хвостом.
    if (st->length + len > capacity) return false;
    if (!write_extent_at(fs, st->first_cluster, st->length, data, len)) return false;
    st->length += len;
    return true;
}

bool exfat_stream_flush(EXFAT_Instance* fs, ExfatStream* st) {
    if (!st || !st->active) return false;
    // Сравнение с flushed_length больше НЕ используется как признак "нечего
    // делать": после открытия в каталоге стоит длина РЕЗЕРВА, а не 0, и
    // совпадение счётчиков ничего не гарантирует. Пишем всегда — операция
    // редкая (раз на закрытие или на явный сброс).
    // Запись каталога ищется ЗАНОВО: кэшировать её позицию нельзя, вместе с
    // ней кэшируется снимок сектора (см. комментарий у ExfatStream).
    ExfatSlot slot;
    if (!exfat_dir_scan(fs, st->parent_cluster, st->parent_no_chain, st->parent_len, st->basename, &slot) || !slot.found) return false;
    if (!exfat_write_entry_set_at(slot.entry_start, st->basename, 0x20, st->first_cluster, st->length, true)) return false;
    st->flushed_length = st->length;
    return true;
}

bool exfat_stream_close(EXFAT_Instance* fs, ExfatStream* st) {
    if (!st || !st->active) return false;
    bool ok = exfat_stream_flush(fs, st);
    // Проверяем, что длина ДЕЙСТВИТЕЛЬНО встала в каталог, а не просто
    // "запись прошла без ошибки". На железе уже дважды было так, что
    // закрытие рапортовало успех, а файл потом читался пустым — молчаливое
    // расхождение хуже честного отказа.
    if (ok) {
        ExfatSlot chk;
        if (!exfat_dir_scan(fs, st->parent_cluster, st->parent_no_chain, st->parent_len, st->basename, &chk)
            || !chk.found || chk.data_length != st->length) {
            ok = false;
        }
    }
    // Лишние зарезервированные кластеры возвращаем в битмап: иначе журнал,
    // открытый "с запасом на гигабайт", навсегда съедал бы этот гигабайт.
    uint32_t bpc = EXFAT_SECTOR_SIZE << fs->sectors_per_cluster_shift;
    uint32_t used = (uint32_t)((st->length + bpc - 1) / bpc);
    if (used < st->reserved_clusters) {
        bitmap_free_run(fs, st->first_cluster + used, st->reserved_clusters - used);
    }
    st->active = false;
    file_loc_invalidate();
    return ok;
}

bool exfat_mkdir(EXFAT_Instance* fs, const char* path, bool* out_existed) {
    file_loc_invalidate(); // новый каталог — новая запись в родителе (см. FileLocCache)
    if (out_existed) *out_existed = false;
    char basename[256]; // issuse.txt №42
    uint32_t parent_clus = exfat_resolve_parent(fs, path, basename);
    if (parent_clus == 0xFFFFFFFF || basename[0] == '\0') return false;

    bool parent_no_chain; uint64_t parent_len;
    resolve_dir_extent(fs, parent_clus, &parent_no_chain, &parent_len);

    ExfatSlot existing;
    if (exfat_dir_scan(fs, parent_clus, parent_no_chain, parent_len, basename, &existing) && existing.found) {
        if (out_existed) *out_existed = true;
        return false; // уже существует
    }

    uint32_t new_clus = bitmap_alloc_run(fs, 1);
    if (new_clus == 0) return false;

    // Новый кластер обнуляем целиком — валидный пустой каталог (0x00 =
    // конец) без единой реальной записи. В отличие от FAT32, "."/".." не нужны.
    //
    // НАЙДЕНО НА ЖИВОМ ЖЕЛЕЗЕ (Milestone 10, USB) — тот же класс задержки,
    // что уже чинили для hardware_emmc_read/write (см. blk_driver.cpp,
    // "раньше здесь был цикл из отдельных CMD17/24 на КАЖДЫЙ сектор"):
    // по СЕКТОРУ за раз на кластер в 128КБ (типичный для macOS-
    // отформатированных exFAT-накопителей от 32ГБ, см. ROADMAP.md) — это
    // 256 отдельных SCSI WRITE(10) round-trip'ов через USB bulk-эндпоинты
    // подряд, и `mkdir` выглядел зависшим (не был — просто очень медленный).
    // write_blocks() у ОБОИХ бэкендов (hardware_emmc_write/hardware_usb_write)
    // и так уже поддерживает count>1 за вызов (see USB_MAX_SECTORS_PER_IO=8
    // в usb_driver.cpp — тот же лимит, что здесь) — просто не
    // использовался экфат-уровнем. batch по 8 секторов (4КБ) — на порядок
    // меньше round-trip'ов.
    uint32_t sectors_per_cluster = 1u << fs->sectors_per_cluster_shift;
    static char zero_buf[512 * 8] = {0};
    uint32_t sec = cluster_to_sector(fs, new_clus);
    uint32_t remaining = sectors_per_cluster;
    while (remaining > 0) {
        uint32_t chunk = exfat_local_chunk(fs, remaining); // zero_buf локальный
        ExfatIoTagScope io_tag_25(EXFAT_IO_ENTRY_WRITE); // issuse.txt №63: ставим и ВОЗВРАЩАЕМ
        if (!fs->write_blocks(sec, chunk, zero_buf)) { bitmap_free_run(fs, new_clus, 1); return false; }
        sec += chunk;
        remaining -= chunk;
    }

    // DataLength = размер РЕАЛЬНО аллоцированного экстента (1 кластер), а не
    // 0 — иначе DirCursor решит, что у каталога 0 валидных кластеров
    // (ceil(0/bpc)=0), хотя кластер реально выделен и обнулён.
    uint32_t bpc = EXFAT_SECTOR_SIZE << fs->sectors_per_cluster_shift;
    char dir_path[256]; // issuse.txt №61 — см. тот же приём в exfat_create_file
    const char* grow_path = exfat_dir_path_of(fs, path, dir_path, sizeof(dir_path)) ? dir_path : nullptr;
    if (!exfat_write_entry_set(fs, parent_clus, parent_no_chain, parent_len, basename, 0x10 /* DIRECTORY */, new_clus, bpc, true, grow_path)) {
        bitmap_free_run(fs, new_clus, 1);
        return false;
    }
    return true;
}

bool exfat_delete_file(EXFAT_Instance* fs, const char* path) {
    file_loc_invalidate(); // удаление освобождает кластеры, кэш стал бы указывать в никуда (см. FileLocCache)
    char basename[256]; // issuse.txt №42
    uint32_t parent_clus = exfat_resolve_parent(fs, path, basename);
    if (parent_clus == 0xFFFFFFFF || basename[0] == '\0') return false;

    bool parent_no_chain; uint64_t parent_len;
    resolve_dir_extent(fs, parent_clus, &parent_no_chain, &parent_len);

    ExfatSlot slot;
    // allow_suspect=true: испорченную запись обязано быть чем убрать, иначе
    // она висит в каталоге навсегда (обычный поиск её не отдаёт).
    if (!exfat_dir_scan(fs, parent_clus, parent_no_chain, parent_len, basename, &slot, true) || !slot.found) return false;

    if (slot.suspect != EXFAT_SUSPECT_OK) {
        // Данные такой записи НЕ освобождаем: её FirstCluster/DataLength не
        // прошли проверку, и освобождение по ним вернуло бы в свободные
        // кластеры ЧУЖОГО файла. Имя убираем, место подберёт fsck — он
        // считает достижимость по всему тому, а не по одной записи.
        if (!exfat_mark_entry_deleted(slot.entry_start, slot.secondary_count)) return false;
        g_exfat_log_space_leak = true;
        return true;
    }

    // ПОРЯДОК КРИТИЧЕН И ВЫБРАН ТАК СОЗНАТЕЛЬНО.
    // 1) СНАЧАЛА убираем ИМЯ — это фиксация в пространстве имён: с этого
    //    момента файла нет, и никто не может прийти по нему к данным.
    // 2) ПОТОМ возвращаем место. Обрыв питания между шагами оставляет
    //    висящие кластеры — ровно то, что чинит exfat_fsck(), то есть
    //    утечку МЕСТА, а не потерю данных.
    // Обратный порядок (сначала освободить) дал бы на обрыве запись
    // каталога, указывающую на СВОБОДНЫЕ кластеры: их тут же занял бы
    // следующий файл, и два файла поделили бы одни данные — перекрёстная
    // ссылка на живое. Утечка места дешевле порчи данных.
    if (!exfat_mark_entry_deleted(slot.entry_start, slot.secondary_count)) return false;
    // ДО ЭТОЙ ПРАВКИ МЕСТО НЕ ВОЗВРАЩАЛОСЬ ВООБЩЕ (найдено аудитом
    // 2026-11-26): удаление трогало только запись каталога, и `df` показывал
    // место занятым до ручного `fsck`. Комментарий выше в этой же функции
    // при этом утверждал обратное — то есть расхождение кода и описания
    // жило в одном экране текста.
    if (!free_slot_data(fs, slot)) {
        // Место не вернулось — молчать нельзя: снаружи это выглядит как
        // "файл удалён, а диск не освободился". Чинится `fsck`.
        g_exfat_log_space_leak = true;
    }
    return true;
}

bool exfat_rename_file(EXFAT_Instance* fs, const char* old_path, const char* new_path) {
    file_loc_invalidate(); // переименование меняет и имя, и позицию записи (см. FileLocCache)
    char old_basename[64];
    uint32_t old_parent = exfat_resolve_parent(fs, old_path, old_basename);
    if (old_parent == 0xFFFFFFFF || old_basename[0] == '\0') return false;

    bool old_parent_no_chain; uint64_t old_parent_len;
    resolve_dir_extent(fs, old_parent, &old_parent_no_chain, &old_parent_len);

    ExfatSlot slot;
    if (!exfat_dir_scan(fs, old_parent, old_parent_no_chain, old_parent_len, old_basename, &slot) || !slot.found) return false;

    char new_basename[64];
    uint32_t new_parent = exfat_resolve_parent(fs, new_path, new_basename);
    if (new_parent == 0xFFFFFFFF || new_basename[0] == '\0') return false;

    bool new_parent_no_chain; uint64_t new_parent_len;
    resolve_dir_extent(fs, new_parent, &new_parent_no_chain, &new_parent_len);

    // exFAT — одно имя на файл, короткого алиаса нет вообще: переименование
    // всегда единообразно "удалить старый набор записей, записать новый с
    // тем же FirstCluster/DataLength/атрибутами" — проще, чем было в FAT32
    // (там отдельно разбиралось, влезает ли новое имя в 8.3 без LFN).
    ExfatSlot existing;
    if (exfat_dir_scan(fs, new_parent, new_parent_no_chain, new_parent_len, new_basename, &existing) && existing.found) return false;

    // issuse.txt №44: раньше сначала писали НОВУЮ запись, потом удаляли
    // старую — если удаление старой проваливалось (например временный
    // сбой записи), обе записи оставались живыми и указывали на ОДНУ и
    // ту же цепочку кластеров: последующий rm любой из них освободил бы
    // кластеры, на которые всё ещё ссылается уцелевшая запись (активное
    // повреждение при следующем чтении/записи через неё). Меняем порядок:
    // сначала удаляем старую запись, потом пишем новую — при сбое второго
    // шага файл временно "теряется" (запись удалена, новая не создана),
    // но это безопаснее дублирования/алиасинга — кластеры остаются
    // консистентно принадлежащими ровно одной (уже несуществующей) записи,
    // а не двум одновременно.
    if (!exfat_mark_entry_deleted(slot.entry_start, slot.secondary_count)) {
        return false;
    }
    uint16_t attrs = slot.is_dir ? 0x10 : 0x20;
    char new_dir_path[256]; // issuse.txt №61 — каталог НАЗНАЧЕНИЯ тоже может быть полон
    const char* grow_path = exfat_dir_path_of(fs, new_path, new_dir_path, sizeof(new_dir_path)) ? new_dir_path : nullptr;
    return exfat_write_entry_set(fs, new_parent, new_parent_no_chain, new_parent_len, new_basename, attrs, slot.first_cluster, slot.data_length, slot.no_fat_chain, grow_path);
}
