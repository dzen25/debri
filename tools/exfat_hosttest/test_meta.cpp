// test_meta.cpp — ХОСТОВОЙ тест строгой проверки метаданных exFAT.
//
// ЗАЧЕМ ОН ЕСТЬ. Проверка (issuse.txt №81) срабатывает только на
// ИСПОРЧЕННОЙ записи каталога. Испортить её с платы нечем: сырого доступа к
// секторам у процессов нет. Поэтому ни один прогон на железе этот код не
// исполнял — и переполнение буфера в нём (issuse.txt №84) нашлось
// перечитыванием дифа, а не тестом. Так быть не должно.
//
// ЧТО ЗДЕСЬ ВАЖНО: берётся НАСТОЯЩИЙ src/exfat.cpp (через #include, чтобы
// видеть статические функции), а не его пересказ. Запись каталога создаётся
// НАСТОЯЩИМ писателем exfat_write_entry_set_at — то есть заодно проверяется
// согласие писателя и разбора по контрольной сумме набора. Том — массив в
// памяти; геометрия выставляется руками, монтирование не нужно.
//
// Сборка и запуск: ./run.sh
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "exfat.cpp"   // настоящий файл драйвера, не копия

// --- том в памяти ---
static const uint32_t DISK_SECTORS = 4096;
static uint8_t g_disk[DISK_SECTORS * 512];

static bool disk_read(uint32_t sector, uint32_t count, void* buf) {
    if (sector + count > DISK_SECTORS) return false;
    memcpy(buf, g_disk + (size_t)sector * 512, (size_t)count * 512);
    return true;
}
static bool disk_write(uint32_t sector, uint32_t count, const void* buf) {
    if (sector + count > DISK_SECTORS) return false;
    memcpy(g_disk + (size_t)sector * 512, buf, (size_t)count * 512);
    return true;
}

static EXFAT_Instance g_fs;
static const uint32_t SPC_SHIFT = 3;              // 8 секторов = 4096 Б на кластер
static const uint32_t HEAP      = 64;             // начало кучи кластеров
static const uint32_t CLUSTERS  = 256;
static const uint32_t DIR_CLUS  = 2;              // каталог для опытов
static uint32_t dir_sector(void) { return HEAP + (DIR_CLUS - 2) * (1u << SPC_SHIFT); }
static uint32_t bpc(void) { return 512u << SPC_SHIFT; }

static void fs_setup(void) {
    memset(g_disk, 0, sizeof(g_disk));
    g_fs = EXFAT_Instance{};
    g_fs.read_blocks  = disk_read;
    g_fs.write_blocks = disk_write;
    g_fs.max_sectors_per_io = 8;
    g_fs.fat_offset_sectors = 8;
    g_fs.fat_length_sectors = 8;
    g_fs.cluster_heap_offset = HEAP;
    g_fs.cluster_count = CLUSTERS;
    g_fs.sectors_per_cluster_shift = (uint8_t)SPC_SHIFT;
    g_fs.root_cluster = DIR_CLUS;
    g_fs.current_dir_cluster = DIR_CLUS;
    // Состояние глобальных кэшей драйвера между опытами обнуляем: иначе
    // прошлый опыт подсказывал бы следующему.
    file_loc_invalidate();
    g_tail.dirty = false; g_tail.fs = nullptr;
    g_exfat_bad_entry_sets = 0;
    g_dir_extent_cache.fs = nullptr;
    g_extent_cache_first_cluster = 0;
}

static void dir_cursor_at_slot0(DirCursor* c) {
    // no_fat_chain=true и длина в один кластер: обход не уйдёт в FAT.
    dir_cursor_init(c, &g_fs, DIR_CLUS, true, bpc());
}

// Контрольная сумма набора записей — СВОЯ реализация, по спецификации.
// Нужна именно отдельная: иначе тест брал бы ту же функцию, что проверяет,
// и согласие было бы тавтологией.
static uint16_t set_checksum(const uint8_t* entries, int total_entries) {
    uint16_t sum = 0;
    for (int i = 0; i < total_entries * 32; i++) {
        if (i == 2 || i == 3) continue;
        sum = (uint16_t)(((sum & 1) ? 0x8000 : 0) + (sum >> 1) + entries[i]);
    }
    return sum;
}

static int g_pass = 0, g_fail = 0;
static void ok(const char* what) { g_pass++; printf("  ПРОШЛО: %s\n", what); }
static void no(const char* what, const char* detail) {
    g_fail++; printf("  НЕ ПРОШЛО: %s%s%s\n", what, detail ? " — " : "", detail ? detail : "");
}

// Создаёт в каталоге валидный набор записей и возвращает число записей.
static int make_entry(const char* name, uint16_t attrs, uint32_t first_clus,
                      uint64_t len, bool no_chain) {
    DirCursor c; dir_cursor_at_slot0(&c);
    if (!exfat_write_entry_set_at(c, name, attrs, first_clus, len, no_chain)) {
        no("писатель не смог создать запись", name);
        return 0;
    }
    int units = 0; { uint16_t u[EXFAT_NAME_MAX_UNITS]; units = utf8_to_utf16(name, u, EXFAT_NAME_MAX_UNITS); }
    return 2 + (units + 14) / 15;
}

// Правит байт в наборе и ПЕРЕСЧИТЫВАЕТ сумму — так проверяется именно та
// проверка, которую мы целим, а не сумма (она сработала бы первой).
static void patch(int entry, int off, const uint8_t* val, int n, int total_entries, bool fix_sum) {
    uint8_t sec[512];
    disk_read(dir_sector(), 1, sec);
    memcpy(sec + entry * 32 + off, val, n);
    if (fix_sum) {
        uint16_t s = set_checksum(sec, total_entries);
        sec[2] = (uint8_t)(s & 0xFF);
        sec[3] = (uint8_t)(s >> 8);
    }
    disk_write(dir_sector(), 1, sec);
}

static bool parse_first(ExfatDirEntry* out) {
    DirCursor c; dir_cursor_at_slot0(&c);
    return exfat_next_dir_entry(&c, out);
}

static void expect_suspect(const char* what, uint8_t want) {
    ExfatDirEntry e;
    if (!parse_first(&e) || !e.got_entry) {
        if (want == 0xFF) { ok(what); return; }   // 0xFF = запись вообще не должна отдаться
        no(what, "запись не разобралась вовсе");
        return;
    }
    if (want == 0xFF) { no(what, "запись отдалась, хотя не должна была"); return; }
    if (e.suspect == want) ok(what);
    else { char d[64]; snprintf(d, sizeof(d), "suspect=%u, ждали %u", e.suspect, want); no(what, d); }
}

int main(void) {
    printf("\nТЕСТ 1: валидная запись проходит разбор\n");
    fs_setup();
    int n = make_entry("test.txt", 0x20, 10, 1000, true);
    if (n) {
        ExfatDirEntry e;
        if (parse_first(&e) && e.got_entry && e.suspect == EXFAT_SUSPECT_OK
            && strcmp(e.name, "test.txt") == 0 && e.data_length == 1000 && e.first_cluster == 10) {
            ok("имя, длина, кластер и suspect=OK");
        } else {
            no("валидная запись не разобралась как валидная", e.name);
        }
        // Писатель и разбор согласны по сумме — иначе на здоровом томе всё
        // стало бы "битым" (ровно тот риск, который проверялся на железе).
        uint8_t sec[512]; disk_read(dir_sector(), 1, sec);
        uint16_t stored = (uint16_t)(sec[2] | (sec[3] << 8));
        if (stored == set_checksum(sec, n)) ok("SetChecksum писателя совпал с независимым расчётом");
        else no("SetChecksum писателя не совпал с расчётом по спецификации", nullptr);
    }
    printf("ТЕСТ 1 ЗАВЕРШЁН\n");

    printf("\nТЕСТ 2: каждая проверка ловит свою порчу\n");
    // (а) порча байта имени без правки суммы -> сумма
    fs_setup(); n = make_entry("test.txt", 0x20, 10, 1000, true);
    { uint8_t b = 'X'; patch(2, 4, &b, 1, n, false); }
    expect_suspect("битый байт имени -> сумма не сошлась", EXFAT_SUSPECT_CHECKSUM);

    // (б) NameLength не бьётся с числом записей 0xC1 (сумму правим)
    fs_setup(); n = make_entry("test.txt", 0x20, 10, 1000, true);
    { uint8_t b = 200; patch(1, 3, &b, 1, n, true); }
    expect_suspect("NameLength 200 при одной записи имени", EXFAT_SUSPECT_NAMELEN);

    // (в) непустая длина при FirstCluster=0
    fs_setup(); n = make_entry("test.txt", 0x20, 10, 1000, true);
    { uint8_t z[4] = {0,0,0,0}; patch(1, 20, z, 4, n, true); }
    expect_suspect("длина 1000 при FirstCluster=0", EXFAT_SUSPECT_CLUSTER);

    // (г) FirstCluster за пределами кучи
    fs_setup(); n = make_entry("test.txt", 0x20, 10, 1000, true);
    { uint32_t far = CLUSTERS + 50; patch(1, 20, (uint8_t*)&far, 4, n, true); }
    expect_suspect("FirstCluster вне кучи", EXFAT_SUSPECT_CLUSTER);

    // (д) смежный пробег по длине выходит за том
    fs_setup(); n = make_entry("test.txt", 0x20, 250, 1000, true);
    { uint64_t huge = (uint64_t)bpc() * 100; patch(1, 24, (uint8_t*)&huge, 8, n, true); }
    expect_suspect("пробег от кластера 250 на 100 кластеров", EXFAT_SUSPECT_EXTENT);

    // (е) каталог с длиной, не кратной кластеру
    fs_setup(); n = make_entry("dir", 0x10, 10, bpc(), true);
    { uint64_t odd = bpc() + 7; patch(1, 24, (uint8_t*)&odd, 8, n, true); }
    expect_suspect("длина каталога не кратна кластеру", EXFAT_SUSPECT_DIRLEN);

    // (ж) SecondaryCount-мусор: набор не разбирается вовсе
    fs_setup(); n = make_entry("test.txt", 0x20, 10, 1000, true);
    { uint8_t b = 30; patch(0, 1, &b, 1, n, true); }
    expect_suspect("SecondaryCount=30", 0xFF);
    if (g_exfat_bad_entry_sets == 1) ok("неразобранный набор посчитан (bad_entry_sets=1)");
    else { char d[64]; snprintf(d, sizeof(d), "bad_entry_sets=%u", g_exfat_bad_entry_sets); no("набор не посчитан", d); }

    // (з) пропала запись 0xC0
    fs_setup(); n = make_entry("test.txt", 0x20, 10, 1000, true);
    { uint8_t b = 0x00; patch(1, 0, &b, 1, n, true); }
    expect_suspect("нет записи 0xC0", 0xFF);
    printf("ТЕСТ 2 ЗАВЕРШЁН\n");

    printf("\nТЕСТ 3: подозрительную запись поиск не отдаёт, а удаление находит\n");
    fs_setup(); n = make_entry("test.txt", 0x20, 10, 1000, true);
    // Портим САМО ПОЛЕ СУММЫ, а не имя. Первая версия теста меняла байт
    // имени — и запись честно перестала находиться по "test.txt", то есть
    // тест проверял не то, что хотел. Поиск ведётся ПО ИМЕНИ, поэтому порча
    // для этой проверки обязана имя сохранять.
    { uint8_t wrong[2] = {0xDE, 0xAD}; patch(0, 2, wrong, 2, n, false); }
    {
        ExfatSlot slot;
        bool found_plain = exfat_dir_scan(&g_fs, DIR_CLUS, true, bpc(), "test.txt", &slot);
        if (!found_plain) ok("обычный поиск битую запись не отдал");
        else no("обычный поиск отдал битую запись — её можно открыть", nullptr);
        bool found_any = exfat_dir_scan(&g_fs, DIR_CLUS, true, bpc(), "test.txt", &slot, true);
        if (found_any && slot.suspect == EXFAT_SUSPECT_CHECKSUM) ok("с allow_suspect находится, код порчи передан");
        else no("с allow_suspect не нашлась — убрать её было бы нечем", nullptr);
    }
    printf("ТЕСТ 3 ЗАВЕРШЁН\n");

    printf("\nТЕСТ 4: метка для ls не переполняет буфер (issuse.txt №84)\n");
    {
        bool fits = true, guarded = true;
        for (uint8_t code = 0; code <= 7; code++) {
            char buf[64];
            memset(buf, 0x7F, sizeof(buf));
            int len = exfat_fmt_suspect(code, buf, 48);
            if (len >= 48) fits = false;
            if (buf[len] != '\0') fits = false;
            for (int i = 48; i < 64; i++) if (buf[i] != 0x7F) guarded = false; // за пределами cap не трогали
        }
        if (fits) ok("все метки влезают в 48 байт и завершены нулём");
        else no("метка не влезла в 48 байт", nullptr);
        if (guarded) ok("за пределы cap функция не пишет");
        else no("функция вышла за cap", nullptr);
        // Главная регрессия: маленький буфер обязан УРЕЗАТЬ, а не портить стек.
        char small[64];
        memset(small, 0x7F, sizeof(small));
        int len = exfat_fmt_suspect(EXFAT_SUSPECT_CLUSTER, small, 10);
        bool trimmed = (len == 9 && small[9] == '\0');
        bool intact = true;
        for (int i = 10; i < 64; i++) if (small[i] != 0x7F) intact = false;
        if (trimmed && intact) ok("при cap=10 метка урезана, память за буфером цела");
        else no("при cap=10 функция вышла за буфер", nullptr);
    }
    printf("ТЕСТ 4 ЗАВЕРШЁН\n");

    printf("\n=== СВОДКА: прошло %d, не прошло %d ===\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
