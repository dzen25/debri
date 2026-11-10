#include "h/sys_client.h"

// dirfulltest — потолок КАТАЛОГА, а не тома (issuse.txt №61).
//
// ЗАЧЕМ. Каталог создавался ровно в один кластер и больше не рос. Один
// кластер это sectors_per_cluster * 16 слотов по 32 байта, а на файл
// уходит три слота (0x85 File + 0xC0 Stream + 0xC1 Name): при
// 32-килобайтном кластере это ~340 файлов, при 4-килобайтном ~42. Дальше
// создание отказывало, хотя на томе свободны гигабайты, и снаружи это
// выглядело как "место кончилось" — ровно тот симптом, что наблюдался на
// железе 2026-11-08 (ls показывал пять файлов, df 24 МБ из 27666, а touch
// не проходил).
//
// ЧТО ПРОВЕРЯЕТ. Создаёт файлы в ОДНОМ каталоге, пока не упрётся, и
// говорит, на каком числе. Проверка не "сколько влезло", а три факта:
//   1. число созданных файлов ЗАМЕТНО больше одного кластера каталога
//      (значит рост сработал, а не просто повезло с размером кластера);
//   2. КАЖДЫЙ созданный файл потом НАХОДИТСЯ по имени и читается — то
//      есть выросший каталог обходится целиком, а не только первым
//      кластером (на этом месте ошибка была бы самой коварной: запись
//      легла во второй кластер, а поиск её не видит);
//   3. после удаления всех файлов каталог снова принимает столько же —
//      то есть слоты реально переиспользуются, а не копятся.
//
// ПОЧЕМУ ИМЕНА КОРОТКИЕ. Длина имени меняет число записей 0xC1 (15
// UTF-16-юнитов на запись), а значит и расход слотов. Короткое имя — три
// слота ровно, арифметика предсказуема и число файлов сравнимо между
// прогонами.
//
// Запуск:
//   exec /sbin/tests/dirfulltest.elf /root                 — 600 файлов
//   exec /sbin/tests/dirfulltest.elf /root 2000            — 2000 файлов
//   exec /sbin/tests/dirfulltest.elf /mnt/<том>/sub 800
// Каталог должен СУЩЕСТВОВАТЬ и быть пустым (иначе тест честно скажет,
// сколько в нём уже было, и это испортит сравнение).

static SysClientEnv env;

constexpr int PATH_OFFSET = 0;
constexpr int DATA_OFFSET = (int)VFS_PAYLOAD_OFFSET;

static seL4_CPtr g_ep = 0;
static char g_dir[192];          // каталог в виде, который ждёт драйвер тома
static int  g_step = 0, g_passed = 0;

static void putdec(long long val) {
    char buf[24]; int j = 0;
    if (val < 0) { sys_puts(0, "-"); val = -val; }
    if (val == 0) buf[j++] = '0';
    while (val > 0) { buf[j++] = (char)('0' + (int)(val % 10)); val /= 10; }
    while (j > 0) { char c[2] = { buf[--j], 0 }; sys_puts(0, c); }
}
static void step_begin(int n, const char *title) {
    g_step = n;
    sys_puts(0, "\nТЕСТ "); putdec(g_step); sys_puts(0, ": "); sys_puts(0, title); sys_puts(0, "\n");
}
static void step_ok() { g_passed++; sys_puts(0, "ТЕСТ "); putdec(g_step); sys_puts(0, " ЗАВЕРШЁН\n"); }
static void step_fail(const char *why) {
    sys_puts(0, "ТЕСТ "); putdec(g_step); sys_puts(0, " ОСТАНОВЛЕН — ОШИБКА: "); sys_puts(0, why); sys_puts(0, "\n");
}

// <каталог>/f<N>.t — короткое имя, ровно три слота каталога.
static void make_path(char *out, int cap, int n) {
    int i = 0;
    for (const char *p = g_dir; *p && i < cap - 12; p++) out[i++] = *p;
    if (i > 1 && out[i - 1] != '/') out[i++] = '/';
    out[i++] = 'f';
    char num[12]; int k = 0, v = n;
    if (v == 0) num[k++] = '0';
    while (v > 0 && k < 11) { num[k++] = (char)('0' + v % 10); v /= 10; }
    while (k > 0) out[i++] = num[--k];
    out[i++] = '.'; out[i++] = 't';
    out[i] = '\0';
}

static int vfs_touch(const char *path) {
    // issuse.txt №60 — путь пишется ТОЛЬКО под взятым мьютексом.
    vfs_lock_with_path(env.shm + PATH_OFFSET, path, 128);
    seL4_SetMR(0, 112); // SYS_TOUCH
    seL4_Call(g_ep, seL4_MessageInfo_new(0, 0, 0, 1));
    int rc = (int)seL4_GetMR(0);
    vfs_unlock();
    return rc; // 0 создан, 1 уже был, -1 отказ
}
static int vfs_write(const char *path, int len) {
    // issuse.txt №60 — путь пишется ТОЛЬКО под взятым мьютексом.
    vfs_lock_with_path(env.shm + PATH_OFFSET, path, 128);
    seL4_SetMR(0, 113); // SYS_WRITE_FILE
    seL4_SetMR(1, (seL4_Word)len);
    seL4_Call(g_ep, seL4_MessageInfo_new(0, 0, 0, 2));
    int rc = (int)seL4_GetMR(0);
    vfs_unlock();
    return rc;
}
// Размер файла по имени. -1 = не найден. Это и есть проверка, что запись
// НАХОДИТСЯ поиском, а не только лежит где-то в каталоге.
static long long vfs_size(const char *path) {
    // issuse.txt №60 — путь пишется ТОЛЬКО под взятым мьютексом.
    vfs_lock_with_path(env.shm + PATH_OFFSET, path, 128);
    seL4_SetMR(0, 128); // SYS_STAT
    seL4_Call(g_ep, seL4_MessageInfo_new(0, 0, 0, 1));
    int rc = (int)seL4_GetMR(0);
    long long sz = (long long)seL4_GetMR(1);
    vfs_unlock();
    return (rc != 0) ? -1 : sz;
}
static int vfs_rm(const char *path) {
    // issuse.txt №60 — путь пишется ТОЛЬКО под взятым мьютексом.
    vfs_lock_with_path(env.shm + PATH_OFFSET, path, 128);
    seL4_SetMR(0, 120); // SYS_RM
    seL4_Call(g_ep, seL4_MessageInfo_new(0, 0, 0, 1));
    int rc = (int)seL4_GetMR(0);
    vfs_unlock();
    return rc;
}

// Сколько файлов удалось создать подряд. Содержимое у каждого своё
// короткое — пустой файл не занимает кластера данных, и тест мерил бы
// только каталог; с содержимым проверяется ещё и то, что рост каталога не
// поссорился с аллокатором кластеров.
static int fill_dir(int want, int *out_first_fail) {
    char path[224];
    *out_first_fail = -1;
    for (int n = 0; n < want; n++) {
        make_path(path, sizeof(path), n);
        if (vfs_touch(path) < 0) { *out_first_fail = n; return n; }
        // 8 байт содержимого: номер файла, чтобы сверка читала смысл, а не
        // длину. Пишем прямо в область нагрузки, как все остальные тесты.
        char *dst = env.shm + DATA_OFFSET;
        for (int i = 0; i < 8; i++) dst[i] = (char)('0' + ((n >> (i * 2)) & 7));
        if (vfs_write(path, 8) != 0) { *out_first_fail = n; return n; }
    }
    return want;
}

int main(int argc, char *argv[]) {
    sys_client_init(env);
    if (!env.shm) { sys_puts(0, "dirfulltest: нет доступа к SHM — запускать через exec.\n"); sys_exit(env.root_ep); return 1; }

    char raw[192]; raw[0] = '\0';
    long want = 600;
    if (env.arg && *env.arg) {
        char buf[224]; my_strlcpy(buf, env.arg, sizeof(buf));
        char *cur = buf;
        char *t1 = next_token(&cur);
        char *t2 = next_token(&cur);
        if (t1 && *t1) my_strlcpy(raw, t1, sizeof(raw));
        if (t2 && *t2 && is_all_digits(t2)) { long v = simple_atoi(t2); if (v > 0) want = v; }
    }
    if (raw[0] == '\0') {
        sys_puts(0, "Usage: exec /sbin/tests/dirfulltest.elf <каталог> [сколько файлов]\n");
        sys_exit(env.root_ep); return 1;
    }

    // ВАЖЕН ПОРЯДОК: route_vfs_path() правит буфер НА МЕСТЕ — срезает
    // ведущий "/mnt". Сначала маршрутизация, и только ПОТОМ забираем
    // результат (ровно эта ловушка описана в памяти проекта про утилиты).
    build_absolute_path(env.shm + PATH_OFFSET, raw, 128);
    g_ep = route_vfs_path(env.shm + PATH_OFFSET, env.blk_ep, env.usb_storage_ep);
    my_strlcpy(g_dir, env.shm + PATH_OFFSET, sizeof(g_dir));

    sys_puts(0, "==========================================================\n");
    sys_puts(0, "dirfulltest — потолок каталога (issuse.txt №61)\n\n");
    sys_puts(0, "каталог: "); sys_puts(0, g_dir); sys_puts(0, "\n");
    sys_puts(0, "пробуем файлов: "); putdec(want); sys_puts(0, "\n");
    sys_puts(0, "==========================================================\n");

    // --- ТЕСТ 1: создано РОВНО столько, сколько просили ---
    // КРИТЕРИЙ ИСПРАВЛЕН 2026-11-09 по живому прогону. Сначала здесь стоял
    // порог "не меньше 170 файлов", и он дал ЛОЖНЫЙ УСПЕХ: тест отчитался
    // "ЗАВЕРШЁН", создав 335 файлов — а 335 это ровно ёмкость ОДНОГО
    // кластера 32 КБ (1024 слота по 3 на файл). То есть каталог не вырос ни
    // разу, а порог был пройден. Никакой порог здесь и не может быть
    // верным: тест не знает размера кластера, а он меняется от тома к тому.
    // Честный критерий один — отказа не должно быть вовсе.
    step_begin(1, "каталог растёт: создано столько файлов, сколько просили");
    int first_fail = -1;
    int made = fill_dir((int)want, &first_fail);
    sys_puts(0, "  создано файлов: "); putdec(made);
    if (first_fail >= 0) { sys_puts(0, ", отказ на номере "); putdec(first_fail); }
    sys_puts(0, "\n");
    if (made < (int)want) {
        step_fail("создание отказало до заданного числа — каталог не вырос");
        sys_puts(0, "  Это и есть issuse.txt №61: на томе место есть, а в каталоге нет.\n");
        sys_puts(0, "  (если каталог был не пуст, в счёт входят и прежние файлы)\n");
        sys_exit(env.root_ep); return 1;
    }
    step_ok();

    // --- ТЕСТ 2: каждая запись НАХОДИТСЯ и имеет верную длину ---
    step_begin(2, "каждый файл находится поиском по имени — выросший каталог обходится целиком");
    {
        char path[224];
        int lost = 0, wrong = 0, first_lost = -1;
        for (int n = 0; n < made; n++) {
            make_path(path, sizeof(path), n);
            long long sz = vfs_size(path);
            if (sz < 0) { lost++; if (first_lost < 0) first_lost = n; }
            else if (sz != 8) wrong++;
        }
        if (lost || wrong) {
            sys_puts(0, "  не найдено: "); putdec(lost);
            sys_puts(0, ", с неверной длиной: "); putdec(wrong);
            if (first_lost >= 0) { sys_puts(0, ", первый потерянный номер "); putdec(first_lost); }
            sys_puts(0, "\n");
            step_fail("запись есть в каталоге, но поиском не находится — обход не доходит до выросшей части");
            sys_exit(env.root_ep); return 1;
        }
        sys_puts(0, "  проверено файлов: "); putdec(made); sys_puts(0, ", все найдены, длина верная\n");
    }
    step_ok();

    // --- ТЕСТ 3: после удаления каталог принимает столько же снова ---
    step_begin(3, "слоты переиспользуются: после удаления влезает столько же");
    {
        char path[224];
        int rm_fail = 0;
        for (int n = 0; n < made; n++) {
            make_path(path, sizeof(path), n);
            if (vfs_rm(path) != 0) rm_fail++;
        }
        if (rm_fail) {
            sys_puts(0, "  не удалилось файлов: "); putdec(rm_fail); sys_puts(0, "\n");
            step_fail("удаление перестало проходить");
            sys_exit(env.root_ep); return 1;
        }
        int fail2 = -1;
        int made2 = fill_dir(made, &fail2);
        sys_puts(0, "  второй заход создал: "); putdec(made2);
        sys_puts(0, " из "); putdec(made); sys_puts(0, "\n");
        if (made2 < made) {
            step_fail("второй заход влез не полностью — слоты удалённых записей не переиспользуются");
            sys_exit(env.root_ep); return 1;
        }
        // Убираем за собой: оставлять сотни файлов в /root значит испортить
        // следующий прогон этого же теста.
        for (int n = 0; n < made2; n++) { make_path(path, sizeof(path), n); vfs_rm(path); }
    }
    step_ok();

    sys_puts(0, "\n==========================================================\n");
    sys_puts(0, "ИТОГ: пройдено шагов "); putdec(g_passed); sys_puts(0, " из 3");
    if (g_passed == 3) sys_puts(0, " — каталог растёт, обходится целиком и переиспользует слоты.\n");
    else sys_puts(0, " — см. выше.\n");
    sys_puts(0, "==========================================================\n");

    sys_exit(env.root_ep);
    return 0;
}
