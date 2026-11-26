#include "h/sys_client.h"

// fsfuzz — фаззинг операций с каталогами и цепочками кластеров
// (просьба пользователя 2026-11-26, четвёртый пункт списка надёжности ФС).
//
// ЧЕМ ЭТО ОТЛИЧАЕТСЯ ОТ ОСТАЛЬНЫХ ТЕСТОВ ХРАНИЛИЩА. logtest меряет поток в
// ОДИН файл, dirfulltest упирается в потолок ОДНОГО каталога, plosstest
// режет питание. Здесь — СМЕСЬ операций в случайном порядке: создание,
// дописывание, удаление, переименование, подкаталоги. Именно смесь ломает
// то, что по одиночке работает: кэш места файла (FileLocCache), резерв
// кластеров под дописывание, переиспользование слотов каталога, перенос
// файла на новый экстент. Порядок, который человек руками не наберёт.
//
// ЧТО СЧИТАЕТСЯ ОТКАЗОМ. Тест держит СВОЮ модель тома (какие файлы есть и
// какой у каждого размер) и сверяет с ней систему:
//   1. stat каждого живого файла обязан дать размер из модели — иначе
//      операция над одним файлом тронула другой;
//   2. содержимое читается по правилу (байт = f(метка, смещение)), значит
//      любая перестановка/подмена кластеров видна в первом же несовпадении;
//   3. удалённого файла stat НЕ находит, а переименованный находится ТОЛЬКО
//      по новому имени;
//   4. fsck обязан быть чист: ни перекрёстных ссылок, ни ссылок на
//      свободные кластеры, ни расхождений длины, ни битых записей.
// Любое расхождение — ОСТАНОВЛЕН с указанием файла, ожидания и факта.
// Молчаливое "наверное нормально" здесь запрещено: тест, который не умеет
// падать, проверяет только сам себя.
//
// Запуск:
//   exec /sbin/tests/fsfuzz.elf /root/fz            — 300 операций, зерно 1
//   exec /sbin/tests/fsfuzz.elf /root/fz 1000 7     — 1000 операций, зерно 7
// Каталог создаётся сам. Зерно печатается — прогон воспроизводим.

static SysClientEnv env;

constexpr int PATH_OFFSET  = 0;
constexpr int PATH2_OFFSET = 128;            // второй путь для SYS_RENAME
constexpr int DATA_OFFSET  = (int)VFS_PAYLOAD_OFFSET;
constexpr int SLOTS        = 24;             // имён в работе
constexpr int SUBDIRS      = 3;              // d0..d2, создаются один раз
constexpr uint32_t MAX_CHUNK = 1500;         // за одно дописывание
constexpr uint32_t VERIFY_CHUNK = 2048;      // за одно чтение при сверке

static seL4_CPtr g_ep = 0;
static char g_dir[160];
static int  g_step = 0;
static char g_buf[VERIFY_CHUNK];

struct Slot {
    bool used;
    uint8_t tag;      // метка содержимого: ПЕРЕЕЗЖАЕТ при переименовании
    uint32_t len;
    int dir;          // -1 = в самом каталоге, иначе номер подкаталога
};
static Slot g_slot[SLOTS];
static uint32_t g_rnd = 1;

static uint32_t rnd(void) { g_rnd = g_rnd * 1103515245u + 12345u; return (g_rnd >> 8); }

static void putdec(long long val) {
    char b[24]; int j = 0;
    if (val < 0) { sys_puts(0, "-"); val = -val; }
    if (val == 0) b[j++] = '0';
    while (val > 0) { b[j++] = (char)('0' + (int)(val % 10)); val /= 10; }
    while (j > 0) { char c[2] = { b[--j], 0 }; sys_puts(0, c); }
}
static void step_begin(int n, const char *title) {
    g_step = n;
    sys_puts(0, "\nТЕСТ "); putdec(g_step); sys_puts(0, ": "); sys_puts(0, title); sys_puts(0, "\n");
}
static void step_ok(void) { sys_puts(0, "ТЕСТ "); putdec(g_step); sys_puts(0, " ЗАВЕРШЁН\n"); }
static void step_fail(const char *why) {
    sys_puts(0, "ТЕСТ "); putdec(g_step); sys_puts(0, " ОСТАНОВЛЕН — ОШИБКА: ");
    sys_puts(0, why); sys_puts(0, "\n");
}

// <каталог>[/dK]/fN — короткое имя, ровно три слота записи каталога.
static void make_path(char *out, int cap, int slot, int dir) {
    int i = 0;
    for (const char *p = g_dir; *p && i < cap - 20; p++) out[i++] = *p;
    if (i > 1 && out[i - 1] != '/') out[i++] = '/';
    if (dir >= 0) { out[i++] = 'd'; out[i++] = (char)('0' + dir); out[i++] = '/'; }
    out[i++] = 'f';
    if (slot >= 10) out[i++] = (char)('0' + slot / 10);
    out[i++] = (char)('0' + slot % 10);
    out[i] = '\0';
}
static void make_dir_path(char *out, int cap, int dir) {
    int i = 0;
    for (const char *p = g_dir; *p && i < cap - 8; p++) out[i++] = *p;
    if (i > 1 && out[i - 1] != '/') out[i++] = '/';
    out[i++] = 'd'; out[i++] = (char)('0' + dir);
    out[i] = '\0';
}
// Содержимое задаётся правилом, а не хранится: любая подмена кластера или
// сдвиг внутри файла даёт несовпадение уже на первом байте куска.
static inline char byte_of(uint8_t tag, uint32_t off) {
    return (char)('A' + (uint32_t)((tag * 13u + off * 7u) % 26u));
}

static int vfs1(int cmd, const char *path) { // команда с одним путём
    vfs_lock_with_path(env.shm + PATH_OFFSET, path, 128);
    seL4_SetMR(0, cmd);
    seL4_Call(g_ep, seL4_MessageInfo_new(0, 0, 0, 1));
    int rc = (int)seL4_GetMR(0);
    vfs_unlock();
    return rc;
}
static int vfs_mkdir(const char *path) { return vfs1(117, path); }
static int vfs_touch(const char *path) { return vfs1(112, path); }
static int vfs_rm(const char *path)    { return vfs1(120, path); }

static long long vfs_size(const char *path, bool *out_is_dir) {
    vfs_lock_with_path(env.shm + PATH_OFFSET, path, 128);
    seL4_SetMR(0, 128); // SYS_STAT
    seL4_Call(g_ep, seL4_MessageInfo_new(0, 0, 0, 1));
    int rc = (int)seL4_GetMR(0);
    long long sz = (long long)seL4_GetMR(1);
    if (out_is_dir) *out_is_dir = seL4_GetMR(2) != 0;
    vfs_unlock();
    return (rc != 0) ? -1 : sz;
}
static int vfs_write(const char *path, uint8_t tag, uint32_t len) {
    vfs_lock_with_path(env.shm + PATH_OFFSET, path, 128);
    for (uint32_t i = 0; i < len; i++) env.shm[DATA_OFFSET + i] = byte_of(tag, i);
    seL4_SetMR(0, 113); // SYS_WRITE_FILE
    seL4_SetMR(1, (seL4_Word)len);
    seL4_Call(g_ep, seL4_MessageInfo_new(0, 0, 0, 2));
    int rc = (int)seL4_GetMR(0);
    vfs_unlock();
    return rc;
}
static int vfs_append(const char *path, uint8_t tag, uint32_t from, uint32_t len) {
    vfs_lock_with_path(env.shm + PATH_OFFSET, path, 128);
    for (uint32_t i = 0; i < len; i++) env.shm[DATA_OFFSET + i] = byte_of(tag, from + i);
    seL4_SetMR(0, 121); // SYS_APPEND_FILE
    seL4_SetMR(1, (seL4_Word)len);
    seL4_Call(g_ep, seL4_MessageInfo_new(0, 0, 0, 2));
    int rc = (int)seL4_GetMR(0);
    vfs_unlock();
    return rc;
}
static int vfs_rename(const char *old_p, const char *new_p) {
    vfs_lock_with_path(env.shm + PATH_OFFSET, old_p, 128);
    my_strlcpy(env.shm + PATH2_OFFSET, new_p, 128);
    seL4_SetMR(0, 116); // SYS_RENAME
    seL4_Call(g_ep, seL4_MessageInfo_new(0, 0, 0, 1));
    int rc = (int)seL4_GetMR(0);
    vfs_unlock();
    return rc;
}
// Кусок по смещению: число прочитанных байт, 0 = конец, -1 = отказ.
static int vfs_read_at(const char *path, uint64_t offset, uint32_t want) {
    vfs_lock_with_path(env.shm + PATH_OFFSET, path, 128);
    seL4_SetMR(0, 119); // SYS_READ_FILE
    seL4_SetMR(1, (seL4_Word)offset);
    seL4_Call(g_ep, seL4_MessageInfo_new(0, 0, 0, 2));
    int rc = (int)seL4_GetMR(0);
    int got = (int)seL4_GetMR(1);
    if (rc == 0 && got > 0) {
        if ((uint32_t)got > want) got = (int)want;
        for (int i = 0; i < got; i++) g_buf[i] = env.shm[DATA_OFFSET + i];
    }
    vfs_unlock();
    return (rc == 0) ? got : -1;
}
// 0 чисто; иначе число находок. Пишет в out_complete полноту обхода.
static uint32_t vfs_fsck(uint32_t *out_orphan, bool *out_complete) {
    vfs_lock_with_path(env.shm + PATH_OFFSET, "/", 128);
    seL4_SetMR(0, 129);
    seL4_SetMR(1, 0); // только подсчёт, НИЧЕГО не освобождаем
    seL4_MessageInfo_t r = seL4_Call(g_ep, seL4_MessageInfo_new(0, 0, 0, 2));
    uint32_t orphan = (uint32_t)seL4_GetMR(1);
    uint32_t complete = (uint32_t)seL4_GetMR(4);
    uint32_t findings = 0;
    int len = (int)seL4_MessageInfo_get_length(r);
    if (len >= 8) findings += (uint32_t)seL4_GetMR(5) + (uint32_t)seL4_GetMR(6) + (uint32_t)seL4_GetMR(7);
    if (len >= 10) findings += (uint32_t)seL4_GetMR(8) + (uint32_t)seL4_GetMR(9);
    vfs_unlock();
    if (out_orphan) *out_orphan = orphan;
    if (out_complete) *out_complete = complete != 0;
    return findings;
}

// Полная сверка содержимого одного файла. true = сошлось.
static bool verify_content(int s) {
    char path[224];
    make_path(path, sizeof(path), s, g_slot[s].dir);
    uint64_t off = 0;
    while (off < g_slot[s].len) {
        uint32_t want = g_slot[s].len - off > VERIFY_CHUNK ? VERIFY_CHUNK : (uint32_t)(g_slot[s].len - off);
        int got = vfs_read_at(path, off, want);
        if (got <= 0) {
            sys_puts(0, "  файл f"); putdec(s); sys_puts(0, ": чтение отказало на смещении ");
            putdec((long long)off); sys_puts(0, "\n");
            return false;
        }
        for (int i = 0; i < got; i++) {
            if (g_buf[i] != byte_of(g_slot[s].tag, (uint32_t)off + (uint32_t)i)) {
                sys_puts(0, "  файл f"); putdec(s); sys_puts(0, ": байт на смещении ");
                putdec((long long)(off + (uint64_t)i)); sys_puts(0, " чужой\n");
                return false;
            }
        }
        off += (uint64_t)got;
    }
    return true;
}
// Сверка ВСЕХ слотов по размеру + отсутствие удалённых. true = сошлось.
static bool verify_all_sizes(void) {
    char path[224];
    for (int s = 0; s < SLOTS; s++) {
        make_path(path, sizeof(path), s, g_slot[s].dir);
        bool is_dir = false;
        long long sz = vfs_size(path, &is_dir);
        if (g_slot[s].used) {
            if (sz < 0) {
                sys_puts(0, "  файл f"); putdec(s); sys_puts(0, " пропал, а должен быть\n");
                return false;
            }
            if ((uint32_t)sz != g_slot[s].len) {
                sys_puts(0, "  файл f"); putdec(s); sys_puts(0, ": размер ");
                putdec(sz); sys_puts(0, " вместо "); putdec(g_slot[s].len); sys_puts(0, "\n");
                return false;
            }
            if (is_dir) {
                sys_puts(0, "  файл f"); putdec(s); sys_puts(0, " стал каталогом\n");
                return false;
            }
        } else if (sz >= 0) {
            sys_puts(0, "  файл f"); putdec(s); sys_puts(0, " существует, а не должен (размер ");
            putdec(sz); sys_puts(0, ")\n");
            return false;
        }
    }
    return true;
}

int main(int argc, char *argv[]) {
    (void)argc; (void)argv;
    sys_client_init(env);
    if (!env.shm) { sys_puts(0, "fsfuzz: нет доступа к SHM — запускать через exec.\n"); sys_exit(env.root_ep); return 1; }
    if (!env.arg || !*env.arg) {
        sys_puts(0, "fsfuzz: нужен каталог.\n"
                    "  exec /sbin/tests/fsfuzz.elf /root/fz [операций] [зерно]\n");
        sys_exit(env.root_ep); return 1;
    }
    char raw[256]; my_strlcpy(raw, env.arg, sizeof(raw));
    // Разбор "каталог [операций] [зерно]" — по пробелам, без strtok.
    char *q = raw; while (*q && *q != ' ') q++;
    long ops = 300, seed = 1;
    if (*q == ' ') {
        *q = '\0'; q++;
        while (*q == ' ') q++;
        long v = 0; bool any = false;
        while (*q >= '0' && *q <= '9') { v = v * 10 + (*q - '0'); q++; any = true; }
        if (any && v > 0) ops = v;
        while (*q == ' ') q++;
        v = 0; any = false;
        while (*q >= '0' && *q <= '9') { v = v * 10 + (*q - '0'); q++; any = true; }
        if (any) seed = v;
    }
    my_strlcpy(g_dir, raw, sizeof(g_dir));
    g_ep = route_vfs_path(g_dir, env.blk_ep, env.usb_storage_ep);
    g_rnd = (uint32_t)seed ? (uint32_t)seed : 1u;

    sys_puts(0, "\nfsfuzz: каталог "); sys_puts(0, g_dir);
    sys_puts(0, ", операций "); putdec(ops);
    sys_puts(0, ", зерно "); putdec(seed); sys_puts(0, "\n");

    step_begin(1, "смесь операций: модель и том обязаны совпадать");
    // Каталог и подкаталоги. mkdir на существующем возвращает 1 — это не отказ.
    if (vfs_mkdir(g_dir) < 0) { step_fail("не удалось создать рабочий каталог"); sys_exit(env.root_ep); return 1; }
    for (int d = 0; d < SUBDIRS; d++) {
        char dp[200]; make_dir_path(dp, sizeof(dp), d);
        if (vfs_mkdir(dp) < 0) { step_fail("не удалось создать подкаталог"); sys_exit(env.root_ep); return 1; }
    }
    for (int s = 0; s < SLOTS; s++) { g_slot[s].used = false; g_slot[s].len = 0; g_slot[s].tag = (uint8_t)s; g_slot[s].dir = -1; }
    // Остатки прошлого прогона убираем: иначе "существует, а не должен"
    // сработает на чужом файле и укажет на несуществующую беду.
    for (int s = 0; s < SLOTS; s++) {
        for (int d = -1; d < SUBDIRS; d++) {
            char path[224]; make_path(path, sizeof(path), s, d);
            bool is_dir = false;
            if (vfs_size(path, &is_dir) >= 0 && !is_dir) vfs_rm(path);
        }
    }

    uint32_t n_create = 0, n_append = 0, n_rm = 0, n_mv = 0, n_check = 0;
    for (long op = 0; op < ops; op++) {
        int s = (int)(rnd() % SLOTS);
        char path[224];
        make_path(path, sizeof(path), s, g_slot[s].dir);
        uint32_t what = rnd() % 100;

        if (!g_slot[s].used) {
            // Свободный слот: создаём. Либо пустым (touch), либо сразу с
            // содержимым (write) — оба пути по-разному трогают каталог.
            int dir = (int)(rnd() % (SUBDIRS + 1)) - 1;
            g_slot[s].dir = dir;
            g_slot[s].tag = (uint8_t)((s * 7 + (int)(rnd() % 251)) & 0xFF);
            make_path(path, sizeof(path), s, dir);
            uint32_t len = (what < 30) ? 0 : (rnd() % MAX_CHUNK);
            if (len == 0) {
                if (vfs_touch(path) < 0) { step_fail("touch отказал"); sys_exit(env.root_ep); return 1; }
            } else {
                if (vfs_touch(path) < 0) { step_fail("touch отказал"); sys_exit(env.root_ep); return 1; }
                if (vfs_write(path, g_slot[s].tag, len) != 0) { step_fail("запись отказала"); sys_exit(env.root_ep); return 1; }
            }
            g_slot[s].used = true; g_slot[s].len = len; n_create++;
        } else if (what < 45) {
            // Дописывание — главный путь, где живут резерв кластеров,
            // отложенная длина и перенос на новый экстент.
            uint32_t len = 1 + (rnd() % MAX_CHUNK);
            if (vfs_append(path, g_slot[s].tag, g_slot[s].len, len) != 0) {
                step_fail("дописывание отказало"); sys_exit(env.root_ep); return 1;
            }
            g_slot[s].len += len; n_append++;
        } else if (what < 60) {
            if (vfs_rm(path) != 0) { step_fail("удаление отказало"); sys_exit(env.root_ep); return 1; }
            g_slot[s].used = false; g_slot[s].len = 0; n_rm++;
        } else if (what < 75) {
            // Переименование в свободный слот (возможно в другой каталог) —
            // метка содержимого переезжает вместе с файлом.
            int t = -1;
            for (int k = 0; k < SLOTS; k++) { int c = (s + 1 + k) % SLOTS; if (!g_slot[c].used) { t = c; break; } }
            if (t >= 0) {
                int dir = (int)(rnd() % (SUBDIRS + 1)) - 1;
                char np[224]; make_path(np, sizeof(np), t, dir);
                if (vfs_rename(path, np) != 0) { step_fail("переименование отказало"); sys_exit(env.root_ep); return 1; }
                g_slot[t] = g_slot[s]; g_slot[t].dir = dir;
                g_slot[s].used = false; g_slot[s].len = 0;
                n_mv++;
            }
        } else {
            // Сверка содержимого — та самая проверка цепочек кластеров.
            if (g_slot[s].len > 0 && !verify_content(s)) {
                step_fail("содержимое файла разошлось с правилом");
                sys_exit(env.root_ep); return 1;
            }
            n_check++;
        }

        if ((op % 20) == 19 && !verify_all_sizes()) {
            sys_puts(0, "  (расхождение после операции "); putdec(op + 1); sys_puts(0, ")\n");
            step_fail("модель и том разошлись по размерам/наличию");
            sys_exit(env.root_ep); return 1;
        }
        if ((op % 100) == 99) {
            uint32_t orph = 0; bool complete = false;
            uint32_t bad = vfs_fsck(&orph, &complete);
            sys_puts(0, "  операций "); putdec(op + 1);
            sys_puts(0, ": fsck находок "); putdec(bad);
            sys_puts(0, ", висящих "); putdec(orph);
            sys_puts(0, complete ? ", обход полный\n" : ", обход НЕПОЛНЫЙ\n");
            if (!complete) { step_fail("fsck не смог обойти том целиком"); sys_exit(env.root_ep); return 1; }
            if (bad != 0) { step_fail("fsck нашёл порчу посреди прогона"); sys_exit(env.root_ep); return 1; }
        }
    }
    sys_puts(0, "  создано "); putdec(n_create);
    sys_puts(0, ", дописано "); putdec(n_append);
    sys_puts(0, ", удалено "); putdec(n_rm);
    sys_puts(0, ", переименовано "); putdec(n_mv);
    sys_puts(0, ", сверок "); putdec(n_check); sys_puts(0, "\n");
    if (!verify_all_sizes()) { step_fail("итоговая сверка размеров не прошла"); sys_exit(env.root_ep); return 1; }
    step_ok();

    step_begin(2, "содержимое ВСЕХ живых файлов читается по правилу");
    int alive = 0;
    for (int s = 0; s < SLOTS; s++) {
        if (!g_slot[s].used) continue;
        alive++;
        if (!verify_content(s)) { step_fail("содержимое разошлось"); sys_exit(env.root_ep); return 1; }
    }
    sys_puts(0, "  проверено файлов: "); putdec(alive); sys_puts(0, "\n");
    step_ok();

    step_begin(3, "уборка: всё удалено, fsck чист");
    for (int s = 0; s < SLOTS; s++) {
        if (!g_slot[s].used) continue;
        char path[224]; make_path(path, sizeof(path), s, g_slot[s].dir);
        if (vfs_rm(path) != 0) { step_fail("удаление при уборке отказало"); sys_exit(env.root_ep); return 1; }
        g_slot[s].used = false; g_slot[s].len = 0;
    }
    if (!verify_all_sizes()) { step_fail("после уборки файлы ещё находятся"); sys_exit(env.root_ep); return 1; }
    {
        uint32_t orph = 0; bool complete = false;
        uint32_t bad = vfs_fsck(&orph, &complete);
        sys_puts(0, "  fsck: находок "); putdec(bad);
        sys_puts(0, ", висящих кластеров "); putdec(orph);
        sys_puts(0, complete ? ", обход полный\n" : ", обход НЕПОЛНЫЙ\n");
        if (!complete) { step_fail("fsck не смог обойти том целиком"); sys_exit(env.root_ep); return 1; }
        if (bad != 0) { step_fail("fsck нашёл порчу после прогона"); sys_exit(env.root_ep); return 1; }
        // Висящие кластеры здесь — НЕ отказ сами по себе: резерв под
        // дописывание освобождается при удалении, но остаток прошлых
        // прогонов на томе мог остаться и до нас. Печатаем число, судит
        // человек; порчу же судит сам тест, выше.
    }
    step_ok();

    sys_puts(0, "\nfsfuzz: все проверки прошли\n");
    sys_exit(env.root_ep);
    return 0;
}
