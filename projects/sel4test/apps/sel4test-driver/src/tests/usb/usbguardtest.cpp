#include "h/sys_client.h"

// usbguardtest — проверка защит usb_driver, поставленных аудитом 2026-11-12.
//
// ЗАЧЕМ. Каждая из этих защит закрывает путь, которым штатные утилиты не
// ходят никогда: служебное сообщение root'а, посланное клиентом; запись в
// поток с путём на другой том; путь без завершающего нуля. Поэтому обычные
// прогоны (checks.sh, stress2.sh) про них не говорят ничего — ни "работает",
// ни "сломано". А защита, срабатывание которой ни разу не видели, считается
// несуществующей. Этот тест вызывает каждый такой путь НАМЕРЕННО.
//
// ЧТО ПРОВЕРЯЕТСЯ (ТЕСТ N ... / ТЕСТ N ЗАВЕРШЁН):
//   1. исходное состояние: файл на USB-томе виден и читается;
//   2. SYS_PCIE_RESET (заморозка железа) и SYS_DRIVER_SIGNAL(STOP),
//      посланные КЛИЕНТОМ прямо в эндпоинт драйвера, не исполняются —
//      эти сообщения драйвер принимает только от root'а;
//   3. флаг "область загрузчика ELF" (MR2 у чтения файла) от клиента
//      игнорируется: данные приходят в обычную область нагрузки;
//   4. поток записи: открыть, записать, закрыть; запись после закрытия и
//      запись с путём на ДРУГОЙ том (если смонтирован второй) отвергаются;
//   5. поток не переживает перезапуск драйвера: после `driver usb_driver
//      restart` запись в прежний поток отвергается, а новый открывается;
//   6. путь без завершающего нуля отвергается и не сдвигает байты за
//      пределом пути.
//
// На ИСХОДНОМ (до правок) драйвере обязаны упасть шаги 2, 3, 5 и 6 — это и
// есть доказательство, что тест проверяет именно правки, а не что-то, что
// работало и раньше. Шаг 2 при этом сам снимает заморозку и остановку,
// которые успел поставить, — драйвер после теста остаётся рабочим.
//
// Запуск (нужен НЕПУСТОЙ файл на USB-томе; для записи тест сам создаёт и
// удаляет рядом файл usbguard.tmp):
//   exec /sbin/tests/usbguardtest.elf /mnt/Netac-OnlyDisk/copy1.bin

static SysClientEnv env;
static seL4_CPtr g_usb = 0;

static char g_file[256]; // "/Том/файл" — уже без "/mnt"
static char g_tmp[256];  // "/Том/usbguard.tmp"
static char g_vol[64];   // "/Том"

static int g_step = 0, g_passed = 0;
constexpr int TOTAL_STEPS = 6;

static void putdec(long long val) {
    char buf[24]; int j = 0;
    if (val < 0) { sys_puts(0, "-"); val = -val; }
    if (val == 0) buf[j++] = '0';
    while (val > 0) { buf[j++] = (char)('0' + (val % 10)); val /= 10; }
    while (j > 0) { char c[2] = {buf[--j], 0}; sys_puts(0, c); }
}

static void sleep_ms(int ms) {
    seL4_SetMR(0, 8); // SYS_SLEEP_MS
    seL4_SetMR(1, (seL4_Word)ms);
    seL4_Call(env.timer_ep, seL4_MessageInfo_new(0, 0, 0, 2));
}

static void step_begin(int n, const char *title) {
    g_step = n;
    sys_puts(0, "\nТЕСТ "); putdec(n); sys_puts(0, ": "); sys_puts(0, title); sys_puts(0, "\n");
}
static void step_ok() {
    g_passed++;
    sys_puts(0, "ТЕСТ "); putdec(g_step); sys_puts(0, " ЗАВЕРШЁН\n");
}

// --- обёртки над командами драйвера. Путь пишется в страницу 0 ТОЛЬКО
// под взятым мьютексом (issuse.txt №60) и ПЕРЕД КАЖДЫМ вызовом: драйвер
// срезает имя тома прямо в буфере. ---
static int usb_stat(const char *path, uint64_t *size) {
    vfs_lock_with_path(env.shm, path, 128);
    seL4_SetMR(0, 128); // SYS_STAT
    seL4_Call(g_usb, seL4_MessageInfo_new(0, 0, 0, 1));
    int rc = (int)seL4_GetMR(0);
    if (size) *size = (uint64_t)seL4_GetMR(1);
    vfs_unlock();
    return rc;
}

// Чтение с нулевого смещения. with_loader_flag — добавить MR2 = 1.
// Мьютекс НЕ отпускается: вызывающий ещё разбирает область нагрузки.
static int usb_read0_locked(const char *path, bool with_loader_flag, int *got) {
    vfs_lock_with_path(env.shm, path, 128);
    seL4_SetMR(0, 119); // SYS_READ_FILE
    seL4_SetMR(1, 0);
    if (with_loader_flag) seL4_SetMR(2, 1);
    seL4_Call(g_usb, seL4_MessageInfo_new(0, 0, 0, with_loader_flag ? 3 : 2));
    int rc = (int)seL4_GetMR(0);
    *got = (int)seL4_GetMR(1);
    return rc;
}

static int stream_open(const char *path, uint64_t reserve) {
    vfs_lock_with_path(env.shm, path, 128);
    seL4_SetMR(0, 122);
    seL4_SetMR(1, (seL4_Word)reserve);
    seL4_Call(g_usb, seL4_MessageInfo_new(0, 0, 0, 2));
    int rc = (int)seL4_GetMR(0);
    vfs_unlock();
    return rc;
}
static int stream_write(const char *path, int len) {
    vfs_lock_with_path(env.shm, path, 128);
    volatile char *p = (volatile char*)(env.shm + VFS_PAYLOAD_OFFSET);
    for (int i = 0; i < len; i++) p[i] = (char)('A' + (i % 26));
    seL4_SetMR(0, 123);
    seL4_SetMR(1, (seL4_Word)len);
    seL4_Call(g_usb, seL4_MessageInfo_new(0, 0, 0, 2));
    int rc = (int)seL4_GetMR(0);
    vfs_unlock();
    return rc;
}
static int stream_close(const char *path) {
    vfs_lock_with_path(env.shm, path, 128);
    seL4_SetMR(0, 124);
    seL4_Call(g_usb, seL4_MessageInfo_new(0, 0, 0, 1));
    int rc = (int)seL4_GetMR(0);
    vfs_unlock();
    return rc;
}
static int usb_rm(const char *path) {
    vfs_lock_with_path(env.shm, path, 128);
    seL4_SetMR(0, 120); // SYS_RM
    seL4_Call(g_usb, seL4_MessageInfo_new(0, 0, 0, 1));
    int rc = (int)seL4_GetMR(0);
    vfs_unlock();
    return rc;
}

static UsbVolumeList g_vols;
static seL4_Word volumes_mask() {
    seL4_SetMR(0, 3); // USB_CMD_LIST_VOLUMES
    seL4_Call(g_usb, seL4_MessageInfo_new(0, 0, 0, 1));
    return seL4_GetMR(0);
}

// Что тест мог оставить после себя. Снимается на любом выходе.
static bool g_stream_open = false;
static bool g_maybe_frozen = false, g_maybe_stopped = false;

static void cleanup() {
    if (g_maybe_frozen) {
        seL4_SetMR(0, SYS_PCIE_RESET); seL4_SetMR(1, 0); // снять заморозку
        seL4_Call(g_usb, seL4_MessageInfo_new(0, 0, 0, 2));
        g_maybe_frozen = false;
    }
    if (g_maybe_stopped) {
        seL4_SetMR(0, SYS_DRIVER_SIGNAL); seL4_SetMR(1, DRIVER_SIGNAL_START);
        seL4_Call(g_usb, seL4_MessageInfo_new(0, 0, 0, 2));
        g_maybe_stopped = false;
    }
    if (g_stream_open) { stream_close(g_tmp); g_stream_open = false; }
    usb_rm(g_tmp); // файла может и не быть — код не важен
}

static void step_fail(const char *why) {
    sys_puts(0, "ТЕСТ "); putdec(g_step); sys_puts(0, " ОСТАНОВЛЕН — ОШИБКА: "); sys_puts(0, why); sys_puts(0, "\n");
    cleanup();
    sys_puts(0, "\n==========================================================\n");
    sys_puts(0, "ИТОГ: пройдено шагов "); putdec(g_passed); sys_puts(0, " из "); putdec(TOTAL_STEPS); sys_puts(0, ".\n");
    sys_puts(0, "==========================================================\n");
    sys_exit(env.root_ep);
}

// Простая сумма первых n байт области нагрузки (побайтно: область —
// Device-память, 8-байтовый доступ по невыровненному адресу даёт fault).
static uint32_t payload_sum(int n) {
    volatile unsigned char *p = (volatile unsigned char*)(env.shm + VFS_PAYLOAD_OFFSET);
    uint32_t s = 2166136261u;
    for (int i = 0; i < n; i++) { s ^= p[i]; s *= 16777619u; }
    return s;
}

int main(int argc, char *argv[]) {
    sys_client_init(env);

    sys_puts(0, "==========================================================\n");
    sys_puts(0, "usbguardtest — защиты usb_driver (аудит 2026-11-12)\n");
    sys_puts(0, "==========================================================\n");

    if (!env.arg || !*env.arg) {
        sys_puts(0, "ОСТАНОВЛЕН — ОШИБКА: нужен путь к НЕПУСТОМУ файлу на USB-томе:\n");
        sys_puts(0, "  exec /sbin/tests/usbguardtest.elf /mnt/<том>/<файл>\n");
        sys_exit(env.root_ep); return 1;
    }
    if (env.usb_storage_ep == 0 || env.shm == nullptr) {
        sys_puts(0, "ОСТАНОВЛЕН — ОШИБКА: нет доступа к usb_driver или к SHM (запускайте полным путём /sbin/tests/usbguardtest.elf).\n");
        sys_exit(env.root_ep); return 1;
    }
    {
        char buf[256]; my_strlcpy(buf, env.arg, sizeof(buf));
        char *cur = buf; char *t = next_token(&cur);
        char abs[256]; build_absolute_path(abs, t ? t : "", sizeof(abs));
        // route_vfs_path() правит буфер НА МЕСТЕ: срезает "/mnt".
        seL4_CPtr ep = route_vfs_path(abs, env.blk_ep, env.usb_storage_ep);
        if (ep != env.usb_storage_ep) {
            sys_puts(0, "ОСТАНОВЛЕН — ОШИБКА: путь не на USB-томе (ожидается /mnt/<том>/<файл>).\n");
            sys_exit(env.root_ep); return 1;
        }
        g_usb = ep;
        my_strlcpy(g_file, abs, sizeof(g_file));
        // "/Том" — первый компонент.
        int e = 1; while (g_file[e] != '\0' && g_file[e] != '/' && e < (int)sizeof(g_vol) - 1) e++;
        for (int i = 0; i < e; i++) g_vol[i] = g_file[i];
        g_vol[e] = '\0';
        my_strlcpy(g_tmp, g_vol, sizeof(g_tmp));
        my_strlcpy(g_tmp + my_strlen(g_tmp), "/usbguard.tmp", (int)(sizeof(g_tmp) - my_strlen(g_tmp)));
    }
    sys_puts(0, "файл:   /mnt"); sys_puts(0, g_file); sys_puts(0, "\n");
    sys_puts(0, "том:    /mnt"); sys_puts(0, g_vol); sys_puts(0, "\n");

    // ================= ТЕСТ 1 =================
    step_begin(1, "исходное состояние: файл на USB-томе виден и читается");
    uint64_t fsize = 0;
    if (usb_stat(g_file, &fsize) != 0 || fsize == 0) step_fail("файл не найден или пуст");
    int ref_len = 0; uint32_t ref_sum = 0;
    {
        int got = 0;
        int rc = usb_read0_locked(g_file, false, &got);
        if (rc == 0 && got > 0) { ref_len = got; ref_sum = payload_sum(got > 4096 ? 4096 : got); }
        vfs_unlock();
        if (rc != 0 || got <= 0) step_fail("первый кусок файла не прочитался");
    }
    sys_puts(0, "  размер файла "); putdec((long long)fsize);
    sys_puts(0, " Б, первый кусок "); putdec(ref_len); sys_puts(0, " Б\n");
    step_ok();

    // ================= ТЕСТ 2 =================
    step_begin(2, "служебные сообщения root'а от клиента не исполняются");
    {
        // Заморозка железа. Исправленный драйвер не узнаёт команду от
        // клиента и отвечает пустым сообщением ("неизвестная команда").
        seL4_SetMR(0, SYS_PCIE_RESET); seL4_SetMR(1, 1);
        seL4_MessageInfo_t r = seL4_Call(g_usb, seL4_MessageInfo_new(0, 0, 0, 2));
        int rl = (int)seL4_MessageInfo_get_length(r);
        sys_puts(0, "  SYS_PCIE_RESET(заморозить): длина ответа "); putdec(rl); sys_puts(0, " (ожидается 0)\n");
        if (rl != 0) { g_maybe_frozen = true; step_fail("драйвер ПРИНЯЛ заморозку железа от клиента"); }

        seL4_SetMR(0, SYS_DRIVER_SIGNAL); seL4_SetMR(1, DRIVER_SIGNAL_STOP);
        r = seL4_Call(g_usb, seL4_MessageInfo_new(0, 0, 0, 2));
        rl = (int)seL4_MessageInfo_get_length(r);
        sys_puts(0, "  SYS_DRIVER_SIGNAL(STOP):    длина ответа "); putdec(rl); sys_puts(0, " (ожидается 0)\n");
        if (rl != 0) { g_maybe_stopped = true; step_fail("драйвер ПРИНЯЛ сигнал STOP от клиента"); }

        // И главное — драйвер после этого по-прежнему обслуживает чтение.
        int got = 0;
        int rc = usb_read0_locked(g_file, false, &got);
        vfs_unlock();
        if (rc != 0 || got != ref_len) step_fail("после служебных сообщений чтение перестало работать");
        sys_puts(0, "  чтение после обоих сообщений работает\n");
    }
    step_ok();

    // ================= ТЕСТ 3 =================
    step_begin(3, "флаг области загрузчика ELF от клиента игнорируется");
    {
        vfs_lock(); // метка в области нагрузки — под мьютексом, как любые данные
        volatile char *p = (volatile char*)(env.shm + VFS_PAYLOAD_OFFSET);
        int n = ref_len > 4096 ? 4096 : ref_len;
        for (int i = 0; i < n; i++) p[i] = 0x5A;
        vfs_unlock();

        int got = 0;
        int rc = usb_read0_locked(g_file, true, &got);
        uint32_t sum = (rc == 0 && got > 0) ? payload_sum(got > 4096 ? 4096 : got) : 0;
        vfs_unlock();
        sys_puts(0, "  чтение с MR2=1: код "); putdec(rc); sys_puts(0, ", байт "); putdec(got); sys_puts(0, "\n");
        if (rc != 0) step_fail("драйвер пошёл в область загрузчика (путь взят не из страницы 0)");
        if (got != ref_len || sum != ref_sum) step_fail("данные не пришли в обычную область нагрузки");
        sys_puts(0, "  данные пришли в обычную область нагрузки, сумма совпала\n");
    }
    step_ok();

    // ================= ТЕСТ 4 =================
    step_begin(4, "поток записи: свой том и своё открытие");
    {
        usb_rm(g_tmp); // остаток прошлого прогона, если был
        int rc = stream_open(g_tmp, 65536);
        if (rc != 0) { sys_puts(0, "  код открытия "); putdec(rc); sys_puts(0, "\n"); step_fail("поток не открылся (-4 — уже открыт кем-то другим)"); }
        g_stream_open = true;
        rc = stream_write(g_tmp, 4096);
        if (rc != 0) step_fail("запись в только что открытый поток не прошла");

        // Запись с путём на ДРУГОЙ том — только если он есть.
        fetch_usb_volume_list(g_usb, g_vols);
        const char *other = nullptr;
        for (int i = 0; i < USB_MAX_DEVICES; i++) {
            if (!g_vols.mounted[i]) continue;
            if (my_strcmp(g_vols.name[i], g_vol + 1) != 0) { other = g_vols.name[i]; break; }
        }
        if (other) {
            char op[128]; op[0] = '/'; my_strlcpy(op + 1, other, sizeof(op) - 1);
            my_strlcpy(op + my_strlen(op), "/usbguard.tmp", (int)(sizeof(op) - my_strlen(op)));
            rc = stream_write(op, 4096);
            sys_puts(0, "  запись с путём на том /mnt/"); sys_puts(0, other);
            sys_puts(0, ": код "); putdec(rc); sys_puts(0, " (ожидается -4)\n");
            if (rc != -4) step_fail("запись потока прошла на ЧУЖОЙ том");
        } else {
            sys_puts(0, "  второй USB-том не смонтирован — проверка чужого тома пропущена\n");
        }

        rc = stream_close(g_tmp);
        g_stream_open = false;
        if (rc != 0) { sys_puts(0, "  код закрытия "); putdec(rc); sys_puts(0, "\n"); step_fail("поток не закрылся"); }
        rc = stream_write(g_tmp, 4096);
        if (rc != -4) step_fail("запись после закрытия не отвергнута");
        uint64_t sz = 0;
        if (usb_stat(g_tmp, &sz) != 0 || sz != 4096) step_fail("длина файла после закрытия не равна записанному");
        sys_puts(0, "  открыт, записано 4096 Б, закрыт; длина в каталоге 4096 Б\n");
        usb_rm(g_tmp);
    }
    step_ok();

    // ================= ТЕСТ 5 =================
    step_begin(5, "поток не переживает перезапуск драйвера");
    {
        int rc = stream_open(g_tmp, 65536);
        if (rc != 0) step_fail("поток не открылся перед перезапуском");
        g_stream_open = true;
        rc = stream_write(g_tmp, 4096);
        if (rc != 0) step_fail("запись перед перезапуском не прошла");

        // `driver usb_driver restart` — через root, как это делает шелл.
        char name[32]; for (int i = 0; i < 32; i++) name[i] = 0;
        my_strlcpy(name, "usb_driver", sizeof(name));
        seL4_Word w[4]; for (int i = 0; i < 4; i++) { w[i] = 0; for (int b = 0; b < 8; b++) w[i] |= ((seL4_Word)(unsigned char)name[i * 8 + b]) << (8 * b); }
        seL4_SetMR(0, SYS_DRIVER_SIGNAL);
        for (int i = 0; i < 4; i++) seL4_SetMR(1 + i, w[i]);
        seL4_SetMR(5, DRIVER_SIGNAL_RESTART);
        seL4_Call(env.root_ep, seL4_MessageInfo_new(0, 0, 0, 6));
        int st = (int)seL4_GetMR(0);
        sys_puts(0, "  driver usb_driver restart: код "); putdec(st); sys_puts(0, "\n");
        if (st != 0) step_fail("root не выполнил перезапуск драйвера");

        // Ждём возвращения тома (перечисление занимает секунду-две).
        bool back = false;
        for (int i = 0; i < 75; i++) {
            sleep_ms(200);
            if (volumes_mask() != 0 && usb_stat(g_file, nullptr) == 0) { back = true; break; }
        }
        if (!back) step_fail("том не вернулся после перезапуска драйвера");

        rc = stream_write(g_tmp, 4096);
        sys_puts(0, "  запись в прежний поток после перезапуска: код "); putdec(rc); sys_puts(0, " (ожидается -4)\n");
        if (rc != -4) step_fail("поток пережил перезапуск: запись идёт по номерам кластеров прежнего монтирования");
        g_stream_open = false; // драйвер его уже закрыл сам
        usb_rm(g_tmp);          // файл с полным резервом — вернуть место

        rc = stream_open(g_tmp, 65536);
        sys_puts(0, "  новое открытие потока: код "); putdec(rc); sys_puts(0, " (ожидается 0)\n");
        if (rc != 0) step_fail("поток не открывается заново: слот остался занят");
        g_stream_open = true;
        rc = stream_close(g_tmp);
        g_stream_open = false;
        if (rc != 0) step_fail("новый поток не закрылся");
        usb_rm(g_tmp);
    }
    step_ok();

    // ================= ТЕСТ 6 =================
    step_begin(6, "путь без завершающего нуля отвергается и ничего не сдвигает");
    {
        // Байты 0..599 страницы 0 — "/Том/" и дальше узор без единого нуля;
        // нулевой байт стоит только на смещении 600 (за пределом пути, но
        // до TX-области сети на 0x280), чтобы и НЕисправленный драйвер
        // остановился сам. Исправленный обязан отказать и не тронуть байты
        // с 512-го; прежний сдвигал их влево на длину имени тома.
        constexpr int FILL_END = 600, CHECK_FROM = 512;
        static char saved[FILL_END + 1];
        vfs_lock();
        volatile char *p = (volatile char*)env.shm;
        for (int i = 0; i <= FILL_END; i++) saved[i] = p[i];
        int vl = (int)my_strlen(g_vol);
        for (int i = 0; i < vl; i++) p[i] = g_vol[i];
        p[vl] = '/';
        for (int i = vl + 1; i < FILL_END; i++) p[i] = (char)('a' + (i % 26));
        p[FILL_END] = '\0';

        seL4_SetMR(0, 128); // SYS_STAT
        seL4_Call(g_usb, seL4_MessageInfo_new(0, 0, 0, 1));
        int rc = (int)seL4_GetMR(0);

        bool moved = false;
        for (int i = CHECK_FROM; i < FILL_END; i++) if (p[i] != (char)('a' + (i % 26))) { moved = true; break; }
        for (int i = 0; i <= FILL_END; i++) p[i] = saved[i];
        vfs_unlock();

        sys_puts(0, "  код ответа "); putdec(rc); sys_puts(0, " (ожидается -1), байты за пределом пути ");
        sys_puts(0, moved ? "СДВИНУТЫ\n" : "на месте\n");
        if (rc != -1) step_fail("путь без завершающего нуля принят");
        if (moved) step_fail("драйвер сдвинул байты за пределом пути");
    }
    step_ok();

    cleanup();
    sys_puts(0, "\n==========================================================\n");
    sys_puts(0, "ИТОГ: пройдено шагов "); putdec(g_passed); sys_puts(0, " из "); putdec(TOTAL_STEPS); sys_puts(0, ".\n");
    sys_puts(0, "==========================================================\n");
    sys_exit(env.root_ep);
    return 0;
}
