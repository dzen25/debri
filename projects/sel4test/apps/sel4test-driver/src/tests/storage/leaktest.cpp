#include "h/sys_client.h"
#include "h/fs_policy.h"

// leaktest — остаётся ли содержимое прочитанного файла в ОБЩЕЙ памяти.
//
// ЗАЧЕМ. Область полезной нагрузки VFS одна на всех, кому она положена
// (шелл, доверенные /sbin-утилиты, файловые драйверы), и читать её можно
// ПРЯМО ИЗ ПАМЯТИ — без команды, без калитки прав, без капы на секретное
// поддерево. Значит секретный файл, законно прочитанный процессом С капой,
// оставался лежать там для процесса БЕЗ капы: шаг 5 обходился одной
// командой. Найдено аудитом 2026-11-21, закрыто затиранием (кто ставит
// метку и кто чистит — см. fs_mark_secret_payload() в h/fs_policy.h).
//
// ПОЧЕМУ ЗДЕСЬ ОБЯЗАТЕЛЕН КОНТРОЛЬ. "Канарейки в памяти нет" — вывод,
// который одинаково получается и когда затирание работает, и когда сломан
// сам поиск (не та область, не та строка, не тот момент). Поэтому первая
// проверка читает ОБЫЧНЫЙ файл и ТРЕБУЕТ, чтобы его канарейка в памяти
// НАШЛАСЬ: без этого ни одна последующая "не нашлась" ничего не значит.
//
// ЧИТАЕМ ПАМЯТЬ БЕЗ ЗАМКА СОЗНАТЕЛЬНО: ровно так поступил бы тот, кто
// хочет подсмотреть чужое — он не станет брать мьютекс и спрашивать
// драйвер. Это и есть проверяемый путь.
//
// Запуск (готовит файлы и объявляет поддерево секретным скрипт
// uart_wifi_JTAG/debug_of_esp32c3/file/tests/secrettest.sh):
//   exec -s /sbin/tests/leaktest.elf

static SysClientEnv env;

constexpr int PATH_OFFSET = 0;
constexpr int DATA_OFFSET = (int)VFS_PAYLOAD_OFFSET;

// Канарейки РАЗНЫЕ: иначе после затирания не отличить "ушла секретная" от
// "ушла обычная", и контроль перестал бы быть контролем.
static const char *CANARY_PLAIN  = "CANARY-PLAIN-7f3a9b2e";
static const char *CANARY_SECRET = "CANARY-SECRET-7f3a9b2e";
static const char *PATH_PLAIN    = "/root/leak_plain.txt";
static const char *PATH_SECRET   = "/root/secrets/leak.txt";

static int g_fail = 0;

static void putdec(uint32_t val) {
    char buf[12]; int i = 11; buf[i--] = '\0';
    if (val == 0) buf[i--] = '0';
    while (val > 0) { buf[i--] = (char)('0' + (val % 10)); val /= 10; }
    sys_puts(0, &buf[i + 1]);
}
static void step(int n, const char *what) {
    sys_puts(0, "\nТЕСТ "); putdec((uint32_t)n); sys_puts(0, ": "); sys_puts(0, what); sys_puts(0, "\n");
}
static void done(int n) { sys_puts(0, "ТЕСТ "); putdec((uint32_t)n); sys_puts(0, " ЗАВЕРШЁН\n"); }
static void failed(int n, const char *why) {
    g_fail++;
    sys_puts(0, "ТЕСТ "); putdec((uint32_t)n); sys_puts(0, " ОСТАНОВЛЕН — ОШИБКА: "); sys_puts(0, why); sys_puts(0, "\n");
}

// Ищем строку в области нагрузки. Побайтно и по всей области: данные могли
// лечь в любое место, а не только в начало (чтение идёт со смещения).
static bool payload_contains(const char *needle) {
    int nlen = (int)my_strlen(needle);
    if (nlen <= 0) return false;
    const volatile char *p = (const volatile char *)(env.shm + DATA_OFFSET);
    for (uint32_t i = 0; i + (uint32_t)nlen <= VFS_PAYLOAD_MAX; i++) {
        if (p[i] != needle[0]) continue;
        int k = 1;
        while (k < nlen && p[i + (uint32_t)k] == needle[k]) k++;
        if (k == nlen) return true;
    }
    return false;
}

// Обычное чтение файла СВОЕЙ капой ФС (так ходят доверенные /sbin-утилиты).
// Возвращает код драйвера; прочитанные байты остаются в общей памяти — это
// и есть предмет проверки.
static int vfs_read_once(seL4_CPtr fs_ep, const char *path) {
    vfs_lock_with_path(env.shm + PATH_OFFSET, path, 128);
    seL4_SetMR(0, 119); // SYS_READ_FILE
    seL4_SetMR(1, 0);   // смещение
    seL4_Call(fs_ep, seL4_MessageInfo_new(0, 0, 0, 2));
    int rc = (int)seL4_GetMR(0);
    vfs_unlock(); // ровно здесь root и затирает, если драйвер поставил метку
    return rc;
}

// Чтение через узкий прокси root'а — путь exec-процессов без своей SHM.
// Данные приходят в регистрах ответа, а в общей памяти после вызова не
// должно остаться ни пути, ни байтов.
static int proxy_read(const char *path, char *out, int out_cap, int *out_len) {
    int path_len = (int)my_strlen(path);
    if (path_len > 63) path_len = 63;
    seL4_SetMR(0, SYS_PROXY_READ_FILE);
    seL4_SetMR(1, (seL4_Word)path_len);
    seL4_SetMR(2, 0);
    for (int i = 0; i < path_len; i++) seL4_SetMR(3 + i, (seL4_Word)(uint8_t)path[i]);
    seL4_Call(env.root_ep, seL4_MessageInfo_new(0, 0, 0, 3 + path_len));
    int rc = (int)seL4_GetMR(0);
    int got = (int)seL4_GetMR(1);
    if (got > out_cap - 1) got = out_cap - 1;
    for (int i = 0; i < got; i++) out[i] = (char)(uint8_t)seL4_GetMR(2 + i);
    out[got > 0 ? got : 0] = '\0';
    *out_len = got;
    return rc;
}

int main(int argc, char *argv[]) {
    (void)argc; (void)argv;
    sys_client_init(env);
    if (!env.shm) { sys_puts(0, "leaktest: нет доступа к SHM — запускать через exec.\n"); sys_exit(env.root_ep); return 1; }
    seL4_CPtr fs_ep = env.blk_ep;
    int pid = 0;
    { seL4_SetMR(0, 108); seL4_Call(env.root_ep, seL4_MessageInfo_new(0, 0, 0, 1)); pid = (int)seL4_GetMR(0); }

    // Есть ли у нас капа на секретные поддеревья — спрашиваем у root, а не
    // угадываем по исходу (тот же урок, что в accesstest).
    seL4_SetMR(0, SYS_GET_FS_POLICY);
    seL4_SetMR(1, (seL4_Word)pid);
    seL4_Call(env.root_ep, seL4_MessageInfo_new(0, 0, 0, 2));
    bool have_secret = (seL4_GetMR(0) & FS_POLICY_SECRET_GRANTED) != 0;

    sys_puts(0, "leaktest: след прочитанного файла в общей памяти. Свой pid = "); putdec((uint32_t)pid);
    sys_puts(0, have_secret ? ", капа на секретные поддеревья ЕСТЬ\n" : ", капы на секретные поддеревья НЕТ\n");

    // --- ТЕСТ 1: КОНТРОЛЬ — обычный файл в памяти ОСТАЁТСЯ ---
    step(1, "контроль: канарейка ОБЫЧНОГО файла в общей памяти находится");
    {
        int rc = vfs_read_once(fs_ep, PATH_PLAIN);
        if (rc != 0) {
            sys_puts(0, "  чтение "); sys_puts(0, PATH_PLAIN); sys_puts(0, " вернуло код ");
            putdec((uint32_t)(int32_t)(rc < 0 ? -rc : rc)); sys_puts(0, "\n");
            failed(1, "обычный файл не прочитался — проверку готовил не тот скрипт?");
        } else if (!payload_contains(CANARY_PLAIN)) {
            failed(1, "канарейка не найдена ДАЖЕ у обычного файла — сломан поиск, а не затирание");
        } else {
            sys_puts(0, "  найдена — значит поиск рабочий и обычные операции не платят за чистку\n");
            done(1);
        }
    }

    // --- ТЕСТ 2: секретный файл в памяти НЕ остаётся ---
    step(2, "секретный файл: после отдачи замка его канарейки в памяти НЕТ");
    if (!have_secret) {
        failed(2, "нужна капа на секретные поддеревья — запускайте `exec -s`, иначе проверять нечего");
    } else {
        int rc = vfs_read_once(fs_ep, PATH_SECRET);
        if (rc != 0) {
            sys_puts(0, "  чтение "); sys_puts(0, PATH_SECRET); sys_puts(0, " вернуло код ");
            putdec((uint32_t)(int32_t)(rc < 0 ? -rc : rc)); sys_puts(0, "\n");
            failed(2, "секретный файл не прочитался, хотя капа есть");
        } else if (payload_contains(CANARY_SECRET)) {
            failed(2, "канарейка СЕКРЕТНОГО файла осталась в общей памяти — утечка открыта");
        } else if (payload_contains(CANARY_PLAIN)) {
            failed(2, "секретной канарейки нет, но обычная осталась — затёрли не всю область");
        } else {
            sys_puts(0, "  область затёрта целиком: ни секретной канарейки, ни обычной\n");
            done(2);
        }
    }

    // --- ТЕСТ 3: прокси root'а — данные в ответе, следа в памяти нет ---
    step(3, "прокси root'а: байты пришли в ответе, а в общей памяти их нет");
    if (!have_secret) {
        failed(3, "нужна капа на секретные поддеревья — запускайте `exec -s`");
    } else {
        char got[128]; int got_len = 0;
        int rc = proxy_read(PATH_SECRET, got, (int)sizeof(got), &got_len);
        bool returned = false;
        if (rc == 0 && got_len > 0) {
            // Пришло ли в ОТВЕТЕ то, что мы ждали: иначе "в памяти нет"
            // означало бы всего лишь, что чтение не состоялось.
            int nlen = (int)my_strlen(CANARY_SECRET);
            for (int i = 0; i + nlen <= got_len + 1; i++) {
                int k = 0;
                while (k < nlen && got[i + k] == CANARY_SECRET[k]) k++;
                if (k == nlen) { returned = true; break; }
            }
        }
        const volatile char *p0 = (const volatile char *)env.shm;
        bool path_left = false;
        for (int i = 0; i < 64; i++) if (p0[i] != '\0') { path_left = true; break; }

        if (rc != 0) {
            sys_puts(0, "  прокси вернул код "); putdec((uint32_t)(int32_t)(rc < 0 ? -rc : rc)); sys_puts(0, "\n");
            failed(3, "прокси не прочитал секретный файл, хотя капа есть");
        } else if (!returned) {
            failed(3, "в ответе прокси нет ожидаемой канарейки — проверять след не на чем");
        } else if (payload_contains(CANARY_SECRET)) {
            failed(3, "прокси оставил байты секретного файла в общей памяти");
        } else if (path_left) {
            failed(3, "прокси оставил ПУТЬ секретного файла в общей памяти (имя — тоже сведения)");
        } else {
            sys_puts(0, "  байты получены в ответе, в памяти ни их, ни пути\n");
            done(3);
        }
    }

    sys_puts(0, "\nleaktest: ");
    if (g_fail == 0) sys_puts(0, "ВСЕ ПРОВЕРКИ ПРОШЛИ\n");
    else { sys_puts(0, "ПРОВАЛОВ: "); putdec((uint32_t)g_fail); sys_puts(0, "\n"); }
    sys_exit(env.root_ep);
    return 0;
}
