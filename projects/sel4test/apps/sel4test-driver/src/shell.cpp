#include <sel4/sel4.h>
#include "h/common.h"
#include "h/platform.h"
#include "h/fs_policy.h" // шаг 1 модели доступа: команда access
#include "h/help_table.h" // справка: сгенерирована из MD/COMMANDS.md
#define PSYCH_FAULT_ROOT_ONLY 1 // шеллу, как и root'у, нужны только имена точек
#include "h/fault_inject.h"     // команда fault существует ТОЛЬКО в сборке с отказами
#include <stdint.h>

// Адреса для синхронизации доступа к VFS и TTY
#define BOOT_BLK_EP 7

// Смещение локального часового пояса от UTC (в часах) для команды `date`.
// Системные часы (SYS_GET_TIME) всегда хранятся в UTC — здесь только отображение.
static const int TZ_OFFSET_HOURS = 3;

static char* shm_base = nullptr;
static seL4_CPtr vfs_mutex_ep = 0;
static seL4_CPtr g_vfs_root_ep = 0; // issuse.txt №70 — см. vfs_lock()/vfs_unlock() ниже, ставится в main()

// Милстоун 4.4 (см. wifi_driver.cpp) — "знакомые сети" (PATH_WIFI_PQW,
// строки "имясети|пароль"). Буферы для чтения/перезаписи файла целиком
// (у blk_driver нет append, см. net_driver.cpp/platform.h) — статические
// (не в стеке main()), по тому же принципу, что cmd_history
// выше: единственный поток шелла обрабатывает одну команду за раз, повторный
// вход невозможен, а 2x4000 байт на стеке main() было бы неоправданным риском.
static char g_pqw_old[4000];
static char g_pqw_new[4000];
// SSID сети, к которой шелл последний раз успешно подключился этой сессией
// (используется командой "wifi clean" без явного имени сети — см. ниже).
static char g_wifi_current_ssid[33] = {0};

// Фаза 6 (SMP): общий межпроцессный мьютекс на нотификации (shell/
// net_driver/wifi_driver, см. main.cpp/vfs_mutex_ntfn), вместо старого
// non-atomic busy-spin флага в SHM. Тот флаг был безопасен только пока не
// было настоящего межъядерного параллелизма (переключение контекста —
// исключительно на syscall/yield границе): разделяемая SHM мапится
// некэшируемой Device-памятью (ради когерентности с GENET DMA), а
// exclusive-load/store инструкции (LDXR/STXR — hardware atomic) на
// Device-памяти по спеке ARM дают непредсказуемое поведение — на живом
// железе это уже роняло ВЕСЬ kernel seL4 необрабатываемым исключением шины
// ("halting... Kernel entry via Unknown (0)"). Мьютекс на нотификации не
// трогает эту память вообще — состояние живёт в ядре: main.cpp сигналит
// vfs_mutex_ntfn один раз сразу после создания ("разблокировано"), lock() —
// seL4_Wait (снимает сигнал, блокируется если уже снят), unlock() —
// seL4_Signal (возвращает).
void vfs_lock() {
    if (!vfs_mutex_ep) return; // Guard against early calls
    seL4_Word badge;
    seL4_Wait(vfs_mutex_ep, &badge);
    // issuse.txt №70 — fire-and-forget (root не отвечает на этот cmd, см.
    // main.cpp/SYS_VFS_LOCK_NOTIFY): "я теперь держу vfs_mutex_ep", чтобы
    // root мог форсировать освобождение, если нас убьют до vfs_unlock().
    seL4_SetMR(0, SYS_VFS_LOCK_NOTIFY);
    seL4_SetMR(1, 1);
    seL4_Send(g_vfs_root_ep, seL4_MessageInfo_new(0, 0, 0, 2));
}

void vfs_unlock() {
    if (!vfs_mutex_ep) return;
    // issuse.txt №70 — "отдаю", ДО реального Signal (см. симметричный
    // комментарий в h/sys_client.h — тот же приём, отдельная копия для
    // шелла: лишний форсированный Signal от root'а в узком окне гонки
    // безвреден, notification идемпотентна).
    seL4_SetMR(0, SYS_VFS_LOCK_NOTIFY);
    seL4_SetMR(1, 0);
    seL4_Send(g_vfs_root_ep, seL4_MessageInfo_new(0, 0, 0, 2));
    seL4_Signal(vfs_mutex_ep);
}

void __assert_fail(const char *assertion, const char *file, int line, const char *function) { while(1); }

static inline seL4_IPCBuffer* get_local_ipc() {
    seL4_Word tls_addr;
    asm volatile("mrs %0, tpidrro_el0" : "=r"(tls_addr)); 
    return (seL4_IPCBuffer*)(tls_addr - 1024);
}

static void my_strcpy(char *dest, const char *src);
static seL4_Word my_strlen(const char *s);

static void sys_write(int fd, const char* str);
static char sys_read_fd(int fd);

// Перенос длинных строк по словам теперь делает uart_driver.cpp (единственный
// процесс, через который реально проходит SYS_PUTS от ЛЮБОГО клиента —
// shell/wifi_driver/net_driver/blk_driver и т.д.) — раньше это делалось
// только здесь и только для того, что печатает сам шелл, из-за чего
// диагностические строки других драйверов вообще не переносились, а
// собственный перенос шелла к тому же считал длину строки в БАЙТАХ UTF-8
// вместо видимых символов (кириллица преждевременно вызывала перенос).
// Здесь остаётся простая пересылка — вся логика переноса теперь в одном
// месте, см. uart_putc_wrapped()/uart_flush_word() в uart_driver.cpp.
static void sys_puts(seL4_CPtr _ignored, const char *str) {
    sys_write(1, str);
}

// Helper to print a 64-bit value in hex via IPC.
static void sys_puthex(seL4_Word val) {
    char buf[17];
    const char hex_chars[] = "0123456789ABCDEF";
    buf[16] = '\0';
    for (int i = 15; i >= 0; i--) {
        buf[15 - i] = hex_chars[(val >> (i * 4)) & 0xF];
    }
    sys_puts(0, buf); // The first argument is ignored, writes to stdout
}

// Helper to print an unsigned value in decimal via IPC.
static void sys_putdec(seL4_Word val) {
    char buf[21]; int j = 0;
    if (val == 0) buf[j++] = '0';
    while (val > 0) { buf[j++] = (val % 10) + '0'; val /= 10; }
    while (j > 0) { char c[2] = {buf[--j], 0}; sys_puts(0, c); }
}

static void print_ip(seL4_CPtr console_ep, const uint8_t ip[4]) {
    sys_putdec(ip[0]); sys_puts(console_ep, ".");
    sys_putdec(ip[1]); sys_puts(console_ep, ".");
    sys_putdec(ip[2]); sys_puts(console_ep, ".");
    sys_putdec(ip[3]);
}

// Шаг 1/2 модели доступа: человекочитаемое состояние процесса. Печатаем
// СЛОВАМИ: читать шестнадцатеричное слово и сверяться с h/fs_policy.h при
// каждом вопросе "что можно этому процессу" — ровно та работа, которую
// машина должна делать за человека.
// Сами ПРАВА здесь не печатаются: они зависят от пути (правило выбирается
// по самому длинному совпавшему префиксу), поэтому их показывает `ls -l`
// для конкретных файлов, а список правил — `access list`.
static void show_fs_policy(seL4_CPtr console_ep, seL4_CPtr root_ep, int pid) {
    seL4_SetMR(0, SYS_GET_FS_POLICY);
    seL4_SetMR(1, (seL4_Word)pid);
    seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 2));
    seL4_Word word = seL4_GetMR(0);
    seL4_Word page_ok = seL4_GetMR(1);

    sys_puts(console_ep, "  pid ");
    sys_putdec((seL4_Word)pid);
    if (!page_ok) {
        sys_puts(console_ep, ": страница политики недоступна — ограничения не работают вовсе.\n");
        return;
    }
    if ((word & FS_POLICY_VALID) == 0) {
        sys_puts(console_ep, ": не под моделью доступа (полный доступ, как и у всей системы до неё).\n");
        return;
    }
    sys_puts(console_ep, ": под моделью доступа, пользователь ");
    sys_putdec((word >> FS_POLICY_SHIFT_USER) & 0xFF);
    if (word & FS_POLICY_PRIVILEGED) sys_puts(console_ep, ", привилегирован (резерв места не действует, вправе менять политику)");
    sys_puts(console_ep, "\n    права на конкретные пути — из правил, см. 'access list'\n");
}

static void print_mac(seL4_CPtr console_ep, const uint8_t mac[6]) {
    const char hex_chars[] = "0123456789ABCDEF";
    for (int i = 0; i < 6; i++) {
        char buf[3] = { hex_chars[(mac[i] >> 4) & 0xF], hex_chars[mac[i] & 0xF], '\0' };
        sys_puts(console_ep, buf);
        if (i < 5) sys_puts(console_ep, ":");
    }
}

// Печатает микросекунды как "N.NNN" мс (для вывода в стиле обычного unix ping).
static void print_rtt_ms(seL4_CPtr console_ep, uint32_t us) {
    sys_putdec(us / 1000);
    sys_puts(console_ep, ".");
    uint32_t frac = us % 1000;
    if (frac < 100) sys_puts(console_ep, "0");
    if (frac < 10) sys_puts(console_ep, "0");
    sys_putdec(frac);
}

// Печатает миллиградусы Цельсия как "N.N C" (см. sys_get_temp_mC).
static void print_temp_c(seL4_CPtr console_ep, int32_t temp_mC) {
    if (temp_mC < 0) { sys_puts(console_ep, "-"); temp_mC = -temp_mC; }
    sys_putdec((seL4_Word)(temp_mC / 1000));
    sys_puts(console_ep, ".");
    sys_putdec((seL4_Word)((temp_mC / 100) % 10));
    sys_puts(console_ep, " C");
}

// Универсальная запись в файловый дескриптор
void sys_write(int fd, const char* str) {
    seL4_IPCBuffer *ipc = get_local_ipc();
    seL4_CPtr target_ep = ipc->caps_or_badges[fd]; 
    
    int total_len = 0;
    while(str[total_len]) total_len++;
    
    int offset = 0;
    while (offset < total_len) {
        int chunk = total_len - offset;
        if (chunk > 100) chunk = 100; 
        
        ipc->msg[0] = 8; // ВСЕГДА ИСПОЛЬЗУЕМ 8 (SYS_PUTS)
        for (int i = 0; i < chunk; i++) {
            ipc->msg[i + 1] = str[offset + i];
        }
        seL4_MessageInfo_t reply = seL4_Call(target_ep, seL4_MessageInfo_new(0, 0, 0, chunk + 1));
        // issuse.txt №7 — та же логика честного короткого write, что и в
        // h/sys_client.h::sys_write() (см. её комментарий) — на случай
        // builtin-команды слева от конвейера.
        int accepted = chunk;
        if (seL4_MessageInfo_get_length(reply) >= 1) {
            accepted = (int)seL4_GetMR(0);
            if (accepted < chunk) break;
        }
        offset += accepted;
    }
}

// 1:1 с sys_write() выше, только явная длина вместо strlen() — нужна для
// печати чанков, которые могут содержать встроенный NUL (см. run_cat()
// ниже, слито из бывшего sbin/cat.cpp — issuse.txt №63(c)).
static void sys_write_n(int fd, const char *buf, int len) {
    seL4_IPCBuffer *ipc = get_local_ipc();
    seL4_CPtr target_ep = ipc->caps_or_badges[fd];

    int offset = 0;
    while (offset < len) {
        int chunk = len - offset;
        if (chunk > 100) chunk = 100;

        ipc->msg[0] = 8; // SYS_PUTS
        for (int i = 0; i < chunk; i++) ipc->msg[i + 1] = buf[offset + i];
        seL4_MessageInfo_t reply = seL4_Call(target_ep, seL4_MessageInfo_new(0, 0, 0, chunk + 1));
        int accepted = chunk;
        if (seL4_MessageInfo_get_length(reply) >= 1) {
            accepted = (int)seL4_GetMR(0);
            if (accepted < chunk) break; // см. sys_write() выше — пайп полон
        }
        offset += accepted;
    }
}

void sys_write_eof(int fd) {
    seL4_IPCBuffer *ipc = get_local_ipc();
    seL4_CPtr target_ep = ipc->caps_or_badges[fd];
    ipc->msg[0] = 8; // SYS_PUTS
    ipc->msg[1] = '\0'; // Тот самый заветный EOF
    seL4_Call(target_ep, seL4_MessageInfo_new(0, 0, 0, 2));
}

// Универсальное чтение из файлового дескриптора
char sys_read_fd(int fd) {
    seL4_IPCBuffer *ipc = get_local_ipc();
    seL4_CPtr target_ep = ipc->caps_or_badges[fd];
    ipc->msg[0] = 6; // ВСЕГДА ИСПОЛЬЗУЕМ 6 (SYS_READ)
    seL4_Call(target_ep, seL4_MessageInfo_new(0, 0, 0, 1));
    return (char)ipc->msg[0];
}

// Принудительно выталкивает застрявший текст на экран (нужно для prompt и эхо символов)
static void sys_flush(seL4_CPtr console_ep) {
    seL4_IPCBuffer *ipc = get_local_ipc();
    ipc->msg[0] = 9; // SYS_FLUSH ID
    seL4_Call(console_ep, seL4_MessageInfo_new(0, 0, 0, 1));
}

static void my_strcpy(char *dest, const char *src) {
    while ((*dest++ = *src++));
}

static void my_strcat(char *dest, const char *src) {
    while (*dest) dest++;
    while ((*dest++ = *src++));
}

#define strcpy my_strcpy

static int my_strcmp(const char *s1, const char *s2) { 
    while (*s1 && (*s1 == *s2)) { s1++; s2++; } return *(const unsigned char*)s1 - *(const unsigned char*)s2; 
}

static int my_strncmp(const char *s1, const char *s2, int n) {
    while (n && *s1 && (*s1 == *s2)) { s1++; s2++; n--; }
    if (n == 0) return 0;
    return *(const unsigned char*)s1 - *(const unsigned char*)s2;
}

static const char* my_strstr(const char* haystack, const char* needle) {
    if (!*needle) return haystack;
    const char* p1 = haystack;
    while (*p1) {
        const char* p1_begin = p1, *p2 = needle;
        while (*p1 && *p2 && *p1 == *p2) { p1++; p2++; }
        if (!*p2) return p1_begin;
        p1 = p1_begin + 1;
    }
    return nullptr;
}

static void my_strncpy(char *dest, const char *src, int n) {
    int i;
    for (i = 0; i < n && src[i] != '\0'; i++) {
        dest[i] = src[i];
    }
    for ( ; i < n; i++) {
        dest[i] = '\0';
    }
}

// Копирует не более (cap-1) символов и всегда завершает '\0' в пределах [0, cap).
// Возвращает итоговую длину скопированной строки (без учета '\0').
static int my_strlcpy(char *dest, const char *src, int cap) {
    if (cap <= 0) return 0;
    int i = 0;
    for (; i < cap - 1 && src[i] != '\0'; i++) {
        dest[i] = src[i];
    }
    dest[i] = '\0';
    return i;
}

static seL4_Word my_strlen(const char *s) {
    seL4_Word len = 0; while (*s++) len++; return len;
}

static int simple_atoi(const char *str) {
    int res = 0;
    while (*str >= '0' && *str <= '9') { res = res * 10 + (*str - '0'); str++; }
    return res;
}

// issuse.txt №54 — 1:1 с is_all_digits() из h/sys_client.h (см. kill/taskset,
// теперь слитые в этот файл, см. run_kill()/run_taskset() ниже). simple_atoi()
// молча возвращает 0 для мусора вроде "abc" — вызывающий обязан проверить
// ДО simple_atoi(), если разница между "ввели 0" и "ввели мусор" важна.
// Число с поддержкой "0x" — адреса и регистры I2C в документации на
// любое устройство записаны шестнадцатеричными, и заставлять переводить
// их в десятичные руками было бы издевательством. Возвращает -1 на
// мусоре, чтобы вызывающий отличил "ввели 0" от "ввели ерунду".
static int parse_num(const char *str) {
    if (!str || !*str) return -1;
    int base = 10;
    if (str[0] == '0' && (str[1] == 'x' || str[1] == 'X')) { base = 16; str += 2; if (!*str) return -1; }
    long res = 0;
    for (const char *p = str; *p; p++) {
        int d;
        if (*p >= '0' && *p <= '9') d = *p - '0';
        else if (base == 16 && *p >= 'a' && *p <= 'f') d = *p - 'a' + 10;
        else if (base == 16 && *p >= 'A' && *p <= 'F') d = *p - 'A' + 10;
        else return -1;
        res = res * base + d;
        if (res > 0x7fffffff) return -1;
    }
    return (int)res;
}

// Один байт как ровно две шестнадцатеричные цифры (sys_puthex печатает
// слово целиком, для дампа байтов он не годится).
static void put_byte_hex(seL4_CPtr console_ep, unsigned v) {
    const char *h = "0123456789abcdef";
    char b[3] = { h[(v >> 4) & 0xF], h[v & 0xF], 0 };
    sys_puts(console_ep, b);
}

// Единая печать результата операции I2C: сначала человеческая причина
// отказа, потом (если что-то прочитали) сами байты. Байты лежат в
// MR2.., прочитанное количество вызывающий передаёт в got — читать
// регистры сообщения здесь же безопасно, IPC-буфер у потока свой.
static void i2c_print_result(seL4_CPtr console_ep, seL4_Word err, seL4_Word got) {
    if (err == GPIO_ERR_NO_DEV)    { sys_puts(console_ep, "Устройство не ответило (NACK) — нет по этому адресу.\n"); return; }
    if (err == GPIO_ERR_TIMEOUT)   { sys_puts(console_ep, "Таймаут: контроллер не завершил обмен. Проверьте подтяжку SDA/SCL.\n"); return; }
    if (err == GPIO_ERR_CLKT)      { sys_puts(console_ep, "Устройство слишком долго держало SCL (clock stretch).\n"); return; }
    if (err == GPIO_ERR_BAD_ARG)   { sys_puts(console_ep, "Недопустимый аргумент.\n"); return; }
    if (err == GPIO_ERR_NOT_READY) { sys_puts(console_ep, "Контроллер I2C не инициализирован.\n"); return; }
    if (err != 0)                  { sys_puts(console_ep, "Ошибка обмена.\n"); return; }
    if (got == 0) { sys_puts(console_ep, "ok\n"); return; }
    // Сначала ВЫНИМАЕМ байты из регистров сообщения, потом печатаем:
    // sys_puts — это тоже seL4_Call, и он затирает IPC-буфер. Печать
    // "по ходу чтения" выдавала бы мусор начиная со второго байта.
    if (got > (seL4_Word)GPIO_I2C_MAX_LEN) got = (seL4_Word)GPIO_I2C_MAX_LEN;
    unsigned char data[GPIO_I2C_MAX_LEN];
    for (seL4_Word i = 0; i < got; i++) data[i] = (unsigned char)(seL4_GetMR(2 + i) & 0xFF);
    for (seL4_Word i = 0; i < got; i++) {
        if (i) sys_puts(console_ep, " ");
        put_byte_hex(console_ep, data[i]);
    }
    sys_puts(console_ep, "\n");
}

// Разбить строку на слова по пробелам НА МЕСТЕ. Возвращает число слов.
// Тот же приём, что уже применён к конвейерам ниже, только общий.
static int split_words(char *line, char **out, int max_words) {
    int n = 0;
    char *p = line;
    while (*p && n < max_words) {
        while (*p == ' ') p++;
        if (!*p) break;
        out[n++] = p;
        while (*p && *p != ' ') p++;
        if (*p) { *p = '\0'; p++; }
    }
    return n;
}

static bool is_all_digits(const char *str) {
    if (!str || *str == '\0') return false;
    for (const char *p = str; *p; p++) {
        if (*p < '0' || *p > '9') return false;
    }
    return true;
}

static bool is_piping = false;

enum NetCommand {
    NET_CMD_PING = 1,
    NET_CMD_SEND = 2,
    NET_CMD_STATUS = 3,
    NET_CMD_RESOLVE = 4,
    NET_CMD_RECV = 5,
    NET_CMD_NTP = 6,
    NET_CMD_NTP_STATUS = 7,
};

// Фаза 4.5.6 (Wi-Fi data-plane, per-interface команды шелла) — значения
// ДОЛЖНЫ совпадать с NetIface enum в net_driver.cpp (IFACE_GENET/IFACE_WIFI);
// протокол NET_CMD_* между процессами и так уже задаётся простым совпадением
// чисел без общего заголовка (см. enum NetCommand выше), это тот же приём.
constexpr seL4_Word NET_IFACE_GENET = 0;
constexpr seL4_Word NET_IFACE_WIFI  = 1;

// Офсеты readiness-флага/DNS-IP/ping-статистики в общей SHM — по одному
// набору на интерфейс. GENET занимает исторический диапазон 4060-4095
// (не трогаем, старые скрипты/привычки не должны сломаться), Wi-Fi получает
// отдельный диапазон дальше (4100-8191 между net_vfs_lock'ом на 4096 и
// WIFI_SHM_* на 8192 — полностью свободно, с большим запасом). Числа ДОЛЖНЫ
// совпадать с одноимёнными функциями в net_driver.cpp.
// ВАЖНО: dns_ip читается/пишется как seL4_Word (8 байт на aarch64) — на
// Device-памяти (см. map_frame_robust()/main.cpp) невыровненный на 8 байт
// доступ ловит Alignment Fault (живой краш: было 4204, не кратно 8 — см.
// net_driver.cpp). Числа здесь ДОЛЖНЫ совпадать с net_driver.cpp.
static inline uint32_t net_mailbox_ready_offset(seL4_Word iface) { return (iface == NET_IFACE_WIFI) ? 4200 : 4060; }
static inline uint32_t net_mailbox_dns_ip_offset(seL4_Word iface) { return (iface == NET_IFACE_WIFI) ? 4208 : 4064; }
// issuse.txt №24: см. 1:1-копию в net_driver.cpp — было 4068 (перекрывало
// 8-байтовую запись dns_ip на 4064-4071), перенесено на 4104.
static inline uint32_t net_mailbox_ping_stats_offset(seL4_Word iface) { return (iface == NET_IFACE_WIFI) ? 4216 : 4104; }

// По просьбе пользователя — без явного `-W` шелл сам выбирает интерфейс:
// GENET, если у него реально есть IP (dhcp_bound), иначе Wi-Fi, если есть у
// него, иначе сразу ошибка "нет сети" — БЕЗ обращения к net_driver вообще
// (незачем ждать таймаут DHCP на мёртвом интерфейсе). net_driver публикует
// dhcp_bound обоих интерфейсов сюда каждый тик (см. net_publish_iface_ready()
// в net_driver.cpp) — простые uint32_t, 4-байтного выравнивания достаточно.
// Числа ДОЛЖНЫ совпадать с net_ready_flag_offset() там же.
static inline uint32_t net_ready_flag_offset(seL4_Word iface) { return (iface == NET_IFACE_WIFI) ? 4248 : 4244; }

static char *next_token(char **cursor) {
    if (!cursor || !*cursor) return nullptr;
    char *tok = *cursor;
    while (*tok == ' ') tok++;
    if (*tok == '\0') { *cursor = tok; return nullptr; }

    char *end = tok;
    while (*end && *end != ' ') end++;
    if (*end == ' ') {
        *end = '\0';
        end++;
        while (*end == ' ') end++;
    }
    *cursor = end;
    return tok;
}

static int parse_port(const char *str, uint16_t *out) {
    if (!str || !*str) return -1;
    int value = 0;
    while (*str >= '0' && *str <= '9') {
        value = value * 10 + (*str - '0');
        if (value > 65535) return -1;
        str++;
    }
    if (*str != '\0' || value <= 0) return -1;
    *out = (uint16_t)value;
    return 0;
}

static int parse_ipv4(const char *str, uint8_t out[4]) {
    for (int part = 0; part < 4; part++) {
        if (!str || *str < '0' || *str > '9') return -1;
        int value = 0;
        int digits = 0;
        while (*str >= '0' && *str <= '9') {
            value = value * 10 + (*str - '0');
            if (value > 255) return -1;
            str++;
            digits++;
        }
        if (digits == 0) return -1;
        out[part] = (uint8_t)value;
        if (part < 3) {
            if (*str != '.') return -1;
            str++;
        }
    }
    return *str == '\0' ? 0 : -1;
}

static seL4_Word pack_ipv4(const uint8_t ip[4]) {
    return ((seL4_Word)ip[0] << 24) | ((seL4_Word)ip[1] << 16) |
           ((seL4_Word)ip[2] << 8) | (seL4_Word)ip[3];
}

// Общий разбор "-W" (принудительно Wi-Fi, игнорируя авто-выбор ниже) для
// ping/send/sendto/recv/ntp. НЕ через next_token(): тот необратимо режет
// строку на месте (заменяет разделяющий пробел на '\0'), а send/sendto
// должны получить остаток строки как есть, ВКЛЮЧАЯ пробелы (это текст
// сообщения, не токен) — поэтому здесь ручной, недеструктивный разбор
// префикса: если флага нет, *cursor вообще не трогаем. Возвращает true,
// если флаг был и cursor сдвинут; false — флага нет, cursor как был.
static bool parse_wifi_flag(char **cursor) {
    if (!cursor || !*cursor) return false; // netstat/recv/ntp без аргументов вообще (arg == nullptr)
    char *p = *cursor;
    while (*p == ' ') p++;
    if (p[0] == '-' && p[1] == 'W' && (p[2] == ' ' || p[2] == '\0')) {
        p += 2;
        while (*p == ' ') p++;
        *cursor = p;
        return true;
    }
    return false;
}

// Без явного "-W" — авто-выбор интерфейса по умолчанию (по просьбе
// пользователя): GENET, если у него реально есть IP; иначе Wi-Fi, если есть
// у него; иначе сообщаем "нет сети" СРАЗУ, локально, вообще не трогая
// net_driver — незачем ждать 5-10с таймаута DHCP на заведомо мёртвом
// интерфейсе. Готовность обоих читается напрямую из SHM (net_driver
// публикует dhcp_bound туда каждый тик, см. net_publish_iface_ready() в
// net_driver.cpp) — дёшево, без единого IPC-вызова.
static bool pick_default_iface(seL4_CPtr console_ep, seL4_Word *out_iface) {
    volatile uint32_t *genet_ready = (volatile uint32_t*)(shm_base + net_ready_flag_offset(NET_IFACE_GENET));
    volatile uint32_t *wifi_ready  = (volatile uint32_t*)(shm_base + net_ready_flag_offset(NET_IFACE_WIFI));
    if (*genet_ready) { *out_iface = NET_IFACE_GENET; return true; }
    if (*wifi_ready)  { *out_iface = NET_IFACE_WIFI;  return true; }
    sys_puts(console_ep, "[SHELL] Error: no network connection available (neither GENET nor Wi-Fi has an IP). Use 'wifi connect' or plug in the cable.\n");
    return false;
}

// Общая обвязка для ping/send/sendto/recv/ntp: "-W" — принудительно Wi-Fi;
// иначе — авто-выбор (см. pick_default_iface() выше). Возвращает false,
// если сети нет вообще (ошибка уже напечатана, вызывающий код должен сразу
// `continue`).
static bool resolve_iface(seL4_CPtr console_ep, char **cursor, seL4_Word *out_iface) {
    if (parse_wifi_flag(cursor)) { *out_iface = NET_IFACE_WIFI; return true; }
    return pick_default_iface(console_ep, out_iface);
}

static void net_send_text_command(seL4_CPtr net_ep, seL4_Word cmd, seL4_Word ip, seL4_Word port, const char *text, seL4_Word iface) {
    const int word_bytes = sizeof(seL4_Word);
    const int max_text = 48;
    char clipped[max_text];
    int text_len = 0;

    if (text) {
        while (text[text_len] && text_len < max_text) {
            clipped[text_len] = text[text_len];
            text_len++;
        }
    }

    seL4_SetMR(0, cmd);
    seL4_SetMR(1, ip);
    seL4_SetMR(2, port);
    seL4_SetMR(3, (seL4_Word)text_len);
    seL4_SetMR(4, iface); // Фаза 4.5.6 — см. NetIface в net_driver.cpp; текст теперь начинается с MR5, не MR4

    int word_count = (text_len + word_bytes - 1) / word_bytes;
    for (int w = 0; w < word_count; w++) {
        seL4_Word packed = 0;
        for (int b = 0; b < word_bytes; b++) {
            int idx = w * word_bytes + b;
            if (idx < text_len) {
                packed |= ((seL4_Word)(uint8_t)clipped[idx]) << (b * 8);
            }
        }
        seL4_SetMR(5 + w, packed);
    }

    seL4_Send(net_ep, seL4_MessageInfo_new(0, 0, 0, 5 + word_count));
    seL4_Yield();
}

// Фикс мейлбоксов->IPC (см. situation.txt) — ping отдельно от
// net_send_text_command() выше: тот всегда шлёт fire-and-forget seL4_Send
// (остальные команды по-прежнему сами поллят SHM-мейлбокс), а ping теперь
// блокирующий seL4_Call — net_driver откладывает reply (seL4_CNode_SaveCaller)
// и присылает его, только когда серия пингов реально завершена (см.
// net_driver.cpp: NET_CMD_PING/net_schedule_next_ping). Без текстового
// payload (ping его не использует), поэтому формат сообщения проще, чем в
// net_send_text_command().
static void net_call_ping(seL4_CPtr net_ep, seL4_Word ip, seL4_Word count, seL4_Word iface) {
    seL4_SetMR(0, NET_CMD_PING);
    seL4_SetMR(1, ip);
    seL4_SetMR(2, count);
    seL4_SetMR(3, 0);
    seL4_SetMR(4, iface);
    seL4_Call(net_ep, seL4_MessageInfo_new(0, 0, 0, 5));
}

#define sys_puts_direct sys_puts

// issuse.txt (найдено 2026-08-16 при расследовании зависания `cmd | grep`) —
// SYS_CLONE/SYS_THREAD_EXIT (sys_thread_exit()/spawn_thread(), ранее здесь)
// удалены: grep был ЕДИНСТВЕННЫМ пользователем этого пути в кодовой базе, и
// на живом железе seL4_Call() из клонированного потока к root через cptr
// 100+pid (тот же слот, что и TCB fault_ep) НИКОГДА не доходит до root —
// 100% детерминированно, независимо от объёма данных/heartbeat/watchdog
// (6 hw-прогонов, все варианты дали идентичный результат). Сама механика
// SYS_CLONE(101)/SYS_THREAD_EXIT(105) в main.cpp пока НЕ удалена (не
// root-caused, трогать рискованно) — просто ничем в кодовой базе больше не
// вызывается. См. run_grep_filter() ниже — grep теперь работает как обычная
// функция в потоке шелла, что и корректно: к моменту её вызова конвейер уже
// не конкурентный (shell полностью ждёт левую часть до того, как вызывает
// правую), отдельный поток был не нужен архитектурно, а не только из-за бага.

static char sys_read(seL4_CPtr _ignored) {
    return sys_read_fd(0);
}

// Блокирующее чтение одного байта: пропускает "нет данных" (-1/255) от
// uart_driver, пока реальный байт не придёт. Нужно и для обычного ввода, и
// для дочтения байтов ANSI-последовательности стрелки (см. цикл ввода ниже) —
// после ESC второй и третий байт могут ещё не долететь до kbd_buffer.
static char sys_read_blocking(seL4_CPtr console_ep) {
    while (1) {
        char c = sys_read(console_ep);
        if (c == (char)-1 || c == (char)255) { seL4_Yield(); continue; }
        return c;
    }
}

static seL4_Word sys_get_time(seL4_CPtr timer_ep) {
    seL4_SetMR(0, 3); // 3 = SYS_GET_TIME
    seL4_Call(timer_ep, seL4_MessageInfo_new(0, 0, 0, 1));
    return seL4_GetMR(0);
}

// Мс с момента запуска timer_driver (не привязано к эпохе Unix).
static seL4_Word sys_get_uptime(seL4_CPtr timer_ep) {
    seL4_SetMR(0, 4); // 4 = SYS_GET_UPTIME
    seL4_Call(timer_ep, seL4_MessageInfo_new(0, 0, 0, 1));
    return seL4_GetMR(0);
}

// Фаза 7 (DVFS) — сообщает root "только что была введена команда", см.
// SYS_MARK_SHELL_ACTIVITY в common.h. Вызывается один раз на каждую
// непустую строку, независимо от того, builtin это или /sbin exec.
static void sys_mark_activity(seL4_CPtr root_ep, seL4_CPtr timer_ep) {
    seL4_SetMR(0, SYS_MARK_SHELL_ACTIVITY);
    seL4_SetMR(1, sys_get_uptime(timer_ep));
    seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 2));
}

// Температура кристалла (миллиградусы Цельсия), см. SYS_GET_TEMP в
// timer_driver.cpp. Возвращает false, пока AVS-датчик еще не выдал
// валидное показание (единичные мс сразу после старта).
static bool sys_get_temp_mC(seL4_CPtr timer_ep, int32_t *out_mC) {
    seL4_SetMR(0, 6); // 6 = SYS_GET_TEMP
    seL4_Call(timer_ep, seL4_MessageInfo_new(0, 0, 0, 1));
    seL4_Word status = seL4_GetMR(0);
    *out_mC = (int32_t)(int64_t)seL4_GetMR(1);
    return status == 0;
}

// Диагностика VideoCore mailbox (Фаза 4.6, расследование DVFS — см.
// ROADMAP.md/timer_driver.cpp SYS_MBOX_PROBE). Возвращает индекс
// сработавшего варианта трансляции bus-адреса или -1, если не ответил
// ни на один.
static int sys_mbox_probe(seL4_CPtr timer_ep) {
    seL4_SetMR(0, 7); // 7 = SYS_MBOX_PROBE
    seL4_Call(timer_ep, seL4_MessageInfo_new(0, 0, 0, 1));
    return (int)(seL4_Word)seL4_GetMR(0);
}

// Фаза 7 (DVFS) — текущая/мин/макс частота ARM-ядер, см. SYS_CPUFREQ_GET
// в timer_driver.cpp. Возвращает false, если mailbox недоступен вообще
// (другая плата/прошивка — фича молчит, не падает).
static bool sys_cpufreq_get(seL4_CPtr timer_ep, seL4_Word *cur_hz, seL4_Word *min_hz, seL4_Word *max_hz, seL4_Word *measured_hz) {
    seL4_SetMR(0, 10); // 10 = SYS_CPUFREQ_GET
    seL4_Call(timer_ep, seL4_MessageInfo_new(0, 0, 0, 1));
    seL4_Word ok = seL4_GetMR(0);
    *cur_hz = seL4_GetMR(1); *min_hz = seL4_GetMR(2); *max_hz = seL4_GetMR(3); *measured_hz = seL4_GetMR(4);
    return ok != 0;
}

// want_min: true = принудительно частота-минимум, false = максимум (турбо).
static bool sys_cpufreq_set(seL4_CPtr timer_ep, bool want_min, seL4_Word *actual_hz) {
    seL4_SetMR(0, 11); // 11 = SYS_CPUFREQ_SET
    seL4_SetMR(1, want_min ? 0 : 1);
    seL4_Call(timer_ep, seL4_MessageInfo_new(0, 0, 0, 2));
    seL4_Word ok = seL4_GetMR(0);
    *actual_hz = seL4_GetMR(1);
    return ok != 0;
}

// Фаза 7 (продолжение) — состояние энергодомена VideoCore (HDMI/камера/
// видеокодек/3D — см. platform.h MBOX_DOMAIN_*), см. SYS_MBOX_DOMAIN_GET
// в timer_driver.cpp. *is_on валиден только если возвращает true.
static bool sys_mbox_domain_get(seL4_CPtr timer_ep, seL4_Word domain_id, bool *is_on) {
    seL4_SetMR(0, 13); // 13 = SYS_MBOX_DOMAIN_GET
    seL4_SetMR(1, domain_id);
    seL4_Call(timer_ep, seL4_MessageInfo_new(0, 0, 0, 2));
    seL4_Word ok = seL4_GetMR(0);
    *is_on = seL4_GetMR(1) != 0;
    return ok != 0;
}

// Разбивает число дней с 1970-01-01 на (год, месяц, день) в пролептическом
// григорианском календаре. Алгоритм Хауарда Хиннанта (chrono-совместимый,
// не требует libc/времени с плавающей точкой).
static void civil_from_days(long z, int *y, int *m, int *d) {
    z += 719468;
    long era = (z >= 0 ? z : z - 146096) / 146097;
    unsigned doe = (unsigned)(z - era * 146097);
    unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    unsigned mp = (5 * doy + 2) / 153;
    *d = (int)(doy - (153 * mp + 2) / 5 + 1);
    *m = (int)(mp + (mp < 10 ? 3 : -9));
    *y = (int)((long)yoe + era * 400 + (*m <= 2 ? 1 : 0));
}

static void put_2digit(seL4_CPtr console_ep, int val) {
    char buf[3];
    if (val < 0) val = 0;
    if (val > 99) val = 99;
    buf[0] = (char)('0' + (val / 10));
    buf[1] = (char)('0' + (val % 10));
    buf[2] = '\0';
    sys_puts(console_ep, buf);
}

// Печатает "YYYY-MM-DD HH:MM:SS UTC+N" по мс с эпохи Unix (UTC) и смещению в часах.
static void print_localtime(seL4_CPtr console_ep, seL4_Word epoch_ms, int tz_offset_hours) {
    long total_seconds = (long)(epoch_ms / 1000) + (long)tz_offset_hours * 3600;
    long days = total_seconds / 86400;
    long secs_of_day = total_seconds % 86400;
    if (secs_of_day < 0) { secs_of_day += 86400; days -= 1; }

    int year, month, day;
    civil_from_days(days, &year, &month, &day);

    int hour = (int)(secs_of_day / 3600);
    int minute = (int)((secs_of_day % 3600) / 60);
    int second = (int)(secs_of_day % 60);

    sys_putdec((seL4_Word)year);
    sys_puts(console_ep, "-"); put_2digit(console_ep, month);
    sys_puts(console_ep, "-"); put_2digit(console_ep, day);
    sys_puts(console_ep, " "); put_2digit(console_ep, hour);
    sys_puts(console_ep, ":"); put_2digit(console_ep, minute);
    sys_puts(console_ep, ":"); put_2digit(console_ep, second);
    sys_puts(console_ep, " UTC");
    sys_puts(console_ep, tz_offset_hours >= 0 ? "+" : "-");
    sys_putdec((seL4_Word)(tz_offset_hours >= 0 ? tz_offset_hours : -tz_offset_hours));
    sys_puts(console_ep, "\n");
}

// Фаза 4.5 (см. ROADMAP.md/timer_driver.cpp SYS_SLEEP_MS): раньше это был
// клиентский busy-poll (sys_get_time() в цикле с seL4_Yield()) — теперь
// обычный блокирующий IPC-вызов, timer_driver сам спит на реальном IRQ
// физического таймера и отвечает по дедлайну.
// issuse.txt №31: возвращает false, если timer_driver отказал (все
// MAX_PENDING_SLEEPS слотов заняты — отвечает -1 сразу, не взводя сон)
// — раньше это MR0 вообще не читался, и sleep-команда безусловно
// печатала "Woke up!", даже если реально проспала 0мс.
static bool sys_sleep(seL4_CPtr timer_ep, seL4_Word ms) {
    seL4_SetMR(0, 8); // 8 = SYS_SLEEP_MS
    seL4_SetMR(1, ms);
    seL4_Call(timer_ep, seL4_MessageInfo_new(0, 0, 0, 2));
    return (int)seL4_GetMR(0) != -1;
}

static void sys_recover(const char* driver_name) {
    seL4_CPtr root_ep = get_local_ipc()->msg[BOOT_ROOT_EP];

    char safe_name[32] = {0};
    my_strncpy(safe_name, driver_name, 31);

    seL4_SetMR(0, 117); // SYS_RECOVER
    uint64_t* name_ptr = (uint64_t*)safe_name;
    for (int i = 0; i < 4; i++) {
        seL4_SetMR(i + 1, name_ptr[i]);
    }

    // Передаем 5 регистров (1 для номера сисколла + 4 для имени)
    seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 5));
}

// План "Сигналы драйверам" — лёгкая альтернатива sys_recover() (kill+
// full-respawn) для случая "драйвер жив, просто переинициализировать
// железо". 1:1 упаковка с sys_recover(), плюс MR5=тип сигнала. Возврат
// MR0: 0=ok, -1=не найден, -2=admin-check не прошёл, -3=не поддержано,
// -4=драйвер на не-нулевом ядре не отвечает (issuse.txt №74/б — форвард не
// сделан намеренно, иначе блокирующий seL4_Call повесил бы root).
static int sys_driver_signal(seL4_CPtr root_ep, const char* driver_name, int sig) {
    char safe_name[32] = {0};
    my_strncpy(safe_name, driver_name, 31);

    seL4_SetMR(0, 148); // SYS_DRIVER_SIGNAL
    uint64_t* name_ptr = (uint64_t*)safe_name;
    for (int i = 0; i < 4; i++) {
        seL4_SetMR(i + 1, name_ptr[i]);
    }
    seL4_SetMR(5, (seL4_Word)sig);

    seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 6));
    return (int)seL4_GetMR(0);
}

// Ручной жизненный цикл Wi-Fi (см. common.h SYS_START_WIFI/SYS_STOP_WIFI/
// SYS_WIFI_STATUS — wifi_driver больше не спавнится при загрузке, подозрение
// на гонку мапинга/таймингов при одновременном спавне с остальными
// драйверами, см. ROADMAP.md/память проекта). В отличие от sys_recover()
// выше, имя процесса передавать не нужно — рутсервер сам ищет "wifi_driver".
static int sys_start_wifi() {
    seL4_CPtr root_ep = get_local_ipc()->msg[BOOT_ROOT_EP];
    seL4_SetMR(0, SYS_START_WIFI);
    seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 1));
    return (int)seL4_GetMR(0);
}

static int sys_stop_wifi() {
    seL4_CPtr root_ep = get_local_ipc()->msg[BOOT_ROOT_EP];
    seL4_SetMR(0, SYS_STOP_WIFI);
    seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 1));
    return (int)seL4_GetMR(0);
}

// Возвращает 0 (не запущен) / 1 (запущен, ещё не готов) / 2 (готов принимать
// WIFI_CMD_*). Любой seL4_Call(wifi_ep, ...) ДО статуса 2 рискует зависнуть
// навсегда — до Милстоуна с ручным стартом wifi_driver всегда был жив к
// моменту, когда шелл печатал приглашение, так что этой проверки нигде не
// требовалось; теперь любая команда, зовущая wifi_ep, обязана проверять это.
static int sys_wifi_status() {
    seL4_CPtr root_ep = get_local_ipc()->msg[BOOT_ROOT_EP];
    seL4_SetMR(0, SYS_WIFI_STATUS);
    seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 1));
    return (int)seL4_GetMR(0);
}

static void wifi_print_not_ready(seL4_CPtr console_ep, int status) {
    if (status == 0) sys_puts(console_ep, "wifi_driver is not running — run 'wifi start' first.\n");
    else sys_puts(console_ep, "wifi_driver is still starting up (SDIO/firmware bring-up) — try again shortly.\n");
}

// Единственное место, которое кладёт SSID/пароль в control-plane SHM и
// звонит драйверу. Два вызывающих — подкоманда `wifi connect` и автозапуск
// при загрузке (wifi_autostart() ниже); держать у них по своей копии этой
// раскладки нельзя: офсеты и обязательное зануление пароля разъехались бы
// при первой же правке одного из них.
// pass == nullptr либо пустая строка -> ОТКРЫТАЯ сеть (драйвер понимает это
// по pass_len == 0). Возвращает код WifiConnectResult драйвера (0 = успех).
// secret: пароль ЛИБО 32 сырых байта PMK (secret_is_pmk) — поэтому длина
// передаётся явно: в PMK законно встречается нулевой байт, и strlen тут соврёт.
// secret_len == 0 — открытая сеть.
// out_pmk/out_pmk_valid: PMK, который вычислил драйвер; по нему вызывающий
// сохраняет сеть, чтобы на карте не лежал пароль (см. PATH_WIFI_PQW).
static seL4_Word wifi_send_connect(seL4_CPtr console_ep, seL4_CPtr wifi_ep,
                                   const char *ssid, const char *secret, int secret_len,
                                   bool secret_is_pmk, bool verbose,
                                   uint8_t *out_pmk, bool *out_pmk_valid) {
    char *shm = shm_base;
    uint32_t ssid_len = 0; while (ssid[ssid_len] && ssid_len < 32) ssid_len++;
    uint32_t pass_len = (secret_len > 0 && secret != nullptr) ? (uint32_t)secret_len : 0;
    if (pass_len > 63) pass_len = 63;
    if (out_pmk_valid) *out_pmk_valid = false;

    *(uint32_t*)(shm + WIFI_SHM_SSID_LEN_OFFSET) = ssid_len;
    for (uint32_t i = 0; i < 32; i++) (shm + WIFI_SHM_SSID_OFFSET)[i] = (i < ssid_len) ? ssid[i] : '\0';
    *(uint32_t*)(shm + WIFI_SHM_PASS_LEN_OFFSET) = pass_len;
    for (uint32_t i = 0; i < 64; i++) (shm + WIFI_SHM_PASS_OFFSET)[i] = (i < pass_len) ? secret[i] : '\0';
    shm[WIFI_SHM_PASS_IS_PMK_OFFSET] = secret_is_pmk ? 1 : 0;

    sys_puts(console_ep, "Connecting to \""); sys_puts(console_ep, ssid);
    if (pass_len == 0) {
        sys_puts(console_ep, "\" (открытая сеть, БЕЗ шифрования) — this can take up to ~15s...\n");
    } else if (secret_is_pmk) {
        sys_puts(console_ep, "\" (WPA2-PSK, ключ из знакомых сетей) — this can take up to ~15s...\n");
    } else {
        sys_puts(console_ep, "\" (WPA2-PSK) — this can take up to ~15s while firmware completes the 4-way handshake...\n");
    }

    seL4_SetMR(0, WIFI_CMD_CONNECT);
    seL4_SetMR(1, verbose ? 1 : 0); // "-l" — подробный лог самого драйвера на время этой команды
    seL4_MessageInfo_t conn_reply = seL4_Call(wifi_ep, seL4_MessageInfo_new(0, 0, 0, 2));
    seL4_Word result = seL4_GetMR(0);
    seL4_Word reason = seL4_GetMR(1);
    // MR2..MR5 — PMK (4 слова по 8 байт), MR6 — есть ли он (у открытой сети нет).
    // ДЛИНУ ОТВЕТА ПРОВЕРЯЕМ ЯВНО: со старым /service/wifi.elf (если прошить
    // только одну партицию) ответ будет из двух слов, и MR6 прочитался бы из
    // остатков буфера — ненулевой мусор уехал бы в файл знакомых сетей ВМЕСТО
    // ключа. Это был бы молчаливый порченый файл, худший из возможных исходов.
    if (out_pmk != nullptr && seL4_MessageInfo_get_length(conn_reply) >= 7 && seL4_GetMR(6) != 0) {
        for (int w = 0; w < 4; w++) {
            seL4_Word packed = seL4_GetMR(2 + w);
            for (int b = 0; b < 8; b++) out_pmk[w * 8 + b] = (uint8_t)((packed >> (b * 8)) & 0xFF);
        }
        if (out_pmk_valid) *out_pmk_valid = true;
    }

    // Фаза 5.3 (least-privilege): пароль в SHM нужен был только на время
    // этого (синхронного) вызова — wifi_driver уже вернулся, дальше он ему
    // не нужен. Раньше зануление делал сам wifi_driver (Фаза 5.1), но теперь
    // у него read-only доступ к control-plane странице (main.cpp,
    // shm_page_readonly_for_role) — эту запись выполняет shell, у которого и
    // так RW здесь (он же пароль сюда и положил).
    for (uint32_t i = 0; i < 64; i++) (shm + WIFI_SHM_PASS_OFFSET)[i] = 0;
    *(uint32_t*)(shm + WIFI_SHM_PASS_LEN_OFFSET) = 0;
    shm[WIFI_SHM_PASS_IS_PMK_OFFSET] = 0;

    if (result == 0) {
        sys_puts(console_ep, "Connected!\n");
        my_strlcpy(g_wifi_current_ssid, ssid, sizeof(g_wifi_current_ssid));
    } else {
        sys_puts(console_ep, "Connect FAILED (code "); sys_putdec(result);
        sys_puts(console_ep, ", reason "); sys_putdec(reason);
        sys_puts(console_ep, ") — see driver log above for details.\n");
    }
    return result;
}

// Возвращает true, если mailbox разблокировался сам (операция реально
// завершилась), false — если пришлось снимать блокировку по таймауту (см.
// использование в "ping": печатать статистику серии имеет смысл только в
// первом случае — во втором никакой статистики в SHM ещё не записано).
static bool wait_for_net_mailbox(seL4_CPtr console_ep, seL4_CPtr timer_ep, int timeout_ms, seL4_Word iface) {
    volatile int* net_mailbox = (volatile int*)(shm_base + net_mailbox_ready_offset(iface));
    // ИСПРАВЛЕНО (issuse.txt — ложные "timed out"/emergency recovery живого
    // net_driver): раньше elapsed считался как число ВЫЗОВОВ sys_sleep(100)
    // умножить на 100, в предположении, что каждый вызов реально проспал
    // 100мс. Но timer_driver.cpp держит только ОДИН отложенный sleep
    // одновременно (один аппаратный компаратор на процесс) и мгновенно
    // отвечает -1 любому SYS_SLEEP_MS, пока слот занят (см. timer_driver.cpp
    // sys==8) — а sys_sleep() в шелле этот код возврата вообще не проверяет.
    // Если слот в это время занят (конкурентный сон откуда-то ещё), весь
    // цикл пролетал заявленный таймаут почти мгновенно, реально не прождав
    // ни секунды — живой лог поймал именно это: "timed out (10s)" появлялось
    // тут же, вперемешку с print'ами net_driver, который в этот момент
    // только начинал работу. SYS_GET_UPTIME — отдельный, всегда немедленно
    // отвечающий запрос (не участвует в том же отложенном sleep-механизме),
    // им и меряем реальное время; sys_sleep(100) остаётся только способом не
    // жечь CPU в busy-loop, а не источником истины о прошедшем времени.
    uint64_t start_ms = sys_get_uptime(timer_ep);
    int elapsed = 0;
    while (net_mailbox[0] == 1 && elapsed < timeout_ms) {
        sys_sleep(timer_ep, 100);
        elapsed = (int)(sys_get_uptime(timer_ep) - start_ms);
    }
    if (net_mailbox[0] == 1) {
        sys_puts(console_ep, "\n[SHELL] Error: Network operation timed out (");
        char buf[10]; int s = timeout_ms / 1000, j = 0;
        if (s == 0) buf[j++] = '0';
        while(s > 0) { buf[j++] = (s % 10) + '0'; s /= 10; }
        while(j > 0) { char c[2] = {buf[--j], 0}; sys_puts(console_ep, c); }
        sys_puts(console_ep, "s). Unblocking shell.\n");
        net_mailbox[0] = 0; // Снимаем блокировку насильно

        // НОВОЕ: Перезапуск зависшего сетевого драйвера!
        sys_puts(console_ep, "[SHELL] Initiating emergency recovery for net_driver...\n");
        sys_recover("net_driver");
        return false;
    }
    return true;
}

static void sys_wait(seL4_CPtr root_ep, int pid) {
    seL4_IPCBuffer *ipc = get_local_ipc();
    ipc->msg[0] = 106; // SYS_WAIT
    ipc->msg[1] = pid;
    seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 2));
}

static void sys_exit(seL4_CPtr root_ep) {
    seL4_IPCBuffer *ipc = get_local_ipc();
    ipc->msg[0] = 103; // SYS_EXIT
    seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 1));
    while(1) seL4_Yield();
}

static seL4_Word sys_shm_get(seL4_CPtr root_ep, int shm_id, seL4_Word vaddr) {
    seL4_IPCBuffer *ipc = get_local_ipc();
    ipc->msg[0] = 107; // SYS_SHM_GET
    ipc->msg[1] = shm_id;
    ipc->msg[2] = vaddr;
    seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 3));
    // issuse.txt №64 — было int (усекает 64-битный vaddr на верхних битах,
    // на этой платформе пока безвредно чисто по значениям, но некорректно
    // по типу); реальный протокол SYS_SHM_GET отвечает 0 ТОЛЬКО при ошибке
    // и настоящим vaddr (не статус-кодом) при успехе — см. правку ниже,
    // единственный вызывающий (команда `shm`) раньше трактовал это ровно
    // наоборот.
    return seL4_GetMR(0);
}

static int sys_getpid(seL4_CPtr root_ep) {
    seL4_IPCBuffer *ipc = get_local_ipc();
    ipc->msg[0] = 108; // SYS_GETPID
    seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 1));
    return (int)seL4_GetMR(0);
}

#define CWD_SIZE 64
// SHM_TOTAL_SIZE больше НЕ определяется здесь — см. h/platform.h и разбор
// бага там же: местная копия 16384 отстала от раскладки и ломала запись
// файлов через область полезной нагрузки.
// Стартовое значение отражает то, куда blk_driver сам переходит при
// монтировании (см. USER_ROOT_DIR/fat32_cd в blk_driver.cpp main()) — иначе
// pwd/приглашение показывали бы "/" пока реальный cwd на сервере уже "/root".
static char current_working_dir[CWD_SIZE] = "/root";
static char arg_buffer[512];

// История команд — только в оперативной памяти (кольцевой буфер), сбрасывается
// при перезапуске shell. Размер строки (256) совпадает с буфером cmd[] в
// main() — issuse.txt №30 (расследование): было 64, "touch <57-символьное
// имя>" (63 символа всей строки) обрезался на последнем символе (см.
// if (i >= 63) continue ниже).
#define CMD_HISTORY_SIZE 400
static char cmd_history[CMD_HISTORY_SIZE][256];
static int cmd_history_count = 0;
static int cmd_history_head = 0; // индекс слота для следующей записи

static void history_push(const char *cmd) {
    if (!cmd || !cmd[0]) return;
    my_strlcpy(cmd_history[cmd_history_head], cmd, (int)sizeof(cmd_history[0]));
    cmd_history_head = (cmd_history_head + 1) % CMD_HISTORY_SIZE;
    if (cmd_history_count < CMD_HISTORY_SIZE) cmd_history_count++;
}

// distance_back: 1 = последняя выполненная команда, 2 = предпоследняя, и т.д.
static const char *history_get(int distance_back) {
    if (distance_back < 1 || distance_back > cmd_history_count) return nullptr;
    int idx = (cmd_history_head - distance_back + CMD_HISTORY_SIZE) % CMD_HISTORY_SIZE;
    return cmd_history[idx];
}

// issuse.txt №57: раньше ".." резолвилась только когда весь аргумент cd
// был буквально ".." (ручной разбор в обработчике cd) — "foo/.." или
// "../foo" проваливались в обычную конкатенацию ниже без какой-либо
// нормализации. normalize_absolute_path() резолвит "." и ".." в ЛЮБОМ
// месте уже собранного абсолютного пути, единообразно для cd/echo>/
// touch/rm/mkdir/cat/mv (все идут через build_absolute_path). Путь
// длиннее SCRATCH (с большим запасом относительно реальных CWD_SIZE=64/
// длины командной строки) просто не нормализуется — старое поведение,
// не хуже, чем было.
static void normalize_absolute_path(char* target, int max_len) {
    constexpr int SCRATCH = 512;
    if ((int)my_strlen(target) >= SCRATCH) return;

    char src[SCRATCH];
    my_strlcpy(src, target, SCRATCH);

    constexpr int MAX_COMPONENTS = 64;
    int starts[MAX_COMPONENTS];
    int lens[MAX_COMPONENTS];
    int n = 0;

    int i = 1; // после ведущего '/'
    while (src[i] != '\0') {
        while (src[i] == '/') i++;
        if (src[i] == '\0') break;
        int start = i;
        while (src[i] != '\0' && src[i] != '/') i++;
        int len = i - start;
        if (len == 1 && src[start] == '.') {
            // "." — сам текущий каталог, пропускаем компонент
        } else if (len == 2 && src[start] == '.' && src[start + 1] == '.') {
            if (n > 0) n--; // ".." — подняться на уровень выше
        } else if (n < MAX_COMPONENTS) {
            starts[n] = start; lens[n] = len; n++;
        }
    }

    char out[SCRATCH];
    int w = 0;
    out[w++] = '/';
    for (int c = 0; c < n; c++) {
        if (c > 0) out[w++] = '/';
        for (int k = 0; k < lens[c] && w < SCRATCH - 1; k++) out[w++] = src[starts[c] + k];
    }
    out[w] = '\0';

    my_strlcpy(target, out, max_len);
}

// max_len - полный размер буфера target (включая место под '\0').
// Результат всегда '\0'-терминирован в пределах [0, max_len); при
// переполнении путь молча обрезается, но выхода за границы буфера не происходит.
static void build_absolute_path(char* target, const char* arg, int max_len) {
    if (max_len <= 0) return;
    if (arg[0] == '/') {
        my_strlcpy(target, arg, max_len); // Уже абсолютный
    } else {
        int len = my_strlcpy(target, current_working_dir, max_len);
        if (len > 0 && target[len - 1] != '/' && len + 1 < max_len) {
            target[len] = '/';
            target[len + 1] = '\0';
            len++;
        }
        if (len < max_len - 1) {
            my_strlcpy(target + len, arg, max_len - len);
        }
    }
    normalize_absolute_path(target, max_len);
}

// issuse.txt №60 — path != nullptr означает "впиши его в SHM САМ, уже под
// взятым мьютексом". Вызывающий, положивший путь в shm_base ЗАРАНЕЕ, имеет
// ту же дыру, что была у тестов: пока он идёт к vfs_lock(), другой клиент
// VFS (фоновый hashtest, например) успевает вписать в ту же общую страницу
// свой путь, и драйвер получает чужое имя. Живой отказ — см. комментарий у
// vfs_lock_with_path() в h/sys_client.h.
// path == nullptr оставлен для команд, которым путь не нужен вообще
// (например SYS_SYNC) и для тех, кто уже держит мьютекс сам.
// Шаг 1 модели доступа: "нет такого файла" и "не разрешено" — разные вещи,
// и печатать их одинаково значит отправлять человека искать несуществующий
// файл вместо того, чтобы посмотреть права. Драйвер уже напечатал СВОЮ
// строку с причиной и путём; здесь отмечаем это для той команды, которую
// набрал человек. Возвращает true, если напечатала (тогда вызывающему не
// надо печатать своё сообщение).
static bool vfs_reported_access_denied(int rc, const char *what) {
    if (rc == VFS_ERR_QUOTA) {
        sys_puts(0, what);
        sys_puts(0, ": не хватило места — исчерпан предел ВАШЕГО процесса (см. 'access').\n");
        return true;
    }
    if (rc == VFS_ERR_RESERVE) {
        sys_puts(0, what);
        sys_puts(0, ": не хватило места — свободного меньше резерва под root (20% тома).\n");
        return true;
    }
    if (rc != VFS_ERR_ACCESS) return false;
    sys_puts(0, what);
    sys_puts(0, ": отказано в доступе (причина и путь — в строке драйвера выше)\n");
    return true;
}

static int vfs_syscall(int syscall_num, seL4_CPtr blk_ep, const char *path = nullptr) {
    vfs_lock();
    if (path != nullptr) my_strlcpy(shm_base, path, SHM_TOTAL_SIZE);

    seL4_SetMR(0, syscall_num);
    seL4_MessageInfo_t info = seL4_MessageInfo_new(0, 0, 0, 1);
    seL4_Call(blk_ep, info);

    int ret_val = seL4_GetMR(0);
    vfs_unlock();
    return ret_val;
}

// Milestone A3 (Фаза 15, см. ROADMAP.md/план) — 1:1 с route_vfs_path() в
// h/sys_client.h. При нескольких одновременно смонтированных
// USB-устройствах клиент больше не может заранее знать имя (или имена)
// точек монтирования — срезает только "/mnt" целиком, дальше решает
// СЕРВЕР (usb_driver.cpp::resolve_device_by_path()) по ведущему
// компоненту остатка (имя тома).
static seL4_CPtr route_vfs_path(char *path, seL4_CPtr blk_ep, seL4_CPtr usb_storage_ep) {
    if (usb_storage_ep == 0) return blk_ep;
    if (path[0] == '/' && path[1] == 'm' && path[2] == 'n' && path[3] == 't' && path[4] == '/') {
        const char *remainder = path + 4;
        int j = 0; while (remainder[j] != '\0') { path[j] = remainder[j]; j++; } path[j] = '\0';
        return usb_storage_ep;
    }
    return blk_ep;
}

// 1:1 с h/sys_client.h — раньше нужна была только ls.cpp (слито в
// run_ls() ниже, бывший sbin/ls.cpp) для листинга "/mnt": точки монтирования
// USB физически не существуют как записи каталога на SD-карте, поэтому
// обычный листинг их не увидит — отдельно запрашиваем у usb_driver'а список
// смонтированных томов (USB_CMD_LIST_VOLUMES возвращает битовую маску +
// имя каждого, 4 регистра/слот, тот же приём упаковки строки в регистры,
// что и cwd/имя exec'а при спавне).
struct UsbVolumeList {
    bool mounted[USB_MAX_DEVICES];
    char name[USB_MAX_DEVICES][32];
};

static bool fetch_usb_volume_list(seL4_CPtr usb_storage_ep, UsbVolumeList &out) {
    for (int i = 0; i < USB_MAX_DEVICES; i++) { out.mounted[i] = false; out.name[i][0] = '\0'; }
    if (usb_storage_ep == 0) return false;
    seL4_SetMR(0, 3); // USB_CMD_LIST_VOLUMES
    seL4_MessageInfo_t reply = seL4_Call(usb_storage_ep, seL4_MessageInfo_new(0, 0, 0, 1));
    if (seL4_MessageInfo_get_length(reply) < (seL4_Word)(1 + 4 * USB_MAX_DEVICES)) return false;
    seL4_Word mask = seL4_GetMR(0);
    bool any = false;
    for (int i = 0; i < USB_MAX_DEVICES; i++) {
        out.mounted[i] = (mask & (1u << i)) != 0;
        seL4_Word *words = (seL4_Word*)out.name[i];
        for (int w = 0; w < 4; w++) words[w] = seL4_GetMR(1 + i * 4 + w);
        out.name[i][31] = '\0';
        if (out.mounted[i]) any = true;
    }
    return any;
}

// --- "Знакомые сети" Wi-Fi (Милстоун 4.4, см. wifi_driver.cpp) ---
// Ввод пароля БЕЗ ЭХА. Печатаем звёздочки: совсем без обратной связи
// человек не понимает, идёт ли ввод вообще (и начинает жать клавиши
// повторно). Backspace поддержан — иначе опечатка в пароле означает
// начать всё заново.
// Пароль НЕ попадает ни в историю команд, ни в журнал консоли: он не
// проходит через обычный разбор строки.
// Имя текущего пользователя — для приглашения. До первого входа это root:
// шелл до него работает с полными полномочиями, и показывать что-то другое
// значило бы врать о том, от чьего имени идут команды.
static char g_user_name[24] = "root";

static int read_password(seL4_CPtr console_ep, const char *prompt, char *out, int cap) {
    sys_puts(console_ep, prompt);
    sys_flush(console_ep);
    int n = 0;
    while (true) {
        char c = sys_read_blocking(console_ep);
        if (c == '\r' || c == '\n') { sys_puts(console_ep, "\n"); break; }
        if (c == 127 || c == 8) { // Backspace
            if (n > 0) { n--; sys_puts(console_ep, "\b \b"); sys_flush(console_ep); }
            continue;
        }
        if (c == 3 || c == 27) { // Ctrl+C или ESC — отмена ввода
            sys_puts(console_ep, "\n");
            return -1;
        }
        if ((unsigned char)c < 32) continue;
        if (n < cap - 1) { out[n++] = c; sys_puts(console_ep, "*"); sys_flush(console_ep); }
    }
    out[n] = '\0';
    return n;
}

// Правка /etc/acl: строка "<субъект>|<путь>|<права>". Истина — файл, поэтому
// здесь обычное чтение-перезапись (append у драйверов нет, см. pqw.txt).
// removing == true — убрать строку этого субъекта с этим путём.
static bool acl_upsert_rc(seL4_CPtr console_ep, seL4_CPtr blk_ep, const char *subj,
                          const char *path, const char *rights, bool removing, int *out_rc);
static bool acl_upsert(seL4_CPtr console_ep, seL4_CPtr blk_ep, const char *subj,
                       const char *path, const char *rights, bool removing) {
    return acl_upsert_rc(console_ep, blk_ep, subj, path, rights, removing, nullptr);
}
static bool acl_upsert_rc(seL4_CPtr console_ep, seL4_CPtr blk_ep, const char *subj,
                          const char *path, const char *rights, bool removing, int *out_rc) {
    char aclpath[256];
    build_absolute_path(aclpath, PATH_ACL, (int)sizeof(aclpath));
    // Файла может не быть — это норма, тогда начинаем с пустого содержимого.
    if (vfs_syscall(114, blk_ep, aclpath) != 0) g_pqw_old[0] = '\0';
    else my_strlcpy(g_pqw_old, shm_base + VFS_PAYLOAD_OFFSET, (int)sizeof(g_pqw_old));

    int subj_len = (int)my_strlen(subj);
    int path_len = (int)my_strlen(path);
    int out = 0;
    bool replaced = false;
    const char *line = g_pqw_old;
    while (*line) {
        const char *end = line;
        while (*end && *end != '\n') end++;
        int len = (int)(end - line);
        // Совпадение по субъекту И пути: правило заменяется, а не плодится.
        bool same = (len > subj_len + path_len + 1)
                 && line[subj_len] == '|'
                 && line[subj_len + 1 + path_len] == '|';
        for (int i = 0; same && i < subj_len; i++) if (line[i] != subj[i]) same = false;
        for (int i = 0; same && i < path_len; i++) if (line[subj_len + 1 + i] != path[i]) same = false;

        if (same) {
            replaced = true;
            if (!removing && out + subj_len + path_len + 8 < (int)sizeof(g_pqw_new)) {
                for (int i = 0; i < subj_len; i++) g_pqw_new[out++] = subj[i];
                g_pqw_new[out++] = '|';
                for (int i = 0; i < path_len; i++) g_pqw_new[out++] = path[i];
                g_pqw_new[out++] = '|';
                for (int i = 0; rights[i]; i++) g_pqw_new[out++] = rights[i];
                g_pqw_new[out++] = '\n';
            }
        } else if (len > 0 && out + len + 1 < (int)sizeof(g_pqw_new)) {
            for (int i = 0; i < len; i++) g_pqw_new[out++] = line[i];
            g_pqw_new[out++] = '\n';
        }
        line = (*end == '\n') ? end + 1 : end;
    }
    if (!replaced && !removing && out + subj_len + path_len + 8 < (int)sizeof(g_pqw_new)) {
        for (int i = 0; i < subj_len; i++) g_pqw_new[out++] = subj[i];
        g_pqw_new[out++] = '|';
        for (int i = 0; i < path_len; i++) g_pqw_new[out++] = path[i];
        g_pqw_new[out++] = '|';
        for (int i = 0; rights[i]; i++) g_pqw_new[out++] = rights[i];
        g_pqw_new[out++] = '\n';
    }
    if (removing && !replaced) {
        sys_puts(console_ep, "access: такого правила в /etc/acl не было.\n");
        return true;
    }
    g_pqw_new[out] = '\0';

    vfs_lock();
    my_strlcpy(shm_base, aclpath, SHM_TOTAL_SIZE);
    my_strlcpy(shm_base + VFS_PAYLOAD_OFFSET, g_pqw_new, SHM_TOTAL_SIZE - (int)VFS_PAYLOAD_OFFSET);
    seL4_SetMR(0, 113); // SYS_WRITE_FILE
    seL4_SetMR(1, (seL4_Word)out);
    seL4_Call(blk_ep, seL4_MessageInfo_new(0, 0, 0, 2));
    int rc = (int)seL4_GetMR(0);
    vfs_unlock();
    if (out_rc) *out_rc = rc;
    return rc == 0;
}

// Формат PATH_WIFI_PQW: одна сеть на строку, "имясети|пароль". Всё через
// тот же синхронный blk_ep-протокол (SYS_TOUCH=112/SYS_READ_TEXT_FILE=114/
// SYS_WRITE_FILE=113), что уже используют "touch"/"cat"/"echo >" — блокирует
// только сам обработчик команды "wifi ..." в шелле (однопоточном, обрабатывает
// одну команду за раз в любом случае), а не фоновый цикл какого-то ДРУГОГО
// процесса — это другой класс проблемы, чем тот, что решался mailbox-паттерном
// в net_driver.cpp (там блокировался чужой поллинг-цикл). Поэтому здесь
// достаточно обычного vfs_syscall()/vfs_lock(), без seL4_Send+mailbox.

// Создаёт PATH_WIFI_PQW, если файла ещё нет. Возвращает false только при
// ошибке самого создания (SYS_TOUCH), не при "файл уже существует".
static bool wifi_pqw_ensure_file(seL4_CPtr console_ep, seL4_CPtr blk_ep, bool verbose) {
    // issuse.txt №60 — путь готовим в СВОЁМ буфере, а в общую страницу его
    // впишет vfs_syscall() уже под мьютексом.
    char pqw[256];
    build_absolute_path(pqw, PATH_WIFI_PQW, (int)sizeof(pqw));
    if (vfs_syscall(114, blk_ep, pqw) == 0) { // SYS_READ_TEXT_FILE — уже существует
        if (verbose) sys_puts(console_ep, "[WIFI][PQW] файл знакомых сетей уже существует.\n");
        return true;
    }
    bool ok = vfs_syscall(112, blk_ep, pqw) == 0; // SYS_TOUCH
    if (verbose) {
        sys_puts(console_ep, ok ? "[WIFI][PQW] файл отсутствовал, создан пустым.\n"
                                : "[WIFI][PQW] файл отсутствовал, ОШИБКА создания.\n");
    }
    return ok;
}

// Читает PATH_WIFI_PQW целиком в out_buf. false, если файла нет/пуст на чтение.
static bool wifi_pqw_read_all(seL4_CPtr blk_ep, char* out_buf, int out_cap) {
    char pqw[256]; // issuse.txt №60 — см. выше
    build_absolute_path(pqw, PATH_WIFI_PQW, (int)sizeof(pqw));
    if (vfs_syscall(114, blk_ep, pqw) != 0) { out_buf[0] = '\0'; return false; }
    my_strlcpy(out_buf, shm_base + VFS_PAYLOAD_OFFSET, out_cap);
    return true;
}

// Ищет строку вида "ssid|пароль" в filedata; при находке копирует пароль в
// pass_out. Строки разделены '\n' (как их пишет wifi_pqw_rewrite() ниже).
static bool wifi_pqw_find(const char* filedata, const char* ssid, char* pass_out, int pass_cap) {
    int ssid_len = (int)my_strlen(ssid);
    const char* line = filedata;
    while (*line) {
        const char* line_end = line;
        while (*line_end && *line_end != '\n') line_end++;

        bool match = (int)(line_end - line) > ssid_len && line[ssid_len] == '|';
        for (int i = 0; match && i < ssid_len; i++) if (line[i] != ssid[i]) match = false;

        if (match) {
            const char* pass_start = line + ssid_len + 1;
            int i = 0;
            while (pass_start + i < line_end && i < pass_cap - 1) { pass_out[i] = pass_start[i]; i++; }
            pass_out[i] = '\0';
            return true;
        }
        line = (*line_end == '\n') ? line_end + 1 : line_end;
    }
    return false;
}

// --- Поле секрета знакомой сети: PMK ("#"+64hex) либо пароль (старый формат).
// Почему различение однозначно и почему хранится именно PMK — см. комментарий
// у PATH_WIFI_PQW в h/platform.h. ---
static int wifi_hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void wifi_pmk_to_field(const uint8_t *pmk, char *out /* >= 66 байт */) {
    static const char hex[] = "0123456789abcdef";
    out[0] = '#';
    for (int i = 0; i < WIFI_PMK_BYTES; i++) {
        out[1 + i * 2]     = hex[(pmk[i] >> 4) & 0xF];
        out[1 + i * 2 + 1] = hex[pmk[i] & 0xF];
    }
    out[WIFI_PMK_HEX_FIELD_LEN] = '\0';
}

static bool wifi_field_to_pmk(const char *field, uint8_t *pmk) {
    if (field[0] != '#') return false;
    int n = 0; while (field[n]) n++;
    if (n != WIFI_PMK_HEX_FIELD_LEN) return false;
    for (int i = 0; i < WIFI_PMK_BYTES; i++) {
        int hi = wifi_hexval(field[1 + i * 2]);
        int lo = wifi_hexval(field[1 + i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        pmk[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

// Ищет знакомую сеть и отдаёт её секрет в виде, готовом для отправки драйверу.
// 0 — не найдена, 1 — нашёлся ПАРОЛЬ (старая запись, её стоит заменить на PMK
// после успешного входа), 2 — нашёлся готовый PMK.
// secret_out — не меньше 64 байт; для PMK это 32 СЫРЫХ байта, не строка.
static int wifi_pqw_lookup(seL4_CPtr blk_ep, const char *ssid, char *secret_out, int *secret_len_out) {
    char field[128];
    if (!wifi_pqw_read_all(blk_ep, g_pqw_old, sizeof(g_pqw_old))) return 0;
    if (!wifi_pqw_find(g_pqw_old, ssid, field, (int)sizeof(field))) return 0;

    uint8_t pmk[WIFI_PMK_BYTES];
    if (wifi_field_to_pmk(field, pmk)) {
        for (int i = 0; i < WIFI_PMK_BYTES; i++) secret_out[i] = (char)pmk[i];
        *secret_len_out = WIFI_PMK_BYTES;
        return 2;
    }
    int n = my_strlcpy(secret_out, field, 64);
    *secret_len_out = n;
    return (n > 0) ? 1 : 0;
}

// Перезаписывает PATH_WIFI_PQW целиком (у blk_driver нет append — см.
// net_driver.cpp/platform.h). mode: 0=upsert(ssid,pass) — обновляет пароль,
// если сеть уже известна, иначе добавляет новую строку; 1=remove(ssid) —
// убирает строку сети; 2=очистить всё (ssid/pass игнорируются).
static bool wifi_pqw_rewrite(seL4_CPtr console_ep, seL4_CPtr blk_ep, const char* old_data,
                              int mode, const char* ssid, const char* pass, bool verbose) {
    int out_len = 0;
    bool found = false;
    int ssid_len = ssid ? (int)my_strlen(ssid) : 0;
    int pass_len = pass ? (int)my_strlen(pass) : 0;

    if (mode != 2) {
        const char* line = old_data;
        while (*line) {
            const char* line_end = line;
            while (*line_end && *line_end != '\n') line_end++;
            int line_len = (int)(line_end - line);

            bool match = line_len > ssid_len && line[ssid_len] == '|';
            for (int i = 0; match && i < ssid_len; i++) if (line[i] != ssid[i]) match = false;

            if (match) {
                found = true;
                if (mode == 0 && out_len + ssid_len + 1 + pass_len + 1 < (int)sizeof(g_pqw_new)) {
                    for (int i = 0; i < ssid_len; i++) g_pqw_new[out_len++] = ssid[i];
                    g_pqw_new[out_len++] = '|';
                    for (int i = 0; i < pass_len; i++) g_pqw_new[out_len++] = pass[i];
                    g_pqw_new[out_len++] = '\n';
                } // mode==1 (remove) — просто не копируем эту строку дальше
            } else if (line_len > 0 && out_len + line_len + 1 < (int)sizeof(g_pqw_new)) {
                for (int i = 0; i < line_len; i++) g_pqw_new[out_len++] = line[i];
                g_pqw_new[out_len++] = '\n';
            }

            line = (*line_end == '\n') ? line_end + 1 : line_end;
        }
        if (mode == 0 && !found && out_len + ssid_len + 1 + pass_len + 1 < (int)sizeof(g_pqw_new)) {
            for (int i = 0; i < ssid_len; i++) g_pqw_new[out_len++] = ssid[i];
            g_pqw_new[out_len++] = '|';
            for (int i = 0; i < pass_len; i++) g_pqw_new[out_len++] = pass[i];
            g_pqw_new[out_len++] = '\n';
        }
    }
    g_pqw_new[out_len] = '\0';

    // issuse.txt №60 — и путь, и нагрузка пишутся в ОБЩИЕ области, значит
    // только под взятым мьютексом. До правки оба уезжали туда заранее, и
    // вклинившийся клиент VFS успевал подменить и имя, и содержимое.
    char pqw[256];
    build_absolute_path(pqw, PATH_WIFI_PQW, (int)sizeof(pqw));
    vfs_lock();
    my_strlcpy(shm_base, pqw, SHM_TOTAL_SIZE);
    my_strlcpy(shm_base + VFS_PAYLOAD_OFFSET, g_pqw_new, SHM_TOTAL_SIZE - (int)VFS_PAYLOAD_OFFSET);
    seL4_SetMR(0, 113); // SYS_WRITE_FILE
    seL4_SetMR(1, (seL4_Word)out_len);
    seL4_Call(blk_ep, seL4_MessageInfo_new(0, 0, 0, 2));
    int ret_val = (int)seL4_GetMR(0);
    vfs_unlock();

    if (verbose) {
        sys_puts(console_ep, ret_val == 0 ? "[WIFI][PQW] файл знакомых сетей обновлён.\n"
                                           : "[WIFI][PQW] ОШИБКА записи файла знакомых сетей.\n");
    }
    return ret_val == 0;
}

// Записывает в знакомые сети PMK, а НЕ пароль — именно ради этого драйвер
// возвращает PMK из WIFI_CMD_CONNECT. Одна точка записи для обеих причин:
// явного "&&save" и автоматической замены старой парольной записи.
static bool wifi_pqw_store_pmk(seL4_CPtr console_ep, seL4_CPtr blk_ep, const char *ssid,
                               const uint8_t *pmk, bool verbose) {
    char field[WIFI_PMK_HEX_FIELD_LEN + 1];
    wifi_pmk_to_field(pmk, field);
    if (!wifi_pqw_read_all(blk_ep, g_pqw_old, sizeof(g_pqw_old))) g_pqw_old[0] = '\0';
    return wifi_pqw_rewrite(console_ep, blk_ep, g_pqw_old, /*mode=*/0, ssid, field, verbose);
}

// =====================================================================
// АВТОЗАПУСК Wi-Fi ПРИ ЗАГРУЗКЕ (PATH_WIFI_AUTOSTART, см. h/platform.h).
// Зачем: авто-переподключение в драйвере возвращает УПАВШУЮ связь, но не
// поднимает её после перезагрузки платы — а плата умеет перезагружаться
// сама (issuse.txt №76). Без этого шага автономность неполная: сеть ждёт
// человека с клавиатурой.
// Устроено НАМЕРЕННО необязательным: нет файла — ровно прежнее поведение,
// ни одной лишней секунды до приглашения. Есть файл — платим ожиданием
// bring-up (до ~20с) и join (до ~15с) ОДИН раз, на загрузке.
// Ни одна ветка не может подвесить шелл навсегда: все ожидания ограничены,
// любая неудача печатается и отдаёт управление приглашению.
// =====================================================================
static void wifi_autostart(seL4_CPtr console_ep, seL4_CPtr blk_ep, seL4_CPtr wifi_ep, seL4_CPtr timer_ep) {
    if (wifi_ep == 0 || shm_base == nullptr) return;

    char path[256]; // issuse.txt №60 — путь готовим в своём буфере
    build_absolute_path(path, PATH_WIFI_AUTOSTART, (int)sizeof(path));
    if (vfs_syscall(114, blk_ep, path) != 0) return; // SYS_READ_TEXT_FILE: файла нет — это НОРМА, молча выходим

    char conf[256];
    my_strlcpy(conf, shm_base + VFS_PAYLOAD_OFFSET, (int)sizeof(conf));

    // Первая непустая строка не из '#': "имясети" либо "имясети -o".
    char ssid[33]; ssid[0] = '\0';
    bool open_net = false;
    {
        const char *line = conf;
        while (*line) {
            const char *end = line;
            while (*end && *end != '\n' && *end != '\r') end++;
            if (*line != '#' && end != line) {
                int n = 0;
                const char *t = line;
                while (t < end && *t != ' ' && *t != '\t' && n < 32) ssid[n++] = *t++;
                ssid[n] = '\0';
                while (t < end && (*t == ' ' || *t == '\t')) t++;
                if (t + 1 < end && t[0] == '-' && t[1] == 'o') open_net = true;
                break;
            }
            line = (*end) ? end + 1 : end;
        }
    }
    if (ssid[0] == '\0') {
        sys_puts(console_ep, "[WIFI] автозапуск: файл есть, но имя сети в нём не найдено — пропускаю.\n");
        return;
    }

    // Драйвер уже работает — значит это НЕ первый шелл (или кто-то успел
    // поднять Wi-Fi руками). Второй раз автозапуск не нужен.
    if (sys_wifi_status() != 0) return;

    sys_puts(console_ep, "[WIFI] автозапуск по "); sys_puts(console_ep, PATH_WIFI_AUTOSTART);
    sys_puts(console_ep, ": сеть \""); sys_puts(console_ep, ssid);
    sys_puts(console_ep, "\", это займёт до ~35с...\n");

    shm_base[WIFI_SHM_VERBOSE_OFFSET] = 0; // фоновый bring-up без подробностей
    if (sys_start_wifi() != 0) {
        sys_puts(console_ep, "[WIFI] автозапуск: не удалось запустить драйвер, пропускаю.\n");
        return;
    }
    // Ровно тот же ограниченный цикл ожидания, что у "wifi start -l".
    int st = sys_wifi_status();
    for (int i = 0; i < 100 && st == 1; i++) { sys_sleep(timer_ep, 200); st = sys_wifi_status(); }
    if (st != 2) {
        sys_puts(console_ep, "[WIFI] автозапуск: драйвер не дошёл до готовности (см. лог выше), сеть не поднята.\n");
        return;
    }
    wifi_pqw_ensure_file(console_ep, blk_ep, false);

    char secret[64];
    int  secret_len = 0;
    bool secret_is_pmk = false;
    bool stored_was_password = false;
    if (!open_net) {
        int r = wifi_pqw_lookup(blk_ep, ssid, secret, &secret_len);
        if (r == 0) {
            sys_puts(console_ep, "[WIFI] автозапуск: эта сеть не в знакомых — сделайте один раз\n");
            sys_puts(console_ep, "       'wifi connect <ssid> <пароль> &&save', дальше автозапуск сработает сам.\n");
            return;
        }
        secret_is_pmk = (r == 2);
        stored_was_password = (r == 1);
    }
    uint8_t got_pmk[WIFI_PMK_BYTES];
    bool got_pmk_valid = false;
    seL4_Word res = wifi_send_connect(console_ep, wifi_ep, ssid, secret, secret_len,
                                      secret_is_pmk, false, got_pmk, &got_pmk_valid);
    // Та же замена старой парольной записи на ключ, что и у ручного connect:
    // иначе автозапуск оставлял бы пароль на карте навсегда.
    if (got_pmk_valid && stored_was_password && res == 0) {
        if (wifi_pqw_store_pmk(console_ep, blk_ep, ssid, got_pmk, false)) {
            sys_puts(console_ep, "[WIFI][PQW] пароль этой сети на карте заменён ключом (PMK).\n");
        }
    }
    for (int i = 0; i < (int)sizeof(secret); i++) secret[i] = 0;
    for (int i = 0; i < WIFI_PMK_BYTES; i++) got_pmk[i] = 0;
}

static void sys_pipe_wr_close(int fd) {
    seL4_SetMR(0, 24); // SYS_PIPE_WR_CLOSE
    seL4_Call(get_local_ipc()->caps_or_badges[fd], seL4_MessageInfo_new(0,0,0,1));
}

static void sys_pipe_close(int fd) {
    seL4_SetMR(0, 25); // SYS_PIPE_CLOSE
    seL4_Call(get_local_ipc()->caps_or_badges[fd], seL4_MessageInfo_new(0,0,0,1));
    get_local_ipc()->caps_or_badges[fd] = 0; // Invalidate local FD
}

// issuse.txt — раньше это был grep_thread_func(), спавнился отдельным
// SYS_CLONE-потоком (см. комментарий выше про удалённые sys_thread_exit()/
// spawn_thread()). Теперь обычная функция, вызываемая напрямую из потока
// шелла: input_fd — уже открытый дескриптор (пайп), из которого читаем;
// вывод, как и раньше, идёт в fd 1 (stdout шелла).
static void run_grep_filter(int input_fd, const char* pattern) {
    char line_buf[256];
    int line_pos = 0;

    while (1) {
        char c = sys_read_fd(input_fd);

        if (c == '\n' || c == '\0') {
            if (line_pos > 0) {
                line_buf[line_pos] = '\0';
                if (my_strstr(line_buf, pattern)) {
                    sys_write(1, line_buf);
                    sys_write(1, "\n");
                }
                line_pos = 0;
            }
            if (c == '\0') {
                break; // EOF
            }
        } else if (line_pos < sizeof(line_buf) - 1) {
            line_buf[line_pos++] = c;
        }
    }
}

// grep по ФАЙЛУ, а не по конвейеру.
//
// Раньше грепнуть файл напрямую было нельзя: grep существовал только как
// правая часть пайпа, и приходилось писать `cat f | grep x` — то есть
// гнать весь файл через пайп ПОБАЙТНО (sys_read_fd на каждый символ),
// когда рядом есть чтение кусками по 128 КБ.
//
// Длинные строки: буфер 256 байт, как у конвейерного варианта. При
// переполнении строка не отбрасывается молча, а обрабатывается окном —
// накопленное проверяется на совпадение и печатается, дальше буфер
// начинается заново. Совпадение, лежащее ровно на стыке окон, при этом
// потеряется; это честная плата за фиксированный буфер, и она лучше
// тихого обрезания хвоста.
static void run_grep_file(char *arg, seL4_CPtr blk_ep, seL4_CPtr usb_storage_ep) {
    if (!arg) { sys_puts(0, "Usage: grep <шаблон> <файл>\n"); return; }
    char *p = arg;
    char *pattern = next_token(&p);
    char *file = next_token(&p);
    if (!pattern || !file) { sys_puts(0, "Usage: grep <шаблон> <файл>\n"); return; }
    if (next_token(&p) != nullptr) { sys_puts(0, "grep: слишком много аргументов (нужны шаблон и файл)\n"); return; }

    char pat[128];
    my_strlcpy(pat, pattern, sizeof(pat));

    char *shm = shm_base;
    build_absolute_path(shm, file, SHM_TOTAL_SIZE);
    seL4_CPtr target_ep = route_vfs_path(shm, blk_ep, usb_storage_ep);
    char path[256];
    my_strlcpy(path, shm, sizeof(path)); // shm будет затёрт содержимым файла

    char line[256];
    int lpos = 0;
    long matches = 0;
    bool found_file = false;
    uint32_t offset = 0;

    auto emit_if_match = [&]() {
        if (lpos <= 0) return;
        line[lpos] = '\0';
        if (my_strstr(line, pat)) { sys_puts(0, line); sys_puts(0, "\n"); matches++; }
        lpos = 0;
    };

    vfs_lock(); // на весь цикл — иначе чужая VFS-команда между кусками затрёт SHM
    while (1) {
        my_strlcpy(shm, path, 128);
        seL4_SetMR(0, 119); // SYS_READ_FILE
        seL4_SetMR(1, offset);
        seL4_Call(target_ep, seL4_MessageInfo_new(0, 0, 0, 2));
        if ((int)seL4_GetMR(0) != 0) break;
        found_file = true;
        int got = (int)seL4_GetMR(1);
        if (got <= 0) break; // EOF

        const char *data = shm + VFS_PAYLOAD_OFFSET;
        for (int i = 0; i < got; i++) {
            char c = data[i];
            if (c == '\n' || c == '\r') {
                emit_if_match();
            } else {
                if (lpos >= (int)sizeof(line) - 1) emit_if_match(); // окно переполнено, см. шапку
                line[lpos++] = c;
            }
        }
        offset += (uint32_t)got;
    }
    emit_if_match(); // хвост файла без завершающего перевода строки
    vfs_unlock();

    if (!found_file) { sys_puts(0, "grep: файл не найден или это каталог\n"); return; }
    if (matches == 0) sys_puts(0, "grep: совпадений нет\n");
}

// По просьбе пользователя (2026-08-23): все /sbin-команды (кроме
// /sbin/tests/*, см. src/tests/) слиты обратно в shell.cpp как обычные
// функции — тот же приём, что уже применён к grep (run_grep_filter()
// выше). Раньше каждая была отдельным ELF, спавнящимся через SYS_EXEC —
// накладные расходы полного спавна процесса (CNode/VSpace/TCB/чтение и
// парсинг ELF с диска) заметно тормозили при вызове из скриптов/init.conf,
// а сами команды слишком маленькие (~15-100 строк каждая), чтобы это
// оправдывать. 1:1 портировано из src/sbin/*.cpp (удалены) — env.blk_ep/
// env.usb_storage_ep/env.root_ep теперь параметры, env.shm — глобальный
// shm_base, sys_client_init()/sys_exit() не нужны (шелл уже инициализирован
// и не завершается после одной команды).

// ls_flags: бит 0 — длинный формат (-l), бит 1 — размер по-человечески (-h).
// Формат строки собирает ДРАЙВЕР (exfat_format_dir_listing): только у него
// есть и метки времени записей, и страница политики, по которой считаются
// права на каждую запись. Шелл бы для этого всё равно спросил драйвер по
// файлу на каждую строку.
static void run_ls(char *arg, seL4_CPtr blk_ep, seL4_CPtr usb_storage_ep, seL4_CPtr root_ep,
                   seL4_Word ls_flags = 0) {
    char *shm = shm_base;
    if (arg) build_absolute_path(shm, arg, SHM_TOTAL_SIZE);
    else build_absolute_path(shm, "", SHM_TOTAL_SIZE);

    // build_absolute_path("") на непустом cwd оставляет хвостовой "/" —
    // снимаем его, иначе сравнение с "/mnt" ниже никогда не совпадёт для
    // "ls" без аргумента.
    {
        int shm_len = my_strlen(shm);
        if (shm_len > 1 && shm[shm_len - 1] == '/') shm[shm_len - 1] = '\0';
    }

    bool is_mnt_root = (my_strcmp(shm, "/mnt") == 0);
    UsbVolumeList vols;
    bool have_usb_entries = false;
    if (is_mnt_root && usb_storage_ep != 0) {
        have_usb_entries = fetch_usb_volume_list(usb_storage_ep, vols);
    }

    // issuse.txt №39 — "/mnt" СИНТЕТИЧЕСКИЙ: такого каталога нет ни на SD,
    // ни на томах, его содержимое целиком складывает шелл из списка точек
    // монтирования. Раньше мы всё равно спрашивали о нём драйвер, тот
    // честно отвечал "ls: directory not found", шелл печатал это сообщение
    // И ТУТ ЖЕ выводил содержимое. Теперь к драйверу за ним не ходим вовсе.
    if (is_mnt_root) {
        if (!have_usb_entries) {
            sys_puts(0, "ls: /mnt пуст — ни один USB-том не смонтирован\n");
            return;
        }
        for (int i = 0; i < USB_MAX_DEVICES; i++) {
            if (!vols.mounted[i]) continue;
            sys_puts(0, " [DIR] ");
            sys_puts(0, vols.name[i]);
            sys_puts(0, "\n");
        }
        return;
    }

    seL4_CPtr target_ep = route_vfs_path(shm, blk_ep, usb_storage_ep);
    // issuse.txt №60 — путь уезжает в общую страницу уже под мьютексом.
    // route_vfs_path() правит буфер НА МЕСТЕ (срезает "/mnt"), поэтому
    // забираем результат ПОСЛЕ маршрутизации, а не до.
    char lspath[256];
    my_strlcpy(lspath, shm, (int)sizeof(lspath));
    // Флаги едут вторым регистром, поэтому своим вызовом, а не через
    // vfs_syscall() (та посылает ровно одно слово).
    vfs_lock();
    my_strlcpy(shm_base, lspath, SHM_TOTAL_SIZE);
    seL4_SetMR(0, 110); // SYS_LS — на успехе пишет листинг прямо в shm
    seL4_SetMR(1, ls_flags);
    seL4_Call(target_ep, seL4_MessageInfo_new(0, 0, 0, 2));
    int ls_rc = (int)seL4_GetMR(0);
    vfs_unlock();
    if (ls_rc != 0) {
        if (!vfs_reported_access_denied(ls_rc, "ls")) sys_puts(0, "ls: cannot access: No such file or directory\n");
        return;
    }
    sys_puts(0, shm);
}

static bool is_safe_terminal_byte(unsigned char c) {
    if (c >= 0x20 && c <= 0x7E) return true; // печатаемый ASCII
    // issuse.txt №39 — НАЙДЕНО НА ЖЕЛЕЗЕ 2026-11-09: файл с кириллицей
    // внутри `cat` печатать отказывался ("содержит небезопасные для
    // терминала байты"), то есть записать UTF-8 можно было, а прочитать
    // нет. Байты >= 0x80 не управляющие: это продолжение UTF-8, терминал
    // собирает знак сам. Отсекаем по-прежнему только то, что реально
    // опасно — C0-управляющие (включая ESC, иначе содержимое файла могло
    // бы увести терминал в escape-последовательность) и DEL.
    if (c >= 0x80) return true;
    return c == '\n' || c == '\t' || c == '\r';
}

// issuse.txt №39 — РЕДАКТОР СТРОКИ СЧИТАЕТ ЗНАКИ, А НЕ БАЙТЫ.
// НАЙДЕНО НА ЖЕЛЕЗЕ 2026-11-09: имена с кириллицей после правки exFAT
// ЧИТАЮТСЯ правильно (`ls` показал каталог "Видео" вместо "?????"), но
// ввести такое имя было нельзя — ветка печатных символов принимала только
// 0x20..0x7E, и байты UTF-8 молча исчезали: `touch /root/привет.txt`
// доходил до драйвера как `/root/.txt` и создавал файл ".txt".
// Поэтому ввод теперь принимает и байты >= 0x80, а всё, что раньше
// считалось в БАЙТАХ, пересчитано в ЗНАКИ: курсор терминала двигается по
// колонкам, и для двухбайтного символа "назад на 2 байта" увело бы его не
// туда, порвав перерисовку хвоста строки.
static inline bool utf8_is_cont(char c) { return ((unsigned char)c & 0xC0u) == 0x80u; }
// Сколько ЗНАКОВ (не байт) в строке: continuation-байты не занимают колонку.
static int utf8_cols(const char *s) {
    int n = 0;
    for (; *s; s++) if (!utf8_is_cont(*s)) n++;
    return n;
}
// Начало знака, в который попадает байт pos (или сам pos, если он ведущий).
static int utf8_start_of(const char *s, int pos) {
    while (pos > 0 && utf8_is_cont(s[pos])) pos--;
    return pos;
}
// Длина знака, начинающегося в pos (в байтах).
static int utf8_len_at(const char *s, int pos) {
    int n = 1;
    while (s[pos + n] != '\0' && utf8_is_cont(s[pos + n])) n++;
    return n;
}

static void run_cat(char *arg, seL4_CPtr blk_ep, seL4_CPtr usb_storage_ep) {
    if (!arg) { sys_puts(0, "Usage: cat <file>\n"); return; }

    char *shm = shm_base;
    build_absolute_path(shm, arg, SHM_TOTAL_SIZE);
    seL4_CPtr target_ep = route_vfs_path(shm, blk_ep, usb_storage_ep);

    char path[256];
    my_strlcpy(path, shm, sizeof(path)); // shm перезапишется содержимым файла на первом же чанке

    vfs_lock(); // держим на весь цикл — иначе чужой ls/touch между чанками испортит SHM
    uint32_t offset = 0;
    bool file_found = false;
    int cat_rc = 0; // код последнего ответа драйвера, см. ниже
    bool stopped_unsafe = false;

    while (1) {
        my_strlcpy(shm, path, SHM_TOTAL_SIZE); // драйвер перезаписывает shm содержимым — путь восстанавливаем перед каждым запросом
        seL4_SetMR(0, 119); // SYS_READ_FILE
        seL4_SetMR(1, offset);
        seL4_Call(target_ep, seL4_MessageInfo_new(0, 0, 0, 2));
        int status = (int)seL4_GetMR(0);
        if (status != 0) { cat_rc = status; break; } // шаг 1 модели доступа: отличить отказ от "нет файла"

        int bytes_read = (int)seL4_GetMR(1);
        file_found = true;
        if (bytes_read == 0) break; // EOF

        // Содержимое лежит в области полезной нагрузки — начало SHM занято
        // путём, который мы восстанавливаем перед каждым запросом.
        const char *content = shm + VFS_PAYLOAD_OFFSET;
        int safe_len = 0;
        while (safe_len < bytes_read && is_safe_terminal_byte((unsigned char)content[safe_len])) safe_len++;

        if (safe_len > 0) sys_write_n(1, content, safe_len);

        if (safe_len < bytes_read) {
            stopped_unsafe = true;
            break;
        }
        offset += (uint32_t)bytes_read;
    }
    vfs_unlock();

    if (!file_found) {
        if (!vfs_reported_access_denied(cat_rc, "cat")) sys_puts(0, "File not found or is a directory.\n");
    } else {
        sys_puts(0, "\n");
        if (stopped_unsafe) {
            sys_puts(0, "cat: файл содержит небезопасные для терминала байты (нулевые/control/ANSI) — вывод оборван на первом из них.\n");
        }
    }
}

// Копирование файла. Источник читается кусками по VFS_PAYLOAD_MAX и
// кладётся в приёмник: первый кусок — полной перезаписью (чтобы приёмник
// гарантированно обнулился, даже если он существовал и был длиннее),
// остальные — дописыванием.
//
// Почему НЕ потоковой записью, которая впятеро быстрее: поток обязан
// знать размер ЗАРАНЕЕ, чтобы зарезервировать непрерывный экстент, а
// узнать размер файла в системе сейчас нечем — отдельного вызова "размер
// файла" нет. Как появится, cp — первый кандидат на перевод (см.
// таблицу режимов в situation.txt).
//
// Блокировка VFS держится на ВЕСЬ цикл, как в run_cat: между чтением
// куска и его записью в SHM лежат данные, и чужой ls/touch посреди этого
// их затрёт. Путь пишется в начало SHM, данные живут с
// VFS_PAYLOAD_OFFSET — они не пересекаются, поэтому смена пути между
// чтением и записью содержимое куска не портит.
static void run_cp(char *arg, seL4_CPtr blk_ep, seL4_CPtr usb_storage_ep) {
    if (!arg) { sys_puts(0, "Usage: cp <src> <dst>\n"); return; }
    char *p = arg;
    char *src = next_token(&p);
    char *dst = next_token(&p);
    if (!src || !dst) { sys_puts(0, "Usage: cp <src> <dst>\n"); return; }
    if (next_token(&p) != nullptr) { sys_puts(0, "cp: слишком много аргументов (нужно ровно два)\n"); return; }

    char *shm = shm_base;
    char src_path[256], dst_path[256];
    build_absolute_path(shm, src, SHM_TOTAL_SIZE);
    seL4_CPtr src_ep = route_vfs_path(shm, blk_ep, usb_storage_ep);
    my_strlcpy(src_path, shm, sizeof(src_path));
    build_absolute_path(shm, dst, SHM_TOTAL_SIZE);
    seL4_CPtr dst_ep = route_vfs_path(shm, blk_ep, usb_storage_ep);
    my_strlcpy(dst_path, shm, sizeof(dst_path));

    if (my_strcmp(src_path, dst_path) == 0) {
        sys_puts(0, "cp: источник и приёмник — один и тот же файл\n");
        return;
    }

    // Размер источника — через SYS_STAT. От него зависит РЕЖИМ записи:
    // потоковая запись впятеро быстрее дописывания, но обязана знать
    // размер заранее, чтобы зарезервировать непрерывный экстент.
    uint64_t src_size = 0;
    bool src_is_dir = false, have_size = false;
    {
        vfs_lock();
        my_strlcpy(shm, src_path, 128);
        seL4_SetMR(0, 128); // SYS_STAT
        seL4_Call(src_ep, seL4_MessageInfo_new(0, 0, 0, 1));
        if ((int)seL4_GetMR(0) == 0) {
            src_size = (uint64_t)seL4_GetMR(1);
            src_is_dir = (seL4_GetMR(2) != 0);
            have_size = true;
        }
        vfs_unlock();
    }
    if (have_size && src_is_dir) { sys_puts(0, "cp: источник — каталог\n"); return; }

    vfs_lock();
    // Пытаемся открыть поток на приёмнике. Отказ здесь не фатален (может
    // не быть непрерывного места нужного размера) — тогда идём прежним
    // путём: перезапись первого куска и дописывание остальных.
    bool stream = false;
    if (have_size && src_size > 0) {
        my_strlcpy(shm, dst_path, 128);
        seL4_SetMR(0, 122); // SYS_STREAM_OPEN
        seL4_SetMR(1, (seL4_Word)src_size);
        seL4_Call(dst_ep, seL4_MessageInfo_new(0, 0, 0, 2));
        stream = ((int)seL4_GetMR(0) == 0);
    }

    uint32_t offset = 0;
    bool first_chunk = true, write_ok = true, found = false;
    while (1) {
        my_strlcpy(shm, src_path, 128);
        seL4_SetMR(0, 119); // SYS_READ_FILE
        seL4_SetMR(1, offset);
        seL4_Call(src_ep, seL4_MessageInfo_new(0, 0, 0, 2));
        if ((int)seL4_GetMR(0) != 0) break;
        found = true;
        int got = (int)seL4_GetMR(1);
        if (got <= 0) break; // EOF

        my_strlcpy(shm, dst_path, 128);
        if (stream) {
            seL4_SetMR(0, 123); // SYS_STREAM_WRITE
        } else {
            seL4_SetMR(0, first_chunk ? 113 : 121); // перезапись, затем дописывание
        }
        seL4_SetMR(1, (seL4_Word)got);
        seL4_Call(dst_ep, seL4_MessageInfo_new(0, 0, 0, 2));
        if ((int)seL4_GetMR(0) != 0) { write_ok = false; break; }
        first_chunk = false;
        offset += (uint32_t)got;
    }
    if (stream) {
        // Закрывать поток обязательно даже на ошибке: иначе в записи
        // каталога останется длина, равная ВСЕМУ резерву, а не тому, что
        // реально записано.
        my_strlcpy(shm, dst_path, 128);
        seL4_SetMR(0, 124); // SYS_STREAM_CLOSE
        seL4_Call(dst_ep, seL4_MessageInfo_new(0, 0, 0, 1));
        if ((int)seL4_GetMR(0) != 0) write_ok = false;
    }
    vfs_unlock();

    if (!found) { sys_puts(0, "cp: источник не найден или это каталог\n"); return; }
    if (!write_ok) { sys_puts(0, "cp: запись в приёмник не удалась\n"); return; }
    if (first_chunk) {
        // Источник пуст — приёмник всё равно обязан появиться, пустым.
        char dstpath[256]; // issuse.txt №60 — путь впишет vfs_syscall под мьютексом
        build_absolute_path(dstpath, dst, (int)sizeof(dstpath));
        route_vfs_path(dstpath, dst_ep, dst_ep); // срезать "/mnt", ep уже выбран
        vfs_syscall(112, dst_ep, dstpath); // SYS_TOUCH (сам берёт блокировку)
    }
}

static void run_touch(char *arg, seL4_CPtr blk_ep, seL4_CPtr usb_storage_ep) {
    if (!arg || *arg == '\0') { sys_puts(0, "touch: missing file operand\n"); return; }

    char *p = arg;
    char *start_of_arg;
    while ((start_of_arg = next_token(&p)) != nullptr) {
        char tpath[256]; // issuse.txt №60 — см. vfs_syscall()
        build_absolute_path(tpath, start_of_arg, (int)sizeof(tpath));
        seL4_CPtr target_ep = route_vfs_path(tpath, blk_ep, usb_storage_ep);
        int status = vfs_syscall(112, target_ep, tpath);
        if (status == 1) {
            sys_puts(0, "touch: '");
            sys_puts(0, start_of_arg);
            sys_puts(0, "' уже существует — ничего не делаю\n");
        } else if (status != 0 && !vfs_reported_access_denied(status, "touch")) {
            sys_puts(0, "touch: failed to create '");
            sys_puts(0, start_of_arg);
            sys_puts(0, "'\n");
        }
    }
}

static void run_mkdir(char *arg, seL4_CPtr blk_ep, seL4_CPtr usb_storage_ep) {
    if (!arg) { sys_puts(0, "mkdir: missing operand\n"); return; }

    char *p = arg;
    char *start_of_arg;
    while ((start_of_arg = next_token(&p)) != nullptr) {
        char mpath[256]; // issuse.txt №60 — путь в общую страницу только под мьютексом
        build_absolute_path(mpath, start_of_arg, (int)sizeof(mpath));
        seL4_CPtr target_ep = route_vfs_path(mpath, blk_ep, usb_storage_ep);
        vfs_lock();
        my_strlcpy(shm_base, mpath, SHM_TOTAL_SIZE);
        seL4_SetMR(0, 117); // SYS_MKDIR
        seL4_Call(target_ep, seL4_MessageInfo_new(0, 0, 0, 1));
        int ret = seL4_GetMR(0);
        vfs_unlock();

        if (ret == 1) {
            sys_puts(0, "mkdir: '");
            sys_puts(0, start_of_arg);
            sys_puts(0, "' уже существует — ничего не делаю\n");
        } else if (ret != 0) {
            sys_puts(0, "mkdir: cannot create directory '");
            sys_puts(0, start_of_arg);
            sys_puts(0, "'\n");
        }
    }
}

static void run_rm(char *arg, seL4_CPtr blk_ep, seL4_CPtr usb_storage_ep) {
    if (!arg || *arg == '\0') { sys_puts(0, "rm: missing operand\n"); return; }

    char *p = arg;
    char *start_of_arg;
    while ((start_of_arg = next_token(&p)) != nullptr) {
        char rpath[256]; // issuse.txt №60 — см. vfs_syscall()
        build_absolute_path(rpath, start_of_arg, (int)sizeof(rpath));
        seL4_CPtr target_ep = route_vfs_path(rpath, blk_ep, usb_storage_ep);
        int rm_rc = vfs_syscall(120, target_ep, rpath);
        if (rm_rc != 0 && !vfs_reported_access_denied(rm_rc, "rm")) {
            sys_puts(0, "rm: cannot remove '");
            sys_puts(0, start_of_arg);
            sys_puts(0, "': No such file or directory\n");
        }
    }
}

static void run_mv(char *arg, seL4_CPtr blk_ep, seL4_CPtr usb_storage_ep) {
    if (!arg) { sys_puts(0, "mv: missing file operand\n"); return; }
    char *p = arg;

    char *old_tok = next_token(&p);
    if (!old_tok) { sys_puts(0, "mv: missing file operand\n"); return; }
    char old_name[128];
    my_strlcpy(old_name, old_tok, sizeof(old_name));

    char *new_tok = next_token(&p);
    if (!new_tok) {
        sys_puts(0, "mv: missing destination file operand after '");
        sys_puts(0, old_name);
        sys_puts(0, "'\n");
        return;
    }
    char new_name[128];
    my_strlcpy(new_name, new_tok, sizeof(new_name));

    if (next_token(&p) != nullptr) {
        sys_puts(0, "mv: too many arguments\n");
        return;
    }

    char *shm = shm_base;
    build_absolute_path(shm, old_name, 128);
    build_absolute_path(shm + 128, new_name, SHM_TOTAL_SIZE - 128);

    // route_vfs_path() переписывает буфер НА МЕСТЕ, поэтому сначала
    // проверяем оба префикса на ОТДЕЛЬНЫХ копиях, только потом
    // маршрутизируем старый путь по-настоящему (SYS_RENAME принимает оба
    // имени одним вызовом — оба обязаны попасть на ОДИН бэкенд, иначе
    // честная cross-device ошибка вместо переименования "в никуда").
    char old_probe[128], new_probe[128];
    my_strlcpy(old_probe, shm, sizeof(old_probe));
    my_strlcpy(new_probe, shm + 128, sizeof(new_probe));
    seL4_CPtr old_ep = route_vfs_path(old_probe, blk_ep, usb_storage_ep);
    seL4_CPtr new_ep = route_vfs_path(new_probe, blk_ep, usb_storage_ep);
    bool cross_device = (old_ep != new_ep);
    if (!cross_device && old_ep == usb_storage_ep) {
        int oe = 1; while (old_probe[oe] != '\0' && old_probe[oe] != '/') oe++;
        int ne = 1; while (new_probe[ne] != '\0' && new_probe[ne] != '/') ne++;
        cross_device = (oe != ne);
        if (!cross_device) {
            for (int k = 1; k < oe; k++) if (old_probe[k] != new_probe[k]) { cross_device = true; break; }
        }
    }
    if (cross_device) {
        sys_puts(0, "mv: '");
        sys_puts(0, old_name);
        sys_puts(0, "' -> '");
        sys_puts(0, new_name);
        sys_puts(0, "': Invalid cross-device link\n");
        return;
    }
    // issuse.txt №60 — оба имени уезжают в общую страницу под мьютексом.
    // Маршрутизируем на СВОИХ копиях: route_vfs_path правит буфер на месте.
    char old_final[128], new_final[128];
    my_strlcpy(old_final, shm, sizeof(old_final));
    my_strlcpy(new_final, shm + 128, sizeof(new_final));
    seL4_CPtr target_ep = route_vfs_path(old_final, blk_ep, usb_storage_ep);
    route_vfs_path(new_final, blk_ep, usb_storage_ep);

    vfs_lock();
    my_strlcpy(shm_base, old_final, 128);
    my_strlcpy(shm_base + 128, new_final, SHM_TOTAL_SIZE - 128);
    seL4_SetMR(0, 116); // SYS_RENAME
    seL4_Call(target_ep, seL4_MessageInfo_new(0, 0, 0, 1));
    int ret_val = seL4_GetMR(0);
    vfs_unlock();

    if (ret_val != 0) {
        sys_puts(0, "mv: cannot stat '");
        sys_puts(0, old_name);
        sys_puts(0, "': No such file or directory\n");
    }
}

static void run_ps(seL4_CPtr root_ep) {
    vfs_lock();
    seL4_SetMR(0, 104); // SYS_PS
    seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 1));
    sys_puts(0, shm_base);
    vfs_unlock();
}

static void run_kill(char *arg, seL4_CPtr root_ep) {
    if (!arg) { sys_puts(0, "Usage: kill <pid>\n"); return; }
    if (!is_all_digits(arg)) { // issuse.txt №54
        sys_puts(0, "kill: pid must be a non-negative number\n");
        return;
    }

    seL4_SetMR(0, 102); // SYS_KILL
    seL4_SetMR(1, simple_atoi(arg));
    seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 2));
    seL4_Word status = seL4_GetMR(0);
    if ((int)status == -2) {
        sys_puts(0, "Доступ запрещён: kill может выполнять только shell/доверенные /sbin-сервисы.\n");
    } else if ((int)status == -1) {
        sys_puts(0, "Нельзя убить rootserver.\n");
    } else if ((int)status == -3) {
        // До 2026-11-26 здесь печаталось то же "Нельзя убить rootserver" —
        // см. SYS_KILL в main.cpp. Неверное сообщение дороже отсутствия
        // сообщения: оно отправляет искать не тот дефект.
        sys_puts(0, "kill: нет процесса с таким pid (возможно, он уже завершился).\n");
    } else {
        sys_puts(0, "Signal sent.\n");
    }
}

// Сколько байт ждёт во входном буфере консоли — НИЧЕГО НЕ ПОТРЕБЛЯЕТ
// (см. SYS_RX_PENDING в h/common.h, почему именно так, а не чтение с
// таймаутом).
static seL4_Word console_rx_pending(void) {
    seL4_IPCBuffer *ipc = get_local_ipc();
    seL4_CPtr ep = ipc->caps_or_badges[0];
    ipc->msg[0] = SYS_RX_PENDING;
    seL4_Call(ep, seL4_MessageInfo_new(0, 0, 0, 1));
    return ipc->msg[0];
}

// issuse.txt №1 — ЖИВОЙ `top`.
// ПОЧЕМУ ЭТО БЫЛО ОТЛОЖЕНО и что изменилось. Отказ был записан так:
// "консоль общая с фоновыми логами драйверов", и это верно — драйверы
// печатают когда хотят, и их строки влезут в середину таблицы. Решение:
// каждый кадр ЦЕЛИКОМ перерисовывает экран (домой + очистка), поэтому
// чужая строка портит ровно один кадр и исчезает на следующем. Это не
// обход проблемы, а честная её цена: альтернатива — глушить драйверы на
// время показа, что хуже (их сообщения как раз и важны).
// ВЫХОД ЛЮБОЙ КЛАВИШЕЙ, а не Ctrl+C: управляющих сочетаний в системе нет
// (issuse.txt №8, отдельное проектное решение), и ждать их тут нечего.
// ИНТЕРВАЛ НАРЕЗАН: спим шагами по 100 мс и между ними смотрим, не нажали
// ли клавишу — иначе при интервале в секунду выход ощущался бы залипшим.
constexpr seL4_Word TOP_FOLLOW_STEP_MS = 100;
constexpr seL4_Word TOP_FOLLOW_MIN_MS  = 200;   // чаще не имеет смысла: сбор статистики сам не бесплатный
constexpr seL4_Word TOP_FOLLOW_MAX_MS  = 60000;

static void run_top(char *arg, seL4_CPtr root_ep, seL4_CPtr timer_ep) {
    bool longFormat = false, follow = false;
    seL4_Word interval = 1000;
    // Флаги в любом порядке и слитно: -l, -f, -lf, -fl, плюс необязательное
    // число миллисекунд после -f.
    char *cur = arg;
    while (cur && *cur) {
        while (*cur == ' ') cur++;
        if (*cur != '-') break;
        cur++;
        while (*cur && *cur != ' ') {
            if (*cur == 'l') longFormat = true;
            else if (*cur == 'f') follow = true;
            else {
                sys_puts(0, "top: Usage: top [-l] [-f [интервал_мс]]\n");
                return;
            }
            cur++;
        }
        while (*cur == ' ') cur++;
        if (*cur >= '0' && *cur <= '9') {
            seL4_Word v = 0;
            while (*cur >= '0' && *cur <= '9') { v = v * 10 + (seL4_Word)(*cur - '0'); cur++; }
            interval = v;
        }
    }
    if (follow) {
        if (interval < TOP_FOLLOW_MIN_MS) interval = TOP_FOLLOW_MIN_MS;
        if (interval > TOP_FOLLOW_MAX_MS) interval = TOP_FOLLOW_MAX_MS;
    }

    while (1) {
        if (follow) sys_puts(0, "\033[H\033[2J"); // курсор домой + очистить экран
        vfs_lock();
        seL4_SetMR(0, SYS_TOP_STATS);
        seL4_SetMR(1, longFormat ? 1 : 0);
        seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 2));
        sys_puts(0, shm_base);
        vfs_unlock();
        if (!follow) return;

        sys_puts(0, "\n(обновление каждые ");
        sys_putdec(interval);
        sys_puts(0, " мс; любая клавиша — выход)\n");

        bool quit = false;
        for (seL4_Word waited = 0; waited < interval; waited += TOP_FOLLOW_STEP_MS) {
            if (console_rx_pending() > 0) { quit = true; break; }
            seL4_Word step = interval - waited;
            if (step > TOP_FOLLOW_STEP_MS) step = TOP_FOLLOW_STEP_MS;
            if (!sys_sleep(timer_ep, step)) {
                // timer_driver отказал (все слоты сна заняты) — честно
                // выходим, а не крутим цикл без паузы: иначе живой режим
                // превратился бы в busy-poll по VFS-мьютексу.
                sys_puts(0, "top: timer_driver занят, живой режим остановлен.\n");
                return;
            }
        }
        if (quit) {
            if (console_rx_pending() > 0) sys_read_fd(0); // съедаем клавишу выхода
            sys_puts(0, "\n");
            return;
        }
    }
}

static void run_df(char *arg, seL4_CPtr root_ep) {
    bool humanReadable = arg && my_strcmp(arg, "-h") == 0;
    vfs_lock();
    seL4_SetMR(0, SYS_DF_STATS);
    seL4_SetMR(1, humanReadable ? 1 : 0);
    seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 2));
    sys_puts(0, shm_base);
    vfs_unlock();
}

static void run_free(seL4_CPtr root_ep) {
    vfs_lock();
    seL4_SetMR(0, SYS_FREE_STATS);
    seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 1));
    sys_puts(0, shm_base);
    vfs_unlock();
}

static void run_balance(seL4_CPtr root_ep) {
    vfs_lock();
    seL4_SetMR(0, SYS_BALANCE);
    seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 1));
    sys_puts(0, shm_base);
    vfs_unlock();
}

// issuse.txt №75 (доп.) — жёсткий reboot через PM_WDOG/PM_RSTC (см.
// common.h/SYS_REBOOT, main.cpp/timer_driver.cpp). При успехе плата
// перезагружается почти мгновенно (~150мкс) — печатать что-либо ПОСЛЕ
// seL4_Call бессмысленно в успешном случае, только для отказа по правам.
static void run_reboot(seL4_CPtr root_ep) {
    seL4_SetMR(0, SYS_REBOOT);
    seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 1));
    seL4_Word status = seL4_GetMR(0);
    if (status != 0) {
        sys_puts(0, "reboot: доступ запрещён (нужны права администратора).\n");
    }
}

// issuse.txt №74/в (см. situation.txt) — точечный, локальный сброс
// ТОЛЬКО PCIe/VL805-шины (в отличие от `reboot` выше — вся плата).
// Переэнумерация устройств входит в команду: root форвардит
// DRIVER_SIGNAL_RESTART на usb_driver сам, ручной `driver usb_driver
// restart` больше не нужен. Тот же путь (root_usb_full_reset() в main.cpp)
// запускает и heartbeat-watchdog, когда usb_driver перестаёт отвечать.
static void run_pcie_reset(seL4_CPtr root_ep) {
    seL4_SetMR(0, SYS_PCIE_RESET);
    seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 1));
    seL4_Word status = seL4_GetMR(0);
    if (status == 0) {
        sys_puts(0, "usbreset: PCIe-линк поднят, прошивка VL805 перезалита, устройства перечислены заново.\n");
    } else if (status == (seL4_Word)-1) {
        sys_puts(0, "usbreset: доступ запрещён (нужны права администратора).\n");
    } else if (status == (seL4_Word)-2) {
        sys_puts(0, "usbreset: USB выключен в этой сборке.\n");
    } else if (status == (seL4_Word)-3) {
        sys_puts(0, "usbreset: линк НЕ поднялся после сброса — см. лог root'а.\n");
    } else if (status == (seL4_Word)-4) {
        sys_puts(0, "usbreset: линк поднялся, но VideoCore не подтвердил перезаливку прошивки VL805.\n");
    } else if (status == (seL4_Word)-5) {
        sys_puts(0, "usbreset: шина поднята, но usb_driver не отвечал (завис) — root пересоздал его целиком; проверьте 'ps' и 'usb'.\n");
    } else {
        sys_puts(0, "usbreset: неизвестная ошибка.\n");
    }
}

static void run_taskset(char *arg, seL4_CPtr root_ep) {
    char *cursor = arg;
    char *pid_str = arg ? next_token(&cursor) : nullptr;
    char *core_str = arg ? next_token(&cursor) : nullptr;
    if (!pid_str || !core_str) {
        sys_puts(0, "Usage: taskset <pid> <ядро 0-3>\n");
        return;
    }
    if (!is_all_digits(pid_str) || !is_all_digits(core_str)) { // issuse.txt №54
        sys_puts(0, "taskset: pid и номер ядра должны быть числами\n");
        return;
    }

    seL4_SetMR(0, SYS_SET_AFFINITY);
    seL4_SetMR(1, simple_atoi(pid_str));
    seL4_SetMR(2, simple_atoi(core_str));
    seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 3));
    seL4_Word status = seL4_GetMR(0);
    switch (status) {
        case 0: sys_puts(0, "OK.\n"); break;
        case 1: sys_puts(0, "Процесс не найден.\n"); break;
        case 2: sys_puts(0, "root зафиксирован на ядре 0, перенос невозможен.\n"); break;
        case 3: sys_puts(0, "timer_driver нельзя переносить: держит физический таймер (PPI, per-core), кормит аппаратный watchdog и обслуживает SYS_SLEEP_MS всей системы — включая сам механизм безопасного переноса. Остальные драйверы переносить можно.\n"); break;
        case 4: sys_puts(0, "Некорректный номер ядра (0-3).\n"); break;
        case 5: sys_puts(0, "Доступ запрещён: taskset может выполнять только shell/доверенные /sbin-сервисы.\n"); break;
        case 6: sys_puts(0, "Драйверам ядро 0 запрещено: это ядро rootserver'а. Драйвер, зависший на аппаратной транзакции, уносит своё ядро целиком — на ядре 0 это утащило бы и rootserver, и всю систему.\n"); break;
        case 7: sys_puts(0, "Драйвер занят работой с железом и не встал в безопасную точку — перенос не выполнен. Повторите, когда он освободится.\n"); break;
        default: sys_puts(0, "Неизвестная ошибка.\n"); break;
    }
}

static void usb_put_hex16(uint16_t val) {
    char buf[5];
    for (int i = 0; i < 4; i++) buf[i] = "0123456789abcdef"[(val >> ((3 - i) * 4)) & 0xF];
    buf[4] = '\0';
    sys_puts(0, buf);
}

static void usb_put_dec(uint32_t val) {
    char buf[12]; int i = 11; buf[i--] = '\0';
    if (val == 0) buf[i--] = '0';
    while (val > 0) { buf[i--] = '0' + (val % 10); val /= 10; }
    sys_puts(0, &buf[i + 1]);
}

// issuse.txt №76 — `fsck [--free] [путь]`: возврат висящих кластеров.
// Зачем команда, а не проход при монтировании: освобождение кластеров при
// ошибке обхода уничтожает данные, поэтому решение принимает человек, увидев
// отчёт. Без --free проход только считает.
// ПРО ПОЛНОМОЧИЯ. Команда НЕ ограничена админом сознательно: правильный
// проход физически не может тронуть достижимый кластер (см. правило
// "полный обход или ничего" в exfat.cpp), то есть прав он даёт меньше, чем
// обычный `rm`, который этой же капой доступен и так. Опасность здесь не в
// звонящем, а в ошибке самого обхода. Если решим ограничить — механизм
// готов: бейдж капы ФС это pid звонящего (Mint в spawn_process), а badge == 0
// означает root.
// issuse.txt №76 — `sync [путь]`: довести до носителя то, что уже записано.
// Зачем команда нужна человеку: длина файла доходит до диска лишь на границе
// резерва кластеров (4-64 МБ) или при любой операции с каталогом, а сброс
// платы при залипании шины случается без предупреждения. После `sync` потеря
// при сбросе ограничена тем, что записано ПОСЛЕ него.
#ifdef PSYCH_FAULT_INJECT
// Команда внесения отказов. Существует ТОЛЬКО в сборке с -DPSYCH_FAULT_INJECT
// (см. h/fault_inject.h про то, почему не калитка полномочий). В справке её
// нет сознательно: help генерируется из MD/COMMANDS.md для рабочей системы,
// и команды, которой в рабочем образе не существует, там быть не должно.
//
//   fault                      — что взведено и что уже сработало
//   fault arm <точка> <N>      — сорвать N-й вызов в этой точке, ОДИН раз
//   fault off                  — разоружить
static seL4_Word fault_site_by_name(const char *n)
{
    if (my_strcmp(n, "sd-cmd")   == 0) return FAULT_SITE_SD_CMD;
    if (my_strcmp(n, "sd-dat")   == 0) return FAULT_SITE_SD_DAT;
    if (my_strcmp(n, "sd-irpt")  == 0) return FAULT_SITE_SD_IRPT;
    if (my_strcmp(n, "usb-cmd")  == 0) return FAULT_SITE_USB_CMD;
    if (my_strcmp(n, "usb-xfer") == 0) return FAULT_SITE_USB_XFER;
    return FAULT_SITE_NONE;
}

// sys_puts в шелле ИГНОРИРУЕТ первый аргумент (пишет в stdout, см. его
// определение выше), поэтому здесь 0 — как и в остальных командах,
// которым console_ep в область видимости не передаётся.
static void fault_print_word(const char *who, seL4_Word w)
{
    sys_puts(0, "  ");
    sys_puts(0, who);
    // Сырое слово печатаем ВСЕГДА: трактовка без числа не даёт разобраться,
    // когда они расходятся (ровно это и случилось 2026-11-27).
    sys_puts(0, " [сырое ");
    { const char *hx = "0123456789ABCDEF"; char hb[19]; hb[0]='0'; hb[1]='x';
      for (int i = 0; i < 16; i++) hb[2+i] = hx[(w >> ((15-i)*4)) & 0xF];
      hb[18] = '\0'; sys_puts(0, hb); }
    sys_puts(0, "]");
    if ((w & FAULT_W_MAGIC_MASK) != FAULT_W_MAGIC) {
        // Без магии это НЕ взвод, а мусор; говорим это прямо, а не
        // показываем расшифровку случайных битов как состояние.
        if (w == 0) sys_puts(0, ": не взведено\n");
        else        sys_puts(0, ": не взведено (в слове посторонние данные)\n");
        return;
    }
    seL4_Word site = (w >> FAULT_W_SITE_SHIFT) & FAULT_W_SITE_MASK;
    sys_puts(0, ": точка ");
    sys_puts(0, fault_site_name(site));
    if (w & FAULT_W_FIRED) {
        sys_puts(0, " — СРАБОТАЛО (разоружено само, взводить заново)\n");
    } else {
        sys_puts(0, ", осталось вызовов до отказа: ");
        sys_putdec(w & FAULT_W_COUNT_MASK);
        sys_puts(0, "\n");
    }
}

static void run_fault(char *arg, seL4_CPtr root_ep)
{
    char *a1 = arg; char *a2 = nullptr; char *a3 = nullptr;
    if (a1) {
        while (*a1 == ' ') a1++;
        a2 = a1; while (*a2 && *a2 != ' ') a2++;
        if (*a2) { *a2++ = '\0'; while (*a2 == ' ') a2++; a3 = a2; while (*a3 && *a3 != ' ') a3++; if (*a3) { *a3++ = '\0'; while (*a3 == ' ') a3++; } }
    }
    seL4_Word act = FAULT_ACT_STATUS, site = FAULT_SITE_NONE, cnt = 0;
    if (a1 && *a1) {
        if (my_strcmp(a1, "off") == 0 || my_strcmp(a1, "disarm") == 0) {
            // Разоружать без указания точки нельзя: слово у blk и usb своё,
            // и "разоружил не там" выглядело бы как "разоружил".
            if (!a2 || !*a2) { sys_puts(0, "fault off <точка>\n"); return; }
            act = FAULT_ACT_DISARM; site = fault_site_by_name(a2);
        } else if (my_strcmp(a1, "arm") == 0) {
            if (!a2 || !*a2 || !a3 || !*a3) {
                sys_puts(0, "fault arm <точка> <N>\n"
                                     "  точки: sd-cmd sd-dat sd-irpt usb-cmd usb-xfer\n");
                return;
            }
            act = FAULT_ACT_ARM; site = fault_site_by_name(a2);
            cnt = 0; for (const char *p = a3; *p >= '0' && *p <= '9'; p++) cnt = cnt * 10 + (seL4_Word)(*p - '0');
        } else if (my_strcmp(a1, "status") != 0) {
            sys_puts(0, "fault [status] | fault arm <точка> <N> | fault off <точка>\n");
            return;
        }
    }
    if (act != FAULT_ACT_STATUS && site == FAULT_SITE_NONE) {
        sys_puts(0, "fault: неизвестная точка; есть sd-cmd sd-dat sd-irpt usb-cmd usb-xfer\n");
        return;
    }
    seL4_SetMR(0, SYS_FAULT); seL4_SetMR(1, act); seL4_SetMR(2, site); seL4_SetMR(3, cnt);
    seL4_MessageInfo_t r = seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 4));
    // ОТВЕТ ЗАБИРАЕМ ДО ЛЮБОЙ ПЕЧАТИ. sys_puts — это IPC-вызов, который
    // пакует строку в те же регистры сообщения; печать перед чтением MR1/MR2
    // затирает ответ root'а. Пойманo 2026-11-27: шелл показывал в слове
    // взвода 0xD1 — это первый байт строки «состояние» в UTF-8, то есть мою
    // же строку. Root при этом отдавал верное значение.
    seL4_Word w_blk = 0, w_usb = 0;
    if (seL4_MessageInfo_get_length(r) >= 3) { w_blk = seL4_GetMR(1); w_usb = seL4_GetMR(2); }
    seL4_Word rc_fault = seL4_GetMR(0);
    if (seL4_MessageInfo_get_length(r) < 3) { sys_puts(0, "fault: root не ответил (в рабочем образе этого вызова нет)\n"); return; }
    if ((int)rc_fault != 0) { sys_puts(0, "fault: отказ (плохие аргументы)\n"); return; }
    if (act == FAULT_ACT_ARM)    sys_puts(0, "fault: взведено, сработает ОДИН раз\n");
    if (act == FAULT_ACT_DISARM) sys_puts(0, "fault: разоружено\n");
    sys_puts(0, "состояние внесения отказов:\n");
    fault_print_word("blk_driver", w_blk);
    fault_print_word("usb_driver", w_usb);
}
#endif // PSYCH_FAULT_INJECT

static void run_sync(char *arg, seL4_CPtr blk_ep, seL4_CPtr usb_ep) {
    char path[256];
    char *p = arg ? arg : (char*)""; // без аргументов arg = nullptr, см. run_fsck
    while (*p == ' ') p++;
    if (*p == '\0') my_strlcpy(path, "/", sizeof(path));
    else my_strlcpy(path, p, sizeof(path));
    seL4_CPtr ep = route_vfs_path(path, blk_ep, usb_ep);
    vfs_lock();
    my_strlcpy(shm_base, path, SHM_TOTAL_SIZE);
    seL4_SetMR(0, 130);
    seL4_Call(ep, seL4_MessageInfo_new(0, 0, 0, 1));
    int st = (int)seL4_GetMR(0);
    vfs_unlock();
    sys_puts(0, st == 0 ? "sync: зафиксировано на носитель\n"
                        : "sync: ОШИБКА — не удалось зафиксировать (см. лог драйвера)\n");
}

static void run_fsck(char *arg, seL4_CPtr blk_ep, seL4_CPtr usb_ep) {
    bool do_free = false;
    // arg == nullptr, когда команду набрали БЕЗ аргументов — а это самый
    // обычный способ её набрать. Разыменование здесь роняло шелл на
    // голом `fsck` (hw 2026-11-26, FATAL FAULT по адресу 0), и сторож
    // поднимал его заново. Тот же недосмотр был в `sync`.
    char *p = arg ? arg : (char*)"";
    while (*p == ' ') p++;
    if (p[0]=='-' && p[1]=='-' && p[2]=='f' && p[3]=='r' && p[4]=='e' && p[5]=='e') {
        do_free = true; p += 6;
        while (*p == ' ') p++;
    }
    char path[256];
    if (*p == '\0') my_strlcpy(path, "/", sizeof(path));
    else my_strlcpy(path, p, sizeof(path));

    seL4_CPtr ep = route_vfs_path(path, blk_ep, usb_ep);
    vfs_lock();
    my_strlcpy(shm_base, path, SHM_TOTAL_SIZE);
    seL4_SetMR(0, 129);
    seL4_SetMR(1, do_free ? 1u : 0u);
    seL4_MessageInfo_t fsck_reply = seL4_Call(ep, seL4_MessageInfo_new(0, 0, 0, 2));
    int st = (int)seL4_GetMR(0);
    uint32_t orphan = (uint32_t)seL4_GetMR(1);
    uint32_t freed  = (uint32_t)seL4_GetMR(2);
    uint32_t bpc    = (uint32_t)seL4_GetMR(3);
    uint32_t complete = (uint32_t)seL4_GetMR(4);
    // Проверки целостности (2026-11-26). Старая прошивка их не присылает,
    // поэтому читаем по ДЛИНЕ ответа, а не слепо: иначе в этих полях
    // оказался бы мусор из прошлого сообщения.
    uint32_t cross = 0, freeref = 0, chainbad = 0, bad_entries = 0, bad_sets = 0;
    if (seL4_MessageInfo_get_length(fsck_reply) >= 8) {
        cross    = (uint32_t)seL4_GetMR(5);
        freeref  = (uint32_t)seL4_GetMR(6);
        chainbad = (uint32_t)seL4_GetMR(7);
    }
    if (seL4_MessageInfo_get_length(fsck_reply) >= 10) {
        bad_entries = (uint32_t)seL4_GetMR(8);
        bad_sets    = (uint32_t)seL4_GetMR(9);
    }
    vfs_unlock();

    if (complete == 0) {
        sys_puts(0, "fsck: обход НЕПОЛНЫЙ — не освобождено ничего.\n");
        sys_puts(0, "      Освобождать по неполному обходу нельзя: освобождённый достижимый\n");
        sys_puts(0, "      кластер будет выдан другому файлу.\n");
    }
    if (st != 0 && complete != 0) {
        sys_puts(0, "fsck: том не отдал битовую карту — проход не выполнен.\n");
        return;
    }
    sys_puts(0, "fsck: висящих кластеров ");
    usb_put_dec(orphan);
    if (bpc != 0) {
        sys_puts(0, ", это ");
        usb_put_dec((uint32_t)(((uint64_t)orphan * bpc) / (1024u * 1024u)));
        sys_puts(0, " МБ");
    }
    sys_puts(0, "\n");
    // ЦЕЛОСТНОСТЬ — ОТДЕЛЬНО ОТ УТЕЧКИ МЕСТА. Висящие кластеры это потеря
    // МЕСТА и норма после обрыва питания. Три числа ниже означают порчу
    // ДАННЫХ, и каждое надо называть своими словами: человек должен понять,
    // чем ему это грозит, а не увидеть «обнаружено 2».
    if (cross || freeref || chainbad || bad_entries || bad_sets) {
        sys_puts(0, "fsck: НАЙДЕНА ПОРЧА, это не утечка места:\n");
        if (cross) {
            sys_puts(0, "  перекрёстных ссылок: "); usb_put_dec(cross);
            sys_puts(0, " — кластер принадлежит ДВУМ файлам сразу.\n"
                        "    Запись в один портит другой; удаление одного заберёт данные\n"
                        "    у живого. Так выглядит обрыв питания на переименовании: два\n"
                        "    имени на одни кластеры. Уберите лишнее имя (rm), затем fsck.\n");
        }
        if (freeref) {
            sys_puts(0, "  ссылок на свободные кластеры: "); usb_put_dec(freeref);
            sys_puts(0, " — файл указывает на место,\n"
                        "    которое карта считает свободным: следующая запись выдаст его\n"
                        "    другому файлу. Скопируйте такие файлы и перезапишите.\n");
        }
        if (chainbad) {
            sys_puts(0, "  цепочек не по длине: "); usb_put_dec(chainbad);
            sys_puts(0, " — длина файла и длина его цепочки\n"
                        "    кластеров не совпали: файл либо «читается» за свои данные,\n"
                        "    либо держит лишний хвост.\n");
        }
        if (bad_entries) {
            sys_puts(0, "  битых записей каталога: "); usb_put_dec(bad_entries);
            sys_puts(0, " — запись разобрана, но её поля\n"
                        "    не сошлись (контрольная сумма набора, длина имени, кластер вне\n"
                        "    кучи). Такой файл НЕ открывается: отдать по испорченной записи\n"
                        "    чужие кластеры хуже отказа. В ls он помечен <битая:...>, убрать\n"
                        "    его можно rm — место потом подберёт fsck.\n");
        }
        if (bad_sets) {
            sys_puts(0, "  неразобранных наборов записей: "); usb_put_dec(bad_sets);
            sys_puts(0, " — набор порван так, что\n"
                        "    даже имя не прочитать. Его кластеры при обходе не помечаются и\n"
                        "    выглядят висящими — поэтому освобождение запрещено.\n");
        }
        sys_puts(0, "  Освобождение при любой из этих находок ЗАПРЕЩЕНО: достижимость\n"
                    "  уже не та, которой можно верить.\n");
    } else if (complete != 0 && st == 0) {
        sys_puts(0, "fsck: целостность в порядке (перекрёстных ссылок нет, ссылок на\n"
                    "      свободное нет, длины цепочек сошлись, записи каталога прошли\n"
                    "      строгую проверку).\n");
    }
    if (do_free) {
        sys_puts(0, "fsck: освобождено кластеров ");
        usb_put_dec(freed);
        sys_puts(0, "\n");
    } else if (orphan > 0) {
        sys_puts(0, "fsck: это только подсчёт; освободить: fsck --free [путь]\n");
    }
    if (complete != 0 && orphan == 0) sys_puts(0, "fsck: висящих кластеров нет, том чист.\n");
}

static void run_usb(seL4_CPtr root_ep) {
    seL4_SetMR(0, 144); // SYS_USB_LIST
    seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 1));
    seL4_Word found = seL4_GetMR(0);
    seL4_Word vendor = seL4_GetMR(1);
    seL4_Word product = seL4_GetMR(2);
    seL4_Word dclass = seL4_GetMR(3);
    seL4_Word dsub = seL4_GetMR(4);
    seL4_Word dproto = seL4_GetMR(5);

    if (!found) {
        sys_puts(0, "USB: устройств не найдено (или usb_driver выключен — см. RPI4_ENABLE_USB).\n");
    } else {
        sys_puts(0, "USB устройство: ");
        usb_put_hex16((uint16_t)vendor); sys_puts(0, ":"); usb_put_hex16((uint16_t)product);
        sys_puts(0, "  class="); usb_put_dec(dclass);
        sys_puts(0, " subclass="); usb_put_dec(dsub);
        sys_puts(0, " protocol="); usb_put_dec(dproto);
        sys_puts(0, "\n");
    }
}

// --- Точка входа ---
int main(int argc, char *argv[]) {
    seL4_IPCBuffer *ipc = get_local_ipc();
    
    seL4_SetIPCBuffer(ipc);

    // 2. Теперь безопасно получаем root_ep
    seL4_CPtr root_ep    = ipc->msg[BOOT_ROOT_EP];  
    seL4_CPtr console_ep = ipc->msg[BOOT_CONSOLE_EP]; 
    seL4_CPtr timer_ep   = ipc->msg[BOOT_TIMER_EP];  
    seL4_CPtr my_ep      = ipc->msg[BOOT_TIMER_EP];        
    seL4_CPtr net_ep     = ipc->msg[BOOT_NET_EP];
    seL4_CPtr blk_ep     = ipc->msg[BOOT_BLK_EP];
    seL4_CPtr usb_storage_ep = ipc->msg[BOOT_USB_STORAGE_EP]; // Milestone 9 (Фаза 14, закрытие) — маршрутизация /mnt/usb0
    seL4_CPtr wifi_ep    = ipc->msg[BOOT_WIFI_EP]; // Фаза 4, Милстоун 4.1 (см. wifi_driver.cpp)
    seL4_CPtr gpio_ep    = ipc->msg[BOOT_GPIO_EP]; // gpio_driver: пины и шина I2C1
    vfs_mutex_ep         = ipc->msg[BOOT_VFS_MUTEX_NTFN_CAP]; // Фаза 6 (SMP, см. common.h)
    g_vfs_root_ep        = root_ep; // issuse.txt №70 — см. vfs_lock()/vfs_unlock() выше

    if (my_ep == 0) {
        __assert_fail("FATAL: Null Capability #0 Detected!", __FILE__, __LINE__, __func__);
    }

    // Ждем, пока все остальные модули (uart/timer/blk/net) не отрапортуют о
    // готовности рутсерверу (SYS_DRIVER_READY) — иначе собственный баннер и
    // первое приглашение оболочки попадают в лог раньше их логов инициализации.
    seL4_SetMR(0, SYS_WAIT_ALL_DRIVERS_READY);
    seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 1));

    // --- ДИНАМИЧЕСКИЙ ЗАПРОС SHM ---
    seL4_SetMR(0, 107); // SYS_SHM_GET
    seL4_MessageInfo_t msg = seL4_MessageInfo_new(0, 0, 0, 1);
    seL4_Call(root_ep, msg);

    shm_base = (char*)seL4_GetMR(0);
    // Physical address is not needed by the shell, only by DMA-capable drivers.

    if (shm_base == nullptr) {
        sys_puts(console_ep, "[SHELL] FATAL: Failed to get dynamic SHM!\n");
        volatile int* boom = (volatile int*)0x0; *boom = 0; 
    }

    my_strlcpy(arg_buffer, (char*)&ipc->msg[EXEC_ARGS_MSG_SLOT], (int)sizeof(arg_buffer));

    int cmd_argc = 1;
    char *cmd_argv[16];
    cmd_argv[0] = (char*)"shell";
    
    char *cmd_args = arg_buffer; 
    
    if (cmd_args[0] != '\0') {
        cmd_argv[cmd_argc++] = cmd_args;
        
        while (*cmd_args) {
            if (*cmd_args == ' ') {
                *cmd_args = '\0';
                
                while (*(cmd_args + 1) == ' ') cmd_args++;
                
                if (*(cmd_args + 1) != '\0') {
                    cmd_argv[cmd_argc++] = cmd_args + 1;
                }
            }
            cmd_args++;
            if (cmd_argc >= 15) break;
        }
    }
    cmd_argv[cmd_argc] = nullptr;
    
#ifdef PSYCH_FAULT_INJECT
    // Баннер ставится ВПЛОТНУЮ к строке готовности, по которой харнессы
    // ждут плату: значит ни один прогон не сможет "не заметить", что перед
    // ним образ, умеющий врать. Харнесс внесения отказов ТРЕБУЕТ эту
    // строку, а регрессионные — обязаны при ней отказываться работать.
    sys_puts(console_ep, "\n" FAULT_BUILD_BANNER
                         "[FAULT] точки: sd-cmd sd-dat sd-irpt usb-cmd usb-xfer; команда: fault\n");
#endif
    sys_puts(console_ep, "\n=================================================\n"
                          "  All modules online.\n"
                          "=================================================\n\n");

    // 4. Демонстрация (заменено на cmd_argc/cmd_argv)
    if (cmd_argc > 1) {
        sys_puts(console_ep, "[SHELL] Started with arguments:\n");
        for (int j = 0; j < cmd_argc; j++) {
            sys_puts(console_ep, "  argv[");
            char buf[2] = {(char)(j + '0'), 0}; sys_puts(console_ep, buf);
            sys_puts(console_ep, "] = ");
            sys_puts(console_ep, cmd_argv[j]);
            sys_puts(console_ep, "\n");
        }
    }

    // 5. Парсинг флагов (заменено на cmd_argc/cmd_argv)
    bool is_daemon = false;
    for (int j = 1; j < cmd_argc; j++) {
        if (my_strcmp(cmd_argv[j], "--daemon") == 0) {
            is_daemon = true;
            break;
        }
    }

    if (is_daemon) {
        sys_puts(console_ep, "[Daemon] Mode engaged. TTY input disabled.\n");
        int ticks = 0;

        while (1) {
            sys_sleep(timer_ep, 10000);
            sys_puts(console_ep, "\n[Daemon] Heartbeat tick: ");
            char buf[16]; int temp = ++ticks, k = 0;
            if (temp == 0) buf[k++] = '0';
            while(temp > 0) { buf[k++] = (temp % 10) + '0'; temp /= 10; }
            while(k > 0) { char c[2] = {buf[--k], 0}; sys_puts(console_ep, c); }
            sys_puts(console_ep, "\n");
        }
    }
    // ШАГ 3 модели доступа: первое включение. Признак — пользователей нет
    // ни одного (/etc/users отсутствует или пуст). Тогда просим задать
    // пароль root ПРЕЖДЕ ВСЕГО ОСТАЛЬНОГО, как и записано в замысле.
    // ОТСТУПЛЕНИЕ, сознательное: требование не делается непропускаемым.
    // Пока пользователей нет, никто ничем и не ограничен — значит
    // пропущенный пароль ничего не ослабляет по сравнению с тем, что было
    // до модели доступа. А вот запереть человека в цикле ввода на плате,
    // где могла, например, не смонтироваться карта, — реальный риск
    // остаться без шелла вообще.
    {
        vfs_lock();
        seL4_SetMR(0, SYS_USER_LIST);
        seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 1));
        int user_count = (int)seL4_GetMR(0);
        vfs_unlock();
        if (user_count == 0) {
            sys_puts(console_ep, "\n=== ПЕРВОЕ ВКЛЮЧЕНИЕ ===\n");
            sys_puts(console_ep, "Пользователей ещё нет. Задайте пароль root — он понадобится,\n");
            sys_puts(console_ep, "чтобы потом входить обратно под полными полномочиями.\n");
            // ПУСТАЯ СТРОКА, а не только ESC: байт 0x1B через беспроводной
            // UART-мост доходит не всегда, и человек, нажавший ESC,
            // оставался в приглашении пароля (поймано на железе). Пустая
            // строка работает на любом канале.
            sys_puts(console_ep, "Пропустить — пустая строка (или ESC). Тогда задайте позже командой\n");
            sys_puts(console_ep, "  users add root 3\n");
            for (int attempt = 0; attempt < 3; attempt++) {
                char p1[65], p2[65];
                if (read_password(console_ep, "Пароль root: ", p1, (int)sizeof(p1)) <= 0) {
                    sys_puts(console_ep, "Пропущено. Не забудьте 'users add root 3'.\n");
                    break;
                }
                if (read_password(console_ep, "Повторите: ", p2, (int)sizeof(p2)) < 0) {
                    for (int i = 0; i < (int)sizeof(p1); i++) p1[i] = 0;
                    break;
                }
                bool same = (my_strcmp(p1, p2) == 0);
                for (int i = 0; i < (int)sizeof(p2); i++) p2[i] = 0;
                if (!same) {
                    for (int i = 0; i < (int)sizeof(p1); i++) p1[i] = 0;
                    sys_puts(console_ep, "Пароли не совпали, попробуйте снова.\n");
                    continue;
                }
                int plen = (int)my_strlen(p1);
                const char *nm = "root";
                seL4_SetMR(0, SYS_USER_ADD);
                seL4_SetMR(1, 3);
                seL4_SetMR(2, 4);
                seL4_SetMR(3, (seL4_Word)plen);
                for (int i = 0; i < 4; i++) seL4_SetMR(4 + i, (seL4_Word)(uint8_t)nm[i]);
                for (int i = 0; i < plen; i++) seL4_SetMR(8 + i, (seL4_Word)(uint8_t)p1[i]);
                seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, (seL4_Word)(8 + plen)));
                int rc = (int)(int32_t)seL4_GetMR(0);
                for (int i = 0; i < (int)sizeof(p1); i++) p1[i] = 0;
                if (rc >= 0) {
                    sys_puts(console_ep, "Пароль root задан. Правило доступа для него — весь том.\n");
                    acl_upsert(console_ep, blk_ep, "root", "/", "rwx", false);
                    seL4_SetMR(0, SYS_RELOAD_ACL);
                    seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 1));
                    break;
                }
                sys_puts(console_ep, "Не удалось записать пользователя (см. строку root'а выше).\n");
                break;
            }
            sys_puts(console_ep, "=========================\n\n");
        }
    }

    // Автозапуск Wi-Fi — ДО первого приглашения, но ПОСЛЕ баннера и
    // режима демона: если файла нет (а по умолчанию его нет), не стоит
    // ничего, см. wifi_autostart().
    wifi_autostart(console_ep, blk_ep, wifi_ep, timer_ep);

    // ==========================================================
    // Запрашиваем свой PID у Rootserver'а
    int my_pid = sys_getpid(root_ep);
    
    while (1) {
        char prompt[160];
        my_strcpy(prompt, "sandbox@");
        my_strcat(prompt, g_user_name);
        my_strcat(prompt, "[");
        
        int temp_pid = my_pid, p_idx = 0;
        char pid_buf[8];
        if (temp_pid == 0) pid_buf[p_idx++] = '0';
        while (temp_pid > 0) { pid_buf[p_idx++] = (temp_pid % 10) + '0'; temp_pid /= 10; }
        
        int len = my_strlen(prompt);
        while (p_idx > 0) { prompt[len++] = pid_buf[--p_idx]; }
        
        prompt[len++] = ']'; prompt[len++] = ' ';
        // Добавляем текущую директорию! (с запасом под "> \0" ниже)
        len += my_strlcpy(prompt + len, current_working_dir, (int)sizeof(prompt) - len - 3);
        prompt[len++] = '>'; prompt[len++] = ' '; prompt[len] = '\0';
        
        sys_puts(console_ep, prompt);
        sys_flush(console_ep); // <--- СБРОС: чтобы prompt появился мгновенно!
        
        char cmd[256]; int i = 0;
        int cur = 0;             // позиция курсора внутри cmd, 0..i (стрелки влево/вправо двигают её)
        int hist_nav = 0;        // 0 = не листаем историю; иначе "N команд назад от последней"
        char saved_line[256];     // то, что было набрано до первого Up — восстанавливается по Down
        saved_line[0] = '\0';

        // 2. Читаем ввод: печатные символы (вставка по курсору), Backspace,
        // и ANSI-стрелки ESC '[' 'A'/'B'/'C'/'D' (up/down/right/left).
        // issuse.txt №49: раньше цикл выходил по `i < 63` САМ, не считав
        // Enter — обрезанная команда выполнялась немедленно, а оставшиеся
        // непрочитанными байты (включая сам Enter) утекали в чтение
        // СЛЕДУЮЩЕГО приглашения. Теперь выход — только по Enter; при
        // заполненном буфере новые печатные символы просто съедаются
        // (см. ветку ниже), не переполняя cmd[] и не оставляя хвост.
        while (true) {
            char c = sys_read_blocking(console_ep);

            if (c == '\r' || c == '\n') { sys_puts(console_ep, "\n"); break; }

            else if (c == 27) { // ESC — начало последовательности терминала
                // РАЗБОР ЦЕЛИКОМ. Раньше здесь читались РОВНО два байта
                // после ESC, и всё, кроме ESC [ A/B/C/D, отбрасывалось.
                // Для клавиш, которые терминал присылает как
                // ESC [ <число> ~ (Delete, Insert, PgUp/PgDn, F5-F12),
                // это означало, что завершающий '~' оставался в потоке и
                // попадал в ветку печатных символов ниже — нажатие Delete
                // ВСТАВЛЯЛО В СТРОКУ "~". Проявлялось и из minicom, то
                // есть это был баг редактора, а не клавиатуры.
                char c1 = sys_read_blocking(console_ep);
                // F1-F4 приходят как ESC O P/Q/R/S (SS3). Финальный байт
                // обязан быть съеден, иначе он напечатается буквой P/Q/R/S.
                if (c1 == 'O') { sys_read_blocking(console_ep); continue; }
                if (c1 != '[') continue; // одиночный ESC или неизвестный вводной байт

                // issuse.txt №30 — РАЗБОР CSI ПО СПЕЦИФИКАЦИИ, А НЕ ПО
                // СПИСКУ ЗНАКОМЫХ КЛАВИШ.
                // Прежний разбор знал ровно две формы (буква сразу после
                // '[' и "число + '~'") и на всём остальном оставлял хвост
                // последовательности в потоке — а он тут же попадал в ветку
                // печатных символов и ВСТАВЛЯЛСЯ В КОМАНДНУЮ СТРОКУ. Именно
                // этот класс и наблюдался на F5: у разных терминалов она
                // кодируется по-разному (xterm "ESC [ 1 5 ~", Linux-консоль
                // "ESC [ [ E", с модификаторами "ESC [ 1 5 ; 2 ~"), и формы
                // с ';' или с вторым '[' прежний код не дочитывал.
                // По ECMA-48: после CSI идут параметрические байты
                // 0x30-0x3F, затем промежуточные 0x20-0x2F, и ровно один
                // финальный 0x40-0x7E, который и завершает последовательность.
                // Теперь мы дочитываем до финального байта ВСЕГДА — что бы
                // терминал ни присылал, в строку не утечёт ни один байт.
                char act = 0;
                int  num = -1;         // первый числовой параметр, -1 если его не было
                bool linux_bracket = false; // форма Linux-консоли "ESC [ [ X" (F1-F5)
                {
                    char fin = 0;
                    for (int guard = 0; guard < 24; guard++) {
                        char d = sys_read_blocking(console_ep);
                        unsigned char u = (unsigned char)d;
                        if (guard == 0 && d == '[') { linux_bracket = true; continue; }
                        if (u >= 0x30 && u <= 0x3F) { // параметрический байт
                            if (d >= '0' && d <= '9') num = (num < 0 ? 0 : num) * 10 + (d - '0');
                            else if (num < 0) num = -2; // параметр есть, но не число (';' первым и т.п.)
                            continue;
                        }
                        if (u >= 0x20 && u <= 0x2F) continue; // промежуточный байт
                        fin = d; break;                        // финальный байт (0x40-0x7E) либо мусор
                    }
                    if (linux_bracket) {
                        // F1-F5 Linux-консоли. Финальную букву мы уже съели,
                        // делать по ним нечего — просто не печатаем её.
                        continue;
                    }
                    if (fin == '~') {
                        // Клавиши, которые терминал кодирует числом.
                        if (num == 1)      act = 'H'; // Home (длинная форма)
                        else if (num == 3) act = 'd'; // Delete
                        else if (num == 4) act = 'F'; // End (длинная форма)
                        else               act = 0;   // Insert(2), PgUp(5), PgDn(6), F5-F12(15..24)
                    } else {
                        // Буквенный финал: стрелки A/B/C/D, Home 'H', End 'F'.
                        act = fin;
                    }
                }
                if (act == 0) continue;

                // issuse.txt №39 — курсор ходит по ЗНАКАМ: встать посреди
                // многобайтного символа значит порвать и буфер, и перерисовку.
                if (act == 'D') { // Влево
                    if (cur > 0) { cur = utf8_start_of(cmd, cur - 1); sys_puts(console_ep, "\x1b[D"); sys_flush(console_ep); }
                }
                else if (act == 'C') { // Вправо
                    if (cur < i) { cur += utf8_len_at(cmd, cur); sys_puts(console_ep, "\x1b[C"); sys_flush(console_ep); }
                }
                else if (act == 'H') { // Home — в начало строки
                    if (cur > 0) {
                        char saved = cmd[cur]; cmd[cur] = '\0';
                        int cols = utf8_cols(cmd);
                        cmd[cur] = saved;
                        sys_puts(console_ep, "\x1b["); sys_putdec((seL4_Word)cols); sys_puts(console_ep, "D");
                        cur = 0; sys_flush(console_ep);
                    }
                }
                else if (act == 'F') { // End — в конец строки
                    if (cur < i) {
                        sys_puts(console_ep, "\x1b["); sys_putdec((seL4_Word)utf8_cols(cmd + cur)); sys_puts(console_ep, "C");
                        cur = i; sys_flush(console_ep);
                    }
                }
                else if (act == 'd') { // Delete — удалить символ ПОД курсором
                    // Тот же перерисовщик, что у Backspace ниже, только без
                    // "\b" и без сдвига курсора влево: удаляется символ
                    // справа от позиции, сама позиция не меняется.
                    if (cur < i) {
                        hist_nav = 0;
                        int del = utf8_len_at(cmd, cur); // issuse.txt №39 — целый знак
                        for (int k = cur; k + del <= i; k++) cmd[k] = cmd[k + del];
                        i -= del;
                        cmd[i] = '\0';
                        sys_puts(console_ep, cmd + cur); // перепечатать хвост
                        sys_puts(console_ep, " ");        // затереть колонку, уехавшую за конец
                        int back = utf8_cols(cmd + cur) + 1;
                        sys_puts(console_ep, "\x1b["); sys_putdec((seL4_Word)back); sys_puts(console_ep, "D");
                        sys_flush(console_ep);
                    }
                }
                else if (act == 'A' || act == 'B') { // Вверх/вниз — навигация по истории команд
                    if (act == 'A') {
                        if (hist_nav == 0) my_strlcpy(saved_line, cmd, (int)sizeof(saved_line));
                        if (hist_nav < cmd_history_count) hist_nav++;
                    } else {
                        if (hist_nav > 0) hist_nav--;
                    }
                    const char *new_line = (hist_nav == 0) ? saved_line : history_get(hist_nav);

                    // ИСПРАВЛЕНО (визуальный баг — "хвост" длинной команды
                    // оставался мусором на экране): старый редрав двигал курсор
                    // назад на `cur` колонок ("\x1b[curD") и стирал только ДО
                    // КОНЦА ТЕКУЩЕЙ СТРОКИ ("\x1b[K") — оба предположения ломались,
                    // если предыдущая (более длинная) команда физически
                    // переносилась терминалом на следующую строку: курсор мог не
                    // "перепрыгнуть" через границу переноса при движении по
                    // колонкам, а "\x1b[K" не трогает уже перенесённую строку
                    // ниже вообще. \r возвращает курсор в начало ТЕКУЩЕЙ строки
                    // терминала независимо от cur, "\x1b[J" стирает от курсора до
                    // конца ЭКРАНА (а не одной строки) — чистит перенос любой
                    // длины разом. Промпт перепечатывается заново, раз мы вернулись
                    // в колонку 0 (до его начала тоже).
                    sys_puts(console_ep, "\r\x1b[J");
                    sys_puts(console_ep, prompt);

                    i = my_strlcpy(cmd, new_line, (int)sizeof(cmd));
                    cur = i;
                    sys_puts(console_ep, cmd);
                    sys_flush(console_ep);
                }
            }

            else if (c == 127 || c == '\b') {
                if (cur > 0) {
                    hist_nav = 0;
                    // issuse.txt №39 — удаляем ЦЕЛЫЙ знак, а не один байт:
                    // иначе от двухбайтного символа остался бы обрубок, и
                    // строка уехала бы в мусор на экране и в буфере.
                    int start = utf8_start_of(cmd, cur - 1);
                    int del = cur - start;
                    for (int k = start; k + del <= i; k++) cmd[k] = cmd[k + del];
                    i -= del; cur = start;
                    cmd[i] = '\0';

                    sys_puts(console_ep, "\b");      // курсор на позицию удалённого ЗНАКА (одна колонка)
                    sys_puts(console_ep, cmd + cur);  // перепечатать хвост строки после удаления
                    sys_puts(console_ep, " ");        // затереть колонку, уехавшую за конец
                    int back = utf8_cols(cmd + cur) + 1;
                    sys_puts(console_ep, "\x1b["); sys_putdec((seL4_Word)back); sys_puts(console_ep, "D");
                    sys_flush(console_ep);
                }
            }

            // issuse.txt №39 — принимаем и байты UTF-8 (>= 0x80), не только
            // печатный ASCII. Байты знака приходят по одному, и это нормально:
            // в буфер они складываются подряд, а терминал соберёт знак сам.
            else if ((unsigned char)c >= 32 && (unsigned char)c != 127) {
                if (i >= 255) continue; // issuse.txt №49/№30: буфер полон — символ съедаем, не вставляем
                hist_nav = 0;
                for (int k = i; k > cur; k--) cmd[k] = cmd[k - 1];
                cmd[cur] = c;
                i++; cur++;
                cmd[i] = '\0';

                sys_puts(console_ep, cmd + cur - 1); // новый байт + всё, что после него по курсору
                // Назад — на число ЗНАКОВ хвоста, а не байт: курсор терминала
                // ходит по колонкам.
                int back = utf8_cols(cmd + cur);
                if (back > 0) { sys_puts(console_ep, "\x1b["); sys_putdec((seL4_Word)back); sys_puts(console_ep, "D"); }
                sys_flush(console_ep);
            }
        }
        cmd[i] = '\0';

        if (i > 0) {
            history_push(cmd);
            sys_mark_activity(root_ep, timer_ep); // Фаза 7 (DVFS), см. common.h

            // НОВОЕ: Пропускаем пробелы в начале команды
            char *cmd_ptr = cmd;
            while (*cmd_ptr == ' ') cmd_ptr++;

            // --- НОВЫЙ ПАРСЕР КОНВЕЙЕРОВ ---
            int left_pid = -1;

            int pipe_fd = -1;
            int pipe_id = -1; // issuse.txt: нужен для SYS_EXEC, если левая часть — /sbin-команда

            char *pipe_sym = cmd_ptr;
            while (*pipe_sym && *pipe_sym != '|') pipe_sym++;
            
            // issuse.txt №30 — было cmd2[64] с НЕограниченным my_strcpy из
            // cmd (теперь 256 байт) — переполнение стека для длинной
            // правой части конвейера. Расширено согласованно + ограничено.
            char cmd2[256];
            cmd2[0] = '\0';

            if (*pipe_sym == '|') {
                *pipe_sym = '\0'; // Отрезаем левую команду
                char *right_cmd = pipe_sym + 1;
                while (*right_cmd == ' ') right_cmd++; // Убираем пробелы
                my_strlcpy(cmd2, right_cmd, (int)sizeof(cmd2));

                // issuse.txt №51: конвейер поддерживает ровно ОДИН '|'
                // (grep справа, см. ниже). Второй '|' раньше молча
                // становился частью буквального паттерна grep вместо
                // честной ошибки — "ls | grep foo | grep bar" искал
                // подстроку "foo | grep bar" и почти никогда ничего не
                // находил, без единого объяснения почему.
                bool second_pipe = false;
                for (char *q = cmd2; *q; q++) { if (*q == '|') { second_pipe = true; break; } }
                if (second_pipe) {
                    sys_puts(console_ep, "shell: only a single '|' is supported (one pipe stage)\n");
                    is_piping = false;
                    continue;
                }

                // Убираем пробел в конце левой команды
                char *left_end = pipe_sym - 1;
                while (left_end >= cmd_ptr && *left_end == ' ') {
                    *left_end = '\0';
                    left_end--;
                }

                seL4_SetMR(0, 20); // SYS_PIPE
                seL4_SetMR(1, PIPE_FD_SLOT); // Просим ядро заминтить capability в наш слот пайпа
                seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 2));
                pipe_fd = seL4_GetMR(0);
                pipe_id = (int)seL4_GetMR(1);

                // Защита от кривых ответов ядра и исчерпания IPC-буфера
                if (pipe_fd < 0 || pipe_fd >= 32) {
                    sys_puts(console_ep, "shell: failed to create pipe or invalid FD returned\n");
                    is_piping = false;
                } else {
                    is_piping = true;
                    // 🔥 ТОТ САМЫЙ ФИКС: ЗАПИСЫВАЕМ НОМЕР СЛОТА В НАШУ FD-ТАБЛИЦУ! 🔥
                    // В seL4 Capability Pointer (CPtr) — это и есть номер слота (индекс).
                    // Раз ядро положило cap в слот pipe_fd, значит CPtr равен pipe_fd!
                    ipc->caps_or_badges[pipe_fd] = pipe_fd;
                }
            } else {
                is_piping = false;
            }
            char *arg = cmd_ptr; while (*arg && *arg != ' ') arg++;
            if (*arg == ' ') { *arg = '\0'; arg++; while (*arg == ' ') arg++; } else { arg = nullptr; }

            // Убираем пробелы В КОНЦЕ arg (issuse.txt п.1): случайный конечный
            // пробел в имени файла (опечатка/автодополнение в терминале) под
            // FAT32/8.3 незаметно проглатывался space-padding'ом короткого
            // имени — под exFAT "foo.txt" и "foo.txt " это ДВА РАЗНЫХ файла,
            // и второй ("foo.txt ") после этого никогда не находится ни
            // одной командой, набранной без пробела на конце (баг воспроизведён
            // и диагностирован на живом железе через временное логирование в
            // exfat_write_file). Режем здесь один раз — до этой точки arg ещё
            // не разошёлся по конкретным командам (echo/touch/rm/mkdir/mv/cat).
            if (arg) {
                int alen = (int)my_strlen(arg);
                while (alen > 0 && arg[alen - 1] == ' ') { arg[--alen] = '\0'; }
                if (alen == 0) arg = nullptr;
            }

            char *shm = shm_base; // Адрес разделяемой памяти (Shared Memory)

            if (my_strcmp(cmd_ptr, "time") == 0) {
                seL4_Word current = sys_get_time(timer_ep);
                sys_puts(console_ep, "Time: "); sys_putdec(current); sys_puts(console_ep, " ms since epoch\n");
            }

            else if (my_strncmp(cmd_ptr, "gpio", 4) == 0 && (cmd_ptr[4] == '\0' || cmd_ptr[4] == ' ')) {
                if (gpio_ep == 0) { sys_puts(console_ep, "gpio: драйвер недоступен (RPI4_ENABLE_GPIO=false?)\n"); continue; }
                // НАЙДЕНО НА ЖЕЛЕЗЕ 2026-11-08: разбирать cmd_ptr НЕЛЬЗЯ.
                // Выше (см. "char *arg = cmd_ptr" в начале разбора строки)
                // шелл уже разрезал команду: первый пробел ЗАМЕНЁН на '\0',
                // а хвост отдан в arg. Поэтому split_words(cmd_ptr) всегда
                // возвращал РОВНО ОДНО слово, и ветка nw == 1 (печать
                // состояния) срабатывала на ЛЮБОЙ ввод — то есть
                // "gpio <пин>" и все подкоманды i2c были недостижимы в
                // принципе. Собираем список сами: слово 0 — сама команда,
                // дальше аргументы из arg. Так все индексы w[1], w[2]...
                // ниже остаются теми же, что и задумывались.
                // split_words расставляет '\0' ПО МЕСТУ, прямо в cmd[] —
                // это безопасно: history_push(cmd) уже произошёл выше, а
                // разбор конвейера ('|') закончен до этой ветки.
                char *w[8];
                w[0] = cmd_ptr;
                int nw = 1 + (arg ? split_words(arg, w + 1, 7) : 0);

                if (nw == 1) { // "gpio" — состояние драйвера
                    seL4_SetMR(0, GPIO_CMD_STATUS);
                    seL4_Call(gpio_ep, seL4_MessageInfo_new(0, 0, 0, 1));
                    // Забираем ответ ДО любой печати: sys_puts сам делает
                    // seL4_Call и затирает регистры сообщения.
                    seL4_Word core_hz = seL4_GetMR(1), divi = seL4_GetMR(2);
                    seL4_Word bus_hz = seL4_GetMR(3), from_fw = seL4_GetMR(4);
                    sys_puts(console_ep, "core clock: "); sys_putdec(core_hz);
                    sys_puts(console_ep, from_fw ? " Гц (от прошивки)\n" : " Гц (номинал, прошивка не ответила)\n");
                    sys_puts(console_ep, "I2C1:       "); sys_putdec(bus_hz);
                    sys_puts(console_ep, " Гц, делитель "); sys_putdec(divi);
                    sys_puts(console_ep, ", на GPIO2/GPIO3 (контакты 3 и 5)\n");
                    sys_puts(console_ep, "Использование: gpio <пин> [in|out|alt0..alt5|0|1|up|down|none]\n");
                    continue;
                }

                int pin = parse_num(w[1]);
                if (pin < 0) { sys_puts(console_ep, "gpio: номер пина не распознан\n"); continue; }

                if (nw == 2) { // "gpio N" — показать пин
                    seL4_SetMR(0, GPIO_CMD_INFO);
                    seL4_SetMR(1, (seL4_Word)pin);
                    seL4_Call(gpio_ep, seL4_MessageInfo_new(0, 0, 0, 2));
                    seL4_Word st = seL4_GetMR(0), f = seL4_GetMR(1), lvl = seL4_GetMR(2), pu = seL4_GetMR(3);
                    if (st != 0) { sys_puts(console_ep, "gpio: недопустимый пин\n"); continue; }
                    static const char *fn[8] = { "вход", "выход", "ALT5", "ALT4", "ALT0", "ALT1", "ALT2", "ALT3" };
                    static const char *pl[4] = { "нет", "вверх", "вниз", "(зарезервировано)" };
                    sys_puts(console_ep, "GPIO"); sys_putdec((seL4_Word)pin);
                    sys_puts(console_ep, ": функция "); sys_puts(console_ep, fn[f & 7]);
                    sys_puts(console_ep, ", уровень "); sys_putdec(lvl);
                    sys_puts(console_ep, ", подтяжка "); sys_puts(console_ep, pl[pu & 3]);
                    sys_puts(console_ep, "\n");
                    continue;
                }

                // "gpio N <что-то>" — изменить пин
                const char *a = w[2];
                seL4_Word cmd = 0, arg = 0;
                if      (my_strcmp(a, "in")   == 0) { cmd = GPIO_CMD_SET_FUNC; arg = GPIO_FSEL_INPUT; }
                else if (my_strcmp(a, "out")  == 0) { cmd = GPIO_CMD_SET_FUNC; arg = GPIO_FSEL_OUTPUT; }
                else if (my_strcmp(a, "alt0") == 0) { cmd = GPIO_CMD_SET_FUNC; arg = GPIO_FSEL_ALT0; }
                else if (my_strcmp(a, "alt1") == 0) { cmd = GPIO_CMD_SET_FUNC; arg = GPIO_FSEL_ALT1; }
                else if (my_strcmp(a, "alt2") == 0) { cmd = GPIO_CMD_SET_FUNC; arg = GPIO_FSEL_ALT2; }
                else if (my_strcmp(a, "alt3") == 0) { cmd = GPIO_CMD_SET_FUNC; arg = GPIO_FSEL_ALT3; }
                else if (my_strcmp(a, "alt4") == 0) { cmd = GPIO_CMD_SET_FUNC; arg = GPIO_FSEL_ALT4; }
                else if (my_strcmp(a, "alt5") == 0) { cmd = GPIO_CMD_SET_FUNC; arg = GPIO_FSEL_ALT5; }
                else if (my_strcmp(a, "up")   == 0) { cmd = GPIO_CMD_SET_PULL; arg = GPIO_PULL_UP; }
                else if (my_strcmp(a, "down") == 0) { cmd = GPIO_CMD_SET_PULL; arg = GPIO_PULL_DOWN; }
                else if (my_strcmp(a, "none") == 0) { cmd = GPIO_CMD_SET_PULL; arg = GPIO_PULL_NONE; }
                else if (my_strcmp(a, "0") == 0 || my_strcmp(a, "1") == 0) { cmd = GPIO_CMD_WRITE; arg = (a[0] == '1'); }
                else { sys_puts(console_ep, "gpio: не понял действие (in|out|alt0..alt5|0|1|up|down|none)\n"); continue; }

                seL4_SetMR(0, cmd);
                seL4_SetMR(1, (seL4_Word)pin);
                seL4_SetMR(2, arg);
                seL4_Call(gpio_ep, seL4_MessageInfo_new(0, 0, 0, 3));
                if (seL4_GetMR(0) != 0) sys_puts(console_ep, "gpio: драйвер отказал (недопустимый пин или аргумент)\n");
                else sys_puts(console_ep, "ok\n");
            }

            else if (my_strncmp(cmd_ptr, "i2c", 3) == 0 && (cmd_ptr[3] == '\0' || cmd_ptr[3] == ' ')) {
                if (gpio_ep == 0) { sys_puts(console_ep, "i2c: драйвер недоступен (RPI4_ENABLE_GPIO=false?)\n"); continue; }
                // 40 слов, а не GPIO_I2C_MAX_LEN+4: стек процесса — 4
                // страницы (см. STACK_PAGES в main.cpp), и массив на 68
                // указателей в одной ветке вместе с cmd/saved_line/cmd2 по
                // 256 байт — уже заметная доля. Руками столько байт в одну
                // команду всё равно не вводят; протокол при этом по-прежнему
                // принимает до GPIO_I2C_MAX_LEN для программных клиентов.
                // Та же правка, что в ветке gpio выше (и та же причина):
                // cmd_ptr к этому моменту содержит ТОЛЬКО слово "i2c",
                // хвост лежит в arg.
                char *w[40];
                w[0] = cmd_ptr;
                int nw = 1 + (arg ? split_words(arg, w + 1, 39) : 0);

                if (nw < 2) {
                    sys_puts(console_ep, "i2c scan                      — найти устройства на шине\n");
                    sys_puts(console_ep, "i2c speed <Гц>                — задать частоту (100000 / 400000)\n");
                    sys_puts(console_ep, "i2c read  <адрес> <сколько>   — прочитать байты\n");
                    sys_puts(console_ep, "i2c write <адрес> <байт>...   — записать байты\n");
                    sys_puts(console_ep, "i2c reg   <адрес> <рег> <n>   — записать номер регистра и прочитать n байт\n");
                    sys_puts(console_ep, "Числа можно писать как 0x48. Шина — GPIO2/GPIO3, контакты 3 и 5.\n");
                    continue;
                }

                if (my_strcmp(w[1], "scan") == 0) {
                    sys_puts(console_ep, "Опрашиваю адреса 0x03-0x77...\n");
                    seL4_SetMR(0, GPIO_CMD_I2C_SCAN);
                    seL4_Call(gpio_ep, seL4_MessageInfo_new(0, 0, 0, 1));
                    if (seL4_GetMR(0) != 0) { sys_puts(console_ep, "i2c: опрос не удался\n"); continue; }
                    seL4_Word bits[4] = { seL4_GetMR(1), seL4_GetMR(2), seL4_GetMR(3), seL4_GetMR(4) };
                    int found = 0;
                    for (int a2 = 0; a2 < 128; a2++) {
                        if (!((bits[a2 / 32] >> (a2 % 32)) & 1)) continue;
                        sys_puts(console_ep, found ? ", 0x" : "Найдены: 0x");
                        put_byte_hex(console_ep, (unsigned)a2);
                        found++;
                    }
                    if (found) {
                        sys_puts(console_ep, "\n");
                        // issuse.txt №24 — РЕЗУЛЬТАТ НЕДОСТОВЕРЕН, и молчать об
                        // этом нельзя. На живом железе скан на ПУСТОЙ шине
                        // "находил" 58 адресов: контроллер BSC после
                        // неответившего адреса не завершает передачу (в
                        // статусе остаётся бит TA), и следующий опрос видит
                        // чужой DONE как подтверждение. Четыре попытки лечения
                        // не помогли, причина не найдена — поэтому до её
                        // выяснения команда честно предупреждает, а не выдаёт
                        // список за истину.
                        sys_puts(console_ep, "ВНИМАНИЕ: список НЕДОСТОВЕРЕН (issuse.txt №24) — опрос адресов на этом\n");
                        sys_puts(console_ep, "  контроллере даёт ложные срабатывания: на пустой шине он находит все\n");
                        sys_puts(console_ep, "  чётные адреса. Доверять можно только отсутствию находок.\n");
                    } else {
                        sys_puts(console_ep, "Ничего не найдено. Проверьте питание устройства, SDA/SCL и подтяжку.\n");
                    }
                    continue;
                }

                if (my_strcmp(w[1], "speed") == 0) {
                    if (nw < 3) { sys_puts(console_ep, "i2c speed: нужна частота в Гц\n"); continue; }
                    int hz = parse_num(w[2]);
                    if (hz <= 0) { sys_puts(console_ep, "i2c speed: частота не распознана\n"); continue; }
                    seL4_SetMR(0, GPIO_CMD_I2C_SPEED);
                    seL4_SetMR(1, (seL4_Word)hz);
                    seL4_Call(gpio_ep, seL4_MessageInfo_new(0, 0, 0, 2));
                    seL4_Word got_hz = seL4_GetMR(1), got_div = seL4_GetMR(2); // до печати, см. i2c_print_result
                    sys_puts(console_ep, "Частота шины: "); sys_putdec(got_hz);
                    sys_puts(console_ep, " Гц (делитель "); sys_putdec(got_div); sys_puts(console_ep, ")\n");
                    continue;
                }

                // Дальше у всех команд первый аргумент — адрес.
                if (nw < 3) { sys_puts(console_ep, "i2c: не хватает аргументов\n"); continue; }
                int addr = parse_num(w[2]);
                if (addr < 0 || addr > 0x7f) { sys_puts(console_ep, "i2c: адрес должен быть в диапазоне 0x00-0x7f\n"); continue; }

                if (my_strcmp(w[1], "read") == 0) {
                    int n = (nw >= 4) ? parse_num(w[3]) : 1;
                    if (n <= 0 || n > GPIO_I2C_MAX_LEN) { sys_puts(console_ep, "i2c read: сколько байт? (1..64)\n"); continue; }
                    seL4_SetMR(0, GPIO_CMD_I2C_READ);
                    seL4_SetMR(1, (seL4_Word)addr);
                    seL4_SetMR(2, (seL4_Word)n);
                    seL4_Call(gpio_ep, seL4_MessageInfo_new(0, 0, 0, 3));
                    i2c_print_result(console_ep, seL4_GetMR(0), seL4_GetMR(1));
                    continue;
                }

                if (my_strcmp(w[1], "write") == 0) {
                    int n = nw - 3;
                    if (n <= 0 || n > GPIO_I2C_MAX_LEN) { sys_puts(console_ep, "i2c write: нужен хотя бы один байт (не больше 64)\n"); continue; }
                    seL4_SetMR(0, GPIO_CMD_I2C_WRITE);
                    seL4_SetMR(1, (seL4_Word)addr);
                    seL4_SetMR(2, (seL4_Word)n);
                    bool bad = false;
                    for (int i = 0; i < n; i++) {
                        int v = parse_num(w[3 + i]);
                        if (v < 0 || v > 255) { bad = true; break; }
                        seL4_SetMR(3 + i, (seL4_Word)v);
                    }
                    if (bad) { sys_puts(console_ep, "i2c write: байт должен быть 0..255\n"); continue; }
                    seL4_Call(gpio_ep, seL4_MessageInfo_new(0, 0, 0, (seL4_Word)(3 + n)));
                    i2c_print_result(console_ep, seL4_GetMR(0), 0);
                    continue;
                }

                if (my_strcmp(w[1], "reg") == 0) {
                    if (nw < 5) { sys_puts(console_ep, "i2c reg: нужны адрес, регистр и сколько байт читать\n"); continue; }
                    int reg = parse_num(w[3]);
                    int n = parse_num(w[4]);
                    if (reg < 0 || reg > 255) { sys_puts(console_ep, "i2c reg: номер регистра 0..255\n"); continue; }
                    if (n <= 0 || n > GPIO_I2C_MAX_LEN) { sys_puts(console_ep, "i2c reg: сколько байт? (1..64)\n"); continue; }
                    seL4_SetMR(0, GPIO_CMD_I2C_RDWR);
                    seL4_SetMR(1, (seL4_Word)addr);
                    seL4_SetMR(2, 1); // пишем один байт — номер регистра
                    seL4_SetMR(3, (seL4_Word)n);
                    seL4_SetMR(4, (seL4_Word)reg);
                    seL4_Call(gpio_ep, seL4_MessageInfo_new(0, 0, 0, 5));
                    i2c_print_result(console_ep, seL4_GetMR(0), seL4_GetMR(1));
                    continue;
                }

                sys_puts(console_ep, "i2c: не понял подкоманду (scan|speed|read|write|reg)\n");
            }

            else if (my_strcmp(cmd_ptr, "uptime") == 0) {
                seL4_Word ms = sys_get_uptime(timer_ep);
                seL4_Word total_s = ms / 1000;
                seL4_Word days = total_s / 86400;
                seL4_Word hours = (total_s % 86400) / 3600;
                seL4_Word mins = (total_s % 3600) / 60;
                seL4_Word secs = total_s % 60;
                sys_puts(console_ep, "up ");
                if (days > 0) { sys_putdec(days); sys_puts(console_ep, "d "); }
                sys_putdec(hours); sys_puts(console_ep, "h ");
                sys_putdec(mins); sys_puts(console_ep, "m ");
                sys_putdec(secs); sys_puts(console_ep, "s\n");
            }

            else if (my_strcmp(cmd_ptr, "date") == 0) {
                seL4_Word epoch_ms = sys_get_time(timer_ep);
                print_localtime(console_ep, epoch_ms, TZ_OFFSET_HOURS);
            }

            else if (my_strcmp(cmd_ptr, "temp") == 0) {
                int32_t temp_mC;
                if (sys_get_temp_mC(timer_ep, &temp_mC)) {
                    sys_puts(console_ep, "CPU: "); print_temp_c(console_ep, temp_mC); sys_puts(console_ep, "\n");
                } else {
                    sys_puts(console_ep, "temp: sensor not ready yet\n");
                }
            }

            else if (my_strcmp(cmd_ptr, "mboxprobe") == 0) {
                // Таймбоксед-расследование из ROADMAP.md 4.6: пробует несколько
                // вариантов bus-адреса на безобидном теге, печатает подробности
                // в консоль по ходу (см. timer_driver.cpp mbox_probe()).
                int variant = sys_mbox_probe(timer_ep);
                if (variant < 0) {
                    sys_puts(console_ep, "mboxprobe: mailbox не ответил ни на один вариант — см. ROADMAP.md 4.6\n");
                } else {
                    sys_puts(console_ep, "mboxprobe: mailbox ЖИВ (сработавший вариант напечатан выше)\n");
                }
            }

            else if (my_strcmp(cmd_ptr, "cpufreq") == 0) {
                // Фаза 7 (DVFS): без аргумента — показать текущую/мин/макс
                // частоту ARM-ядер; "cpufreq set min|max" — ручное принудительное
                // переключение (тот же механизм, что и авто-губернатор в
                // SYS_BALANCE, см. main.cpp/timer_driver.cpp SYS_CPUFREQ_*).
                static const char *CPUFREQ_USAGE = "Usage: cpufreq [set min|max]\n";
                seL4_Word cur_hz = 0, min_hz = 0, max_hz = 0, measured_hz = 0;
                bool avail = sys_cpufreq_get(timer_ep, &cur_hz, &min_hz, &max_hz, &measured_hz);
                if (!arg) {
                    if (!avail) {
                        sys_puts(console_ep, "cpufreq: VideoCore mailbox недоступен — см. ROADMAP.md Фаза 7\n");
                    } else {
                        sys_puts(console_ep, "ARM clock: заявлено "); sys_putdec(cur_hz / 1000000);
                        sys_puts(console_ep, " MHz, измерено "); sys_putdec(measured_hz / 1000000);
                        sys_puts(console_ep, " MHz (диапазон "); sys_putdec(min_hz / 1000000);
                        sys_puts(console_ep, "-"); sys_putdec(max_hz / 1000000);
                        sys_puts(console_ep, " MHz)\n");
                    }
                    continue;
                }
                char *cursor = arg;
                char *subcmd = next_token(&cursor);
                char *target = subcmd ? next_token(&cursor) : nullptr;
                bool valid_target = target && (my_strcmp(target, "min") == 0 || my_strcmp(target, "max") == 0);
                if (!subcmd || my_strcmp(subcmd, "set") != 0 || !valid_target) {
                    sys_puts(console_ep, CPUFREQ_USAGE);
                } else if (!avail) {
                    sys_puts(console_ep, "cpufreq: VideoCore mailbox недоступен\n");
                } else {
                    seL4_Word actual = 0;
                    bool ok = sys_cpufreq_set(timer_ep, my_strcmp(target, "min") == 0, &actual);
                    if (ok) {
                        seL4_Word c2=0,mn2=0,mx2=0,measured2=0;
                        sys_cpufreq_get(timer_ep, &c2, &mn2, &mx2, &measured2);
                        sys_puts(console_ep, "cpufreq: заявлено "); sys_putdec(actual / 1000000);
                        sys_puts(console_ep, " MHz, измерено "); sys_putdec(measured2 / 1000000); sys_puts(console_ep, " MHz\n");
                    } else {
                        sys_puts(console_ep, "cpufreq: не удалось установить частоту\n");
                    }
                }
            }

            else if (my_strcmp(cmd_ptr, "peripherals") == 0) {
                // Фаза 7 (продолжение): состояние мультимедиа-энергодоменов
                // VideoCore, погашенных при старте timer_driver (см.
                // kHeadlessUnusedDomains в timer_driver.cpp) — read-only
                // диагностика/подтверждение, что реально выключено.
                struct { seL4_Word id; const char *name; } domains[] = {
                    { MBOX_DOMAIN_HDMI,       "HDMI" },
                    { MBOX_DOMAIN_VEC,        "VEC" },
                    { MBOX_DOMAIN_JPEG,       "JPEG" },
                    { MBOX_DOMAIN_H264,       "H264" },
                    { MBOX_DOMAIN_V3D,        "V3D" },
                    { MBOX_DOMAIN_ISP,        "ISP" },
                    { MBOX_DOMAIN_UNICAM0,    "UNICAM0" },
                    { MBOX_DOMAIN_UNICAM1,    "UNICAM1" },
                    { MBOX_DOMAIN_CCP2RX,     "CCP2RX" },
                    { MBOX_DOMAIN_CSI2,       "CSI2" },
                    { MBOX_DOMAIN_CPI,        "CPI" },
                    { MBOX_DOMAIN_DSI0,       "DSI0" },
                    { MBOX_DOMAIN_DSI1,       "DSI1" },
                    { MBOX_DOMAIN_TRANSPOSER, "TRANSPOSER" },
                    { MBOX_DOMAIN_CCP2TX,     "CCP2TX" },
                    { MBOX_DOMAIN_CDP,        "CDP" },
                };
                bool any_ok = false;
                for (size_t di = 0; di < sizeof(domains) / sizeof(domains[0]); di++) {
                    bool is_on = false;
                    bool ok = sys_mbox_domain_get(timer_ep, domains[di].id, &is_on);
                    sys_puts(console_ep, domains[di].name);
                    for (int pad = (int)my_strlen(domains[di].name); pad < 12; pad++) sys_puts(console_ep, " ");
                    sys_puts(console_ep, ok ? (is_on ? "ON\n" : "off\n") : "?\n");
                    any_ok = any_ok || ok;
                }
                if (!any_ok) sys_puts(console_ep, "peripherals: VideoCore mailbox недоступен\n");
            }

            else if (my_strcmp(cmd_ptr, "sleep") == 0) {
                seL4_Word ms = arg ? (seL4_Word)simple_atoi(arg) : 3000; // без аргумента — 3с по умолчанию
                sys_puts(console_ep, "Sleeping "); sys_putdec(ms); sys_puts(console_ep, " ms...\n");
                if (sys_sleep(timer_ep, ms)) {
                    sys_puts(console_ep, "Woke up!\n");
                } else {
                    // issuse.txt №31: все слоты сна timer_driver заняты —
                    // вернулись сразу, реально не проспав ни мс.
                    sys_puts(console_ep, "sleep: timer_driver busy (all sleep slots taken), did not actually sleep.\n");
                }
            }

            else if (my_strcmp(cmd_ptr, "ping") == 0) {
                if (!arg) { sys_puts(console_ep, "Usage: ping [-W] <domain_or_ip> [count]\n"); continue; }

                char *cursor = arg;
                seL4_Word iface;
                if (!resolve_iface(console_ep, &cursor, &iface)) continue;
                char *target_str = next_token(&cursor);
                char *count_str = next_token(&cursor);
                uint8_t ip[4];
                uint16_t count = 1;

                if (count_str && parse_port(count_str, &count) != 0) count = 1;

                volatile int* net_mailbox = (volatile int*)(shm_base + net_mailbox_ready_offset(iface));

                // Пытаемся распарсить как IP. Если не вышло — это домен!
                if (parse_ipv4(target_str, ip) != 0) {
                    sys_puts(console_ep, "[SHELL] Target looks like a domain. Starting DNS resolution...\n");
                    net_mailbox[0] = 1;
                    net_send_text_command(net_ep, NET_CMD_RESOLVE, 0, 0, target_str, iface);

                    // ВАЖНО: используем именно возвращаемое значение, а не
                    // "net_mailbox[0] == 0" — wait_for_net_mailbox() сама
                    // насильно обнуляет mailbox и при таймауте тоже, так что
                    // эта проверка всегда была бы true и читала бы протухший
                    // IP от предыдущего успешного resolve (если был).
                    if (!wait_for_net_mailbox(console_ep, timer_ep, 10000, iface)) {
                        sys_puts(console_ep, "[SHELL] DNS Resolution failed.\n");
                        continue;
                    }

                    seL4_Word packed_ip = *((seL4_Word*)(shm_base + net_mailbox_dns_ip_offset(iface)));
                    if (packed_ip == 0) {
                        sys_puts(console_ep, "[SHELL] DNS Error: Domain not found.\n");
                        continue;
                    }
                    ip[0] = (packed_ip >> 24) & 0xFF; ip[1] = (packed_ip >> 16) & 0xFF;
                    ip[2] = (packed_ip >> 8) & 0xFF;  ip[3] = packed_ip & 0xFF;
                }

                // Теперь у нас точно есть IP (распарсенный или полученный от DNS)
                sys_puts(console_ep, "PING "); sys_puts(console_ep, target_str);
                sys_puts(console_ep, " ("); print_ip(console_ep, ip); sys_puts(console_ep, ") 56(84) bytes of data.\n");

                // Фикс мейлбоксов->IPC (см. situation.txt): ping больше не
                // поллит SHM-мейлбокс со своим таймаутом — блокирующий
                // seL4_Call возвращается РОВНО тогда, когда net_driver
                // реально опубликовал статистику завершённой серии (см.
                // net_driver.cpp: net_schedule_next_ping/net_ping_reply).
                // Не может зависнуть навсегда даже при недостижимом хосте —
                // net_driver сам ограничивает ожидание ARP (PING_ARP_TIMEOUT_MS).
                net_call_ping(net_ep, pack_ipv4(ip), count, iface);

                {
                    uint32_t stats_off = net_mailbox_ping_stats_offset(iface);
                    uint32_t sent    = *((uint32_t*)(shm_base + stats_off + 0));
                    uint32_t reply   = *((uint32_t*)(shm_base + stats_off + 4));
                    uint32_t min_us  = *((uint32_t*)(shm_base + stats_off + 8));
                    uint32_t max_us  = *((uint32_t*)(shm_base + stats_off + 12));
                    uint32_t avg_us  = *((uint32_t*)(shm_base + stats_off + 16));
                    uint32_t mdev_us = *((uint32_t*)(shm_base + stats_off + 20));
                    uint32_t elapsed = *((uint32_t*)(shm_base + stats_off + 24));
                    uint32_t loss_pct = sent > 0 ? ((sent - reply) * 100) / sent : 0;

                    sys_puts(console_ep, "\n--- "); sys_puts(console_ep, target_str);
                    sys_puts(console_ep, " ping statistics ---\n");
                    sys_putdec(sent); sys_puts(console_ep, " packets transmitted, ");
                    sys_putdec(reply); sys_puts(console_ep, " received, ");
                    sys_putdec(loss_pct); sys_puts(console_ep, "% packet loss, time ");
                    sys_putdec(elapsed); sys_puts(console_ep, "ms\n");

                    if (reply > 0) {
                        sys_puts(console_ep, "rtt min/avg/max/mdev = ");
                        print_rtt_ms(console_ep, min_us); sys_puts(console_ep, "/");
                        print_rtt_ms(console_ep, avg_us); sys_puts(console_ep, "/");
                        print_rtt_ms(console_ep, max_us); sys_puts(console_ep, "/");
                        print_rtt_ms(console_ep, mdev_us); sys_puts(console_ep, " ms\n");
                    }
                }
            }

            else if (my_strcmp(cmd_ptr, "send") == 0) {
                if (!arg) { sys_puts(console_ep, "Usage: send [-W] <text>\n"); continue; }
                if (net_ep == 0) { sys_puts(console_ep, "Net driver endpoint is unavailable.\n"); continue; }

                char *cursor = arg;
                seL4_Word iface;
                if (!resolve_iface(console_ep, &cursor, &iface)) continue; // остаток cursor'а — сообщение как есть, с пробелами
                uint8_t ip[4] = {10, 0, 2, 2};

                volatile int* net_mailbox = (volatile int*)(shm_base + net_mailbox_ready_offset(iface));
                net_mailbox[0] = 1; // Запираем Mailbox!

                sys_puts(console_ep, "UDP datagram queued for 10.0.2.2:8080.\n");
                net_send_text_command(net_ep, NET_CMD_SEND, pack_ipv4(ip), 8080, cursor, iface);

                wait_for_net_mailbox(console_ep, timer_ep, 5000, iface);
            }

            else if (my_strcmp(cmd_ptr, "sendto") == 0) {
                if (!arg) { sys_puts(console_ep, "Usage: sendto [-W] <ip_address> <port> <text>\n"); continue; }
                if (net_ep == 0) { sys_puts(console_ep, "Net driver endpoint is unavailable.\n"); continue; }

                char *cursor = arg;
                seL4_Word iface;
                if (!resolve_iface(console_ep, &cursor, &iface)) continue;
                char *ip_str = next_token(&cursor);
                char *port_str = next_token(&cursor);
                char *text = cursor;
                while (text && *text == ' ') text++;

                uint8_t ip[4];
                uint16_t port = 0;
                if (!ip_str || parse_ipv4(ip_str, ip) != 0) {
                    sys_puts(console_ep, "Invalid IPv4 address.\n");
                    continue;
                }
                if (!port_str || parse_port(port_str, &port) != 0) {
                    sys_puts(console_ep, "Invalid UDP port.\n");
                    continue;
                }
                if (!text || text[0] == '\0') {
                    sys_puts(console_ep, "Usage: sendto [-W] <ip_address> <port> <text>\n");
                    continue;
                }

                volatile int* net_mailbox = (volatile int*)(shm_base + net_mailbox_ready_offset(iface));
                net_mailbox[0] = 1; // Запираем Mailbox!

                sys_puts(console_ep, "UDP datagram queued.\n");
                net_send_text_command(net_ep, NET_CMD_SEND, pack_ipv4(ip), port, text, iface);

                wait_for_net_mailbox(console_ep, timer_ep, 5000, iface);
            }

            else if (my_strcmp(cmd_ptr, "netstat") == 0) {
                if (net_ep == 0) { sys_puts(console_ep, "Net driver endpoint is unavailable.\n"); continue; }

                // По просьбе пользователя — единый отчёт по обоим интерфейсам
                // сразу (2 строки), без -i: GENET и Wi-Fi полностью
                // равноправны в остальных командах, но netstat — это просто
                // статус, а не действие над ОДНИМ конкретным интерфейсом,
                // поэтому смысла выбирать только один тут нет.
                sys_puts(console_ep, "Net status requested.\n");
                seL4_Word ifaces[2] = { NET_IFACE_GENET, NET_IFACE_WIFI };
                for (int i = 0; i < 2; i++) {
                    volatile int* net_mailbox = (volatile int*)(shm_base + net_mailbox_ready_offset(ifaces[i]));
                    net_mailbox[0] = 1; // Запираем Mailbox!
                    net_send_text_command(net_ep, NET_CMD_STATUS, 0, 0, nullptr, ifaces[i]);
                    wait_for_net_mailbox(console_ep, timer_ep, 2000, ifaces[i]); // Для статуса достаточно 2-х секунд
                }
            }

            else if (my_strcmp(cmd_ptr, "recv") == 0) {
                if (net_ep == 0) { sys_puts(console_ep, "Net driver endpoint is unavailable.\n"); continue; }

                char *cursor = arg;
                seL4_Word iface;
                if (!resolve_iface(console_ep, &cursor, &iface)) continue;
                volatile int* net_mailbox = (volatile int*)(shm_base + net_mailbox_ready_offset(iface));
                net_mailbox[0] = 1; // Запираем Mailbox!

                net_send_text_command(net_ep, NET_CMD_RECV, 0, 0, nullptr, iface);

                wait_for_net_mailbox(console_ep, timer_ep, 2000, iface);
            }

            else if (my_strcmp(cmd_ptr, "ntp") == 0) {
                if (net_ep == 0) { sys_puts(console_ep, "Net driver endpoint is unavailable.\n"); continue; }

                // "ntp status" — чисто локальный запрос состояния (offset/
                // время последней и следующей ресинхронизации), оба
                // интерфейса сразу, тот же приём, что netstat выше — не
                // выбираем один конкретный, это не действие над интерфейсом.
                if (arg && my_strncmp(arg, "status", 6) == 0 && (arg[6] == '\0' || arg[6] == ' ')) {
                    seL4_Word ifaces[2] = { NET_IFACE_GENET, NET_IFACE_WIFI };
                    for (int i = 0; i < 2; i++) {
                        volatile int* net_mailbox = (volatile int*)(shm_base + net_mailbox_ready_offset(ifaces[i]));
                        net_mailbox[0] = 1;
                        net_send_text_command(net_ep, NET_CMD_NTP_STATUS, 0, 0, nullptr, ifaces[i]);
                        wait_for_net_mailbox(console_ep, timer_ep, 2000, ifaces[i]);
                    }
                    continue;
                }

                char *cursor = arg;
                seL4_Word iface;
                if (!resolve_iface(console_ep, &cursor, &iface)) continue;
                volatile int* net_mailbox = (volatile int*)(shm_base + net_mailbox_ready_offset(iface));
                net_mailbox[0] = 1; // Запираем Mailbox!

                sys_puts(console_ep, "Requesting NTP time sync...\n");
                net_send_text_command(net_ep, NET_CMD_NTP, 0, 0, nullptr, iface);

                // ARP (если еще не разрешен) + запрос-ответ через интернет.
                // ИСПРАВЛЕНО (issuse.txt — "ping/ntp иногда виснут и роняют
                // net_driver"): 5с оказалось МАЛО на реальном Wi-Fi — в
                // живом логе ARP на шлюз сам по себе занял почти всё это
                // время, реальный ответ от NTP-сервера пришёл уже ПОСЛЕ
                // того, как этот таймаут сработал и убил здоровый net_driver
                // (emergency-recovery в wait_for_net_mailbox). Это была не
                // авария net_driver, а слишком тесный бюджет времени у шелла.
                // 10с — тот же порядок, что уже используется для DNS-резолва
                // выше (тоже ARP + реальный интернет round-trip).
                wait_for_net_mailbox(console_ep, timer_ep, 10000, iface);
            }

            else if (my_strcmp(cmd_ptr, "wifiprobe") == 0) {
                // Фаза 4, Милстоун 4.1 (см. wifi_driver.cpp) — диагностика
                // SDIO-хост-бринг-апа. В отличие от net-команд выше, это
                // мгновенный синхронный запрос (просто отдаёт последние
                // сохранённые значения CMD5/CMD52), поэтому seL4_Call вместо
                // seL4_Send+mailbox-poll. wifi_driver теперь стартует вручную
                // ("wifi start") — без проверки статуса этот seL4_Call
                // повис бы навсегда, если никто не слушает wifi_ep.
                if (wifi_ep == 0) { sys_puts(console_ep, "Wi-Fi driver endpoint is unavailable (RPI4_ENABLE_WIFI=false?).\n"); continue; }
                int probe_status = sys_wifi_status();
                if (probe_status != 2) { wifi_print_not_ready(console_ep, probe_status); continue; }

                seL4_SetMR(0, WIFI_CMD_PROBE_STATUS);
                seL4_SetMR(1, 0); // "-l" не поддерживается этой командой (нет протокольной активности, нечего скрывать/показывать) — но MR1 обязателен: wifi_driver безусловно читает его как бит подробности для ЛЮБОЙ команды.
                seL4_Call(wifi_ep, seL4_MessageInfo_new(0, 0, 0, 2));
                seL4_Word status   = seL4_GetMR(0);
                seL4_Word ocr      = seL4_GetMR(1);
                seL4_Word cccr     = seL4_GetMR(2);
                seL4_Word fw_alive = seL4_GetMR(3);
                seL4_Word shaddr   = seL4_GetMR(4);
                seL4_Word sdpcm_ok = seL4_GetMR(5);

                sys_puts(console_ep, status == 0 ? "SDIO probe: OK\n" : "SDIO probe: FAILED (see boot log)\n");
                sys_puts(console_ep, "  CMD5 OCR:  0x"); sys_puthex(ocr);  sys_puts(console_ep, "\n");
                sys_puts(console_ep, "  F0 CCCR:   0x"); sys_puthex(cccr); sys_puts(console_ep, "\n");
                // Милстоун 4.2 (backplane/прошивка) — см. wifi_driver.cpp.
                sys_puts(console_ep, fw_alive ? "  Firmware:  ALIVE\n" : "  Firmware:  not alive (see boot log)\n");
                sys_puts(console_ep, "  shaddr:    0x"); sys_puthex(shaddr); sys_puts(console_ep, "\n");
                // Милстоун 4.3 (sdpcm/IOCTL) — см. wifi_driver.cpp.
                sys_puts(console_ep, sdpcm_ok ? "  sdpcm:     OK (см. лог загрузки — версия прошивки)\n" : "  sdpcm:     FAILED (see boot log)\n");
            }

            else if (my_strcmp(cmd_ptr, "wifi") == 0) {
                static const char *WIFI_USAGE =
                    "Usage: wifi start|stop|restart [-l]\n"
                    "       wifi scan [-l]\n"
                    "       wifi connect <ssid> [password] [-o] [-l] [&&save]\n"
                    "       wifi disconnect [-t]\n"
                    "       wifi clean [all] [-l]\n"
                    "       wifi status\n"
                    "  -o — сеть БЕЗ пароля (трафик не шифруется)\n"
                    "  -t — проверка: разорвать связь и дать драйверу вернуть её сам\n";
                if (!arg) { sys_puts(console_ep, WIFI_USAGE); continue; }
                char *cursor = arg;
                char *subcmd = next_token(&cursor);
                if (!subcmd) { sys_puts(console_ep, WIFI_USAGE); continue; }

                // --- start/stop/restart: жизненный цикл процесса wifi_driver
                // (см. common.h SYS_START_WIFI/SYS_STOP_WIFI). Не трогают
                // wifi_ep вообще — идут на root_ep, поэтому безопасны, даже
                // если wifi_driver сейчас не запущен. "-l" — подождать и
                // напечатать финальный статус (до ~20с); без него команда
                // возвращается сразу же, не блокируя шелл (собственные логи
                // бринг-апа wifi_driver и так печатаются в ту же консоль по
                // мере готовности, независимо от -l).
                if (my_strcmp(subcmd, "start") == 0 || my_strcmp(subcmd, "restart") == 0) {
                    bool verbose = false;
                    char *tok;
                    while ((tok = next_token(&cursor)) != nullptr) if (my_strcmp(tok, "-l") == 0) verbose = true;

                    if (wifi_ep == 0) { sys_puts(console_ep, "Wi-Fi driver endpoint is unavailable (RPI4_ENABLE_WIFI=false?).\n"); continue; }

                    if (my_strcmp(subcmd, "restart") == 0) {
                        sys_stop_wifi(); // без эффекта, если уже не запущен
                    }
                    // Бит подробности для ФОНОВОГО bring-up — должен лежать в SHM
                    // ДО спавна процесса (см. WIFI_SHM_VERBOSE_OFFSET, h/platform.h:
                    // main() читает его один раз в самом начале,
                    // до отправки WIFI_CMD_* тут вообще возможно).
                    shm[WIFI_SHM_VERBOSE_OFFSET] = verbose ? 1 : 0;
                    int r = sys_start_wifi();
                    if (r == 0) sys_puts(console_ep, "wifi_driver starting (SDIO/firmware bring-up in background)...\n");
                    else if (r == 1) sys_puts(console_ep, "wifi_driver is already running.\n");
                    else sys_puts(console_ep, "Failed to start wifi_driver.\n");

                    // ВАЖНО: НЕ трогаем /wifi/pqw.txt сразу после свежего "start"
                    // (r==0) — wifi_driver в этот момент ещё вовсю печатает свой
                    // собственный лог бринг-апа в тот же console_ep, и blk_ep-вызов
                    // отсюда (тоже пишущий в console_ep через wifi_pqw_ensure_file)
                    // гонится с ним и рвёт строки друг друга (подтверждено на
                    // живом железе — см. память проекта). Если driver уже был
                    // запущен (r==1), бринг-ап давно закончился — трогать файл
                    // сразу безопасно. Если r==0 и указан -l, ждём готовности
                    // (бринг-ап гарантированно завершён к этому моменту) и только
                    // тогда трогаем файл; без -l полагаемся на то, что "wifi connect"
                    // сделает ту же проверку позже (она уже ждёт status==2 первой).
                    if (r == 1) wifi_pqw_ensure_file(console_ep, blk_ep, verbose);

                    if (verbose && r == 0) {
                        int st = sys_wifi_status();
                        for (int i = 0; i < 100 && st == 1; i++) { sys_sleep(timer_ep, 200); st = sys_wifi_status(); }
                        sys_puts(console_ep, st == 2 ? "wifi_driver ready.\n" : "wifi_driver still not ready (see boot log above).\n");
                        if (st == 2) wifi_pqw_ensure_file(console_ep, blk_ep, verbose);
                    }
                }

                else if (my_strcmp(subcmd, "stop") == 0) {
                    bool verbose = false;
                    char *tok;
                    while ((tok = next_token(&cursor)) != nullptr) if (my_strcmp(tok, "-l") == 0) verbose = true;
                    (void)verbose;

                    int r = sys_stop_wifi();
                    sys_puts(console_ep, r == 0 ? "wifi_driver stopped.\n" : "wifi_driver was not running.\n");
                    g_wifi_current_ssid[0] = '\0';
                }

                // --- scan: переиспользует диагностический слепой escan из
                // wifi_driver.cpp (Милстоун 4.4) — печатает сырые
                // event_type/status, БЕЗ декодирования списка SSID/BSS (это
                // отдельная, более крупная задача).
                else if (my_strcmp(subcmd, "scan") == 0) {
                    bool verbose = false;
                    uint32_t timeout_s = 30; // по умолчанию — прежнее поведение (полный проход 2.4+5ГГц)
                    uint32_t band = 0;       // 0 = оба диапазона (слепой скан, как раньше)
                    char *tok;
                    while ((tok = next_token(&cursor)) != nullptr) {
                        if (my_strcmp(tok, "-l") == 0) {
                            verbose = true;
                        } else if (my_strcmp(tok, "-t") == 0) {
                            char *val = next_token(&cursor);
                            if (val) timeout_s = (uint32_t)simple_atoi(val);
                        } else if (my_strcmp(tok, "-f") == 0) {
                            char *val = next_token(&cursor);
                            if (val) band = (uint32_t)simple_atoi(val);
                        }
                    }
                    if (timeout_s == 0) timeout_s = 30;
                    if (band != 2 && band != 5) band = 0;

                    if (wifi_ep == 0) { sys_puts(console_ep, "Wi-Fi driver endpoint is unavailable (RPI4_ENABLE_WIFI=false?).\n"); continue; }
                    int st = sys_wifi_status();
                    if (st != 2) { wifi_print_not_ready(console_ep, st); continue; }

                    sys_puts(console_ep, "Scanning (");
                    sys_puts(console_ep, band == 0 ? "2.4+5GHz" : (band == 2 ? "2.4GHz only" : "5GHz only"));
                    sys_puts(console_ep, ", up to ~"); sys_putdec(timeout_s); sys_puts(console_ep, "s)...\n");
                    seL4_SetMR(0, WIFI_CMD_SCAN);
                    seL4_SetMR(1, verbose ? 1 : 0); // "-l" — подробный лог самого драйвера на время этой команды
                    seL4_SetMR(2, timeout_s);       // "-t" — сколько секунд слушать результаты
                    seL4_SetMR(3, band);             // "-f" — 0=оба диапазона, 2=только 2.4ГГц, 5=только 5ГГц
                    seL4_Call(wifi_ep, seL4_MessageInfo_new(0, 0, 0, 4));
                    seL4_Word scan_status = seL4_GetMR(0);
                    seL4_Word events_seen = seL4_GetMR(1);
                    if (scan_status == 0) {
                        sys_puts(console_ep, "Scan done. Events seen: "); sys_putdec(events_seen); sys_puts(console_ep, "\n");
                    } else {
                        sys_puts(console_ep, "Scan failed (see driver log above).\n");
                    }
                }

                // --- connect <ssid> [password] [-o] [-l] [&&save]: пароль
                // необязателен (сеть может быть "знакомой" — см.
                // PATH_WIFI_PQW), "&&save" запоминает её, "-o" — сеть без
                // пароля. Сама отправка команды драйверу — в
                // wifi_send_connect() выше, общей с автозапуском.
                else if (my_strcmp(subcmd, "connect") == 0) {
                    char *ssid = next_token(&cursor);
                    if (!ssid) { sys_puts(console_ep, WIFI_USAGE); continue; }
                    char *pass = nullptr;
                    bool verbose = false;
                    bool do_save = false;
                    bool open_net = false; // "-o": сеть без пароля
                    char *tok;
                    while ((tok = next_token(&cursor)) != nullptr) {
                        if (my_strcmp(tok, "-l") == 0) verbose = true;
                        else if (my_strcmp(tok, "&&save") == 0) do_save = true;
                        else if (my_strcmp(tok, "-o") == 0) open_net = true;
                        else if (!pass) pass = tok;
                    }
                    // Открытая сеть требует ЯВНОГО флага, а не просто
                    // отсутствия пароля: "wifi connect <ssid>" уже значит
                    // "возьми сохранённый пароль", и молча понимать это как
                    // "входи без шифрования" означало бы, что опечатка в
                    // имени сети пускает трафик в открытую.
                    if (open_net && pass) {
                        sys_puts(console_ep, "\"-o\" (сеть без пароля) и пароль вместе не имеют смысла — выберите одно.\n");
                        continue;
                    }

                    if (wifi_ep == 0) { sys_puts(console_ep, "Wi-Fi driver endpoint is unavailable (RPI4_ENABLE_WIFI=false?).\n"); continue; }
                    int st = sys_wifi_status();
                    if (st != 2) { wifi_print_not_ready(console_ep, st); continue; }

                    wifi_pqw_ensure_file(console_ep, blk_ep, verbose);

                    char secret[64];
                    int  secret_len = 0;
                    bool secret_is_pmk = false;
                    bool stored_was_password = false; // в файле старая запись с паролем
                    if (open_net) {
                        secret_len = 0;
                        if (do_save) {
                            sys_puts(console_ep, "Сеть без пароля — сохранять нечего, \"&&save\" пропущен.\n");
                            do_save = false;
                        }
                    } else if (pass) {
                        secret_len = my_strlcpy(secret, pass, (int)sizeof(secret));
                    } else {
                        int r = wifi_pqw_lookup(blk_ep, ssid, secret, &secret_len);
                        if (r == 0) {
                            sys_puts(console_ep, "Unknown network — provide a password: wifi connect <ssid> <password>\n");
                            continue;
                        }
                        secret_is_pmk = (r == 2);
                        stored_was_password = (r == 1);
                        if (verbose) {
                            sys_puts(console_ep, secret_is_pmk
                                ? "[WIFI][PQW] вход по сохранённому ключу (PMK) знакомой сети.\n"
                                : "[WIFI][PQW] в знакомых сетях ещё запись с паролем — заменю ключом после успеха.\n");
                        }
                    }

                    uint8_t got_pmk[WIFI_PMK_BYTES];
                    bool got_pmk_valid = false;
                    seL4_Word conn_res = wifi_send_connect(console_ep, wifi_ep, ssid, secret, secret_len,
                                                           secret_is_pmk, verbose, got_pmk, &got_pmk_valid);

                    // Сохраняем ПОСЛЕ звонка: PMK считает драйвер, он же его и
                    // возвращает. Семантика "&&save" сохранена прежняя — он
                    // запоминает сеть ДАЖЕ при неудачном входе, потому что PMK
                    // зависит только от пароля и имени сети, а не от исхода
                    // попытки (иначе "&&save" приходилось бы повторять до
                    // первого успеха).
                    // Автоматическая ЗАМЕНА старой парольной записи — наоборот,
                    // только по успеху: пароль с карты убираем, когда ключ
                    // доказал, что работает.
                    bool want_store = do_save || (stored_was_password && conn_res == 0);
                    if (got_pmk_valid && want_store) {
                        bool stored = wifi_pqw_store_pmk(console_ep, blk_ep, ssid, got_pmk, verbose);
                        if (stored && stored_was_password && !do_save) {
                            sys_puts(console_ep, "[WIFI][PQW] пароль этой сети на карте заменён ключом (PMK).\n");
                        }
                    }
                    for (int i = 0; i < (int)sizeof(secret); i++) secret[i] = 0;
                    for (int i = 0; i < WIFI_PMK_BYTES; i++) got_pmk[i] = 0;

                }

                // --- disconnect: уйти из сети, НЕ убивая драйвер (в отличие
                // от `wifi stop`, который гасит весь процесс). Заодно
                // выключает авто-переподключение — иначе драйвер вернул бы
                // нас в ту же сеть через пару секунд, и команда выглядела
                // бы как не работающая.
                else if (my_strcmp(subcmd, "disconnect") == 0) {
                    if (wifi_ep == 0) { sys_puts(console_ep, "Wi-Fi driver endpoint is unavailable (RPI4_ENABLE_WIFI=false?).\n"); continue; }
                    int st = sys_wifi_status();
                    if (st != 2) { wifi_print_not_ready(console_ep, st); continue; }

                    // "-t" — проверочный режим: разорвать ассоциацию, но НЕ
                    // выключать авто-переподключение и НЕ трогать link-state
                    // руками. Так проверяется обнаружение разрыва и
                    // самовосстановление, не выключая точку доступа — через
                    // неё идёт та же консоль, в которую мы это читаем.
                    bool test_mode = false;
                    char *dtok;
                    while ((dtok = next_token(&cursor)) != nullptr) if (my_strcmp(dtok, "-t") == 0) test_mode = true;

                    // Подсказку печатаем ДО звонка: драйвер начинает писать в
                    // ту же консоль сразу, и напечатанная после она приходила
                    // вперемешку с его строками — ровно то, ради читаемости
                    // чего она и существует (проверено на железе).
                    if (test_mode) {
                        sys_puts(console_ep, "Проверка: рву ассоциацию, link-state не трогаю. Дальше ожидается:\n");
                        sys_puts(console_ep, "  [WIFI] линк опущен -> [NET] Wi-Fi link down -> попытка 1 ->\n");
                        sys_puts(console_ep, "  [WIFI] связь восстановлена сама -> [NET] link up reason=8 -> DHCP.\n");
                    }
                    seL4_SetMR(0, WIFI_CMD_DISCONNECT);
                    seL4_SetMR(1, 0);
                    seL4_SetMR(2, test_mode ? 1 : 0); // ПРИСЫЛАЕМ ВСЕГДА, см. обработчик в wifi_driver.cpp
                    seL4_Call(wifi_ep, seL4_MessageInfo_new(0, 0, 0, 3));
                    seL4_Word res = seL4_GetMR(0);
                    if (res == 0 && test_mode) {
                        // ничего не печатаем: подсказка уже выше, а дальше
                        // говорит сам драйвер
                    } else if (res == 0) {
                        sys_puts(console_ep, "Disconnected. Авто-переподключение выключено до следующего 'wifi connect'.\n");
                        g_wifi_current_ssid[0] = '\0';
                    } else if (res == 1) {
                        sys_puts(console_ep, "Не подключены — разрывать нечего (авто-переподключение всё равно выключено).\n");
                    } else {
                        sys_puts(console_ep, "Прошивка не приняла команду разрыва (см. лог драйвера выше).\n");
                    }
                }

                // --- clean [all] [-l]: убрать сохранённый пароль сети, к
                // которой сейчас подключены ("текущее подключение"), либо
                // все знакомые сети разом ("all").
                else if (my_strcmp(subcmd, "clean") == 0) {
                    bool verbose = false;
                    bool clean_all = false;
                    char *tok;
                    while ((tok = next_token(&cursor)) != nullptr) {
                        if (my_strcmp(tok, "-l") == 0) verbose = true;
                        else if (my_strcmp(tok, "all") == 0) clean_all = true;
                    }

                    if (clean_all) {
                        if (wifi_pqw_rewrite(console_ep, blk_ep, "", /*mode=*/2, nullptr, nullptr, verbose)) {
                            sys_puts(console_ep, "Removed all known networks.\n");
                            g_wifi_current_ssid[0] = '\0';
                        } else {
                            sys_puts(console_ep, "Failed to clear known networks file.\n");
                        }
                    } else if (g_wifi_current_ssid[0] == '\0') {
                        sys_puts(console_ep, "No active connection to clean.\n");
                    } else if (wifi_pqw_read_all(blk_ep, g_pqw_old, sizeof(g_pqw_old)) &&
                               wifi_pqw_rewrite(console_ep, blk_ep, g_pqw_old, /*mode=*/1, g_wifi_current_ssid, nullptr, verbose)) {
                        sys_puts(console_ep, "Removed \""); sys_puts(console_ep, g_wifi_current_ssid);
                        sys_puts(console_ep, "\" from known networks.\n");
                        g_wifi_current_ssid[0] = '\0';
                    } else {
                        sys_puts(console_ep, "Failed to update known networks file.\n");
                    }
                }

                else if (my_strcmp(subcmd, "status") == 0) {
                    if (wifi_ep == 0) { sys_puts(console_ep, "Wi-Fi driver endpoint is unavailable (RPI4_ENABLE_WIFI=false?).\n"); continue; }
                    int st = sys_wifi_status();
                    if (st != 2) { wifi_print_not_ready(console_ep, st); continue; }

                    // Низкоуровневый bring-up (как wifiprobe) — тот же запрос,
                    // плюс счётчик heartbeat-тиков (см. wifi_driver.cpp).
                    seL4_SetMR(0, WIFI_CMD_PROBE_STATUS);
                    seL4_SetMR(1, 0);
                    seL4_Call(wifi_ep, seL4_MessageInfo_new(0, 0, 0, 2));
                    seL4_Word probe_ok = seL4_GetMR(0);
                    seL4_Word fw_alive = seL4_GetMR(3);
                    seL4_Word sdpcm_ok = seL4_GetMR(5);
                    seL4_Word ticks    = seL4_GetMR(6);

                    sys_puts(console_ep, "wifi_driver:  running\n");
                    sys_puts(console_ep, probe_ok == 0 ? "  SDIO probe: OK\n" : "  SDIO probe: FAILED (see boot log)\n");
                    sys_puts(console_ep, fw_alive ? "  Firmware:   ALIVE\n" : "  Firmware:   not alive (see boot log)\n");
                    sys_puts(console_ep, sdpcm_ok ? "  sdpcm:      OK\n" : "  sdpcm:      FAILED (see boot log)\n");
                    sys_puts(console_ep, "  Heartbeat:  "); sys_putdec(ticks); sys_puts(console_ep, " ticks (~100ms each, alive-индикатор главного цикла)\n");

                    // Состояние подключения — читаем прямо из SHM (страница
                    // Wi-Fi уже замаплена шеллу, см. main.cpp
                    // shm_pages_mask_for_role), без лишнего IPC-звонка.
                    uint32_t link_up = *(volatile uint32_t*)(shm + WIFI_SHM_LINK_STATE_OFFSET);
                    sys_puts(console_ep, link_up ? "  Link:       UP\n" : "  Link:       DOWN\n");
                    if (link_up) {
                        sys_puts(console_ep, "  SSID:       ");
                        sys_puts(console_ep, g_wifi_current_ssid[0] ? g_wifi_current_ssid : "(unknown)");
                        sys_puts(console_ep, "\n  MAC:        ");
                        print_mac(console_ep, (const uint8_t*)(shm + WIFI_SHM_MAC_OFFSET));
                        sys_puts(console_ep, "\n");
                    }

                    // Качество связи и состояние автомата — отдельной
                    // командой: она делает РЕАЛЬНЫЕ обращения к прошивке,
                    // поэтому WIFI_CMD_PROBE_STATUS выше обязан оставаться
                    // мгновенным (см. platform.h). При опущенном линке
                    // драйвер отвечает сразу, прошивку не трогая.
                    seL4_SetMR(0, WIFI_CMD_LINK_INFO);
                    seL4_SetMR(1, 0);
                    seL4_Call(wifi_ep, seL4_MessageInfo_new(0, 0, 0, 2));
                    seL4_Word li_status    = seL4_GetMR(0);
                    int32_t   rssi         = (int32_t)(uint32_t)seL4_GetMR(1);
                    uint32_t  bssid_lo     = (uint32_t)seL4_GetMR(2);
                    uint32_t  bssid_hi     = (uint32_t)seL4_GetMR(3);
                    uint32_t  channel      = (uint32_t)seL4_GetMR(4);
                    seL4_Word arc_mode     = seL4_GetMR(5);
                    seL4_Word arc_attempts = seL4_GetMR(6);
                    seL4_Word arc_restored = seL4_GetMR(7);
                    uint32_t  li_valid     = (uint32_t)seL4_GetMR(8);

                    if (li_status == 0) {
                        if ((li_valid & 1u) == 0) {
                            // Прошивка ответила не на все три запроса. Молчать
                            // тут нельзя: отсутствие строки читается как "ноль
                            // dBm", а это сильный сигнал, не отсутствующий.
                            sys_puts(console_ep, "  Signal:     нет данных (прошивка отказала на запросе RSSI)\n");
                        }
                        if (li_valid & 1u) {
                            sys_puts(console_ep, "  Signal:     ");
                            if (rssi < 0) { sys_puts(console_ep, "-"); sys_putdec((seL4_Word)(uint32_t)(-rssi)); }
                            else          { sys_putdec((seL4_Word)(uint32_t)rssi); }
                            sys_puts(console_ep, " dBm\n");
                        }
                        if (li_valid & 2u) {
                            uint8_t ap[6] = {
                                (uint8_t)(bssid_lo & 0xFF), (uint8_t)((bssid_lo >> 8) & 0xFF),
                                (uint8_t)((bssid_lo >> 16) & 0xFF), (uint8_t)((bssid_lo >> 24) & 0xFF),
                                (uint8_t)(bssid_hi & 0xFF), (uint8_t)((bssid_hi >> 8) & 0xFF) };
                            sys_puts(console_ep, "  AP (BSSID): ");
                            print_mac(console_ep, ap);
                            sys_puts(console_ep, "\n");
                        }
                        if (li_valid & 4u) {
                            sys_puts(console_ep, "  Channel:    "); sys_putdec(channel); sys_puts(console_ep, "\n");
                        }
                    } else if (li_status == 2) {
                        sys_puts(console_ep, "  Signal:     прошивка не ответила на запрос качества связи\n");
                    }

                    sys_puts(console_ep, "  Auto-reconnect: ");
                    if (arc_mode == 0)      sys_puts(console_ep, "выключено ('wifi disconnect') — вернёт только 'wifi connect'\n");
                    else if (arc_mode == 2) sys_puts(console_ep, "включено, но успешных подключений ещё не было — восстанавливать нечего\n");
                    else                    sys_puts(console_ep, "включено — связь вернётся сама\n");
                    if (arc_attempts != 0) {
                        sys_puts(console_ep, "    попыток в текущей серии: "); sys_putdec(arc_attempts); sys_puts(console_ep, "\n");
                    }
                    if (arc_restored != 0) {
                        sys_puts(console_ep, "    связь восстановлена сама, раз: "); sys_putdec(arc_restored); sys_puts(console_ep, "\n");
                    }
                    sys_puts(console_ep, "  (IP/DHCP/ping-статистика — см. 'netstat')\n");
                }

                else {
                    sys_puts(console_ep, WIFI_USAGE);
                }
            }

            else if (my_strcmp(cmd_ptr, "pwd") == 0) {
                sys_puts(console_ep, current_working_dir);
                sys_puts(console_ep, "\n");
            }

            else if (my_strcmp(cmd_ptr, "history") == 0) {
                // От старой к новой (как обычный shell history) — history_get(n)
                // отдаёт "n команд назад от последней", n=cmd_history_count —
                // самая старая ещё хранимая запись, n=1 — только что выполненная.
                for (int n = cmd_history_count; n >= 1; n--) {
                    const char *line = history_get(n);
                    if (!line) continue;
                    sys_putdec((seL4_Word)(cmd_history_count - n + 1));
                    sys_puts(console_ep, "  ");
                    sys_puts(console_ep, line);
                    sys_puts(console_ep, "\n");
                }
            }

            else if (my_strcmp(cmd_ptr, "cd") == 0) {
                char* path = arg;
                if (!path || path[0] == '\0') {
                    path = (char*)"/";
                }

                // Milestone 9 (Фаза 14, закрытие, см. ROADMAP.md/план) —
                // раньше cd была ЕДИНСТВЕННОЙ VFS-командой, которая слала
                // СЫРОЙ arg на blk_ep напрямую, минуя build_absolute_path
                // (полагаясь на серверное относительное резолвление внутри
                // exfat_cd). Без вычисления ПОЛНОГО унифицированного
                // абсолютного пути ЗАРАНЕЕ маршрутизация на границе точки
                // монтирования (/mnt/usb0) невозможна — нужно знать, чем
                // именно обслуживается путь, ДО того, как решать, на какой
                // endpoint слать SYS_CD. target_abs вычисляется той же
                // логикой, что раньше применялась ПОСЛЕ успеха (частные
                // случаи "/" и ".." — чистая строковая операция, не
                // затрагивает сервер, поэтому корректно работает и при
                // выходе ИЗ /mnt/usb0 через "cd .." без какой-либо
                // специальной маршрутизационной логики).
                char target_abs[CWD_SIZE];
                if (my_strcmp(path, "/") == 0) {
                    my_strcpy(target_abs, "/");
                } else if (my_strcmp(path, "..") == 0) {
                    my_strlcpy(target_abs, current_working_dir, CWD_SIZE);
                    int len = my_strlen(target_abs);
                    if (len > 1) {
                        len--;
                        if (target_abs[len] == '/') len--;
                        while (len > 0 && target_abs[len] != '/') len--;
                        if (len == 0) my_strcpy(target_abs, "/");
                        else target_abs[len] = '\0';
                    }
                } else {
                    build_absolute_path(target_abs, path, CWD_SIZE);
                }

                char routed[CWD_SIZE];
                my_strlcpy(routed, target_abs, CWD_SIZE);
                seL4_CPtr target_ep = route_vfs_path(routed, blk_ep, usb_storage_ep);

                my_strcpy(shm_base, routed);
                vfs_lock();
                seL4_SetMR(0, 118); // SYS_CD
                seL4_Call(target_ep, seL4_MessageInfo_new(0, 0, 0, 1));
                int ret = seL4_GetMR(0);
                vfs_unlock();

                if (ret == 0) {
                    my_strlcpy(current_working_dir, target_abs, CWD_SIZE);
                } else {
                    sys_puts(console_ep, "cd: ");
                    sys_puts(console_ep, path);
                    sys_puts(console_ep, ": No such file or directory\n");
                }
            }

            else if (my_strcmp(cmd_ptr, "exec") == 0) {
                if (!arg) { sys_puts(console_ep, "Usage: exec [-s] <filename> [args] [&]\n"); continue; }

                // Шаг 5 модели доступа: "-s" просит выдать ребёнку капу ФС
                // с битом СЕКРЕТНЫХ ПОДДЕРЕВЬЕВ. Решает root и только для
                // привилегированного звонящего — здесь мы лишь передаём
                // просьбу. Флаг снимаем со строки, чтобы он не уехал
                // программе как аргумент.
                // issuse.txt №79 — `-l N` просит ребёнку уровень полномочий N.
                // Без флага уровень САМЫЙ НИЗКИЙ: порождённый процесс по
                // умолчанию не вправе ни управлять процессами, ни менять
                // модель доступа. Выше своего выдать нельзя — срезает root
                // по своей таблице, здесь это не проверяется сознательно:
                // проверка на стороне клиента была бы украшением.
                bool want_secret = false;
                seL4_Word want_level = FS_LEVEL_MIN;
                while (arg[0] == '-' && (arg[1] == 's' || arg[1] == 'l')) {
                    if (arg[1] == 's' && (arg[2] == ' ' || arg[2] == '\0')) {
                        want_secret = true;
                        arg += 2;
                    } else if (arg[1] == 'l') {
                        char *p = arg + 2;
                        while (*p == ' ') p++;
                        if (*p < '0' || *p > '9') {
                            sys_puts(console_ep, "Usage: exec [-s] [-l <уровень 0..3>] <filename> [args] [&]\n");
                            want_level = FS_LEVEL_MIN; break;
                        }
                        want_level = (seL4_Word)(*p - '0');
                        arg = p + 1;
                    } else break;
                    while (*arg == ' ') arg++;
                    if (*arg == '\0') { sys_puts(console_ep, "Usage: exec [-s] [-l <уровень 0..3>] <filename> [args] [&]\n"); break; }
                }
                if (*arg == '\0') continue;

                bool run_in_background = false;
                
                // Проверяем, есть ли '&' в конце строки
                int arg_len = my_strlen(arg);
                if (arg_len > 0 && arg[arg_len - 1] == '&') {
                    run_in_background = true;
                    arg[arg_len - 1] = '\0'; // Отрезаем '&'
                    
                    // Убираем возможные пробелы перед '&'
                    arg_len--;
                    while (arg_len > 0 && arg[arg_len - 1] == ' ') {
                        arg[arg_len - 1] = '\0';
                        arg_len--;
                    }
                }

                // issuse.txt №30 — согласовано с MR-транспортом SYS_EXEC
                // (см. main.cpp/shell.cpp комментарии у issuse.txt №30).
                char safe_name[192] = {0};
                my_strncpy(safe_name, arg, 191);

                seL4_SetMR(0, 100); // SYS_EXEC
                uint64_t* name_ptr = (uint64_t*)safe_name;
                for (int i = 0; i < 24; i++) {
                    seL4_SetMR(i + 1, name_ptr[i]);
                }

                // Флаги — в своих регистрах и ТОЛЬКО с магией: см.
                // EXEC_FLAGS_MAGIC в common.h, там разбор ловушки "общий
                // регистр на две разные вещи". Регистры cwd и pipe обязаны
                // быть обнулены/выставлены явно, раз длина теперь 42.
                for (int i = 25; i < EXEC_MR_FLAGS_MAGIC; i++) seL4_SetMR(i, 0);
                seL4_SetMR(33, (seL4_Word)-1); // pipe_id: конвейера нет
                seL4_SetMR(EXEC_MR_FLAGS_MAGIC, EXEC_FLAGS_MAGIC);
                seL4_SetMR(EXEC_MR_FLAGS, want_secret ? EXEC_FLAG_SECRET : 0);
                seL4_SetMR(EXEC_MR_LEVEL, want_level);
                seL4_MessageInfo_t msg = seL4_MessageInfo_new(0, 0, 0, EXEC_MSG_LEN_FLAGS);
                seL4_Call(root_ep, msg);
                
                int pid = (int)seL4_GetMR(0);
                if (pid > 0) {
                    sys_puts(console_ep, "Spawned process with PID: ");
                    char buf[16]; int temp = pid, j = 0;
                    if (temp == 0) buf[j++] = '0';
                    while(temp > 0) { buf[j++] = (temp % 10) + '0'; temp /= 10; }
                    while(j > 0) { char c[2] = {buf[--j], 0}; sys_puts(console_ep, c); }
                    sys_puts(console_ep, "\n");

                    // === МАГИЯ ФОНОВОГО ВЫПОЛНЕНИЯ ===
                    if (run_in_background) {
                        sys_puts(console_ep, "[Running in background] TTY retained by parent.\n");
                        // Мы ПРОПУСКАЕМ sys_wait! Цикл просто пойдет на следующий круг и выдаст "sandbox>"
                    } else {
                        sys_puts(console_ep, "Parent sleeping, handing over TTY...\n");
                        sys_wait(root_ep, pid);
                        sys_puts(console_ep, "\nChild exited. Parent taking back TTY.\n");
                    }
                }
            }

            else if (my_strcmp(cmd_ptr, "shm") == 0) {
                if (!arg) { sys_puts(console_ep, "Usage: shm <id> <read|write> [text]\n"); continue; }
                
                char *id_str = arg;
                
                // 1. Извлекаем операцию (read или write)
                char *op = id_str; while (*op && *op != ' ') op++;
                if (*op == ' ') { *op = '\0'; op++; } else { sys_puts(console_ep, "Invalid syntax.\n"); continue; }
                
                // 2. Извлекаем текст для записи (отделяем его от op нулевым байтом)
                char *text = op; while (*text && *text != ' ') text++;
                if (*text == ' ') { *text = '\0'; text++; }
                
                int shm_id = simple_atoi(id_str);
                // issuse.txt №64 — было ДВЕ ошибки: (1) проверка `res != 0`
                // трактовала успех (сервер отвечает настоящим vaddr, всегда
                // ненулевым) как провал, и наоборот; (2) разыменовывался
                // захардкоженный `0x580000 + id*4096`, а не адрес, который
                // РЕАЛЬНО вернул сервер (актуальный протокол — единственный
                // per-process регион, shm_id сервером игнорируется). Теперь
                // используем настоящий возвращённый vaddr, 0 — единственный
                // легитимный признак ошибки.
                seL4_Word res = sys_shm_get(root_ep, shm_id, 0);
                if (res == 0) {
                    sys_puts(console_ep, "Failed to map Shared Memory.\n");
                    continue;
                }

                char *shm_ptr = (char*)res;

                if (my_strcmp(op, "read") == 0) {
                    sys_puts(console_ep, "SHM Content:\n");
                    sys_puts(console_ep, shm_ptr);
                    sys_puts(console_ep, "\n");
                } 

                else if (my_strcmp(op, "write") == 0) {
                    my_strcpy(shm_ptr, text);
                    sys_puts(console_ep, "Written to SHM.\n");
                } else {
                    sys_puts(console_ep, "Operation must be 'read' or 'write'.\n");
                }
            }

            else if (my_strcmp(cmd_ptr, "recover") == 0) {
                // issuse.txt №3 (тестовый хук) — sys_recover() уже была
                // реализована (использовалась только внутренне для
                // net_driver, см. выше), просто не была подключена как
                // видимая команда. Даёт способ штатно проверить, что
                // admin-путь (shell, is_driver==0) по-прежнему проходит
                // is_admin_caller() в SYS_RECOVER после фикса №3.
                if (!arg) { sys_puts(console_ep, "Usage: recover <process_name>\n"); continue; }
                char *name = next_token(&arg);
                sys_recover(name);
                sys_puts(console_ep, "Recover request sent.\n");
            }

            else if (my_strcmp(cmd_ptr, "driver") == 0) {
                // План "Сигналы драйверам" — лёгкая альтернатива
                // recover'у (kill+full-respawn): stop/start/restart без
                // убийства процесса, пока драйвер жив и отвечает.
                static const char *DRIVER_USAGE = "Usage: driver <name> <stop|start|restart>\n";
                if (!arg) { sys_puts(console_ep, DRIVER_USAGE); continue; }
                char *name = next_token(&arg);
                char *op = arg ? next_token(&arg) : nullptr;
                if (!name || !op) { sys_puts(console_ep, DRIVER_USAGE); continue; }
                int sig;
                if (my_strcmp(op, "stop") == 0) sig = 0;
                else if (my_strcmp(op, "start") == 0) sig = 1;
                else if (my_strcmp(op, "restart") == 0) sig = 2;
                else { sys_puts(console_ep, DRIVER_USAGE); continue; }
                int status = sys_driver_signal(root_ep, name, sig);
                if (status == 0) sys_puts(console_ep, "Signal sent, driver acknowledged.\n");
                else if (status == -1) sys_puts(console_ep, "driver: process not found.\n");
                else if (status == -2) sys_puts(console_ep, "driver: permission denied.\n");
                else if (status == -3) sys_puts(console_ep, "driver: signal not supported for this driver yet.\n");
                else if (status == -4) sys_puts(console_ep, "driver: драйвер работает не на ядре 0 и не отвечает (не встал в PARKED) — сигнал не отправлен, чтобы не повесить rootserver. Если это долгая операция (wifi scan, чтение большого файла с флешки) — дождитесь её конца и повторите; если завис — 'usbreset' для USB, иначе 'recover <name>'.\n");
                else { sys_puts(console_ep, "driver: unexpected status\n"); }
            }

            else if (my_strcmp(cmd_ptr, "pid") == 0) {
                sys_puts(console_ep, "Current Shell PID: ");
                char buf[16]; int temp = my_pid, j = 0;
                if (temp == 0) buf[j++] = '0';
                while(temp > 0) { buf[j++] = (temp % 10) + '0'; temp /= 10; }
                while(j > 0) { char c[2] = {buf[--j], 0}; sys_puts(console_ep, c); }
                sys_puts(console_ep, "\n");
            }

            // === users — пользователи (шаг 3 модели доступа) ===
            // Пароли здесь НЕ считаются и НЕ хранятся: шелл отдаёт введённое
            // root'у и получает только "да/нет". Содержимое /etc/users шелл
            // не читает вовсе — иначе ограниченный пользователь унёс бы
            // хеши и перебирал их офлайн.
            else if (my_strcmp(cmd_ptr, "users") == 0) {
                static const char *USERS_USAGE =
                    "Usage: users                        — список пользователей\n"
                    "       users add <имя> <уровень>    — создать (пароль дважды)\n"
                    "       users passwd                 — сменить СВОЙ пароль (нужен текущий)\n"
                    "       users del <имя>              — удалить (нужен СВОЙ пароль)\n"
                    "       users <имя>                  — войти под пользователем\n"
                    "  уровень: 0 нет доступа к диску, 1 чтение-запись в своей папке,\n"
                    "           2 своя папка + чтение /root, 3 полные полномочия\n"
                    "  три неверных пароля — ввод отменяется\n";
                char *cursor = arg;
                char *a1 = arg ? next_token(&cursor) : nullptr;

                if (!a1) {
                    vfs_lock();
                    seL4_SetMR(0, SYS_USER_LIST);
                    seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 1));
                    int cnt = (int)seL4_GetMR(0);
                    char list[1024];
                    my_strlcpy(list, shm_base, (int)sizeof(list));
                    vfs_unlock();
                    if (cnt <= 0) {
                        sys_puts(console_ep, "Пользователей нет. Это первое включение — задайте пароль root:\n");
                        sys_puts(console_ep, "  users add root 3\n");
                    } else {
                        sys_puts(console_ep, "Пользователи (имя уровень):\n");
                        sys_puts(console_ep, list);
                    }
                }
                else if (my_strcmp(a1, "add") == 0) {
                    char *name = next_token(&cursor);
                    char *lvl_s = next_token(&cursor);
                    if (!name || !lvl_s) { sys_puts(console_ep, USERS_USAGE); continue; }
                    int level = simple_atoi(lvl_s);
                    if (level < 0 || level > 3) { sys_puts(console_ep, "users: уровень от 0 до 3.\n"); continue; }
                    int nlen = (int)my_strlen(name);
                    if (nlen == 0 || nlen > 23) { sys_puts(console_ep, "users: имя до 23 символов.\n"); continue; }

                    char p1[65], p2[65];
                    if (read_password(console_ep, "Пароль: ", p1, (int)sizeof(p1)) <= 0) {
                        sys_puts(console_ep, "users: ввод отменён, пользователь не создан.\n"); continue;
                    }
                    if (read_password(console_ep, "Повторите: ", p2, (int)sizeof(p2)) < 0) {
                        for (int i = 0; i < (int)sizeof(p1); i++) p1[i] = 0;
                        sys_puts(console_ep, "users: ввод отменён, пользователь не создан.\n"); continue;
                    }
                    bool same = (my_strcmp(p1, p2) == 0);
                    for (int i = 0; i < (int)sizeof(p2); i++) p2[i] = 0;
                    if (!same) {
                        for (int i = 0; i < (int)sizeof(p1); i++) p1[i] = 0;
                        sys_puts(console_ep, "users: пароли не совпали, пользователь не создан.\n"); continue;
                    }
                    int plen = (int)my_strlen(p1);
                    seL4_SetMR(0, SYS_USER_ADD);
                    seL4_SetMR(1, (seL4_Word)level);
                    seL4_SetMR(2, (seL4_Word)nlen);
                    seL4_SetMR(3, (seL4_Word)plen);
                    for (int i = 0; i < nlen; i++) seL4_SetMR(4 + i, (seL4_Word)(uint8_t)name[i]);
                    for (int i = 0; i < plen; i++) seL4_SetMR(4 + nlen + i, (seL4_Word)(uint8_t)p1[i]);
                    seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, (seL4_Word)(4 + nlen + plen)));
                    int rc = (int)(int32_t)seL4_GetMR(0);
                    // Пароль из своей памяти убираем СРАЗУ после отправки.
                    for (int i = 0; i < (int)sizeof(p1); i++) p1[i] = 0;
                    if (rc < 0) {
                        if (rc == -1) sys_puts(console_ep, "users: отказано — этот шелл не привилегирован.\n");
                        else if (rc == -3) sys_puts(console_ep, "users: такое имя уже есть.\n");
                        else if (rc == -5) sys_puts(console_ep, "users: /etc/users не записался.\n");
                        else sys_puts(console_ep, "users: неверные параметры.\n");
                        continue;
                    }
                    sys_puts(console_ep, "Пользователь создан, номер "); sys_putdec((seL4_Word)rc); sys_puts(console_ep, ".\n");

                    // Домашняя директория и НАЧАЛЬНЫЙ НАБОР ПРАВИЛ по уровню.
                    // Уровень — значение по умолчанию, а истина — правила:
                    // дальше их правят через `access set`, и уровень на них
                    // уже не влияет (см. замысел, "два источника правды").
                    char home[128];
                    my_strcpy(home, "/home/");
                    my_strlcpy(home + 6, name, (int)sizeof(home) - 6);
                    vfs_syscall(117, blk_ep, (char*)"/home");  // SYS_MKDIR, может уже существовать
                    vfs_syscall(117, blk_ep, home);
                    if (level == 0) {
                        sys_puts(console_ep, "Уровень 0: правил не создано — доступа к диску нет вовсе.\n");
                    } else if (level == 1) {
                        acl_upsert(console_ep, blk_ep, name, home, "rw", false);
                    } else if (level == 2) {
                        acl_upsert(console_ep, blk_ep, name, home, "rwx", false);
                        acl_upsert(console_ep, blk_ep, name, (char*)"/root", "r", false);
                    } else {
                        acl_upsert(console_ep, blk_ep, name, (char*)"/", "rwx", false);
                    }
                    seL4_SetMR(0, SYS_RELOAD_ACL);
                    seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 1));
                    int rc_reload_user = (int)(int32_t)seL4_GetMR(0);
                    sys_puts(console_ep, "Домашняя директория: "); sys_puts(console_ep, home);
                    if (rc_reload_user < 0) {
                        sys_puts(console_ep, "\nПравила записаны в /etc/acl, но перечитать их root отказал —\n"
                                             "  в силу они войдут после 'access reload' с уровнем 3 либо после перезагрузки.\n");
                    } else {
                        sys_puts(console_ep, "\nПравила по уровню записаны в /etc/acl (смотреть: access list).\n");
                    }
                }
                else if (my_strcmp(a1, "del") == 0 || my_strcmp(a1, "passwd") == 0) {
                    // Удаление пользователя и смена пароля — оба требуют
                    // ПОВТОРНОГО ввода СВОЕГО пароля: это защита не от
                    // чужого, а от своей же оставленной консоли. Три
                    // неверных — ввод отменяется (как и при входе).
                    bool deleting = (a1[0] == 'd');
                    char *name = next_token(&cursor);
                    // `users passwd` БЕЗ ИМЕНИ — меняет СВОЙ пароль, и это
                    // единственный осмысленный вариант: чужой пароль менять
                    // нельзя вовсе (решение пользователя 2026-11-22, проверку
                    // делает root). Имя разрешаем указать, но только своё —
                    // так команда остаётся читаемой в истории.
                    if (!deleting && !name) name = g_user_name;
                    if (!name) { sys_puts(console_ep, USERS_USAGE); continue; }
                    if (!deleting && my_strcmp(name, g_user_name) != 0) {
                        sys_puts(console_ep, "users: чужой пароль менять нельзя — его меняет только владелец.\n");
                        sys_puts(console_ep, "  Забыл пароль: администратор удаляет пользователя и создаёт заново\n");
                        sys_puts(console_ep, "  (users del <имя>, затем users add <имя> <уровень>).\n");
                        continue;
                    }
                    int nlen = (int)my_strlen(name);
                    if (nlen == 0 || nlen > 23) { sys_puts(console_ep, "users: имя до 23 символов.\n"); continue; }
                    constexpr int PW_TRIES_OP = 3;
                    int rc = -1;
                    for (int attempt = 1; attempt <= PW_TRIES_OP; attempt++) {
                        char own[65];
                        // ПУСТОЙ ВВОД — ЭТО ОТМЕНА. read_password() возвращает
                        // на пустой строке 0, а не -1 (минус только для ESC,
                        // который через беспроводной мост не доходит вовсе),
                        // поэтому проверять надо и ноль. Иначе Enter на
                        // приглашении пароля уходит пустым паролем, команда
                        // спрашивает дальше, и человек не понимает, как
                        // выйти — ровно это и записано в MD/ACCESS.md как
                        // "отмена пустой строкой".
                        int own_len_in = read_password(console_ep,
                                deleting ? "Ваш пароль: " : "Текущий пароль: ", own, (int)sizeof(own));
                        if (own_len_in <= 0) {
                            sys_puts(console_ep, "users: ввод отменён.\n"); rc = -9; break;
                        }
                        int olen = (int)my_strlen(own);
                        char np1[65], np2[65]; int nplen = 0;
                        if (!deleting) {
                            if (read_password(console_ep, "Новый пароль: ", np1, (int)sizeof(np1)) <= 0 ||
                                read_password(console_ep, "Ещё раз: ", np2, (int)sizeof(np2)) <= 0) {
                                sys_puts(console_ep, "users: ввод отменён.\n");
                                for (int i = 0; i < (int)sizeof(own); i++) own[i] = 0;
                                rc = -9; break;
                            }
                            if (my_strcmp(np1, np2) != 0) {
                                sys_puts(console_ep, "users: новые пароли не совпали.\n");
                                for (int i = 0; i < (int)sizeof(own); i++) own[i] = 0;
                                for (int i = 0; i < (int)sizeof(np1); i++) { np1[i] = 0; np2[i] = 0; }
                                rc = -9; break;
                            }
                            nplen = (int)my_strlen(np1);
                        }
                        if (deleting) {
                            seL4_SetMR(0, SYS_USER_DEL);
                            seL4_SetMR(1, (seL4_Word)nlen);
                            seL4_SetMR(2, (seL4_Word)olen);
                            for (int i = 0; i < nlen; i++) seL4_SetMR(3 + i, (seL4_Word)(uint8_t)name[i]);
                            for (int i = 0; i < olen; i++) seL4_SetMR(3 + nlen + i, (seL4_Word)(uint8_t)own[i]);
                            seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, (seL4_Word)(3 + nlen + olen)));
                        } else {
                            seL4_SetMR(0, SYS_USER_PASSWD);
                            seL4_SetMR(1, (seL4_Word)nlen);
                            seL4_SetMR(2, (seL4_Word)olen);
                            seL4_SetMR(3, (seL4_Word)nplen);
                            int o = 4;
                            for (int i = 0; i < nlen;  i++) seL4_SetMR(o + i, (seL4_Word)(uint8_t)name[i]);
                            o += nlen;
                            for (int i = 0; i < olen;  i++) seL4_SetMR(o + i, (seL4_Word)(uint8_t)own[i]);
                            o += olen;
                            for (int i = 0; i < nplen; i++) seL4_SetMR(o + i, (seL4_Word)(uint8_t)np1[i]);
                            seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, (seL4_Word)(o + nplen)));
                        }
                        rc = (int)(int32_t)seL4_GetMR(0);
                        for (int i = 0; i < (int)sizeof(own); i++) own[i] = 0;
                        if (!deleting) for (int i = 0; i < (int)sizeof(np1); i++) { np1[i] = 0; np2[i] = 0; }
                        if (rc == 0) break;
                        if (rc == -1) { // нет прав ИЛИ неверный свой пароль
                            sys_puts(console_ep, "Неверный пароль или нет прав. Попытка ");
                            sys_putdec((seL4_Word)attempt); sys_puts(console_ep, " из ");
                            sys_putdec((seL4_Word)PW_TRIES_OP); sys_puts(console_ep, ".\n");
                            if (attempt == PW_TRIES_OP) {
                                sys_puts(console_ep, "Три неверных пароля — ввод отменён.\n");
                                rc = -9;
                            }
                            continue;
                        }
                        break;
                    }
                    if (rc == 0) sys_puts(console_ep, deleting ? "Пользователь удалён. Строки о нём в /etc/acl стали недействующими — уберите их 'access del <имя> <путь>'.\n"
                                                               : "Пароль сменён.\n");
                    else if (rc == -2) sys_puts(console_ep, "users: неверные параметры.\n");
                    else if (rc == -3) sys_puts(console_ep, "users: такого пользователя нет.\n");
                    else if (rc == -4) sys_puts(console_ep, "users: так нельзя — себя или последнего администратора не удалить.\n");
                    else if (rc == -6) sys_puts(console_ep, "users: чужой пароль менять нельзя — его меняет только владелец.\n");
                    else if (rc == -5) sys_puts(console_ep, "users: не удалось записать /etc/users (на диске осталось как было).\n");
                    else if (rc != -9) sys_puts(console_ep, "users: не получилось.\n");
                }
                else {
                    // users <имя> — вход
                    int nlen = (int)my_strlen(a1);
                    if (nlen == 0 || nlen > 23) { sys_puts(console_ep, USERS_USAGE); continue; }
                    // ТРИ ПОПЫТКИ, дальше ввод отменяется (просьба
                    // пользователя 2026-11-22). Предел именно на НЕВЕРНЫЙ
                    // пароль, а не на отмену: отменил сам — значит передумал,
                    // попыток это не тратит.
                    constexpr int PW_TRIES = 3;
                    int rc = -1; seL4_Word level = 0;
                    for (int attempt = 1; attempt <= PW_TRIES; attempt++) {
                    char pw[65];
                    // Пустой ввод = отмена, см. тот же разбор у `users del`.
                    if (read_password(console_ep, "Пароль: ", pw, (int)sizeof(pw)) <= 0) {
                        sys_puts(console_ep, "users: ввод отменён.\n"); rc = -9; break;
                    }
                    int plen = (int)my_strlen(pw);
                    seL4_SetMR(0, SYS_USER_SWITCH);
                    seL4_SetMR(1, (seL4_Word)nlen);
                    seL4_SetMR(2, (seL4_Word)plen);
                    for (int i = 0; i < nlen; i++) seL4_SetMR(3 + i, (seL4_Word)(uint8_t)a1[i]);
                    for (int i = 0; i < plen; i++) seL4_SetMR(3 + nlen + i, (seL4_Word)(uint8_t)pw[i]);
                    seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, (seL4_Word)(3 + nlen + plen)));
                    rc = (int)(int32_t)seL4_GetMR(0);
                    level = seL4_GetMR(1);
                    for (int i = 0; i < (int)sizeof(pw); i++) pw[i] = 0;
                    if (rc == 0) break;
                    if (rc == -2) {
                        sys_puts(console_ep, "Неверный пароль. Попытка ");
                        sys_putdec((seL4_Word)attempt); sys_puts(console_ep, " из ");
                        sys_putdec((seL4_Word)PW_TRIES); sys_puts(console_ep, ".\n");
                        if (attempt == PW_TRIES) {
                            sys_puts(console_ep, "Три неверных пароля — ввод отменён.\n");
                            rc = -9;
                        }
                        continue;
                    }
                    break; // прочие коды повторять бессмысленно
                    }
                    if (rc == -9) continue;
                    {
                    if (rc == 0) {
                        sys_puts(console_ep, "Вы вошли как "); sys_puts(console_ep, a1);
                        sys_puts(console_ep, ", уровень "); sys_putdec(level); sys_puts(console_ep, ".\n");
                        // Переходим в домашнюю директорию: оставаться в чужой,
                        // куда теперь нет прав, значит получать отказ на
                        // каждую команду без видимой причины.
                        if (level >= 3) my_strcpy(current_working_dir, "/root");
                        else {
                            my_strcpy(current_working_dir, "/home/");
                            my_strlcpy(current_working_dir + 6, a1, CWD_SIZE - 6);
                        }
                        vfs_syscall(118, blk_ep, current_working_dir); // SYS_CD, чтобы сервер знал тоже
                        my_strlcpy(g_user_name, a1, (int)sizeof(g_user_name)); // имя в приглашение
                        show_fs_policy(console_ep, root_ep, my_pid);
                    }
                    else if (rc == -1) sys_puts(console_ep, "users: такого пользователя нет.\n");
                    else if (rc == -3) sys_puts(console_ep, "users: у этой записи нет пароля — вход закрыт.\n");
                    else if (rc != -9) sys_puts(console_ep, "users: войти не удалось (страница политики недоступна?).\n");
                    }
                }
            }

            // === access — инструмент выдачи прав на файлы и папки ===
            // Шаг 2 модели доступа. ИСТИНА — ФАЙЛ /etc/acl: команда правит
            // его и просит root перечитать, поэтому правило и действует
            // сразу, и переживает перезагрузку. Таблицу в странице никто
            // руками не правит — иначе появился бы второй источник правды.
            else if (my_strcmp(cmd_ptr, "access") == 0) {
                static const char *ACCESS_USAGE =
                    "Usage: access                               — права текущего шелла\n"
                    "       access list                          — показать /etc/acl\n"
                    "       access set <субъект> <путь> <права>  — правило в /etc/acl\n"
                    "       access del <субъект> <путь>          — убрать правило\n"
                    "       access reload                        — перечитать /etc/acl\n"
                    "       access secret <путь>                 — объявить поддерево секретным\n"
                    "       access unsecret <путь>               — снять секретность\n"
                    "       access pid <pid> <права> [путь]      — правило на ПРОЦЕСС (мимо файла)\n"
                    "       access under <pid> <номер> [p] [диск_КБ] [озу_КБ] — процесс под модель\n"
                    "       access free <pid>                    — снять процесс с модели\n"
                    "  субъект: имя пользователя из /etc/users либо pid:<число>\n"
                    "  права: буквы rwx либо \"-\" (ничего). Путь \"/\" — весь том.\n"
                    "  Правила нет = ДОСТУПА НЕТ: его выдают явно, а не отбирают.\n";
                char *cursor = arg;
                char *a1 = arg ? next_token(&cursor) : nullptr;

                if (!a1) {
                    show_fs_policy(console_ep, root_ep, my_pid);
                }
                else if (my_strcmp(a1, "list") == 0) {
                    char aclpath[256];
                    build_absolute_path(aclpath, PATH_ACL, (int)sizeof(aclpath));
                    if (vfs_syscall(114, blk_ep, aclpath) != 0) {
                        sys_puts(console_ep, "access: /etc/acl нет — правил доступа нет вовсе.\n");
                    } else {
                        my_strlcpy(g_pqw_old, shm_base + VFS_PAYLOAD_OFFSET, (int)sizeof(g_pqw_old));
                        sys_puts(console_ep, g_pqw_old);
                        if (g_pqw_old[0] != '\0') sys_puts(console_ep, "\n");
                    }
                }
                else if (my_strcmp(a1, "reload") == 0) {
                    seL4_SetMR(0, SYS_RELOAD_ACL);
                    seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 1));
                    int n = (int)(int32_t)seL4_GetMR(0);
                    if (n >= 0) { sys_puts(console_ep, "Правил загружено: "); sys_putdec((seL4_Word)n); sys_puts(console_ep, "\n"); }
                    else sys_puts(console_ep, "access: перечитать не удалось (нет прав либо страницы политики).\n");
                }
                else if (my_strcmp(a1, "secret") == 0 || my_strcmp(a1, "unsecret") == 0) {
                    // Шаг 5: объявить поддерево секретным. Это НЕ выдача
                    // прав: строка в /etc/acl лишь говорит "сюда нельзя
                    // никому без отдельной капы" (её даёт `exec -s`).
                    bool off = (a1[0] == 'u');
                    char *path = next_token(&cursor);
                    if (!path) { sys_puts(console_ep, ACCESS_USAGE); continue; }
                    if (path[0] == '/' && path[1] == '\0') {
                        sys_puts(console_ep, "access: секретным нельзя объявить весь том — это запрёт систему целиком.\n");
                        continue;
                    }
                    int rc_acl = 0;
                    if (!acl_upsert_rc(console_ep, blk_ep, "secret", path, "-", off, &rc_acl)) {
                        if (rc_acl == VFS_ERR_ACCESS) sys_puts(console_ep, "access: отказано — правка /etc/acl требует прав на запись в /etc.\n");
                        else sys_puts(console_ep, "access: не удалось записать /etc/acl\n");
                        continue;
                    }
                    seL4_SetMR(0, SYS_RELOAD_ACL);
                    seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 1));
                    // ОТВЕТ ОБЯЗАТЕЛЬНО СМОТРИМ. Поймано на железе
                    // 2026-11-21: правило уходило в /etc/acl, а
                    // перечитывание root отвергал (не хватало уровня), —
                    // таблица в странице правила не получала, но шелл всё
                    // равно печатал "объявлено секретным". То есть человек
                    // считал поддерево закрытым, а оно было открыто. Хуже
                    // такой ошибки в этом месте не придумаешь.
                    int rc_reload = (int)(int32_t)seL4_GetMR(0);
                    if (rc_reload < 0) {
                        sys_puts(console_ep, "access: правило записано в /etc/acl, но ПЕРЕЧИТАТЬ его root отказал —\n"
                                             "  поддерево СЕЙЧАС НЕ закрыто. Нужен уровень 3 (см. строку root'а выше).\n");
                    } else {
                        sys_puts(console_ep, off ? "Поддерево больше не секретное.\n"
                                                 : "Поддерево объявлено секретным: доступ только процессам, запущенным через 'exec -s'.\n");
                    }
                }
                else if (my_strcmp(a1, "set") == 0 || my_strcmp(a1, "del") == 0) {
                    bool removing = (a1[0] == 'd');
                    char *subj = next_token(&cursor);
                    char *path = next_token(&cursor);
                    char *rights = removing ? nullptr : next_token(&cursor);
                    if (!subj || !path || (!removing && !rights)) { sys_puts(console_ep, ACCESS_USAGE); continue; }
                    uint8_t chk = 0;
                    if (!removing && !fs_rights_parse(rights, &chk)) {
                        sys_puts(console_ep, "access: в правах допустимы только r, w, x и \"-\"\n");
                        continue;
                    }
                    int acl_rc = 0;
                    if (!acl_upsert_rc(console_ep, blk_ep, subj, path, rights, removing, &acl_rc)) {
                        // Отказ в доступе и "файл не записался" — разные вещи.
                        // Проверено на железе: ограниченный пользователь
                        // упирается именно в ПРАВА на /etc/acl (у него на
                        // /etc правила нет вовсе), и сообщение про "не
                        // записался" уводило в сторону.
                        if (acl_rc == VFS_ERR_ACCESS) {
                            sys_puts(console_ep, "access: отказано — правка /etc/acl требует прав на запись в /etc.\n");
                            sys_puts(console_ep, "  Менять политику вправе только привилегированный пользователь (уровень 3).\n");
                        } else {
                            sys_puts(console_ep, "access: не удалось записать /etc/acl\n");
                        }
                        continue;
                    }
                    seL4_SetMR(0, SYS_RELOAD_ACL);
                    seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 1));
                    int n = (int)(int32_t)seL4_GetMR(0);
                    sys_puts(console_ep, removing ? "Правило убрано. " : "Правило записано. ");
                    if (n >= 0) { sys_puts(console_ep, "Правил в силе: "); sys_putdec((seL4_Word)n); sys_puts(console_ep, "\n"); }
                    else sys_puts(console_ep, "НО перечитать не удалось — изменение вступит в силу после перезагрузки.\n");
                }
                else if (my_strcmp(a1, "pid") == 0) {
                    // Правило на процесс НЕ пишется в файл: pid живёт меньше
                    // файла, и запись осталась бы следующему, кто займёт тот
                    // же номер (ровно та ошибка, от которой мы уже чистим
                    // политику на всех путях завершения процесса).
                    char *pid_s = next_token(&cursor);
                    char *rights = next_token(&cursor);
                    char *path = next_token(&cursor);
                    int target = pid_s ? simple_atoi(pid_s) : 0;
                    uint8_t bits = 0;
                    if (!pid_s || !rights || target <= 0 || !fs_rights_parse(rights, &bits)) { sys_puts(console_ep, ACCESS_USAGE); continue; }
                    vfs_lock();
                    if (path) build_absolute_path(shm_base, path, 128);
                    seL4_SetMR(0, SYS_SET_FS_RULE);
                    seL4_SetMR(1, (seL4_Word)FS_SUBJ_PID);
                    seL4_SetMR(2, (seL4_Word)target);
                    seL4_SetMR(3, (seL4_Word)bits);
                    seL4_SetMR(4, path ? 1u : 0u);
                    seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 5));
                    int rc = (int)(int32_t)seL4_GetMR(0);
                    vfs_unlock();
                    if (rc == 0) sys_puts(console_ep, "Правило на процесс добавлено (до его завершения).\n");
                    else if (rc == -1) sys_puts(console_ep, "access: отказано — этот шелл сам ограничен и не привилегирован.\n");
                    else if (rc == -3) sys_puts(console_ep, "access: места под правила или пути больше нет.\n");
                    else sys_puts(console_ep, "access: неверные параметры.\n");
                }
                else if (my_strcmp(a1, "under") == 0 || my_strcmp(a1, "free") == 0) {
                    bool freeing = (a1[0] == 'f');
                    char *pid_s = next_token(&cursor);
                    int target = pid_s ? simple_atoi(pid_s) : 0;
                    if (target <= 0) { sys_puts(console_ep, ACCESS_USAGE); continue; }
                    seL4_Word word = 0, quota = 0, ram = 0;
                    if (!freeing) {
                        char *user_s = next_token(&cursor);
                        char *pflag  = next_token(&cursor);
                        char *kb_s   = next_token(&cursor);
                        char *ram_s  = next_token(&cursor);
                        int uid = user_s ? simple_atoi(user_s) : 0;
                        bool privileged = (pflag && pflag[0] == 'p');
                        // Необязательный четвёртый аргумент — предел на
                        // процесс в КИЛОБАЙТАХ (шаг 4). Привилегированному
                        // предел не ставится вовсе, см. драйвер.
                        if (kb_s) quota = (seL4_Word)simple_atoi(kb_s) * 1024u;
                        // Пятый аргумент — предел ОЗУ в КИЛОБАЙТАХ. Считает
                        // его root: процессу его память выделяет он, значит
                        // он же единственный, кто может её ограничить.
                        if (ram_s) ram = (seL4_Word)simple_atoi(ram_s) * 1024u;
                        // УРОВЕНЬ ЦЕЛИ СОХРАНЯЕМ. `access under` — про
                        // ФАЙЛОВОЕ принуждение, а не про полномочия; уровень
                        // меняют `users` (входом) и `exec -l` (при запуске).
                        // Без этой строки постановка под модель обнуляла бы
                        // уровень: шелл, поставленный под модель, терял бы
                        // право снять себя с неё — та же ловушка, что
                        // поймана регрессом у `access free` 2026-11-21.
                        seL4_SetMR(0, SYS_GET_FS_POLICY);
                        seL4_SetMR(1, (seL4_Word)target);
                        seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 2));
                        seL4_Word cur_level = (seL4_GetMR(0) >> FS_POLICY_SHIFT_LEVEL) & 0xFF;
                        word = fs_policy_make_word(privileged, uid, (int)cur_level);
                    }
                    seL4_SetMR(0, SYS_SET_FS_POLICY);
                    seL4_SetMR(1, (seL4_Word)target);
                    seL4_SetMR(2, word);
                    seL4_SetMR(3, quota);
                    seL4_SetMR(4, ram);
                    seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 5));
                    int rc = (int)(int32_t)seL4_GetMR(0);
                    if (rc == 0) show_fs_policy(console_ep, root_ep, target);
                    else if (rc == -1) sys_puts(console_ep, "access: отказано — этот шелл сам ограничен и не привилегирован.\n");
                    else sys_puts(console_ep, "access: неверные параметры либо страница политики недоступна.\n");
                }
                else {
                    int target = simple_atoi(a1);
                    if (target > 0) show_fs_policy(console_ep, root_ep, target);
                    else sys_puts(console_ep, ACCESS_USAGE);
                }
            }

            // === КОМАНДА TOUCH (Поддержка бесконечного числа аргументов) ===
            else if (my_strcmp(cmd_ptr, "echo") == 0) {
                if (!arg) { if (!is_piping) sys_puts(console_ep, "\n"); continue; }
                
                // Парсер перенаправления потока (ищем символ '>')
                char *redir = arg;
                while (*redir && *redir != '>') redir++;
                
                if (*redir == '>') {
                    *redir = '\0'; // Отрезаем строку текста
                    redir++;       // Сдвигаемся на начало пути к файлу

                    // ">>" — дописывание в конец вместо полной перезаписи.
                    // Вызов SYS_APPEND_FILE существовал и работал, но
                    // добраться до него из шелла было нечем: оператора не
                    // было, а `echo >` умеет только перезапись целиком.
                    bool append_mode = false;
                    if (*redir == '>') { append_mode = true; redir++; }

                    // Пропускаем пробелы после '>'
                    while (*redir == ' ') redir++;

                    // Убираем пробелы в конце самого текста (перед '>')
                    char *text_end = arg;
                    while (*text_end != '\0') text_end++;
                    text_end--;
                    while (text_end >= arg && *text_end == ' ') {
                        *text_end = '\0';
                        text_end--;
                    }

                    if (*redir == '\0') {
                        sys_puts(console_ep, append_mode ? "Parse error: expected file path after '>>'\n"
                                                         : "Parse error: expected file path after '>'\n");
                        continue;
                    }

                    // issuse.txt №55: путь назначения — ОДИН токен, а не
                    // "всё, что осталось после '>'". Раньше сюда шёл
                    // целиком остаток строки (с пробелами/лишними словами),
                    // и "echo hi > my file.txt" пыталось создать файл,
                    // буквально названный "my file.txt".
                    {
                        char *path_end = redir;
                        while (*path_end && *path_end != ' ') path_end++;
                        bool has_trailing = false;
                        if (*path_end == ' ') {
                            char *p = path_end;
                            while (*p == ' ') p++;
                            has_trailing = (*p != '\0');
                            *path_end = '\0';
                        }
                        if (has_trailing) {
                            sys_puts(console_ep, "echo: too many arguments after '>' (expected a single path)\n");
                            continue;
                        }
                    }

                    char *shm = shm_base;
                    char *path_ptr = shm;
                    char *text_ptr = shm + VFS_PAYLOAD_OFFSET; // содержимое — в области полезной нагрузки (см. platform.h)

                    build_absolute_path(path_ptr, redir, 128);
                    my_strlcpy(text_ptr, arg, SHM_TOTAL_SIZE - 128);
                    // Перевод строки в конце — как у обычного echo без
                    // перенаправления и как во всех привычных оболочках.
                    // Без него `echo a >> f; echo b >> f` даёт слипшееся
                    // "ab", и дописывание в журнал теряет смысл.
                    int text_len = my_strlen(text_ptr);
                    text_ptr[text_len++] = '\n';
                    text_ptr[text_len] = '\0';
                    seL4_CPtr target_ep = route_vfs_path(path_ptr, blk_ep, usb_storage_ep); // Milestone 9

                    vfs_lock();
                    // 121 = SYS_APPEND_FILE, 113 = SYS_WRITE_FILE. Если
                    // файла нет, дописывание само создаёт его (см.
                    // exfat_append_file), поэтому отдельной ветки не надо.
                    seL4_SetMR(0, append_mode ? 121 : 113);
                    seL4_SetMR(1, (seL4_Word)text_len);

                    seL4_MessageInfo_t msg = seL4_MessageInfo_new(0, 0, 0, 2); // 2 регистра передано
                    seL4_Call(target_ep, msg);
                    int ret_val = seL4_GetMR(0);
                    vfs_unlock();
                    if (ret_val != 0 && !vfs_reported_access_denied(ret_val, "echo")) {
                        sys_puts(console_ep, "Failed to write to file.\n");
                    }
                } else if (is_piping) {
                    sys_write(pipe_fd, arg);
                    sys_write(pipe_fd, "\n");
                    sys_pipe_wr_close(pipe_fd);
                } else {
                    // Обычный echo без перенаправления
                    sys_puts(console_ep, arg);
                    sys_puts(console_ep, "\n");
                }
            }

            else if (my_strcmp(cmd_ptr, "help") == 0) {
                // `help` — только имена, `help <команда>` — её аргументы и
                // пояснения. Одной строкой в 400 символов список читать было
                // нельзя, а печатать всё подробно — это экран текста на каждый
                // вызов. Таблица сгенерирована из MD/COMMANDS.md
                // (tools/gen_help.py), поэтому справка в системе и в
                // документации не могут разойтись.
                char *topic = arg;
                while (topic && *topic == ' ') topic++;
                if (topic && *topic) {
                    for (char *q = topic; *q; q++) if (*q == ' ') { *q = '\0'; break; }
                    int found = -1;
                    for (int i = 0; i < HELP_TABLE_N; i++)
                        if (my_strcmp(HELP_TABLE[i].name, topic) == 0) { found = i; break; }
                    if (found < 0) {
                        sys_puts(console_ep, "help: нет такой команды: ");
                        sys_puts(console_ep, topic);
                        sys_puts(console_ep, "\n  список команд — `help` без аргументов\n");
                    } else {
                        sys_puts(console_ep, HELP_TABLE[found].head);
                        sys_puts(console_ep, "\n");
                        sys_puts(console_ep, HELP_TABLE[found].text);
                    }
                } else {
                    // Имена в столбцы по 6: на 80-символьной консоли это
                    // девять строк вместо сплошной простыни.
                    char line[128];
                    int col = 0, len = 0;
                    line[0] = '\0';
                    for (int i = 0; i < HELP_TABLE_N; i++) {
                        int nlen = (int)my_strlen(HELP_TABLE[i].name);
                        for (int k = 0; k < nlen && len < 120; k++) line[len++] = HELP_TABLE[i].name[k];
                        for (int k = nlen; k < 13 && len < 120; k++) line[len++] = ' ';
                        if (++col == 6) {
                            line[len] = '\0';
                            sys_puts(console_ep, line); sys_puts(console_ep, "\n");
                            col = 0; len = 0; line[0] = '\0';
                        }
                    }
                    if (len > 0) { line[len] = '\0'; sys_puts(console_ep, line); sys_puts(console_ep, "\n"); }
                    sys_puts(console_ep, "Подробнее о команде: help <команда>. Права и пользователи: MD/ACCESS.md\n");
                }
            }

            else if (my_strcmp(cmd_ptr, "exit") == 0) {
                sys_puts(console_ep, "Exiting sandbox...\n");
                sys_exit(root_ep);
            }
            
            // ==========================================
            // НОВОЕ: ТРИГГЕРЫ АППАРАТНЫХ КРАШЕЙ // Краш-тест - удалить
            // ==========================================
            else if (my_strcmp(cmd_ptr, "crash_shell") == 0) {
                sys_puts(console_ep, "[SHELL] Initiating intentional Segfault (Null Pointer Dereference)...\n");
                volatile int* boom = (volatile int*)0x0;
                *boom = 0xDEAD; // Оболочка умрет на этой строке
            }

            else if (my_strcmp(cmd_ptr, "crash_disk") == 0) {
                sys_puts(console_ep, "[SHELL] Sending poison pill to blk_driver...\n");
                vfs_syscall(121, blk_ep); // Оправляем команду умереть
            }
            // ==========================================

            // По просьбе пользователя (2026-08-23): бывшие /sbin-команды,
            // теперь встроенные функции (см. run_*() выше) — не требуют
            // SYS_EXEC/спавна отдельного процесса. /sbin/tests/* НЕ сюда —
            // те остаются отдельными ELF, вызываются полным путём.
            else if (my_strcmp(cmd_ptr, "ls") == 0) {
                // Разбор флагов до пути: "ls -lh /root", "ls -l", "ls /root".
                // Флаги могут идти слитно ("-lh") — так их и набирают.
                seL4_Word ls_flags = 0;
                char *ls_path = nullptr;
                if (arg) {
                    char *cur = arg, *tok;
                    while ((tok = next_token(&cur)) != nullptr) {
                        if (tok[0] == '-' && tok[1] != '\0') {
                            for (int i = 1; tok[i]; i++) {
                                if (tok[i] == 'l') ls_flags |= 1u;
                                else if (tok[i] == 'h') ls_flags |= 2u;
                                else { sys_puts(console_ep, "ls: неизвестный флаг, поддерживаются -l и -h\n"); ls_flags = 0xFFFF; break; }
                            }
                            if (ls_flags == 0xFFFF) break;
                        } else if (!ls_path) ls_path = tok;
                    }
                    // "-h" без "-l" сам по себе ничего не меняет: короткий
                    // формат размеров не печатает. Включаем длинный, это
                    // очевидно ожидаемое поведение.
                    if (ls_flags == 2u) ls_flags = 3u;
                }
                if (ls_flags != 0xFFFF) run_ls(ls_path, blk_ep, usb_storage_ep, root_ep, ls_flags);
            }
            else if (my_strcmp(cmd_ptr, "cat") == 0) { run_cat(arg, blk_ep, usb_storage_ep); }
            else if (my_strcmp(cmd_ptr, "grep") == 0) { run_grep_file(arg, blk_ep, usb_storage_ep); }
            else if (my_strcmp(cmd_ptr, "cp") == 0) { run_cp(arg, blk_ep, usb_storage_ep); }
            else if (my_strcmp(cmd_ptr, "touch") == 0) { run_touch(arg, blk_ep, usb_storage_ep); }
            else if (my_strcmp(cmd_ptr, "mkdir") == 0) { run_mkdir(arg, blk_ep, usb_storage_ep); }
            else if (my_strcmp(cmd_ptr, "rm") == 0) { run_rm(arg, blk_ep, usb_storage_ep); }
            else if (my_strcmp(cmd_ptr, "mv") == 0) { run_mv(arg, blk_ep, usb_storage_ep); }
            else if (my_strcmp(cmd_ptr, "ps") == 0) { run_ps(root_ep); }
            else if (my_strcmp(cmd_ptr, "kill") == 0) { run_kill(arg, root_ep); }
            else if (my_strcmp(cmd_ptr, "top") == 0) { run_top(arg, root_ep, timer_ep); }
            else if (my_strcmp(cmd_ptr, "df") == 0) { run_df(arg, root_ep); }
            else if (my_strcmp(cmd_ptr, "fsck") == 0) { run_fsck(arg, blk_ep, usb_storage_ep); }
#ifdef PSYCH_FAULT_INJECT
            else if (my_strcmp(cmd_ptr, "fault") == 0) { run_fault(arg, root_ep); }
#endif
            else if (my_strcmp(cmd_ptr, "sync") == 0) { run_sync(arg, blk_ep, usb_storage_ep); }
            else if (my_strcmp(cmd_ptr, "free") == 0) { run_free(root_ep); }
            else if (my_strcmp(cmd_ptr, "balance") == 0) { run_balance(root_ep); }
            else if (my_strcmp(cmd_ptr, "reboot") == 0) { run_reboot(root_ep); }
            else if (my_strcmp(cmd_ptr, "usbreset") == 0) { run_pcie_reset(root_ep); }
            else if (my_strcmp(cmd_ptr, "taskset") == 0) { run_taskset(arg, root_ep); }
            else if (my_strcmp(cmd_ptr, "usb") == 0) { run_usb(root_ep); }

            // issuse.txt №58 — счётчики фаз SCSI были доступны ТОЛЬКО
            // logtest'у (cmd 125/126), а он пишет и на томе, смонтированном
            // только для чтения, не запускается вовсе. Между тем именно эти
            // числа различают две причины двукратного падения скорости
            // после горячего подключения: если удвоилось ЧИСЛО команд при
            // том же объёме — дело в дроблении (rmax), если выросло время
            // фазы данных при том же числе — в самой передаче.
            // Аргументы берём из arg, а НЕ из cmd_ptr: см. урок №56, к
            // этому месту cmd_ptr содержит одно слово.
            else if (my_strcmp(cmd_ptr, "scsi") == 0) {
                if (usb_storage_ep == 0) { sys_puts(console_ep, "scsi: usb_driver недоступен\n"); continue; }
                // БЕЗ vfs_lock(), и это ВАЖНО. Счётчики 125/126 живут в
                // регистрах сообщения и общей памяти не касаются вовсе, так
                // что защищать нечего. А цена ошибки высокая: 2026-11-08
                // первый же вызов `scsi reset` пришёл на usb_driver, который
                // как раз вставал, шелл заблокировался НАВСЕГДА — и, держа
                // при этом глобальный мьютекс, утащил за собой любую другую
                // VFS-команду, включая `df` по SD. Диагностическая команда
                // не должна уметь добивать систему. (vfs_lock() я скопировал
                // из logtest, где он осмыслен: тот рядом же пишет в SHM.)
                // Сам блокирующий вызов к вставшему драйверу этим не лечится
                // — см. issuse.txt №55, там причина и направление.
                if (arg && my_strcmp(arg, "reset") == 0) {
                    seL4_SetMR(0, 125);
                    seL4_Call(usb_storage_ep, seL4_MessageInfo_new(0, 0, 0, 1));
                    sys_puts(console_ep, "scsi: счётчики обнулены\n");
                    continue;
                }
                seL4_SetMR(0, 126);
                seL4_MessageInfo_t r = seL4_Call(usb_storage_ep, seL4_MessageInfo_new(0, 0, 0, 1));
                // Регистры забираем СРАЗУ и целиком: sys_puts сам делает
                // seL4_Call и затирает их (та же грабля, что в wifiprobe).
                seL4_Word n = seL4_MessageInfo_get_length(r);
                seL4_Word m[14];
                for (int i = 0; i < 14; i++) m[i] = (seL4_Word)i < n ? seL4_GetMR(i) : 0;
                if (n < 11) { sys_puts(console_ep, "scsi: драйвер не знает команды 126\n"); continue; }
                sys_puts(console_ep, "команд всего:      "); sys_putdec(m[0]);
                sys_puts(console_ep, "\nбайт всего:        "); sys_putdec(m[4]);
                sys_puts(console_ep, "\nмкс CBW/данные/CSW: "); sys_putdec(m[1]);
                sys_puts(console_ep, " / "); sys_putdec(m[2]);
                sys_puts(console_ep, " / "); sys_putdec(m[3]);
                sys_puts(console_ep, "\nчтений:            "); sys_putdec(m[5]);
                sys_puts(console_ep, ", байт "); sys_putdec(m[6]);
                sys_puts(console_ep, "\nзаписей:           "); sys_putdec(m[7]);
                sys_puts(console_ep, ", байт "); sys_putdec(m[8]);
                sys_puts(console_ep, "\nmax секторов за команду (чтение/запись): "); sys_putdec(m[9]);
                sys_puts(console_ep, " / "); sys_putdec(m[10]);
                sys_puts(console_ep, "\nпредел тома max_sectors_per_io: "); sys_putdec(m[11]);
                sys_puts(console_ep, "\n");
            }

            else if (my_strncmp(cmd_ptr, "./", 2) == 0) {
                // Пользователь ввел команду типа ./test.elf
                char* filename = cmd_ptr + 2; // Пропускаем "./"

                // issuse.txt №47: '&' раньше распознавался ТОЛЬКО в
                // builtin'е exec — здесь arg (всё, что после первого
                // пробела в командной строке) вообще не читался, поэтому
                // "./file &" всегда исполнялся синхронно, а сам "&" молча
                // терялся. Тот же разбор, что уже есть в exec (без
                // поддержки пайпа — конвейер справа от "./" не имеет
                // смысла тут, ./file и так не участвует в is_piping).
                bool run_in_background = false;
                if (arg) {
                    int alen = my_strlen(arg);
                    if (alen > 0 && arg[alen - 1] == '&') {
                        run_in_background = true;
                        arg[alen - 1] = '\0';
                        alen--;
                        while (alen > 0 && arg[alen - 1] == ' ') { arg[alen - 1] = '\0'; alen--; }
                    }
                }

                // --- НОВЫЙ БЛОК ПАРСИНГА ПУТЕЙ ---
                // Если в имени файла есть слеш (например, mnt/test.elf),
                // нам нужно извлечь только само имя (test.elf)
                char* pure_filename = filename;
                int len = my_strlen(filename);
                for (int i = len - 1; i >= 0; i--) {
                    if (filename[i] == '/') {
                        pure_filename = &filename[i + 1];
                        break;
                    }
                }
                
                // issuse.txt №30 — согласовано с MR-транспортом SYS_EXEC
                // (см. main.cpp/shell.cpp комментарии у issuse.txt №30).
                char safe_name[192] = {0};
                my_strncpy(safe_name, pure_filename, 191);

                // Упаковываем строку прямо в регистры процессора!
                seL4_SetMR(0, 100); // 100 = SYS_EXEC
                uint64_t* name_ptr = (uint64_t*)safe_name;
                for (int i = 0; i < 24; i++) {
                    seL4_SetMR(i + 1, name_ptr[i]);
                }
                
                seL4_MessageInfo_t msg = seL4_MessageInfo_new(0, 0, 0, 25);
                seL4_Call(root_ep, msg);

                int pid = (int)seL4_GetMR(0);
                if (pid > 0) {
                    // С новым мультиплексором в uart_driver, гонки больше нет.
                    // Можно выводить частями.
                    sys_puts(console_ep, "Spawned process with PID: ");
                    char buf[16]; int temp = pid, j = 0;
                    if (temp == 0) buf[j++] = '0';
                    while(temp > 0) { buf[j++] = (temp % 10) + '0'; temp /= 10; }
                    while(j > 0) { char c[2] = {buf[--j], 0}; sys_puts(console_ep, c); }

                    if (run_in_background) {
                        sys_puts(console_ep, "\n[Running in background] TTY retained by parent.\n");
                    } else {
                        sys_puts(console_ep, "\nParent sleeping, handing over TTY...\n");
                        sys_wait(root_ep, pid);
                        sys_puts(console_ep, "\nChild exited. Parent taking back TTY.\n");
                    }
                } else if (pid == -1) {
                    sys_puts(console_ep, "[SHELL] Error: File not found on disk.\n");
                } else if (pid == -2) {
                    sys_puts(console_ep, "[SHELL] Error: Invalid ELF format.\n");
                } else {
                    sys_puts(console_ep, "[SHELL] Error: Spawn failed.\n");
                }
            } 
            else {
                // Фаза A (см. ROADMAP.md): не встроенная команда шелла —
                // пробуем /sbin/<cmd>.elf (ps/kill/taskset/top/balance/ls/
                // cat/touch/rm/mv/mkdir, см. src/sbin/). issuse.txt: пайпинг
                // для ЛЕВОЙ части теперь поддержан — если is_piping, шлём
                // root'у ещё и pipe_id (MR17), тот минтит FD1 (stdout) этого
                // процесса прямо на пайп (см. spawn_process/stdout_pipe_id в
                // main.cpp) — sys_write(1,...) внутри /sbin-утилиты (см.
                // h/sys_client.h) уже общий по FD, менять её код не нужно.
                // issuse.txt №47: '&' раньше распознавался ТОЛЬКО в
                // builtin'е exec — здесь буквальный "&" уходил как
                // мусорный аргумент внутрь exec_payload, а команда всё
                // равно исполнялась синхронно (sys_wait ниже, безусловно).
                // При активном пайпе фон не поддерживаем — синхронизация
                // "закрыть writer-конец пайпа после завершения левой
                // части" рассчитана на то, что левая часть уже завершена
                // к этому моменту.
                bool run_in_background = false;
                if (arg && !is_piping) {
                    int alen = my_strlen(arg);
                    if (alen > 0 && arg[alen - 1] == '&') {
                        run_in_background = true;
                        arg[alen - 1] = '\0';
                        alen--;
                        while (alen > 0 && arg[alen - 1] == ' ') { arg[alen - 1] = '\0'; alen--; }
                    }
                }

                char sbin_path[64] = {0};
                int plen = my_strlcpy(sbin_path, "/sbin/", sizeof(sbin_path));
                plen += my_strlcpy(sbin_path + plen, cmd_ptr, sizeof(sbin_path) - plen);
                my_strlcpy(sbin_path + plen, ".elf", sizeof(sbin_path) - plen);

                // issuse.txt №30 (расследование, найдено на живом железе):
                // было exec_payload[64] — "/sbin/<cmd>.elf " (обычно
                // 15-20 байт) уже съедал треть бюджета, реальный лимит на
                // САМ аргумент был ~40-48 символов. `touch /root/<51 a>`
                // создавал файл КОРОЧЕ на 10 символов — молча, без единой
                // ошибки. Расширено до 192 байт (=24 регистра MR1-24 ниже,
                // см. согласованное расширение в main.cpp SYS_EXEC/
                // spawn_process() STARTUP PAYLOAD — реальный итоговый
                // предел там, 127 символов на сам аргумент).
                char exec_payload[192] = {0};
                int elen = my_strlcpy(exec_payload, sbin_path, sizeof(exec_payload));
                if (arg && arg[0] != '\0' && elen + 1 < (int)sizeof(exec_payload)) {
                    exec_payload[elen] = ' ';
                    my_strlcpy(exec_payload + elen + 1, arg, sizeof(exec_payload) - elen - 1);
                }

                // Передаём текущий cwd через MR25-32 (сдвинуто с MR9-16
                // после расширения exec_payload выше, см. EXEC_CWD_MSG_SLOT
                // в common.h — та константа про ДРУГОЙ, персистентный
                // буфер ребёнка, эта нумерация локальна для этого одного
                // сырого вызова) — /sbin-утилиты резолвят относительные
                // пути сами (см. h/sys_client.h/build_absolute_path), как
                // раньше делал сам шелл для ls/cat/touch/rm/mv. НЕ через
                // общую VFS SHM — найдено на живом железе, что
                // load_elf_from_disk() (main.cpp) читает файл через ту же
                // физическую страницу и затирает записанный туда cwd
                // ДО того, как ребёнок успевает его прочитать.
                char cwd_payload[64] = {0};
                my_strlcpy(cwd_payload, current_working_dir, sizeof(cwd_payload));

                seL4_SetMR(0, 100); // SYS_EXEC
                uint64_t* name_ptr = (uint64_t*)exec_payload;
                for (int i = 0; i < 24; i++) seL4_SetMR(i + 1, name_ptr[i]);
                uint64_t* cwd_ptr = (uint64_t*)cwd_payload;
                for (int i = 0; i < 8; i++) seL4_SetMR(i + 25, cwd_ptr[i]);
                // pipe_id выставляем ВСЕГДА: длина теперь постоянная (42), и
                // root читает MR33 безусловно. -1 = конвейера нет.
                seL4_SetMR(33, is_piping ? (seL4_Word)pipe_id : (seL4_Word)-1);
                for (int i = 34; i < EXEC_MR_FLAGS_MAGIC; i++) seL4_SetMR(i, 0);
                // Утилита по имени полномочий не просит: умолчание самое
                // низкое. Понадобится админская — запускают явно через
                // `exec -l 3 /sbin/<имя>.elf`.
                seL4_SetMR(EXEC_MR_FLAGS_MAGIC, EXEC_FLAGS_MAGIC);
                seL4_SetMR(EXEC_MR_FLAGS, 0);
                seL4_SetMR(EXEC_MR_LEVEL, FS_LEVEL_MIN);
                int exec_msg_len = EXEC_MSG_LEN_FLAGS;
                seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, exec_msg_len));

                int pid = (int)seL4_GetMR(0);
                if (pid > 0) {
                    if (run_in_background) {
                        sys_puts(console_ep, "[Running in background] TTY retained by parent.\n");
                    } else {
                        sys_wait(root_ep, pid);
                    }
                } else {
                    sys_puts(console_ep, "Unknown command. Type 'help'.\n");
                }
                // Спавн не удался ИЛИ команда уже отработала — в обоих
                // случаях сигналим EOF правой части (grep), иначе она
                // зависнет в ожидании данных навсегда (см. sys_pipe_wr_close).
                if (is_piping) sys_pipe_wr_close(pipe_fd);
            }

            // issuse.txt №46: раньше write-конец пайпа закрывали только
            // echo/help и /sbin-диспетчер (см. их собственные
            // sys_pipe_wr_close выше) — для всех остальных builtin'ов
            // (pwd/date/history/ping/wifi status/cd/exec/./file/shm/...)
            // читающий grep никогда не получал EOF, и shell вис в
            // sys_wait на правую часть навсегда. Все ветки диспетчера
            // выше исполняются СИНХРОННО до этой точки (ни одна не
            // возвращает управление раньше своего завершения), поэтому
            // безусловное закрытие здесь корректно закрывает трубу ровно
            // после того, как левая часть реально закончила работу.
            // SYS_PIPE_WR_CLOSE идемпотентен (main.cpp, case 24) — это НЕ
            // ломает echo/help/exec-диспетчер, которые уже закрыли её
            // сами чуть выше.
            if (is_piping) sys_pipe_wr_close(pipe_fd);

            // --- ПРАВАЯ ЧАСТЬ КОНВЕЙЕРА ---
            if (is_piping) {
                char *arg2 = cmd2;
                while (*arg2 && *arg2 != ' ') arg2++;
                if (*arg2 == ' ') { *arg2 = '\0'; arg2++; while (*arg2 == ' ') arg2++; } else { arg2 = nullptr; }
                // issuse.txt №58: паттерн из одних пробелов ("grep " с
                // хвостовым пробелом и без ничего после) раньше давал
                // непустой указатель на "" — пустой needle в my_strstr()
                // совпадает с любой строкой. Это то же самое "нет паттерна",
                // что и вызов вообще без аргумента.
                if (arg2 && *arg2 == '\0') arg2 = nullptr;

                if (my_strcmp(cmd2, "grep") == 0) {
                    if (arg2) {
                        // К этому моменту левая часть конвейера уже
                        // полностью завершилась (см. sys_wait внутри
                        // /sbin-диспетчера выше) и writer-конец пайпа уже
                        // закрыт — весь вывод и EOF уже лежат в пайпе.
                        // Отдельный поток тут не нужен архитектурно (не
                        // только из-за бага SYS_CLONE, см. комментарий у
                        // run_grep_filter()) — просто зовём как функцию.
                        run_grep_filter(pipe_fd, arg2);
                    } else {
                        sys_puts(console_ep, "grep: usage: grep <pattern>\n");
                    }
                } else {
                    sys_puts(console_ep, "Microkernel Pipe currently supports 'grep' on the right side.\n");
                }

                // ИСПРАВЛЕНО: Ждем завершения дочерних процессов с помощью sys_wait
                // Это надежнее, чем глобальный флаг.
                if (left_pid != -1) sys_wait(root_ep, left_pid);

                sys_pipe_close(pipe_fd);
            }
        }
    }

    return 0;
}