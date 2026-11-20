#include <sel4/sel4.h>
#include "h/common.h"
#include "h/driver_state.h"
#include "h/platform.h"

static inline seL4_IPCBuffer* get_local_ipc() {
    seL4_Word tls_addr;
    // Добавлена буква 'ro'. crt0 не мог его стереть!
    asm volatile("mrs %0, tpidrro_el0" : "=r"(tls_addr));
    return (seL4_IPCBuffer*)(tls_addr - 1024);
}

void __assert_fail(const char *assertion, const char *file, int line, const char *function) { while(1); }

// ARM generic timer (CNTVCT_EL0/CNTFRQ_EL0) — читается напрямую из EL0,
// без MMIO/device-frame (заменяет PL031, см. ROADMAP.md Фаза 3.1; подробности
// про EXPORT_*_USER этой сборки ядра — см. hw_timer.cpp).
static inline uint64_t read_cntvct() {
    uint64_t val;
    asm volatile("mrs %0, cntvct_el0" : "=r"(val));
    return val;
}

static inline uint64_t read_cntfrq() {
    uint64_t val;
    asm volatile("mrs %0, cntfrq_el0" : "=r"(val));
    return val;
}

// Физический таймер (CNTP_CTL_EL0/CNTP_CVAL_EL0, PPI 30 non-secure) — Фаза
// 4.5, см. platform.h/PLAT_TIMER_IRQ и easy-settings.cmake/
// KernelArmExportPTMRUser. Даёт настоящий IRQ по дедлайну вместо busy-poll
// SYS_GET_TIME (см. sys_sleep() в shell.cpp — теперь блокирующий IPC-вызов,
// а не клиентский цикл). Условие СNTP (CNTPCT_EL0 >= CNTP_CVAL_EL0) —
// сравнение с ФИЗИЧЕСКИМ счётчиком, а не CNTVCT; но ARM_HYP выключен (нет
// гипервизора, который выставлял бы CNTVOFF != 0), поэтому CNTVCT_EL0 ==
// CNTPCT_EL0 здесь всегда — используем уже читаемый read_cntvct() вместо
// того, чтобы просить отдельный EXPORT_PCNT_USER только ради дедлайна.
static inline void write_cntp_cval(uint64_t val) {
    asm volatile("msr cntp_cval_el0, %0" :: "r"(val));
}
static inline void write_cntp_ctl(uint64_t val) {
    asm volatile("msr cntp_ctl_el0, %0" :: "r"(val));
}
constexpr uint64_t CNTP_CTL_ENABLE = 1u; // бит 0: включить; бит 1 (IMASK) оставляем 0 — не маскируем

// Фаза 4.5 (см. ROADMAP.md/net_driver.cpp): физический таймер — ЕДИНСТВЕННЫЙ
// аппаратный ресурс (один компаратор), а нужд у нас МНОГО — до
// MAX_PENDING_SLEEPS одновременных отложенных sleep(ms) от РАЗНЫХ процессов
// (шелл, root, кто угодно ещё) И периодический heartbeat для net_driver.
// ИСПРАВЛЕНО (issuse.txt): раньше был только ОДИН слот отложенного sleep на
// весь timer_driver — второй одновременный запрос получал мгновенный отказ
// (-1) вместо ожидания, а shell.cpp это код возврата не проверял и
// "проматывал" заявленный таймаут почти мгновенно, из-за чего живой,
// здоровый net_driver иногда убивался по ложной тревоге. Компаратор всё ещё
// один физический (CNTP_CVAL_EL0) — взводим его на БЛИЖАЙШИЙ дедлайн среди
// ВСЕХ слотов + heartbeat (software timer wheel, тот же приём, что hrtimer в
// Linux, просто на N таймеров вместо 2).
constexpr int MAX_PENDING_SLEEPS = 8;
// owner_pid — badge вызывающего (см. main.cpp: timer_ep минтится с badge=pid
// для обычных клиентов) — нужен для SYS_CANCEL_PENDING_FOR_PID (issuse.txt):
// если владелец слота убит/восстановлен watchdog'ом ДО того, как физический
// дедлайн реально наступил, root просит отбросить слот молча (без
// seL4_Send — отвечать уже некому, TCB не существует).
struct PendingSleep { bool active; uint64_t deadline; int owner_pid; };

static void rearm_timer(const PendingSleep* sleeps, int n,
                        bool heartbeat_enabled, uint64_t next_heartbeat_deadline,
                        // Тик heartbeat-watchdog'а root'а — СОБСТВЕННЫЙ
                        // дедлайн, независимый от подписки net_driver'а на
                        // heartbeat. Раньше единственным периодическим
                        // событием здесь был heartbeat, который включается
                        // только когда net_driver на него подпишется —
                        // вешать на такую подписку работоспособность
                        // сторожа всей системы нельзя (см. common.h/
                        // ROOT_WATCHDOG_TICK_BADGE: ровно такая скрытая
                        // связанность и оставила watchdog немым на живом
                        // железе).
                        bool wd_tick_enabled = false, uint64_t next_wd_tick_deadline = 0) {
    bool have_deadline = false;
    uint64_t next = 0;
    for (int i = 0; i < n; i++) {
        if (sleeps[i].active && (!have_deadline || sleeps[i].deadline < next)) {
            next = sleeps[i].deadline;
            have_deadline = true;
        }
    }
    if (heartbeat_enabled && (!have_deadline || next_heartbeat_deadline < next)) {
        next = next_heartbeat_deadline;
        have_deadline = true;
    }
    if (wd_tick_enabled && (!have_deadline || next_wd_tick_deadline < next)) {
        next = next_wd_tick_deadline;
        have_deadline = true;
    }
    if (have_deadline) {
        write_cntp_cval(next);
        write_cntp_ctl(CNTP_CTL_ENABLE);
    } else {
        write_cntp_ctl(0); // нечего ждать — не держим таймер взведённым попусту
    }
}

// Термодатчик AVS RO thermal (см. platform.h) — единственный MMIO-регистр,
// который этому процессу реально нужен, поэтому не заводим под него
// отдельный драйвер: та же экономия, что и с ARM generic timer выше —
// один регистр статуса, ни DMA, ни IRQ, ни инициализации.
static bool read_cpu_temp_mC(int32_t *out_mC) {
    volatile uint32_t *status = (volatile uint32_t*)(PLAT_AVS_VADDR + AVS_RO_TEMP_STATUS_OFFSET);
    uint32_t val = *status;
    if (!(val & AVS_RO_TEMP_STATUS_VALID_MSK)) return false;
    int32_t raw = (int32_t)(val & AVS_RO_TEMP_STATUS_DATA_MSK);
    *out_mC = AVS_TEMP_SLOPE_MC * raw + AVS_TEMP_OFFSET_MC;
    return true;
}

// ========================================================
// VideoCore mailbox (Фаза 4.6, расследование DVFS — см. ROADMAP.md).
// Диагностика по команде шелла "mboxprobe" (SYS_MBOX_PROBE), не часть
// обычного цикла таймера. Перенос sys_puts/sys_puthex32 — по образцу
// wifi_driver.cpp (там же дублируются те же две функции, не общий
// заголовок — драйверы этого проекта намеренно не шарят рантайм-хелперы
// друг с другом, только регистровые константы в platform.h).
// ========================================================
static void sys_puts(seL4_CPtr console_ep, const char *str) {
    seL4_IPCBuffer *ipc = get_local_ipc();
    int len = 0; while (str[len]) len++;
    int offset = 0;
    while (offset < len) {
        int chunk = len - offset;
        if (chunk > 100) chunk = 100;
        ipc->msg[0] = 8; // SYS_PUTS
        for (int i = 0; i < chunk; i++) ipc->msg[i + 1] = str[offset + i];
        seL4_Call(console_ep, seL4_MessageInfo_new(0, 0, 0, chunk + 1));
        offset += chunk;
    }
}

static void sys_puthex32(seL4_CPtr console_ep, const char* label, uint32_t val) {
    sys_puts(console_ep, label);
    char buf[11];
    buf[0] = '0'; buf[1] = 'x';
    for (int i = 0; i < 8; i++) buf[2 + i] = "0123456789abcdef"[(val >> ((7 - i) * 4)) & 0xF];
    buf[10] = 0;
    sys_puts(console_ep, buf);
    sys_puts(console_ep, "\n");
}

static void sys_putdec_local(seL4_CPtr console_ep, int val) {
    char buf[12];
    int i = 11;
    buf[i--] = '\0';
    bool neg = val < 0;
    unsigned int uval = neg ? (unsigned int)(-val) : (unsigned int)val;
    do { buf[i--] = '0' + (uval % 10); uval /= 10; } while (uval != 0);
    if (neg) buf[i--] = '-';
    sys_puts(console_ep, &buf[i + 1]);
}

static volatile uint32_t *g_mbox_buf = nullptr;   // PLAT_MBOX_BUF_VADDR, некэшируемый, 4KB
static uint32_t g_mbox_buf_paddr = 0;

// Фаза 7 (DVFS) — состояние губернатора частоты ARM-ядер, см. mbox_probe()
// выше по поводу того, почему mailbox теперь реально отвечает. g_cpufreq_available
// остаётся false (feature просто молчит, без падения), если GET_MIN/MAX_CLOCK_RATE
// не ответили на старте — тот же принцип "мягкой деградации", что и у прочих
// диагностических возможностей этого файла (термодатчик, mboxprobe).
static bool     g_cpufreq_available = false;
static uint32_t g_cpufreq_min_hz    = 0;
static uint32_t g_cpufreq_max_hz    = 0;
static bool     g_cpufreq_is_low    = false; // текущее состояние губернатора (гистерезис, см. SYS_CPUFREQ_GOVERNOR_TICK)

// Фаза 5 плана "Сигналы драйверам" (опционально, последняя фаза,
// проведена только "для единообразия" — см. план). timer_driver —
// ЕДИНСТВЕННЫЙ источник SYS_SLEEP_MS/heartbeat для ВСЕЙ системы,
// включая heartbeat-watchdog Фазы 3b (blk/net/wifi/usb теряют СВОЙ
// собственный тик, если timer_driver стоит) — STOP здесь реально
// опасен, НЕ ищем случая его применять. Гейтит: (1) НОВЫЕ SYS_SLEEP_MS
// (немедленный отказ вместо регистрации), (2) периодическую сигнализацию
// heartbeat'а net/wifi/blk/usb (включая новый liveness-тик blk_driver'а,
// Фаза 3b) — уже ЗАРЕГИСТРИРОВАННЫЕ pending-sleep'ы, SYS_GET_TIME/
// SYS_GET_UPTIME/SYS_GET_TEMP/SYS_MBOX_PROBE/SYS_SET_TIME_OFFSET и
// подписка (SYS_TIMER_HEARTBEAT_SUBSCRIBE) продолжают работать как
// обычно — иначе STOP сломал бы и мой же Фазы-3b watchdog-скан (он сам
// зовёт SYS_GET_UPTIME) заодно с `date`/`uptime`/`temp` в шелле, что уже
// перебор для функции, которую и так не рекомендуется использовать.
static bool g_timer_stopped = false;

static inline uint32_t mbox_reg_read(uintptr_t off) { return *(volatile uint32_t*)(PLAT_MBOX_VADDR + off); }
static inline void mbox_reg_write(uintptr_t off, uint32_t val) { *(volatile uint32_t*)(PLAT_MBOX_VADDR + off) = val; }

// issuse.txt №73/№75 — аппаратный watchdog PM_WDOG/PM_RSTC (последний
// рубеж, живёт в кремнии — см. подробный разбор в issuse.txt/памяти
// сессии: JTAG живьём поймал cpu0, зависший на PCIe-транзакции
// НАСТОЛЬКО жёстко, что даже отладочный halt-запрос не проходил;
// программный heartbeat-watchdog (WATCHDOG_TIMEOUT_MS в main.cpp) в
// такой ситуации бесполезен — сам root, зависящий от того же cpu0, тоже
// не может ничего восстановить). Регистры/пароль/тики сверены с рабочим
// драйвером того же чипа — /home/nikita/u-boot/drivers/watchdog/
// bcm2835_wdt.c. Взводится ЗАНОВО на каждом heartbeat-тике (см. main
// loop ниже) — независимо от того, чем заняты остальные драйверы
// (timer_driver ни от кого не ждёт), поэтому легитимно долгие операции
// (wifi scan/connect) никак не мешают: таймаут одного взвода (12с,
// platform.h/PM_WDOG_TIMEOUT_MS) отсчитывается заново от ПОСЛЕДНЕГО
// кормления, а не от начала какой-либо операции. Если cpu0 застрянет
// НАСТОЛЬКО, что даже timer_driver перестанет исполняться, — кормление
// прекратится, и через ~12с чип аппаратно перезагрузит всю плату сам,
// без участия ЛЮБОГО софта.
static inline uint32_t pm_reg_read(uintptr_t off) { return *(volatile uint32_t*)(PLAT_PM_VADDR + off); }
static inline void pm_reg_write(uintptr_t off, uint32_t val) { *(volatile uint32_t*)(PLAT_PM_VADDR + off) = val; }

static void pm_watchdog_kick_ticks(uint32_t ticks) {
    if (ticks > PM_WDOG_MAX_TICKS) ticks = PM_WDOG_MAX_TICKS;
    pm_reg_write(PM_WDOG_OFFSET, PM_PASSWORD | ticks);
    uint32_t cur = pm_reg_read(PM_RSTC_OFFSET);
    pm_reg_write(PM_RSTC_OFFSET, PM_PASSWORD | (cur & PM_RSTC_WRCFG_CLR) | PM_RSTC_WRCFG_FULL_RESET);
}

static void pm_watchdog_kick(uint32_t timeout_ms) {
    uint64_t ticks64 = ((uint64_t)timeout_ms << 16) / 1000;
    uint32_t ticks = (ticks64 > PM_WDOG_MAX_TICKS) ? PM_WDOG_MAX_TICKS : (uint32_t)ticks64;
    pm_watchdog_kick_ticks(ticks);
}

// issuse.txt №75 (доп.) — жёсткий reboot по требованию (см. SYS_REBOOT/
// common.h): 10 тиков (~150мкс, тот же приём, что bcm2835_wdt_expire_now()
// в bcm2835_wdt.c) вместо обычных 12с — плата перезагружается почти
// мгновенно вместо ожидания полного таймаута.
static void pm_watchdog_expire_now() {
    pm_watchdog_kick_ticks(10);
}

// Один запрос-ответ по property-channel, честный wall-clock таймаут (тот же
// приём, что и EMMC/Wi-Fi busy-wait в blk_driver.cpp/wifi_driver.cpp — см.
// ROADMAP.md 4.5 про честные таймауты вместо счётчика итераций; здесь
// оставлен счётчик итераций, т.к. это разовый диагностический пробник, а
// не рабочий путь с требованиями к времени).
static bool mbox_call(uint32_t bus_addr, int timeout_iters) {
    int i = 0;
    // Слить чужие "залежавшиеся" ответы из входящей очереди (mail0) перед
    // отправкой — тот же порядок действий, что в референсном U-Boot
    // bcm2835_mbox_call_raw(), на случай если VC что-то оставил во входящей
    // очереди ещё во время работы самого U-Boot.
    while (!(mbox_reg_read(MBOX_MAIL0_STATUS_OFFSET) & MBOX_STATUS_EMPTY)) {
        (void)mbox_reg_read(MBOX_READ_OFFSET);
        if (++i > timeout_iters) return false;
    }

    i = 0;
    // Проверяем именно mail1_status (очередь ARM -> VC), а не mail0_status —
    // см. комментарий у MBOX_MAIL1_STATUS_OFFSET в platform.h.
    while (mbox_reg_read(MBOX_MAIL1_STATUS_OFFSET) & MBOX_STATUS_FULL) {
        if (++i > timeout_iters) return false;
    }
    mbox_reg_write(MBOX_WRITE_OFFSET, bus_addr);

    i = 0;
    while (true) {
        while (mbox_reg_read(MBOX_MAIL0_STATUS_OFFSET) & MBOX_STATUS_EMPTY) {
            if (++i > timeout_iters) return false;
        }
        uint32_t resp = mbox_reg_read(MBOX_READ_OFFSET);
        if ((resp & 0xF) == MBOX_CHANNEL_PROP) {
            return (resp & ~0xFu) == (bus_addr & ~0xFu);
        }
        // Ответ на чужой канал — не наш, продолжаем ждать (тот же класс
        // ситуации, что и рассинхронизация reqid в wifi_driver.cpp
        // wifi_ioctl() — не считаем это фатальным сразу).
        if (++i > timeout_iters) return false;
    }
}

// Не известно заранее (см. ROADMAP.md 4.6), какая трансляция ARM
// physical -> VC bus address нужна на этой связке прошивки/loader'а —
// предыдущая попытка (смена тактовой PL011) не отвечала вообще, и не ясно,
// был ли неправильно сформирован именно адрес, или mailbox мёртв целиком.
// Пробуем по очереди самые распространённые варианты (см. классические
// bare-metal Raspberry Pi мануалы) одним и тем же безобидным тегом
// (GET_FIRMWARE_REVISION — не зависит от clock-специфики предыдущей
// попытки) — это и есть "timeboxed" эксперимент из плана сессии.
struct MboxAddrVariant { uint32_t or_mask; const char *name; };
static const MboxAddrVariant kMboxAddrVariants[] = {
    { 0x00000000u, "raw ARM physical (без bus-смещения)" },
    { 0xC0000000u, "L2-cached alias (+0xC0000000)" },
    { 0x40000000u, "L1-only alias (+0x40000000)" },
    { 0x80000000u, "L2-coherent alias (+0x80000000)" },
};
constexpr int kMboxAddrVariantCount = sizeof(kMboxAddrVariants) / sizeof(kMboxAddrVariants[0]);

// Возвращает индекс сработавшего варианта (см. kMboxAddrVariants) или -1,
// если mailbox не ответил ни на один из них — тогда, по плану сессии,
// 4.6 фиксируется как принятая деградация, а не откладывается на "попробовать
// ещё вариант адреса" до бесконечности.
static int mbox_probe(seL4_CPtr console_ep) {
    if (g_mbox_buf == nullptr || g_mbox_buf_paddr == 0) {
        sys_puts(console_ep, "[MBOX] буфер не замаплен (BOOT_MBOX_BUF_PADDR == 0) — пропускаем\n");
        return -1;
    }

    // Диагностика: буфер обязан физически лежать ниже 1ГиБ (0x40000000) —
    // см. комментарий у low_untyped в main.cpp. Печатаем всегда, вне
    // зависимости от результата, чтобы при следующей неудаче сразу было
    // видно, актуальна ли ещё эта гипотеза.
    sys_puthex32(console_ep, "[MBOX] буфер физически по адресу ", g_mbox_buf_paddr);

    for (int v = 0; v < kMboxAddrVariantCount; v++) {
        // Формируем property-tag запрос заново перед КАЖДОЙ попыткой — GPU
        // мог что-то дописать в буфер при предыдущей неудачной попытке.
        g_mbox_buf[0] = 7 * 4;                          // общий размер буфера в байтах (7 слов)
        g_mbox_buf[1] = MBOX_CODE_REQUEST;
        g_mbox_buf[2] = MBOX_TAG_GET_FIRMWARE_REVISION; // tag id
        g_mbox_buf[3] = 4;                               // размер буфера значения (байт)
        g_mbox_buf[4] = 0;                                // request/response indicator (0 = запрос)
        g_mbox_buf[5] = 0;                                // значение (заполнит VC)
        g_mbox_buf[6] = MBOX_TAG_LAST;

        uint32_t bus_addr = (g_mbox_buf_paddr & ~0xFu) | kMboxAddrVariants[v].or_mask | MBOX_CHANNEL_PROP;
        // Низкие 4 бита канала не должны портить старшие адресные биты —
        // маска варианта задаёт только ВЕРХНИЕ биты, поэтому OR, а не сложение.

        sys_puts(console_ep, "[MBOX] пробуем: ");
        sys_puts(console_ep, kMboxAddrVariants[v].name);
        sys_puts(console_ep, " ...\n");

        if (mbox_call(bus_addr, 2000000) && g_mbox_buf[1] == MBOX_CODE_RESPONSE_SUCCESS) {
            sys_puts(console_ep, "[MBOX] ОТВЕТИЛ: ");
            sys_puts(console_ep, kMboxAddrVariants[v].name);
            sys_puts(console_ep, "\n");
            sys_puthex32(console_ep, "[MBOX] firmware revision = ", g_mbox_buf[5]);
            return v;
        }
    }
    sys_puts(console_ep, "[MBOX] не ответил ни на один вариант адреса — см. ROADMAP.md 4.6 (возможная деградация)\n");
    return -1;
}

// ========================================================
// Фаза 7 (DVFS) — чтение/установка частоты ARM-ядер через тот же property-tag
// канал, что и mbox_probe() выше, но уже без перебора вариантов bus-адреса —
// на живом железе подтверждено (см. platform.h), что нужен ровно один вариант
// (raw ARM physical, без смещения).
// ========================================================
static inline uint32_t mbox_bus_addr() {
    return (g_mbox_buf_paddr & ~0xFu) | MBOX_CHANNEL_PROP;
}

// Общий по форме для GET_CLOCK_RATE/GET_MIN_CLOCK_RATE/GET_MAX_CLOCK_RATE —
// у всех трёх одинаковый layout (запрос: только clock_id, ответ: clock_id + Hz).
static bool mbox_clock_query(uint32_t tag_id, uint32_t clock_id, uint32_t *out_hz) {
    if (g_mbox_buf == nullptr || g_mbox_buf_paddr == 0) return false;
    g_mbox_buf[0] = 8 * 4;
    g_mbox_buf[1] = MBOX_CODE_REQUEST;
    g_mbox_buf[2] = tag_id;
    g_mbox_buf[3] = 8; // val_buf_size: ответ — 2 слова (clock_id + Hz)
    g_mbox_buf[4] = 4; // val_len (запрос): 1 слово (clock_id)
    g_mbox_buf[5] = clock_id;
    g_mbox_buf[6] = 0;
    g_mbox_buf[7] = MBOX_TAG_LAST;
    if (!mbox_call(mbox_bus_addr(), 2000000)) return false;
    if (g_mbox_buf[1] != MBOX_CODE_RESPONSE_SUCCESS) return false;
    *out_hz = g_mbox_buf[6];
    return true;
}

static bool mbox_set_clock_rate(uint32_t clock_id, uint32_t hz, uint32_t *out_hz) {
    if (g_mbox_buf == nullptr || g_mbox_buf_paddr == 0) return false;
    g_mbox_buf[0] = 9 * 4;
    g_mbox_buf[1] = MBOX_CODE_REQUEST;
    g_mbox_buf[2] = MBOX_TAG_SET_CLOCK_RATE;
    g_mbox_buf[3] = 12; // val_buf_size: запрос (3 слова) больше ответа (2 слова)
    g_mbox_buf[4] = 12; // val_len (запрос): clock_id + Hz + skip_setting_turbo
    g_mbox_buf[5] = clock_id;
    g_mbox_buf[6] = hz;
    g_mbox_buf[7] = 0; // skip_setting_turbo=0 — прошивка сама подстроит напряжение под частоту
    g_mbox_buf[8] = MBOX_TAG_LAST;
    if (!mbox_call(mbox_bus_addr(), 2000000)) return false;
    if (g_mbox_buf[1] != MBOX_CODE_RESPONSE_SUCCESS) return false;
    *out_hz = g_mbox_buf[6];
    return true;
}

// ========================================================
// Фаза 7 (продолжение) — энергодомены VideoCore (HDMI/камера/видеокодек/3D),
// см. platform.h про MBOX_TAG_*_DOMAIN_STATE. И GET, и SET шлют ПОЛНЫЙ
// 8-байтовый пакет {domain, state} — сверено с Linux (rpi_firmware_property()
// вызывается с sizeof(packet)=8 в обоих случаях, не только для SET).
// ========================================================
static bool mbox_get_domain_state(uint32_t domain_id, uint32_t *out_state) {
    if (g_mbox_buf == nullptr || g_mbox_buf_paddr == 0) return false;
    g_mbox_buf[0] = 8 * 4;
    g_mbox_buf[1] = MBOX_CODE_REQUEST;
    g_mbox_buf[2] = MBOX_TAG_GET_DOMAIN_STATE;
    g_mbox_buf[3] = 8;
    g_mbox_buf[4] = 8;
    g_mbox_buf[5] = domain_id;
    g_mbox_buf[6] = 0;
    g_mbox_buf[7] = MBOX_TAG_LAST;
    if (!mbox_call(mbox_bus_addr(), 2000000)) return false;
    if (g_mbox_buf[1] != MBOX_CODE_RESPONSE_SUCCESS) return false;
    *out_state = g_mbox_buf[6];
    return true;
}

static bool mbox_set_domain_state(uint32_t domain_id, bool want_on, uint32_t *out_state) {
    if (g_mbox_buf == nullptr || g_mbox_buf_paddr == 0) return false;
    g_mbox_buf[0] = 8 * 4;
    g_mbox_buf[1] = MBOX_CODE_REQUEST;
    g_mbox_buf[2] = MBOX_TAG_SET_DOMAIN_STATE;
    g_mbox_buf[3] = 8;
    g_mbox_buf[4] = 8;
    g_mbox_buf[5] = domain_id;
    g_mbox_buf[6] = want_on ? 1u : 0u;
    g_mbox_buf[7] = MBOX_TAG_LAST;
    if (!mbox_call(mbox_bus_addr(), 2000000)) return false;
    if (g_mbox_buf[1] != MBOX_CODE_RESPONSE_SUCCESS) return false;
    *out_state = g_mbox_buf[6];
    return true;
}

// Пин расширителя expgpio через мейлбокс (issuse.txt №7). Владелец
// мейлбокса — этот драйвер, а нужны пины blk_driver'у (переключение
// сигнальной линии SD на 1.8 В и питание карты), поэтому доступ выдаётся
// командой IPC, а не вторым отображением мейлбокса: timer_driver
// поднимается раньше blk_driver, а лишнее отображение означало бы правку
// spawn_process с её полусотней позиционных аргументов и состоянием для
// респавна.
static bool mbox_gpio_state(uint32_t pin, bool is_set, uint32_t *io_state) {
    if (g_mbox_buf == nullptr || g_mbox_buf_paddr == 0) return false;
    g_mbox_buf[0] = 8 * 4;
    g_mbox_buf[1] = MBOX_CODE_REQUEST;
    g_mbox_buf[2] = is_set ? MBOX_TAG_SET_GPIO_STATE : MBOX_TAG_GET_GPIO_STATE;
    g_mbox_buf[3] = 8;
    g_mbox_buf[4] = 8;
    g_mbox_buf[5] = RPI_EXP_GPIO_BASE + pin;
    g_mbox_buf[6] = is_set ? (*io_state ? 1u : 0u) : 0u;
    g_mbox_buf[7] = MBOX_TAG_LAST;
    if (!mbox_call(mbox_bus_addr(), 2000000)) return false;
    if (g_mbox_buf[1] != MBOX_CODE_RESPONSE_SUCCESS) return false;
    // Прошивка обнуляет первое слово ответа, если запрос принят. Ненулевое
    // значение = отказ, и без этой проверки он выглядел бы как успех.
    if (g_mbox_buf[5] != 0) return false;
    *io_state = g_mbox_buf[6];
    return true;
}

// issuse.txt №74/в (см. situation.txt) — тег "VL805 только что аппаратно
// сброшен, перезалей прошивку" (см. platform.h/MBOX_TAG_NOTIFY_XHCI_RESET
// про источник/формат/ВАЖНОЕ предупреждение про повторные вызовы).
// Единственный вызывающий — main.cpp/SYS_PCIE_RESET, ПОСЛЕ успешного
// root_pcie_fundamental_reset() (линк уже поднят) — этот файл не
// проверяет ничего, кроме собственно ответа VC, порядок вызова —
// ответственность root'а.
static bool mbox_notify_xhci_reset() {
    if (g_mbox_buf == nullptr || g_mbox_buf_paddr == 0) return false;
    g_mbox_buf[0] = 7 * 4;
    g_mbox_buf[1] = MBOX_CODE_REQUEST;
    g_mbox_buf[2] = MBOX_TAG_NOTIFY_XHCI_RESET;
    g_mbox_buf[3] = 4; // val_buf_size: запрос — 1 слово (dev_addr), ответа не ждём отдельно
    g_mbox_buf[4] = 4; // val_len (запрос): dev_addr
    g_mbox_buf[5] = MBOX_XHCI_RESET_DEV_ADDR;
    g_mbox_buf[6] = MBOX_TAG_LAST;
    if (!mbox_call(mbox_bus_addr(), 2000000)) return false;
    return g_mbox_buf[1] == MBOX_CODE_RESPONSE_SUCCESS;
}

struct MboxDomainDef { uint32_t id; const char *name; };
// Мультимедиа/камера-блоки, не нужные headless serial-only ОС — см. полный
// список констант и обоснование в platform.h.
static const MboxDomainDef kHeadlessUnusedDomains[] = {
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
constexpr int kHeadlessUnusedDomainCount = sizeof(kHeadlessUnusedDomains) / sizeof(kHeadlessUnusedDomains[0]);

int main(int argc, char *argv[]) {
    // 2. Достаем настоящий адрес буфера
    seL4_IPCBuffer *ipc = get_local_ipc();

    // 3. Отдаем его libsel4 (теперь её TLS инициализирован, и она сохранит его куда надо)
    seL4_SetIPCBuffer(ipc);

    // 5. Теперь безопасно получаем Capability-индексы
    seL4_CPtr root_ep    = ipc->msg[BOOT_ROOT_EP];
    // issuse.txt №74, часть "б" (адаптивный перенос драйверов между
    // ядрами) — общая страница состояния PARKED/BUSY, см.
    // h/driver_state.h. Инициализируем как можно раньше: до первого
    // seL4_Recv драйвер занят своим bring-up'ом, и root обязан это
    // видеть, иначе может счесть безопасным суспендить его посреди
    // инициализации железа.
    driver_state_init(PLAT_DRIVER_STATE_VADDR, 2, ipc->msg[BOOT_DRIVER_STATE_PRESENT]);
    // issuse.txt №55 — слово живости root'а в ТОЙ ЖЕ странице, слот 0 (он
    // не принадлежит ни одному драйверу). Читаем обычной загрузкой, без
    // syscall'а: зависший root на IPC не ответил бы, а seL4_Call к нему
    // повесил бы и нас. nullptr, если страницы нет — тогда механизм
    // вырождается в прежнее поведение, и PM_WDOG кормится как раньше.
    volatile seL4_Word *root_step_word = nullptr; // issuse.txt №9 — заполняется ниже
    volatile seL4_Word *root_alive_word =
        ipc->msg[BOOT_DRIVER_STATE_PRESENT]
        ? (volatile seL4_Word *)(PLAT_DRIVER_STATE_VADDR
                                 + (uintptr_t)DRIVER_STATE_ROOT_SLOT * DRIVER_STATE_SLOT_STRIDE
                                 + (uintptr_t)DRIVER_STATE_WORD_ROOT_ALIVE * sizeof(seL4_Word))
        : nullptr;
    // issuse.txt №9 — метка "где сейчас root", в том же слоте. Нужна
    // потому, что в наблюдённом цикле root переставал отвечать РАНЬШЕ,
    // чем успевал напечатать хоть одну свою строку, и по логу не было
    // видно вообще ничего.
    if (root_alive_word != nullptr) {
        root_step_word = (volatile seL4_Word *)(PLAT_DRIVER_STATE_VADDR
                         + (uintptr_t)DRIVER_STATE_ROOT_SLOT * DRIVER_STATE_SLOT_STRIDE
                         + (uintptr_t)DRIVER_STATE_WORD_ROOT_STEP * sizeof(seL4_Word));
    }
    seL4_CPtr my_ep      = ipc->msg[BOOT_TIMER_EP];
    seL4_CPtr console_ep = ipc->msg[BOOT_CONSOLE_EP];
    seL4_CPtr irq_ep     = ipc->msg[BOOT_IRQ_EP]; // Фаза 4.5: настоящий IRQHandler физического таймера, не общий ни с кем
    seL4_CPtr heartbeat_ntfn = ipc->msg[BOOT_HEARTBEAT_NTFN_CAP]; // Фаза 4.5: badged-капа на net_driver, см. common.h
    // Фаза 4.5 (Wi-Fi data-plane) — вторая badged-капа, на этот раз для
    // wifi_driver'а (WIFI_EVENT_HEARTBEAT из wifi_wake_ntfn, см. common.h).
    // Сознательно НЕ заводим для неё отдельные enabled/period/deadline —
    // просто сигналим на том же самом тике, что и net-heartbeat (period тот
    // же самый ~100мс, net_driver всегда подписывается на старте, так что к
    // моменту любого "wifi start" heartbeat уже тикает). Если capability не
    // передана (RPI4_ENABLE_WIFI=false), просто ничего не делаем.
    seL4_CPtr wifi_heartbeat_ntfn = ipc->msg[BOOT_WIFI_HEARTBEAT_NTFN_CAP];
    // Фикс живого зависания blk_driver (см. situation.txt) — третья
    // badged-капа, тем же принципом: blk_driver блокируется на seL4_Wait
    // без таймаута, ожидая EMMC-прерывание; эта капа — badged-копия ТОГО ЖЕ
    // notification-объекта (не отдельный объект, в отличие от
    // wifi_heartbeat_ntfn выше) — так что периодический сигнал сюда
    // гарантированно будит blk_driver's seL4_Wait независимо от того,
    // пришло ли реальное железное прерывание.
    seL4_CPtr blk_heartbeat_ntfn = ipc->msg[BOOT_BLK_HEARTBEAT_NTFN_CAP];
    // Milestone 11 (доп., по запросу пользователя) — четвёртая badged-капа,
    // тем же принципом: usb_driver опрашивает PORTSC на подключение/
    // отключение флешки на каждом heartbeat-тике (Port Status Change Event
    // на живом железе себя не показал надёжно, см. ROADMAP.md).
    seL4_CPtr usb_heartbeat_ntfn = ipc->msg[BOOT_USB_HEARTBEAT_NTFN_CAP];
    // Фаза 3b плана "Сигналы драйверам" — пятая badged-капа, но на
    // ПОЛНОСТЬЮ ОТДЕЛЬНОМ объекте (не badged-копия blk_heartbeat_ntfn
    // выше — тот делит объект с общей линией EMMC2/Wi-Fi SDIO, см.
    // common.h/BLK_LIVENESS_TICK_BADGE). Единственная цель — разбудить
    // blk_driver's главный диспетчер-цикл (TCB-bind, см. main.cpp), чтобы
    // тот мог сам сигналить root'у "я жив" (heartbeat-watchdog).
    seL4_CPtr blk_liveness_tick_ntfn = ipc->msg[BOOT_BLK_LIVENESS_TICK_NTFN_CAP];
    // Собственный тик heartbeat-watchdog'а root'а — см. развёрнутое
    // "зачем" у common.h/ROOT_WATCHDOG_TICK_BADGE. Шлём БЕЗУСЛОВНО, на
    // каждом тике: этот сигнал — единственное, что заводит скан таймаутов
    // у root'а, и он обязан идти, даже когда ВСЕ наблюдаемые драйверы
    // молчат (то есть ровно тогда, когда watchdog и нужен).
    seL4_CPtr root_watchdog_tick_ntfn = ipc->msg[BOOT_ROOT_WATCHDOG_TICK_NTFN_CAP];

    if (my_ep == 0) {
        __assert_fail("FATAL: Null Capability #0 Detected!", __FILE__, __LINE__, __func__);
    }

    // VideoCore mailbox (Фаза 4.6) — буфер уже замаплен main.cpp'ом при
    // спавне (см. PLAT_MBOX_BUF_VADDR/mbox_buf_frame_param), физический
    // адрес пришёл через boot IPC, т.к. дочерний процесс не может узнать
    // его сам (нет капабилити на собственный frame, см. main.cpp).
    g_mbox_buf = (volatile uint32_t*)PLAT_MBOX_BUF_VADDR;
    g_mbox_buf_paddr = (uint32_t)ipc->msg[BOOT_MBOX_BUF_PADDR];

    // Фаза 7 (DVFS): один раз на старте узнаём границы частоты ARM-ядер.
    // Если mailbox почему-то не ответит (другая плата/прошивка) — фича просто
    // молчит (g_cpufreq_available остаётся false), без паники.
    {
        uint32_t min_hz = 0, max_hz = 0;
        if (mbox_clock_query(MBOX_TAG_GET_MIN_CLOCK_RATE, MBOX_CLOCK_ID_ARM, &min_hz) &&
            mbox_clock_query(MBOX_TAG_GET_MAX_CLOCK_RATE, MBOX_CLOCK_ID_ARM, &max_hz) &&
            min_hz != 0 && max_hz != 0 && min_hz <= max_hz) {
            g_cpufreq_min_hz = min_hz;
            g_cpufreq_max_hz = max_hz;
            g_cpufreq_available = true;
        }
    }

    // Фаза 7 (продолжение) — разово гасим неиспользуемые на headless-плате
    // мультимедиа-домены (HDMI/камера/видеокодек/3D, см. kHeadlessUnusedDomains
    // выше) — эта ОС их не использует вообще, только serial-консоль. Не
    // переключается обратно — сценария "вдруг понадобился HDMI" тут нет.
    // Мягкая деградация: если mailbox недоступен, просто ничего не гасим.
    if (g_cpufreq_available) {
        int off_count = 0;
        for (int i = 0; i < kHeadlessUnusedDomainCount; i++) {
            uint32_t actual = 0;
            if (mbox_set_domain_state(kHeadlessUnusedDomains[i].id, false, &actual) && actual == 0) {
                off_count++;
            }
        }
        sys_puts(console_ep, "[MBOX] неиспользуемые энергодомены (HDMI/камера/видео/3D): выключено ");
        sys_putdec_local(console_ep, off_count);
        sys_puts(console_ep, "/");
        sys_putdec_local(console_ep, kHeadlessUnusedDomainCount);
        sys_puts(console_ep, "\n");
    }

    const uint64_t cntfrq = read_cntfrq();
    // Момент запуска драйвера — точка отсчета аптайма. Не корректируется
    // NTP-смещением: аптайм должен оставаться монотонным независимо от
    // коррекции показаний часов.
    const uint64_t boot_tick = read_cntvct();

    // Коррекция смещения (сек.) между аптаймом и NTP-сервером, применяется
    // только к SYS_GET_TIME. Выставляется командой шелла `ntp` через
    // net_driver (см. SYS_SET_TIME_OFFSET ниже).
    seL4_Int64 ntp_offset_seconds = 0;

    // issuse.txt №76 — ПРИЧИНА ПОСЛЕДНЕГО СБРОСА. Без этой строки сброс от
    // сторожа в журнале неотличим от обычной подачи питания, и статистика
    // "один сброс на N МБ записи" держалась на предположении. Читаем только,
    // не пишем: в этом же регистре живут биты выбора раздела для загрузчика.
    {
        // ТРАКТОВКА ПРОВЕРЕНА ДВУМЯ ОПЫТАМИ НА ЖЕЛЕЗЕ 2026-11-20, а не взята
        // из эталона — и эталон здесь как раз не подошёл:
        //   цикл питания            -> PM_RSTS = 0x00001000 (ровно HADPOR);
        //   перезагрузка сторожем   -> PM_RSTS = 0x00000000 (HADWRH НЕ
        //                              выставляется, хотя bcm2835_wdt.c
        //                              опирается именно на него).
        // Поэтому различаем так: есть HADPOR — была подача питания; регистр
        // нулевой — сброс НЕ по питанию, то есть сторож (или иной сброс без
        // снятия питания). Это и нужно для issuse.txt №76: молчаливый сброс
        // под нагрузкой теперь отличим от обычного включения.
        uint32_t rsts = pm_reg_read(PM_RSTS_OFFSET);
        sys_puthex32(console_ep, "[TIMER] PM_RSTS (причина сброса, сырое) = ", rsts);
        if (rsts & PM_RSTS_HADPOR) {
            sys_puts(console_ep, "[TIMER]   была ПОДАЧА ПИТАНИЯ (power-on).\n");
        } else if (rsts == 0) {
            sys_puts(console_ep, "[TIMER]   СБРОС НЕ ПО ПИТАНИЮ: сторож или reboot — предыдущая загрузка оборвалась.\n");
        } else {
            sys_puts(console_ep, "[TIMER]   значение незнакомое — трактовать по сырому, см. комментарий выше.\n");
        }
    }

    seL4_SetMR(0, SYS_DRIVER_READY);
    seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 1));

    // Отложенный reply на SYS_SLEEP_MS (Фаза 4.5, см. ROADMAP.md) — тот же
    // приём, что uart_driver.cpp уже использует для SYS_READ: сохраняем
    // reply-cap вызывающего и отвечаем из ветки IRQ ниже, когда физический
    // таймер реально сработает. До MAX_PENDING_SLEEPS одновременных
    // отложенных sleep'ов от разных вызывающих (см. PendingSleep выше) —
    // слоты 30..30+MAX_PENDING_SLEEPS-1 в СОБСТВЕННОМ CNode этого процесса
    // (main.cpp занимает под is_driver==2 только 0-20, см. local_*/
    // extra_ntfn* там — 30+ заведомо свободны).
    constexpr seL4_Word SLEEP_REPLY_SLOT_BASE = 30;
    PendingSleep pending_sleeps[MAX_PENDING_SLEEPS] = {};

    // Периодический heartbeat для net_driver (Фаза 4.5, см. rearm_timer()
    // выше) — подписка одна на весь процесс (net_driver — единственный
    // подписчик, регистрируется один раз при своём старте, см.
    // SYS_TIMER_HEARTBEAT_SUBSCRIBE ниже).
    bool heartbeat_enabled = false;
    uint64_t heartbeat_period_ticks = 0;
    uint64_t next_heartbeat_deadline = 0;

    // Тик heartbeat-watchdog'а root'а: свой период, своя постановка
    // дедлайна, никакой зависимости от чужих подписок и от g_timer_stopped
    // (см. common.h/ROOT_WATCHDOG_TICK_BADGE). Единственное, что его
    // останавливает, — смерть самого timer_driver, а на этот случай
    // последний рубеж это аппаратный PM_WDOG, не он.
    uint64_t wd_tick_period_ticks = ((uint64_t)ROOT_WATCHDOG_TICK_PERIOD_MS * cntfrq) / 1000;
    uint64_t next_wd_tick_deadline = read_cntvct() + wd_tick_period_ticks;

    // issuse.txt №55 — следим за живостью root'а. Счётчик монотонный,
    // сравниваем со снимком: никакой зависимости от согласованности часов.
    // ВЗВОДИТСЯ ТОЛЬКО ПОСЛЕ ПЕРВОГО ИЗМЕНЕНИЯ (root_alive_armed) — на
    // загрузке root ещё не дошёл до своего watchdog-цикла, и считать это
    // зависанием было бы ложным срабатыванием на каждом старте.
    seL4_Word root_alive_seen = 0;
    uint64_t  root_alive_at = read_cntvct();
    bool      root_alive_armed = false;
    bool      root_stall_reported = false;
    const uint64_t root_alive_giveup_ticks = ((uint64_t)ROOT_ALIVE_GIVEUP_MS * cntfrq) / 1000;

    // Главный цикл обработки IPC-запросов
    while(1) {
        seL4_Word badge = 0;
        driver_state_parked(); // см. h/driver_state.h — с этой точки root вправе нас суспендить/переносить
        seL4_MessageInfo_t info = seL4_Recv(my_ep, &badge);
        driver_state_busy();   // ДО любых ветвлений/continue ниже

        if (badge == TIMER_IRQ_BADGE) {
            // IRQ физического таймера — снимаем условие СРАЗУ (ENABLE=0
            // гасит выход таймера независимо от ISTATUS), потом Ack: этот
            // IRQ не общий ни с чем (в отличие от IRQ 158 EMMC2/Wi-Fi), и
            // Ack'аем сами, в том же треде — никакого relay/старвации по
            // priority тут в принципе быть не может (см. blk_driver.cpp
            // для контраста, где общая линия потребовала SYS_MMC_IRQ_ACK).
            write_cntp_ctl(0);
            seL4_IRQHandler_Ack(irq_ep);
            // issuse.txt №73/№75 — аппаратный watchdog, взводим на КАЖДОМ
            // физическом IRQ таймера (не только на heartbeat_enabled-
            // тике ниже, и НЕЗАВИСИМО от g_timer_stopped — этот
            // watchdog ловит "cpu0 вообще перестал исполнять код
            // timer_driver'а", а не "сигналы драйверам временно
            // остановлены по команде"). См. подробный разбор у
            // pm_watchdog_kick() выше.
            // issuse.txt №74/в — WATCHDOG_AUTO_REBOOT_ENABLED (platform.h)
            // ВРЕМЕННО false на время JTAG-диагностики CAPLENGTH-
            // зависания: не кормим PM_WDOG вообще, значит он никогда не
            // взведён и никогда не сработает — иначе плата
            // перезагрузится раньше, чем JTAG успеет подключиться.
            // Ручной `reboot` (pm_watchdog_expire_now(), SYS_REBOOT
            // ниже) НЕ гейтится этим флагом, продолжает работать всегда.
            // issuse.txt №55 — СЛЕПАЯ ЗОНА PM_WDOG ЗАКРЫТА.
            // Сторож кормится только здесь, а значит ловил ровно один
            // класс отказа: "ядро перестало исполнять код timer_driver".
            // Зависание ВЫШЕ нас для него было невидимо — 2026-11-08 плата
            // молчала 44 минуты, пока мы исправно взводили сторож. Теперь
            // смотрим и на root: перестал обрабатывать свои тики дольше
            // ROOT_ALIVE_GIVEUP_MS — кормить больше нельзя, пусть сторож
            // поднимет плату. Порог взят с большим запасом (600 тиков),
            // потому что ложное срабатывание рвёт длинные легитимные
            // операции и хуже самого зависания.
            bool root_stalled = false;
            if (root_alive_word != nullptr) {
                seL4_Word cur_alive = *root_alive_word;
                if (cur_alive != root_alive_seen) {
                    root_alive_seen = cur_alive;
                    root_alive_at = read_cntvct();
                    root_alive_armed = true;
                    root_stall_reported = false;
                } else if (root_alive_armed && (read_cntvct() - root_alive_at) >= root_alive_giveup_ticks) {
                    root_stalled = true;
                }
            }
            if (root_stalled && !root_stall_reported) {
                root_stall_reported = true;
                // Печатаем ДО того, как перестанем кормить: сторож ещё
                // взведён, и у строки есть время дойти до консоли. Если
                // uart_driver тоже мёртв и печать не вернётся — плату всё
                // равно поднимет сторож, то есть исход тот же.
                sys_puts(console_ep, "[TIMER] root не обрабатывает watchdog-тики дольше порога — прекращаю кормить PM_WDOG (issuse.txt №55).\n");
                // issuse.txt №9 — и ГДЕ он встал. Без этой строки в логе
                // не оставалось ничего: root блокировался до своей первой
                // печати. Младшие биты — фаза (RootStep), старшие — номер
                // syscall'а, если фаза ROOT_STEP_SYSCALL.
                if (root_step_word != nullptr) {
                    seL4_Word st = *root_step_word;
                    sys_puthex32(console_ep, "[TIMER]   последний шаг root'а = ", (uint32_t)(st & 0xFFu));
                    // Уточнение печатаем для ВСЕХ шагов, которые его несут, а
                    // не только для ROOT_STEP_SYSCALL: в первом живом случае
                    // шаг оказался подшагом балансировки, уточнение (кому
                    // именно звонили) в метке было, а напечатать его было
                    // нечем — пришлось бы гадать.
                    if ((st >> ROOT_STEP_SYSCALL_SHIFT) != 0) {
                        sys_puthex32(console_ep, "[TIMER]   уточнение (syscall / is_driver / pid) = ",
                                     (uint32_t)(st >> ROOT_STEP_SYSCALL_SHIFT));
                    }
                }
            }
            if (WATCHDOG_AUTO_REBOOT_ENABLED && !root_stalled) pm_watchdog_kick(PM_WDOG_TIMEOUT_MS);
            if (LOG_TIMER) sys_puts(console_ep, "[TIMER] IRQ физического таймера пришёл\n");

            // Один компаратор, МНОГО независимых дедлайнов (см. rearm_timer()
            // выше) — проверяем КАЖДЫЙ отдельно по факту истечения, а не
            // просто "раз IRQ пришёл, значит это конкретный sleep": любой
            // другой дедлайн (heartbeat или чей-то ещё sleep) вполне мог
            // взвести таймер раньше, а этот конкретный ещё не наступил.
            uint64_t now = read_cntvct();
            for (int i = 0; i < MAX_PENDING_SLEEPS; i++) {
                if (pending_sleeps[i].active && now >= pending_sleeps[i].deadline) {
                    seL4_Send(SLEEP_REPLY_SLOT_BASE + i, seL4_MessageInfo_new(0, 0, 0, 0));
                    seL4_CNode_Delete(SELF_CNODE_SLOT, SLEEP_REPLY_SLOT_BASE + i, 8); // depth=8, см. урок из uart_driver.cpp
                    pending_sleeps[i].active = false;
                }
            }
            // Фаза 5 — остановлен: не сигналим НИКОМУ (net/wifi/blk/usb
            // heartbeat, включая liveness-тик Фазы 3b), но deadline
            // намеренно НЕ трогаем — на первом же тике после START условие
            // "now >= next_heartbeat_deadline" всё ещё истинно, будильник
            // догонит ровно один раз, без шторма пропущенных сигналов.
            if (heartbeat_enabled && !g_timer_stopped && now >= next_heartbeat_deadline) {
                seL4_Signal(heartbeat_ntfn);
                if (wifi_heartbeat_ntfn != 0) seL4_Signal(wifi_heartbeat_ntfn);
                if (blk_heartbeat_ntfn != 0) seL4_Signal(blk_heartbeat_ntfn);
                if (usb_heartbeat_ntfn != 0) seL4_Signal(usb_heartbeat_ntfn);
                if (blk_liveness_tick_ntfn != 0) seL4_Signal(blk_liveness_tick_ntfn); // Фаза 3b
                next_heartbeat_deadline = now + heartbeat_period_ticks;
            }
            // ВНЕ условия выше — намеренно: ни подписка net_driver'а на
            // heartbeat, ни `driver timer_driver stop` не должны глушить
            // сторожа (см. common.h/ROOT_WATCHDOG_TICK_BADGE).
            if (root_watchdog_tick_ntfn != 0 && now >= next_wd_tick_deadline) {
                seL4_Signal(root_watchdog_tick_ntfn);
                next_wd_tick_deadline = now + wd_tick_period_ticks;
            }
            rearm_timer(pending_sleeps, MAX_PENDING_SLEEPS, heartbeat_enabled, next_heartbeat_deadline, root_watchdog_tick_ntfn != 0, next_wd_tick_deadline);
            continue;
        }

        uint64_t uptime_ms = ((read_cntvct() - boot_tick) * 1000) / cntfrq;

        // Обработка запросов от процессов (SYS_GET_TIME / SYS_GET_UPTIME)
        seL4_Word sys = seL4_GetMR(0);

        // Фаза 5 плана "Сигналы драйверам" — проверяется БЕЗУСЛОВНО, ДО
        // stopped-гейта ниже (сигнал обязан доходить в любом случае). STOP
        // печатает явное предупреждение прямо здесь — самое надёжное
        // место поймать вызывающего, у которого действительно вот-вот
        // встанет вся система, зависящая от времени.
        if (sys == SYS_DRIVER_SIGNAL) {
            seL4_Word sig = seL4_GetMR(1);
            if (sig == DRIVER_SIGNAL_STOP) {
                g_timer_stopped = true;
                sys_puts(console_ep, "[TIMER] ВНИМАНИЕ: STOP получен — новые SYS_SLEEP_MS и heartbeat "
                                      "(DHCP/ARP/ping-таймауты, watchdog Фазы 3b и т.д. у ДРУГИХ драйверов) "
                                      "остановлены. Используйте 'driver timer_driver start' как можно скорее.\n");
            } else if (sig == DRIVER_SIGNAL_START) {
                g_timer_stopped = false;
            } else if (sig == DRIVER_SIGNAL_RESTART) {
                // Заглушка (см. план) — физический таймер/IRQ настроены
                // один раз при спавне, переинициализировать нечего;
                // RESTART для timer_driver эквивалентен START.
                g_timer_stopped = false;
            }
            seL4_SetMR(0, 0);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 1));
            continue;
        }

        // issuse.txt №75 (доп.) — жёсткий reboot (см. SYS_REBOOT/common.h).
        // Admin-check уже сделан в root'е ДО пересылки сюда (тот же
        // паттерн, что SYS_BALANCE/SYS_KILL) — здесь безусловно. Отвечаем
        // ПЕРЕД самим взводом — after this the board resets in ~150мкс,
        // не оставляем вызывающего висеть на seL4_Call.
        if (sys == SYS_REBOOT) {
            seL4_SetMR(0, 0);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 1));
            pm_watchdog_expire_now();
            continue;
        }

        // issuse.txt №74/в (см. situation.txt) — форвард mailbox-тега
        // XHCI_RESET, единственный вызывающий — main.cpp/SYS_PCIE_RESET.
        // Admin-check уже сделан в root'е ДО пересылки сюда (тот же
        // паттерн, что SYS_REBOOT выше). Ответ MR0: 0=VC подтвердил,
        // ненулевое=не подтвердил (буфер не замаплен ИЛИ property-call
        // не ответил/не успех).
        if (sys == SYS_MBOX_XHCI_RESET) {
            seL4_SetMR(0, mbox_notify_xhci_reset() ? 0 : (seL4_Word)-1);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 1));
            continue;
        }

        if (sys == 3) { // SYS_GET_TIME: мс "с эпохи" (аптайм + NTP-коррекция)
            seL4_Int64 corrected = (seL4_Int64)uptime_ms + ntp_offset_seconds * 1000;
            seL4_SetMR(0, (seL4_Word)corrected);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 1));
        } else if (sys == 4) { // SYS_GET_UPTIME: мс с момента запуска timer_driver
            seL4_SetMR(0, (seL4_Word)uptime_ms);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 1));
        } else if (sys == 5) { // SYS_SET_TIME_OFFSET: применить офсет от NTP-клиента (net_driver)
            ntp_offset_seconds = (seL4_Int64)seL4_GetMR(1);
            seL4_SetMR(0, 0);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 1));
        } else if (sys == 6) { // SYS_GET_TEMP: температура кристалла (см. AVS RO thermal выше)
            int32_t temp_mC = 0;
            bool valid = read_cpu_temp_mC(&temp_mC);
            seL4_SetMR(0, valid ? 0 : 1); // 0 = ok, 1 = датчик еще не выдал валидное показание
            seL4_SetMR(1, (seL4_Word)(int64_t)temp_mC);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 2));
        } else if (sys == 7) { // SYS_MBOX_PROBE: диагностика VideoCore mailbox (Фаза 4.6, см. platform.h)
            int variant = mbox_probe(console_ep);
            seL4_SetMR(0, variant); // -1 = не ответил ни на один вариант адреса
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 1));
        } else if (sys == 8) { // SYS_SLEEP_MS: событийный sleep (Фаза 4.5, см. shell.cpp sys_sleep())
            // Фаза 5 — остановлен: тот же немедленный отказ, что и "все
            // слоты заняты" ниже (звонящий уже умеет это обрабатывать, не
            // вводим новую семантику).
            if (g_timer_stopped) {
                seL4_SetMR(0, (seL4_Word)-1);
                seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 1));
                continue;
            }
            int slot = -1;
            for (int i = 0; i < MAX_PENDING_SLEEPS; i++) { if (!pending_sleeps[i].active) { slot = i; break; } }
            if (slot < 0) {
                // ВСЕ MAX_PENDING_SLEEPS слотов заняты одновременно —
                // практически недостижимо при нынешнем числе процессов
                // (раньше это было НОРМОЙ уже при двух одновременных sleep,
                // см. историю бага в issuse.txt — теперь это genuinely
                // редкий предел). Отказ сразу, не зависаем.
                seL4_SetMR(0, (seL4_Word)-1);
                seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 1));
            } else {
                seL4_Word ms = seL4_GetMR(1);
                pending_sleeps[slot].deadline = read_cntvct() + ((uint64_t)ms * cntfrq) / 1000;
                pending_sleeps[slot].active = true;
                pending_sleeps[slot].owner_pid = (int)badge;
                // rearm_timer() сам разберётся, что взводить — этот дедлайн
                // или уже тикающий heartbeat/чужой sleep, смотря что ближе
                // (см. функцию выше). ВАЖНО: SaveCaller — ПЕРВЫМ делом, до
                // любых чужих IPC-вызовов (даже sys_puts()!). Неявное право
                // на reply исходному вызывающему держится только до
                // СЛЕДУЮЩЕГО Recv этого треда — а seL4_Call внутри
                // sys_puts() как раз делает Recv (ждёт ответ uart_driver'а).
                // Если бы печать была раньше SaveCaller, она сама стёрла бы
                // ещё не сохранённое право на reply, и вызывающий завис бы
                // навсегда — ровно того же рода баг, что уже ловили в
                // Блоке A/B (см. depth=8 у SaveCaller ниже).
                seL4_CNode_SaveCaller(SELF_CNODE_SLOT, SLEEP_REPLY_SLOT_BASE + slot, 8); // depth=8, см. урок из uart_driver.cpp
                rearm_timer(pending_sleeps, MAX_PENDING_SLEEPS, heartbeat_enabled, next_heartbeat_deadline, root_watchdog_tick_ntfn != 0, next_wd_tick_deadline);
                if (LOG_TIMER) sys_puts(console_ep, "[TIMER] sleep: взвели физический таймер, ждём IRQ...\n");
                // Reply НЕ отправляем — см. ветку badge==TIMER_IRQ_BADGE выше.
            }
        } else if (sys == 9) { // SYS_TIMER_HEARTBEAT_SUBSCRIBE: разовая регистрация net_driver'а (Фаза 4.5)
            // MR1 = период в мс. Отвечаем сразу — это просто регистрация,
            // не ожидание (в отличие от SYS_SLEEP_MS выше).
            seL4_Word period_ms = seL4_GetMR(1);
            heartbeat_period_ticks = ((uint64_t)period_ms * cntfrq) / 1000;
            next_heartbeat_deadline = read_cntvct() + heartbeat_period_ticks;
            heartbeat_enabled = (heartbeat_ntfn != 0);
            rearm_timer(pending_sleeps, MAX_PENDING_SLEEPS, heartbeat_enabled, next_heartbeat_deadline, root_watchdog_tick_ntfn != 0, next_wd_tick_deadline);
            seL4_SetMR(0, heartbeat_enabled ? 0 : (seL4_Word)-1);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 1));
        } else if (sys == SYS_CANCEL_PENDING_FOR_PID) {
            // issuse.txt: root шлёт это ПЕРЕД тем, как окончательно убрать
            // жертву (kill/watchdog) — если у неё был отложенный sleep,
            // отбрасываем слот молча (без seL4_Send: TCB жертвы уже не
            // существует или вот-вот перестанет — отвечать некому и незачем,
            // иначе именно это и роняет "Attempted to invoke a null cap").
            seL4_Word target_pid = seL4_GetMR(1);
            for (int i = 0; i < MAX_PENDING_SLEEPS; i++) {
                if (pending_sleeps[i].active && pending_sleeps[i].owner_pid == (int)target_pid) {
                    seL4_CNode_Delete(SELF_CNODE_SLOT, SLEEP_REPLY_SLOT_BASE + i, 8);
                    pending_sleeps[i].active = false;
                }
            }
            rearm_timer(pending_sleeps, MAX_PENDING_SLEEPS, heartbeat_enabled, next_heartbeat_deadline, root_watchdog_tick_ntfn != 0, next_wd_tick_deadline);
            seL4_SetMR(0, 0);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 1));
        } else if (sys == SYS_GET_CLOCK_RATE) {
            // Частота произвольного клока у прошивки. Заведено для
            // gpio_driver: делитель I2C считается от core clock, а
            // ходить в mailbox вторым процессом нельзя — регистры
            // mailbox'а это один ресурс с единственной парой
            // запрос/ответ, и два писателя перепутают ответы. Поэтому
            // владелец фрейма (мы) отвечает за всех. См. комментарий у
            // SYS_GET_CLOCK_RATE в common.h.
            uint32_t hz = 0;
            bool ok = mbox_clock_query(MBOX_TAG_GET_CLOCK_RATE, (uint32_t)seL4_GetMR(1), &hz);
            seL4_SetMR(0, ok ? 1 : 0);
            seL4_SetMR(1, hz);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 2));
        } else if (sys == 10) { // SYS_CPUFREQ_GET (Фаза 7): заявленная/измеренная/мин/макс частота ARM
            uint32_t cur_hz = 0, measured_hz = 0;
            bool ok = g_cpufreq_available && mbox_clock_query(MBOX_TAG_GET_CLOCK_RATE, MBOX_CLOCK_ID_ARM, &cur_hz);
            // GET_CLOCK_RATE_MEASURED — независимая проверка "правда ли железо
            // поменялось", а не просто эхо последнего SET_CLOCK_RATE (см.
            // комментарий у MBOX_TAG_GET_CLOCK_RATE_MEASURED в platform.h).
            // Необязательная: если не ответит — 0, cpufreq просто не покажет её.
            if (ok) mbox_clock_query(MBOX_TAG_GET_CLOCK_RATE_MEASURED, MBOX_CLOCK_ID_ARM, &measured_hz);
            seL4_SetMR(0, ok ? 1 : 0);
            seL4_SetMR(1, cur_hz);
            seL4_SetMR(2, g_cpufreq_min_hz);
            seL4_SetMR(3, g_cpufreq_max_hz);
            seL4_SetMR(4, measured_hz);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 5));
        } else if (sys == 11) { // SYS_CPUFREQ_SET (Фаза 7, ручной вызов из shell): MR1: 0=min, 1=max
            uint32_t target = (seL4_GetMR(1) == 0) ? g_cpufreq_min_hz : g_cpufreq_max_hz;
            uint32_t actual = 0;
            bool ok = g_cpufreq_available && mbox_set_clock_rate(MBOX_CLOCK_ID_ARM, target, &actual);
            if (ok) g_cpufreq_is_low = (seL4_GetMR(1) == 0);
            seL4_SetMR(0, ok ? 1 : 0);
            seL4_SetMR(1, actual);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 2));
        } else if (sys == 12) { // SYS_CPUFREQ_GOVERNOR_TICK (Фаза 7): только root, после каждого SYS_BALANCE
            // Простой двухпороговый гистерезис (min/max, без промежуточных
            // ступеней — см. ROADMAP.md Фаза 7): переход в low только при
            // busy < 10%, обратно в high — при busy >= 30%. Полоса 10-30%
            // — мёртвая зона, не даёт дребезжать туда-сюда на границе.
            seL4_Word busy_pct = seL4_GetMR(1);
            // issuse.txt №59 — MR2: "прямо сейчас идёт обмен с носителем".
            // Признак активности шелла этого НЕ ВИДИТ: при копировании
            // процессор простаивает, драйвер ждёт устройство, и губернатор
            // честно уводил частоту на минимум посреди копии. Ввод-вывод
            // перебивает решение безусловно — вниз уходим только когда и
            // шелл молчит, и носители молчат.
            seL4_Word io_active = (seL4_MessageInfo_get_length(info) >= 3) ? seL4_GetMR(2) : 0;
            if (g_cpufreq_available) {
                bool want_low = g_cpufreq_is_low ? (busy_pct < 30) : (busy_pct < 10);
                if (io_active) want_low = false;
                if (want_low != g_cpufreq_is_low) {
                    uint32_t target = want_low ? g_cpufreq_min_hz : g_cpufreq_max_hz;
                    uint32_t actual = 0;
                    if (mbox_set_clock_rate(MBOX_CLOCK_ID_ARM, target, &actual)) {
                        g_cpufreq_is_low = want_low;
                    }
                }
            }
            seL4_SetMR(0, 0);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 1));
        } else if (sys == 14) { // SYS_EXP_GPIO (issuse.txt №7): MR1=пин expgpio, MR2=0 чтение/1 запись,
                                //  MR3=значение для записи -> MR0=0/-1, MR1=состояние
            uint32_t pin = (uint32_t)seL4_GetMR(1);
            bool is_set = (seL4_GetMR(2) != 0);
            uint32_t st = (uint32_t)seL4_GetMR(3);
            bool ok = mbox_gpio_state(pin, is_set, &st);
            seL4_SetMR(0, ok ? 0 : (seL4_Word)-1);
            seL4_SetMR(1, (seL4_Word)st);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 2));
        } else if (sys == 13) { // SYS_MBOX_DOMAIN_GET (Фаза 7): MR1=domain id -> MR0=ok, MR1=state (0/1)
            uint32_t state = 0;
            bool ok = g_cpufreq_available && mbox_get_domain_state((uint32_t)seL4_GetMR(1), &state);
            seL4_SetMR(0, ok ? 1 : 0);
            seL4_SetMR(1, state);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 2));
        } else {
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
        }
    }

    return 0;
}
