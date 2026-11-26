// usb_driver.cpp — Фаза 14 (см. ROADMAP.md): xHCI (VL805) bring-up +
// перечисление ОДНОГО подключённого USB-устройства. Без класс-драйверов
// (ни Mass Storage, ни HID) — это отдельная будущая фаза. Каждый шаг
// bring-up (см. ROADMAP.md "Порядок bring-up") — с ограниченным по времени
// опросом (wall-clock через CNTVCT_EL0, тот же приём, что
// emmc_wait_irpt_bit() в blk_driver.cpp) и понятным логом — ни один шаг
// не виснет навсегда, если что-то на этой конкретной плате пойдёт не так.
#include <sel4/sel4.h>
#include "h/common.h"
#include "h/driver_state.h"
#include "h/fault_inject.h" // врезки отказов; в рабочей сборке — пустышки
#include "h/fs_policy.h" // шаг 1 модели доступа: та же калитка прав, что у blk_driver
#include "h/platform.h"
#include "h/exfat.h"
#include <stdint.h>

// Milestone 7 — hardware_usb_read/write берут его отсюда (сигнатура
// block_read_fn/block_write_fn фиксирована в h/exfat.h, без параметра
// контекста). Milestone B2 (Фаза 15) — понадобился РАНЬШЕ по файлу
// (cond_hub_port_c_reset(), см. ниже) — перенесено сюда из точки
// объявления рядом с hardware_usb_read/write, единственная реальная
// зависимость которых — читать этот же глобал, не порядок объявления.
static seL4_CPtr g_console_ep = 0;

// issuse.txt №66 (тот же фикс, что blk_driver.cpp/g_blk_liveness_ntfn) — капа,
// которой САМ usb_driver сигналит root'у "я жив" (badge
// DRIVER_LIVENESS_USB_BADGE). Раньше heartbeat уходил ТОЛЬКО пока driver
// простаивал на seL4_Recv() — длинная легитимная VFS-операция над USB-
// накопителем (chunked-чтение большого файла и т.п.) держала бы его занятым
// дольше WATCHDOG_TIMEOUT_MS[6]=5000мс без единого тика, watchdog принял бы
// "занят" за "завис" и убил бы живой процесс, навсегда повесив клиента,
// синхронно ждавшего ответа (root не умеет перехватить чужой reply у
// обычного seL4_Call). Та же фиксированная сигнатура block_read_fn/
// block_write_fn (см. g_console_ep выше) не оставляет места для параметра
// контекста — глобал по тому же паттерну. Сигналится дополнительно после
// КАЖДОГО реального сектор-I/O в hardware_usb_rw_generic_read/write() ниже,
// не только по тику — лишние сигналы безвредны, root просто обновляет
// last_seen_ms (main.cpp, DRIVER_LIVENESS_*_BADGE-блок).
static seL4_CPtr g_usb_liveness_ntfn = 0;

// --- Обвязка (тот же паттерн, что blk_driver.cpp/net_driver.cpp) ---

static ExfatStream g_usb_stream = {}; // потоковая запись, см. h/exfat.h
// НА КАКОМ ТОМЕ и КЕМ открыт поток (аудит 2026-11-12).
// В самом ExfatStream лежат только номера кластеров — ссылки на файловую
// систему, которой они принадлежат, в нём нет. У blk_driver том один, и
// этого хватало. Здесь томов до USB_MAX_DEVICES, а команды записи и
// закрытия (123/124) брали файловую систему из пути ТЕКУЩЕГО вызова: путь
// на другой том — и данные потока ложились на чужой накопитель по номерам
// кластеров первого, а закрытие освобождало в ЧУЖОМ битмапе хвост резерва,
// то есть кластеры, занятые чужими файлами. Тот же поток переживал и
// снятие тома, и `driver usb_driver restart`: признак active не сбрасывал
// никто, поэтому после возврата накопителя все открытия отвечали "уже
// открыт" до перезагрузки, а запись шла бы по номерам кластеров от
// прежнего монтирования.
// Индекс — в g_usb_devices[]; сбрасывается в unmount_usb_storage() вместе
// с томом. Владелец — бейдж клиентской капы (PID): писать в поток и
// закрывать его может только тот, кто открыл.
static int       g_usb_stream_idx = -1;
static seL4_Word g_usb_stream_owner = 0;

static void my_memcpy(void *dest, const void *src, int n) {
    // Копируем по 8 байт там, где ОБА адреса выровнены.
    //
    // Почему это важно именно здесь: SHM и bounce-буфер отображены
    // НЕкэшируемо (Device memory) — каждый доступ превращается в отдельную
    // транзакцию на шине, и побайтовый цикл упирается в ~1.6 МБ/с. Это
    // оказалось НАСТОЯЩИМ узким местом записи: подъём лимита SCSI с 8 до
    // 128 секторов (в 16 раз крупнее команды) не изменил скорость вообще
    // (hw 2026-09-06: 1540 -> 1598 КБ/с), потому что упирались не в число
    // команд, а в перекладывание байтов.
    //
    // Невыровненный 8-байтовый доступ к Device-памяти на ARM даёт
    // Alignment Fault (уже наступали на это, см. память проекта про
    // выравнивание SHM), поэтому выравнивание проверяется, а хвост
    // дописывается побайтово.
    uint8_t *d = (uint8_t*)dest; const uint8_t *s = (const uint8_t*)src;
    if (n >= 8 && (((uintptr_t)d | (uintptr_t)s) & 7) == 0) {
        uint64_t *d8 = (uint64_t*)d; const uint64_t *s8 = (const uint64_t*)s;
        int words = n / 8;
        for (int i = 0; i < words; i++) d8[i] = s8[i];
        int done = words * 8;
        d += done; s += done; n -= done;
    }
    for (int i = 0; i < n; i++) d[i] = s[i];
}
// Milestone 8 — тот же приём, что my_strcpy/my_strlcpy в blk_driver.cpp
// (собственные копии, не общий заголовок — у каждого драйвера свои).
static void my_strcpy(char *dest, const char *src) { while ((*dest++ = *src++)); }
static void my_strlcpy(char *dest, const char *src, int cap) {
    if (cap <= 0) return;
    int i = 0;
    for (; i < cap - 1 && src[i] != '\0'; i++) dest[i] = src[i];
    dest[i] = '\0';
}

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
static uint64_t g_cntfrq = 0;

// --- Замер по фазам SCSI-команды (BOT: CBW -> данные -> CSW) ---
//
// Заведено потому, что "13 мс на запись 64 КБ" ничего не говорит о причине:
// сами данные по USB 2.0 должны занимать около 2 мс, а куда уходят
// остальные 11 — в ожидания между фазами или в перекладывание байтов —
// из общего времени не видно. За сессию трижды называлась причина по
// косвенным признакам и трижды не подтверждалась измерением; это попытка
// перестать гадать.
//
// Три фазы меряются раздельно, потому что говорят о РАЗНОМ:
//   CBW/CSW — чистая латентность round-trip'а (полезных данных 31 и 13
//             байт), то есть цена самой синхронности протокола;
//   данные  — пропускная способность вместе с копированием в bounce.
static uint64_t g_scsi_us_cbw = 0, g_scsi_us_data = 0, g_scsi_us_csw = 0;
static uint64_t g_scsi_cmds = 0, g_scsi_bytes = 0;
// Разделение по типу операции: без него из общей цифры не видно, чтения это
// или записи, а значит не видно, кто именно генерирует лишний трафик.
static uint64_t g_scsi_reads = 0, g_scsi_read_bytes = 0;
static uint64_t g_scsi_writes = 0, g_scsi_write_bytes = 0;
// Максимальный размер одной команды: показывает, дробится ли крупная
// запись на мелкие (тогда max будет маленьким) или дублируется (max
// большой, но команд всё равно много).
static uint32_t g_scsi_wmax = 0, g_scsi_rmax = 0;
// Фаза данных отдельно для чтения и записи: без этого не отличить
// «медленный транспорт» от «медленная синхронная запись накопителя».
static uint64_t g_scsi_us_data_rd = 0, g_scsi_us_data_wr = 0;
// Крупные чтения (>= 16 КБ) отдельно: мелкие обходы каталога по полсектора
// тянут среднее вниз и маскируют реальную пропускную способность.
static uint64_t g_scsi_big_rd_us = 0, g_scsi_big_rd_bytes = 0;
static uint32_t g_scsi_cur_bytes = 0;
static bool g_scsi_cur_is_read = false;
// Куда выделился экстент потока — чтобы увидеть, не залезает ли он на
// служебные области тома (битмап, корневой каталог). Если залезает, то
// запись данных затирает метаданные, и файл после закрытия читается как
// пустой — ровно тот симптом, который ловим.
static uint32_t g_stream_first_cluster = 0;
static uint64_t g_uas_cmds_ok = 0; // сколько команд UAS отработало до отказа — привязывает сбой к номеру, а не к "через некоторое время"
// Разбивка блочных операций по тому, кто их вызвал (см. ExfatIoTag).
static uint64_t g_tag_cmds[EXFAT_IO_TAG_MAX] = {0};
static uint64_t g_tag_bytes[EXFAT_IO_TAG_MAX] = {0};
static uint64_t g_tag_us[EXFAT_IO_TAG_MAX] = {0};
// Время ВНУТРИ exfat_append_file(). Вместе с замером клиента даёт разбор,
// которого не хватало: клиент видит полный round-trip, теги — только
// блочные операции, а разница между ними (IPC, маршрутизация пути,
// vfs_lock) до сих пор нигде не была видна и оценивалась на глаз.
static uint64_t g_append_us = 0;
static uint64_t g_append_n = 0;
// Время ВСЕГО пути cmd 121 внутри драйвера — от разбора пути до ответа.
// Нужно, чтобы отделить "драйвер работает" от "сообщение едет": замер
// клиента (1044 мкс) вдвое больше exfat_append_file (514 мкс), а у чтения
// при той же обёртке vfs_lock/seL4_Call/vfs_unlock разница всего 30 мкс.
// Значит дело не в IPC вообще, и гадать, в чём, второй раз не стоит.
static uint64_t g_vfs_t0 = 0;
static uint64_t g_cmd121_us = 0;

static inline uint64_t scsi_us_since(uint64_t t0) {
    if (g_cntfrq == 0) return 0;
    return (read_cntvct() - t0) * 1000000ull / g_cntfrq;
}



static inline seL4_IPCBuffer* get_local_ipc() {
    seL4_Word tls_addr;
    asm volatile("mrs %0, tpidrro_el0" : "=r"(tls_addr));
    return (seL4_IPCBuffer*)(tls_addr - 1024);
}

void __assert_fail(const char *expr, const char *file, int line, const char *func) { while (1) seL4_Yield(); }

static int my_strlen(const char* s) { int len = 0; while (s[len]) len++; return len; }

// Сколько байт строки влезает в ОДИН IPC к консоли. msg[0] занят номером
// syscall'а, дальше по одному байту на слово, всего слов
// seL4_MsgMaxLength (=120) — значит потолок 119 байт. Раньше тут стояло
// 100 "с запасом", и из-за этого строка длиннее 100 байт уезжала двумя
// сообщениями, между которыми в консоль успевал влезть другой драйвер.
// ВАЖНО: атомарность гарантирована ТОЛЬКО для строк <= этого значения.
// Строка длиннее по-прежнему поедет кусками — это предел транспорта, а
// не недосмотр: сам uart_driver печатает байты сразу в железо и никакой
// сборки строк не делает (буферизовать нельзя — приглашение шелла
// "sandbox[6] /root> " идёт без перевода строки и должно появляться
// немедленно). Поэтому подписи у sys_puthex_line держим короткими.
constexpr int USB_PUTS_MAX_CHUNK = seL4_MsgMaxLength - 1;

static void sys_puts(seL4_CPtr console_ep, const char *str) {
    seL4_IPCBuffer *ipc = get_local_ipc();
    int total_len = my_strlen(str);
    int offset = 0;
    while (offset < total_len) {
        int chunk = total_len - offset;
        if (chunk > USB_PUTS_MAX_CHUNK) chunk = USB_PUTS_MAX_CHUNK;
        ipc->msg[0] = 8; // SYS_PUTS
        for (int i = 0; i < chunk; i++) ipc->msg[i + 1] = str[offset + i];
        seL4_Call(console_ep, seL4_MessageInfo_new(0, 0, 0, chunk + 1));
        offset += chunk;
    }
}

// Строка с числом собирается ЦЕЛИКОМ и уходит одним сообщением. Раньше
// это были три отдельных вызова (подпись, число, перевод строки), а между
// ними в консоль успевал влезть другой драйвер — в логе получалось две
// строки, вложенные друг в друга ("[USB] VL805: версия прошивки = [MBOX]
// неиспользуемые энергодомены ... 0x000138c0").
static void sys_puthex_line(seL4_CPtr console_ep, const char* label, uint64_t val, int digits) {
    // Буфер с запасом на САМУЮ длинную подпись в файле (336 байт под
    // LOG_USB) плюс "0x", 16 цифр, перевод строки и терминатор. Раньше
    // было 160 с обрезкой на 136 байтах — три подписи молча теряли хвост,
    // причём обрез мог разрубить UTF-8 посередине и выдать битый символ.
    char line[384];
    int n = 0;
    while (label[n] && n < (int)sizeof(line) - 24) { line[n] = label[n]; n++; }
    line[n++] = '0'; line[n++] = 'x';
    for (int i = digits - 1; i >= 0; i--) line[n++] = "0123456789abcdef"[(val >> (i * 4)) & 0xF];
    line[n++] = '\n';
    line[n] = 0;
    sys_puts(console_ep, line);
}

static void sys_puthex32(seL4_CPtr console_ep, const char* label, uint32_t val) {
    sys_puthex_line(console_ep, label, val, 8);
}

static void sys_puthex16(seL4_CPtr console_ep, const char* label, uint16_t val) {
    sys_puthex32(console_ep, label, (uint32_t)val);
}

static void sys_puthex64(seL4_CPtr console_ep, const char* label, uint64_t val) {
    sys_puthex_line(console_ep, label, val, 16);
}

// issuse.txt №74/в — 37-я hw-попытка: НАЙДЕНА ДВУСМЫСЛЕННОСТЬ в
// диагностике 31-36-й попыток — старая версия читала Device Status
// VL805 через IPC-звонок root'у (SYS_PCIE_VL805_DEVSTATUS_PROBE),
// который выполнялся ПОКА root САМ висел в своём seL4_Call на
// usb_cmd_ep (форвард DRIVER_SIGNAL_RESTART) — тот вызов не мог
// нормально обслуживаться, и что-то (не главный switch(syscall_num) в
// main.cpp — тот дал бы честный -1) эхом отражало MR0 обратно
// (подтверждено на живом железе: probe-status = 0x99 = 153 = сам номер
// syscall'а). ВСЯ находка "VL805 умирает" (31-36 попытки) МОГЛА БЫТЬ
// артефактом этого программного бага, а не реальным поведением
// железа. Вместо починки реентерабельности — прямое чтение через
// PLAT_PCIE_CFG_DATA_USB_VADDR (read-only маппинг ТОЙ ЖЕ физической
// страницы PLAT_PCIE_CFG_DATA_PADDR в СОБСТВЕННОМ vspace usb_driver,
// см. spawn_process()/main.cpp) — БЕЗ IPC вообще, значит без риска
// реентерабельности. Полагается на то, что PCIE_EXT_CFG_INDEX уже
// указывает на VL805 (root выставляет его в root_pcie_fundamental_
// reset()/checkpoint F и больше никто его не меняет — usb_driver НЕ
// имеет доступа к RGR1-странице, где сидит этот индекс, вообще).
static uint32_t read_vl805_devstatus_direct() {
    uint32_t raw = *(volatile uint32_t*)(PLAT_PCIE_CFG_DATA_USB_VADDR + PCI_EXPRESS_CAP_VL805_DEVICE_STATUS_OFFSET);
    return (raw >> 16) & 0xFFFFu;
}

// --- Регистровая карта xHCI (см. xHCI спецификацию 1.2; PLAT_XHCI_VADDR —
// база MMIO-окна, платформенные PADDR/IRQ/SIZE — см. platform.h). ---

// Capability Registers (от базы xHCI)
constexpr uintptr_t XHCI_CAPLENGTH   = 0x00; // u8
constexpr uintptr_t XHCI_HCIVERSION  = 0x02; // u16
constexpr uintptr_t XHCI_HCSPARAMS1  = 0x04;
constexpr uintptr_t XHCI_HCSPARAMS2  = 0x08;
constexpr uintptr_t XHCI_HCCPARAMS1  = 0x10;
constexpr uintptr_t XHCI_DBOFF       = 0x14;
constexpr uintptr_t XHCI_RTSOFF      = 0x18;

// Operational Registers (offset относительно op_base = xhci_base + CAPLENGTH)
constexpr uintptr_t XHCI_OP_USBCMD   = 0x00;
constexpr uintptr_t XHCI_OP_USBSTS   = 0x04;
constexpr uintptr_t XHCI_OP_PAGESIZE = 0x08;
constexpr uintptr_t XHCI_OP_CRCR     = 0x18; // u64
constexpr uintptr_t XHCI_OP_DCBAAP   = 0x30; // u64
constexpr uintptr_t XHCI_OP_CONFIG   = 0x38;
constexpr uintptr_t XHCI_OP_PORTSC_BASE = 0x400; // + (port-1)*0x10

constexpr uint32_t USBCMD_RS    = (1u << 0);
constexpr uint32_t USBCMD_HCRST = (1u << 1);
constexpr uint32_t USBCMD_INTE  = (1u << 2);
constexpr uint32_t USBSTS_HCH   = (1u << 0);
constexpr uint32_t USBSTS_HSE   = (1u << 2);
constexpr uint32_t USBSTS_EINT  = (1u << 3);
constexpr uint32_t USBSTS_CNR   = (1u << 11);

constexpr uint32_t PORTSC_CCS = (1u << 0);
constexpr uint32_t PORTSC_PED = (1u << 1);
constexpr uint32_t PORTSC_PR  = (1u << 4);
constexpr uint32_t PORTSC_PP  = (1u << 9);
constexpr uint32_t PORTSC_CSC = (1u << 17);
constexpr uint32_t PORTSC_PRC = (1u << 21);
// RW1C-биты PORTSC, которые НЕЛЬЗЯ случайно затереть при read-modify-write
// (запись 0 в PED, например, отключает порт) — маска для "не трогать при
// простом опросе".
constexpr uint32_t PORTSC_RW1C_MASK = PORTSC_CSC | (1u<<18) | (1u<<19) | (1u<<20) | PORTSC_PRC | (1u<<22) | (1u<<23);

// Runtime Registers (offset относительно rt_base = xhci_base + RTSOFF)
constexpr uintptr_t XHCI_RT_IR0 = 0x20; // Interrupter Register Set 0
constexpr uintptr_t XHCI_IR_IMAN   = 0x00;
constexpr uintptr_t XHCI_IR_IMOD   = 0x04;
constexpr uintptr_t XHCI_IR_ERSTSZ = 0x08;
constexpr uintptr_t XHCI_IR_ERSTBA = 0x10; // u64
constexpr uintptr_t XHCI_IR_ERDP   = 0x18; // u64

constexpr uint32_t IMAN_IP = (1u << 0);
constexpr uint32_t IMAN_IE = (1u << 1);
constexpr uint64_t ERDP_EHB = (1ull << 3);

// TRB (16 байт) — Parameter(u64) + Status(u32) + Control(u32). Control:
// Cycle[0], TRB Type[15:10].
struct Trb {
    uint64_t parameter;
    uint32_t status;
    uint32_t control;
};
constexpr int TRB_TYPE_SHIFT = 10;
constexpr uint32_t trb_type(uint32_t t) { return t << TRB_TYPE_SHIFT; }
constexpr uint32_t TRB_TYPE_MASK = 0x3F << TRB_TYPE_SHIFT;

constexpr uint32_t TRB_TYPE_LINK               = 6;
constexpr uint32_t TRB_TYPE_ENABLE_SLOT_CMD     = 9;
constexpr uint32_t TRB_TYPE_DISABLE_SLOT_CMD    = 10;
constexpr uint32_t TRB_TYPE_ADDRESS_DEVICE_CMD  = 11;
constexpr uint32_t TRB_TYPE_CONFIGURE_ENDPOINT_CMD = 12; // Milestone 4
constexpr uint32_t TRB_TYPE_EVALUATE_CONTEXT_CMD  = 13; // обновление EP0 MaxPacketSize у Full Speed, см. ep0_update_max_packet()
// ТАЙМАУТ ОЖИДАНИЯ BULK-ПЕРЕДАЧИ. Был зашит числом 1000 мс в четырёх
// местах, и это оказалось корнем отказов записи, пойманных 2026-11-12:
// накопитель Netac в корневом порту на дописывании 256 КБ изредка не
// успевает за секунду (внутренняя сборка мусора флеш-памяти — штатное
// поведение, а не неисправность), драйвер объявляет таймаут, останавливает
// эндпоинт, и дальше сессия Bulk-Only уже рассинхронизирована: следующие
// попытки получают Context State Error (код 0x13), а повтор после
// Mass Storage Reset не помогает. В прогоне на запись отказ ловился на
// каждом втором-третьем прогоне по 100 дописываний.
// Почему 5 секунд, а не 30 как в Linux: ждать можно сколько угодно без
// риска для живучести — wait_transfer_completion() на каждом витке двигает
// счётчик прогресса, и сторож такой драйвер мёртвым не считает. Но чем
// дольше предел, тем позже мы заметим ДЕЙСТВИТЕЛЬНО вставшую шину (это
// отдельный открытый отказ, стопор PCIe), поэтому берём запас впятеро, а
// не втридцатеро.
constexpr uint32_t USB_BULK_TIMEOUT_MS = 5000;

constexpr uint32_t TRB_TYPE_STOP_ENDPOINT_CMD   = 15; // xHCI 6.4.3.6 — обязателен перед Set TR Dequeue, если эндпоинт НЕ Halted
constexpr uint32_t TRB_TYPE_RESET_ENDPOINT_CMD  = 14; // Фаза 8 (df) — восстановление bulk-эндпоинта после ошибки, xHCI 6.4.3.9
constexpr uint32_t TRB_TYPE_SET_TR_DEQUEUE_CMD  = 16; // xHCI 6.4.3.10, идёт СРАЗУ после Reset Endpoint
constexpr uint32_t TRB_TYPE_NO_OP_CMD           = 23;
constexpr uint32_t TRB_TYPE_TRANSFER_EVENT      = 32;
constexpr uint32_t TRB_TYPE_COMMAND_COMPLETION_EVENT = 33;
constexpr uint32_t TRB_TYPE_PORT_STATUS_CHANGE_EVENT = 34;
constexpr uint32_t TRB_TYPE_SETUP_STAGE = 2;
constexpr uint32_t TRB_TYPE_DATA_STAGE  = 3;
constexpr uint32_t TRB_TYPE_STATUS_STAGE = 4;
constexpr uint32_t TRB_TYPE_NORMAL      = 1; // Milestone 5+ (bulk-передачи), объявлена заранее

constexpr uint32_t TRB_CYCLE = (1u << 0);
constexpr uint32_t TRB_TC    = (1u << 1); // Toggle Cycle (только в Link TRB)
constexpr uint32_t TRB_IOC   = (1u << 5); // Interrupt On Completion
constexpr uint32_t TRB_CH    = (1u << 4); // Chain — TRB продолжается следующим (один TD из нескольких TRB)

// --- Глобальное состояние ---
static volatile uint8_t *g_xhci_base = nullptr;
static volatile uint8_t *g_op_base = nullptr;
static volatile uint8_t *g_rt_base = nullptr;
static volatile uint8_t *g_db_base = nullptr;
static int g_ctx_size = 32; // 32 или 64 байта на контекст — см. HCCPARAMS1.CSZ
// HCCPARAMS1 биты[15:12] — Max Primary Stream Array Size. 0 = контроллер
// bulk streams НЕ поддерживает вообще; значение p означает, что массив
// может быть до 2^(p+1) входов. Нужен, чтобы не пытаться включить UAS на
// SuperSpeed там, где потоков нет (эталон в такой ситуации честно
// отказывается от UAS — см. uas-detect.h).
static uint32_t g_max_psa_size = 0;

static inline volatile uint32_t* reg32(volatile uint8_t *base, uintptr_t off) {
    return (volatile uint32_t*)(base + off);
}

// Двадцать шестая попытка (см. ROADMAP.md) — 64-битные Operational/Runtime
// регистры xHCI (DCBAAP/CRCR/ERSTBA/ERDP) НЕЛЬЗЯ читать/писать одной
// 64-битной инструкцией на этом железе: живой readback DCBAAP сразу после
// записи показал НИЖНИЕ 32 бита, продублированные в ОБЕИХ половинах
// (`0x4000500040005000` вместо реально записанного `0x440005000`) — явный
// признак того, что регистр физически 32-битный по шине (сверено с самой
// xHCI-спецификацией — она прямо рекомендует раздельные 32-битные LO/HI
// доступы для платформ без нативной атомарной 64-битной шины, а не
// одну 64-битную STR/LDR). Пишем/читаем ВСЕГДА раздельно: LO по off,
// HI по off+4 — единственный универсально-корректный способ.
static inline void reg64_write_split(volatile uint8_t *base, uintptr_t off, uint64_t val) {
    *reg32(base, off)     = (uint32_t)(val & 0xFFFFFFFFu);
    *reg32(base, off + 4) = (uint32_t)(val >> 32);
}
static inline uint64_t reg64_read_split(volatile uint8_t *base, uintptr_t off) {
    uint32_t lo = *reg32(base, off);
    uint32_t hi = *reg32(base, off + 4);
    return ((uint64_t)hi << 32) | lo;
}

// Опрос с ограничением по wall-clock времени (тот же приём, что
// emmc_wait_irpt_bit() в blk_driver.cpp) — НИКОГДА не виснет навсегда.
static bool wait_ms(uint32_t timeout_ms, bool (*cond)()) {
    uint64_t deadline = read_cntvct() + (uint64_t)timeout_ms * g_cntfrq / 1000;
    while (!cond()) {
        if (read_cntvct() >= deadline) return false;
        driver_state_progress(); // пошаговый watchdog: "я в цикле ожидания, но живой"
        seL4_Yield();
    }
    return true;
}

// Milestone 1 (закрытие Фазы 14, см. ROADMAP.md/план) — обобщённое TRB-
// кольцо "производителя" (Command Ring, EP0/Bulk-OUT/Bulk-IN Transfer
// Ring'и) — структура нужна как тип ПОЛЯ в UsbDeviceSlot ниже, поэтому
// определена ДО него (сами хелперы init_trb_ring()/ring_enqueue_trb() —
// дальше в файле, там же, где раньше).
struct TrbRing {
    volatile Trb *base = nullptr; // vaddr сегмента
    uint64_t dev_base = 0;        // device-видимый (см. to_dev_addr) физический адрес начала сегмента
    int enqueue_idx = 0;
    uint32_t pcs = 1;              // Producer Cycle State, см. xHCI 4.9.2
};

// --- Найденное устройство ---
struct UsbFoundDevice {
    bool found = false;
    uint16_t vendor_id = 0;
    uint16_t product_id = 0;
    uint8_t device_class = 0;
    uint8_t device_subclass = 0;
    uint8_t device_protocol = 0;
};

// Milestone 3 (закрытие Фазы 14, см. ROADMAP.md/план) — bulk-эндпоинты
// Mass Storage / SCSI Transparent / Bulk-Only Transport интерфейса,
// найденные разбором Configuration Descriptor (см. step9_get_configuration_descriptor).
// Четыре конвейера UAS. В отличие от BOT (две трубы: OUT для команды и
// данных, IN для данных и статуса) UAS разводит их по назначению, и именно
// это позволяет держать несколько команд в полёте: статус приходит по
// СВОЕЙ трубе с тегом, не мешая передаче данных.
// Назначение трубы объявляется Pipe Usage Descriptor (тип 0x24) сразу
// после дескриптора эндпоинта; порядок эндпоинтов не гарантирован, поэтому
// опираться надо на bPipeID, а не на порядок.
struct UsbUasPipes {
    bool found = false;
    uint8_t cmd_addr = 0,  status_addr = 0,  in_addr = 0,  out_addr = 0;
    uint16_t cmd_mps = 0,  status_mps = 0,   in_mps = 0,   out_mps = 0;
    // MaxBurst из SS Endpoint Companion Descriptor КАЖДОЙ трубы отдельно.
    // Брать его у одноимённых bulk-эндпоинтов Bulk-Only alt-setting'а
    // нельзя: это другой alt-setting со своими companion-дескрипторами,
    // совпадение адресов эндпоинта ничего про MaxBurst не гарантирует.
    uint8_t cmd_burst = 0, status_burst = 0, in_burst = 0, out_burst = 0;
    // bmAttributes каждой трубы: все четыре обязаны быть Bulk (тип 2).
    // Разбор идёт по bPipeID и НЕ проверяет тип эндпоинта сам по себе —
    // без этой проверки не-bulk труба уехала бы в EP Context как bulk.
    uint8_t cmd_attr = 0, status_attr = 0, in_attr = 0, out_attr = 0;
    // bmAttributes из SS Endpoint Companion: для bulk биты[4:0] —
    // ПОКАЗАТЕЛЬ СТЕПЕНИ числа потоков (0 = потоков нет, 5 = 2^5 = 32).
    // У RTL9210C это 5 на трубах статуса/данных и 0 на трубе команд —
    // ровно то же деление, что в эталоне (usb_alloc_streams на eps+1).
    uint8_t cmd_streams = 0, status_streams = 0, in_streams = 0, out_streams = 0;
    uint8_t interface_num = 0, alt_setting = 0;
};
constexpr uint8_t USB_DESC_TYPE_PIPE_USAGE = 0x24;
constexpr uint8_t UAS_PIPE_ID_CMD    = 1;
constexpr uint8_t UAS_PIPE_ID_STATUS = 2;
constexpr uint8_t UAS_PIPE_ID_DATA_IN  = 3;
constexpr uint8_t UAS_PIPE_ID_DATA_OUT = 4;

struct UsbBulkEndpoints {
    bool found = false;
    uint8_t bulk_out_addr = 0;      // bEndpointAddress целиком (bit7=0)
    uint8_t bulk_in_addr = 0;       // bEndpointAddress целиком (bit7=1)
    uint16_t bulk_out_mps = 0;
    uint16_t bulk_in_mps = 0;
    uint8_t bulk_out_max_burst = 0; // из SS Endpoint Companion Descriptor, 0 если не SuperSpeed
    uint8_t bulk_in_max_burst = 0;
    uint8_t config_value = 0;       // bConfigurationValue — нужен для SET_CONFIGURATION (Milestone 4)
    uint8_t interface_num = 0;      // bInterfaceNumber Mass Storage интерфейса — нужен для BOT Reset (issuse.txt №14)
};

// Milestone 6 — найденная ёмкость устройства (см. step14_read_capacity).
struct UsbCapacity {
    bool found = false;
    uint32_t last_lba = 0;
    uint32_t block_size = 0;
};

// Фаза 15 (несколько накопителей одновременно, см. ROADMAP.md/план) —
// раньше ВСЁ состояние одного накопителя (found/bulk_eps/slot_id/
// partition_start_sector/EXFAT_Instance/mounted-флаг/volume_name/port/
// DCI/Transfer Ring'и) жило в отдельных одиночных глобалах — архитектурно
// поддерживалось РОВНО одно устройство. Теперь один слот = один
// накопитель, `g_usb_devices[USB_MAX_DEVICES]` — по числу физических
// разъёмов платы (см. план). Низкоуровневая xHCI-механика (TrbRing,
// bulk_transfer(), scsi_command(), wait_transfer_completion()) уже была
// параметризована явными аргументами — переделывать её не потребовалось,
// только код, который её вызывает (везде ниже добавлен параметр idx —
// индекс в этом массиве).
struct UsbDeviceSlot {
    bool in_use = false;   // слот занят (в процессе перечисления ИЛИ уже смонтирован) — см. find_free_device_slot()
    int port = 0;          // корневой root-порт (0 = не привязан; Фаза B добавит хаб-топологию)
    uint8_t slot_id = 0;   // xHCI Slot ID
    UsbFoundDevice found;
    UsbBulkEndpoints bulk_eps;
    UsbUasPipes uas; // конвейеры UAS, если устройство их объявляет (см. UsbUasPipes)
    UsbCapacity capacity;
    uint32_t partition_start_sector = 0;
    EXFAT_Instance fs;
    bool storage_mounted = false;
    // "usb0" — стабильный фоллбэк ПЕРВОГО слота (см. route_vfs_path() в
    // shell.cpp/h/sys_client.h) на случай скриптов/привычки; остальные
    // слоты фоллбэчат на "usbN".
    char volume_name[32] = "usb0";
    uint8_t bulk_out_dci = 0, bulk_in_dci = 0;
    TrbRing ep0_ring, bulkout_ring, bulkin_ring;
    // UAS — две ДОПОЛНИТЕЛЬНЫЕ трубы (команд и статуса) со своими
    // кольцами. Трубы ДАННЫХ у UAS — это те же bulkin_ring/bulkout_ring:
    // отдельные кольца под них не нужны, меняются только DCI (bulk_*_dci
    // пересчитываются под адреса UAS-эндпоинтов в step_uas_setup()).
    bool uas_active = false;
    // Configure Endpoint на трубы UAS уже принят контроллером. Нужен
    // откату: чтобы вернуться на Bulk-Only, эти трубы надо ЯВНО сбросить
    // Drop-флагами, а не просто добавить поверх bulk-эндпоинты заново.
    bool uas_eps_configured = false;
    uint8_t uas_cmd_dci = 0, uas_status_dci = 0;
    TrbRing uas_cmd_ring, uas_status_ring;
    seL4_Word uas_cmdring_paddr = 0, uas_statring_paddr = 0;
    seL4_Word uas_streams_paddr = 0;
    uint16_t uas_next_tag = 1; // тег 0 зарезервирован спекой UAS
    // На SuperSpeed трубы статуса и данных обслуживаются через bulk
    // streams (см. PLAT_XHCI_UAS_STREAMS_VADDR); труба команд — всегда
    // обычная, потоков она не объявляет.
    bool uas_use_streams = false;
    // Скорость линка (поле Slot Context Speed: 1=Full, 2=Low, 3=High,
    // 4=SuperSpeed). Хранится, чтобы итоговая строка про устройство могла
    // её назвать: раньше "Скорость: ..." печаталась отдельной строкой во
    // время перечисления и относилась неизвестно к кому — рядом шли строки
    // хаба и второго накопителя.
    uint32_t link_speed = 0;
    // per-device paddr'ы (считаются в main() один раз из BOOT_USB_*_PADDR
    // — базового адреса — плюс idx*4096, см. h/platform.h).
    seL4_Word ep0_trring_paddr = 0, ctrl_buf_paddr = 0;
    seL4_Word bulkout_trring_paddr = 0, bulkin_trring_paddr = 0;
    seL4_Word cbw_csw_paddr = 0, bounce_paddr = 0;
    // Milestone B1 (Фаза 15) — слот занят ХАБОМ (found.device_class ==
    // USB_CLASS_HUB), не накопителем: bulk_eps/fs/storage_mounted
    // остаются в нулевом состоянии, эти два поля — единственное, что
    // реально используется. bPwrOn2PwrGood — в единицах по 2мс (см. USB
    // 2.0 spec 11.23.2.1), понадобится в B2 (сколько ждать после
    // включения питания порта хаба перед опросом статуса).
    // Ограничение диапазона bNbrPorts, см. место разбора Hub Descriptor:
    // поле однобайтное и приходит от устройства, а циклы по портам ведутся
    // в uint8_t — значение 255 заворачивало счётчик и делало цикл вечным.
    uint8_t hub_num_ports = 0;
    uint8_t hub_pwr_on_to_pwr_good = 0;
    // Milestone B2 (доп.) — wHubCharacteristics биты 5-6 (см. USB 2.0
    // spec Table 11-13), нужно детям этого хаба для их Slot Context'а
    // (TT Think Time) в B3.
    uint8_t hub_tt_think_time = 0;
    // Milestone B3 (доп.) — Interrupt-эндпоинт хаба (статус портов).
    // Найдено на живом железе: без РЕАЛЬНОГО EP Context (не только
    // Slot-полей) Configure Endpoint не переводит Slot State хаба в
    // Configured (остаётся Addressed) — Address Device ребёнка падает с
    // Parameter Error, даже если Parent Hub Slot ID/Number of Ports
    // формально верны. Сама передача данных с этого эндпоинта (опрос
    // изменений портов) — Milestone B4, здесь только конфигурируется.
    uint8_t hub_int_ep_addr = 0;
    uint16_t hub_int_ep_mps = 0;
    uint8_t hub_int_ep_interval = 0;
    uint8_t hub_int_dci = 0; // вычислен в step_hub_configure_slot(), нужен B4 для доорбелла опроса
    uint64_t hub_int_pending_trb = 0; // Milestone B4 — device-адрес "слушающего" TRB, ждём его Transfer Event не блокируясь (try_check_transfer_complete)
    uint8_t hub_int_errors = 0;       // подряд идущие ошибки interrupt-передачи хаба, см. usb_int_recover_tick
    uint8_t hub_int_err_cc = 0;
    uint64_t hub_recover_at = 0;      // CNTVCT, когда восстанавливать эндпоинт; 0 — не нужно

    // USB HID-клавиатура (boot protocol) — см. step_kbd_configure().
    // Устроена так же, как Interrupt-эндпоинт хаба выше: одна "слушающая"
    // TRB, событие приходит прерыванием, после обработки перевооружается.
    // Кольцо и буфер приземления тоже те же — bulkin_ring и bounce_paddr:
    // у клавиатуры нет bulk-эндпоинтов, эти страницы иначе простаивали бы.
    bool kbd = false;
    uint8_t kbd_if = 0;
    uint8_t kbd_ep_addr = 0;
    uint16_t kbd_ep_mps = 0;
    uint8_t kbd_ep_interval = 0;
    uint8_t kbd_dci = 0;
    uint64_t kbd_pending_trb = 0;
    uint8_t kbd_old[8] = {0};     // прошлый отчёт — новые нажатия это разность с ним
    uint8_t kbd_locks = 0;        // CapsLock / NumLock / ScrollLock, биты KBD_LOCK_*
    bool kbd_leds_dirty = false;  // состояние замков изменилось — отправить SET_REPORT
    uint8_t kbd_repeat_key = 0;   // зажатая клавиша для автоповтора
    uint8_t kbd_repeat_mods = 0;
    uint64_t kbd_repeat_at = 0;   // CNTVCT следующего повтора
    uint8_t kbd_errors = 0;       // подряд идущие ошибки отчёта, см. poll_hub_interrupts
    uint8_t kbd_err_cc = 0;       // код последней ошибки — для сообщения при восстановлении
    uint64_t kbd_recover_at = 0;  // CNTVCT, когда восстанавливать эндпоинт; 0 — не нужно

    // Milestone B3 (Фаза 15) — если это устройство ЗА хабом (не на
    // корневом порту): parent_hub_idx — индекс ХАБА в этом же массиве,
    // остальные поля — то, что Slot Context (dword2, см. step7/step10)
    // должен нести ДАЛЬШЕ каждой командой, которая его переписывает
    // (Address Device, Configure Endpoint), иначе xHCI потеряет
    // хаб-топологию устройства. false/0 для корневых устройств —
    // поведение НЕ меняется относительно Фазы A/B1/B2.
    bool behind_hub = false;
    int parent_hub_idx = -1;
    uint8_t parent_hub_slot_id = 0;
    uint8_t parent_port_number = 0;
    bool parent_multi_tt = false;
    // Transaction Translator, через который ходит это Full/Low Speed
    // устройство: Slot ID хаба с TT и номер его порта (0 — TT не нужен).
    // НЕ всегда непосредственный родитель — см. enumerate_device_behind_hub.
    uint8_t tt_hub_slot_id = 0;
    uint8_t tt_port = 0;
    uint8_t parent_tt_think_time = 0;
    // issuse.txt №15 — НАЙДЕНО НА ЖИВОМ ЖЕЛЕЗЕ: parent_port_number один
    // сам по себе достаточен ТОЛЬКО для устройства на 1 уровне вложенности
    // (хаб напрямую на корневом порту). Для 2+ уровней (флешка -> хаб
    // пользователя -> встроенный root-hub VL805 -> корневой порт) нужен
    // ПОЛНЫЙ Route String (по нибблу на каждый ярус, см. xHCI 8.9/USB3
    // spec) и НАСТОЯЩИЙ корневой порт (не порт непосредственного
    // родителя, если сам родитель — тоже не на корневом порту). hub_tier
    // — номер яруса (0 для корневого устройства, 1 для хаба/устройства
    // сразу на корневом хабе, 2 для следующего уровня и т.д.) — считается
    // при перечислении (enumerate_device_behind_hub), наследуется от
    // родителя. route_string_full/root_port_full — уже готовые, полные
    // значения для Slot Context (dword0/dword1), не пересчитываются
    // заново в каждой команде из одного parent_port_number, как раньше.
    uint8_t hub_tier = 0;
    uint32_t route_string_full = 0;
    int root_port_full = 0;
};
static UsbDeviceSlot g_usb_devices[USB_MAX_DEVICES];

// Строит g_usb_devices[idx].volume_name из ASCII vendor[9]/product[17]
// (сырые, ещё пробельно-дополненные строки INQUIRY, как в
// step12_inquiry — SCSI space-pads короткие имена до фиксированной
// ширины поля). Обрезаем хвостовые пробелы у КАЖДОГО поля отдельно
// (иначе "Netac   " дало бы "Netac___-..."), оставшиеся пробелы ВНУТРИ
// имени меняем на '_' — это имя идёт частью пути (/mnt/<имя>), а шелл
// делит аргументы по пробелу.
static void update_usb_volume_name(int idx, const char* vendor, const char* product) {
    char *name = g_usb_devices[idx].volume_name;
    int vlen = 0; while (vendor[vlen] != '\0') vlen++;
    while (vlen > 0 && vendor[vlen - 1] == ' ') vlen--;
    int plen = 0; while (product[plen] != '\0') plen++;
    while (plen > 0 && product[plen - 1] == ' ') plen--;

    int out = 0;
    for (int i = 0; i < vlen && out < 31; i++) {
        name[out++] = (vendor[i] == ' ') ? '_' : vendor[i];
    }
    if (vlen > 0 && plen > 0 && out < 31) name[out++] = '-';
    for (int i = 0; i < plen && out < 31; i++) {
        name[out++] = (product[i] == ' ') ? '_' : product[i];
    }
    if (out == 0) { name[0]='u'; name[1]='s'; name[2]='b'; name[3]='0'+idx; out=4; }
    name[out] = '\0';
}

// --- DMA-регионы (фиксированные виртуальные адреса, см. platform.h;
// физические адреса приходят через BOOT_USB_*_PADDR при спавне). ---
static seL4_Word g_dcbaa_paddr, g_cmdring_paddr, g_erst_paddr, g_evtring_paddr;
// Фаза 15 — devctx_paddr_base/ep0_trring_paddr_base/... это БАЗА подряд
// идущих страниц (см. h/platform.h) — по одной на xHCI Slot ID (devctx)
// или на "наш" индекс устройства (остальные пять). Конкретный адрес —
// devctx_paddr_for(slot_id)/per-device поля в g_usb_devices[idx],
// заполняемые один раз в main() сразу после чтения этих баз.
static seL4_Word g_devctx_paddr_base, g_inputctx_paddr, g_scratchpad_arr_paddr;
static seL4_Word g_scratchpad_buf_paddr[USB_MAX_SCRATCHPAD_PAGES];
static int g_scratchpad_supplied = 0;
static seL4_Word g_ep0_trring_paddr_base;     // Milestone 1 — настоящий EP0 Transfer Ring
static seL4_Word g_ctrl_buf_paddr_base;       // Milestone 2 — буфер данных control-transfer'ов на EP0
static seL4_Word g_bulkout_trring_paddr_base, g_bulkin_trring_paddr_base; // Milestone 4
static seL4_Word g_cbw_csw_paddr_base, g_bounce_paddr_base; // Milestone 5
static seL4_Word g_uas_cmdring_paddr_base, g_uas_statring_paddr_base; // UAS — кольца труб команд и статуса
static seL4_Word g_uas_streams_paddr_base; // UAS — страница Stream Context Array'ев

// Двадцать третья попытка (см. ROADMAP.md) — HSE на Шаге 6 объяснился:
// PCIE_MISC_RC_BAR2_CONFIG_LO/HI (входящее xHCI->RAM окно, читаны на Шаге 0)
// показали offset = 0x400000000 (16GiB), не 0, как предполагалось при
// проектировании DMA (см. platform.h комментарий "dma-ranges НЕ трогали").
// Устройство переводит СВОЙ ("bus"/"dev") адрес в CPU-адрес вычитанием
// этого offset'а (bar_offset = bus - cpu, см. brcm_pcie_set_inbound_windows()
// в ~/u-boot/drivers/pci/pcie_brcmstb.c) — значит, чтобы устройство попало
// РОВНО в наш g_*_paddr (реальный CPU-физический адрес страницы), ему нужно
// давать НЕ сырой g_*_paddr, а g_*_paddr + offset. Применяется КО ВСЕМ
// адресам, которые видит/пишет САМО устройство (DCBAAP, CRCR/Link TRB,
// ERSTBA/ERDP, Device/Input Context указатели, scratchpad) — но НЕ к MMIO
// (PLAT_XHCI_PADDR/PCIE_RC — та ОБРАТНАЯ, уже независимо работающая
// трансляция через outbound-окно 0) и не к vaddr-указателям, которыми
// читает/пишет сам процесс (dcbaa()/cmdring()/... остаются как есть).
constexpr uint64_t PCIE_INBOUND_DMA_OFFSET = 0x400000000ULL; // 16GiB, см. RC_BAR2_CONFIG_HI/LO на Шаге 0
static inline uint64_t to_dev_addr(uint64_t cpu_paddr) { return cpu_paddr + PCIE_INBOUND_DMA_OFFSET; }

static inline volatile uint64_t* dcbaa()      { return (volatile uint64_t*)PLAT_XHCI_DCBAA_VADDR; }
static inline volatile Trb*      cmdring()    { return (volatile Trb*)PLAT_XHCI_CMDRING_VADDR; }
static inline volatile uint8_t*  erst()       { return (volatile uint8_t*)PLAT_XHCI_ERST_VADDR; }
static inline volatile Trb*      evtring()    { return (volatile Trb*)PLAT_XHCI_EVTRING_VADDR; }
// Device Context software НИКОГДА не читает/пишет напрямую (контроллер
// сам заполняет её как результат Address Device/Configure Endpoint) —
// нужен только физический адрес (см. devctx_paddr_for() ниже), vaddr-
// аксессор не требуется.
static inline volatile uint32_t* inputctx()   { return (volatile uint32_t*)PLAT_XHCI_INPUTCTX_VADDR; } // общий, транзитный
static inline volatile uint64_t* scratchpad_arr() { return (volatile uint64_t*)PLAT_XHCI_SCRATCHPAD_ARR_VADDR; }

// Фаза 15 — per-device vaddr/paddr: idx — "наш" индекс устройства
// (0..USB_MAX_DEVICES-1), НЕ xHCI Slot ID. Все шесть ресурсов ниже —
// подряд идущие страницы (см. h/platform.h), поэтому просто base+idx*4096.
static inline volatile Trb*      ep0ring_vaddr(int idx)     { return (volatile Trb*)(PLAT_XHCI_EP0_TRRING_VADDR + (uintptr_t)idx * PLAT_XHCI_RING_STRIDE); }
static inline volatile uint8_t*  ctrlbuf_vaddr(int idx)     { return (volatile uint8_t*)(PLAT_XHCI_CTRL_BUF_VADDR + (uintptr_t)idx * 4096); }
static inline volatile Trb*      bulkoutring_vaddr(int idx) { return (volatile Trb*)(PLAT_XHCI_BULKOUT_TRRING_VADDR + (uintptr_t)idx * PLAT_XHCI_RING_STRIDE); }
static inline volatile Trb*      bulkinring_vaddr(int idx)  { return (volatile Trb*)(PLAT_XHCI_BULKIN_TRRING_VADDR + (uintptr_t)idx * PLAT_XHCI_RING_STRIDE); }
static inline volatile uint8_t*  cbw_vaddr(int idx)         { return (volatile uint8_t*)(PLAT_XHCI_CBW_CSW_VADDR + (uintptr_t)idx * 4096); }
static inline volatile uint8_t*  csw_vaddr(int idx)         { return (volatile uint8_t*)(PLAT_XHCI_CBW_CSW_VADDR + (uintptr_t)idx * 4096 + 64); }

// UAS. Information Unit'ы живут в свободном хвосте ТОЙ ЖЕ страницы, что
// CBW/CSW — Bulk-Only Transport занимает в ней только первые 77 байт
// (CBW 0..30, CSW 64..76), остальные ~4 КБ простаивали.
constexpr uint32_t UAS_CMD_IU_OFFSET   = 512;   // + slot*UAS_CMD_IU_STRIDE
constexpr uint32_t UAS_CMD_IU_STRIDE   = 32;    // Command IU при CDB <= 16 байт — ровно 32 байта
constexpr uint32_t UAS_SENSE_IU_OFFSET = 1024;  // + slot*UAS_SENSE_IU_STRIDE
constexpr uint32_t UAS_SENSE_IU_STRIDE = 512;   // Sense IU реально 16+96=112 Б; 512 — запас, чтобы устройство не могло вызвать babble
constexpr int      UAS_SENSE_IU_SLOTS  = 6;     // (4096-1024)/512 — хватает на глубину очереди 3 (по два буфера на команду)
// Глубина очереди этой фазы — ОДНА команда в полёте (тег меняется, но
// вторая команда не отправляется, пока не пришёл Sense IU первой).
// Очередь >1 — следующая фаза, см. issuse.txt.
constexpr uint16_t UAS_MAX_TAGS = 16;
// Потолок данных на ОДНУ SCSI-команду в режиме UAS, в секторах.
//
// Зачем: на живом железе 2026-09-07 запись в 128 КБ изредка (через
// десятки-тысячи успешных команд) вставала намертво — контроллер доходил
// до последнего TRB цепочки, оставался Running, события не присылал, а
// Stopped EDTLA в Stream Context показывал 114688 байт из 131072, причём
// ОДНО И ТО ЖЕ значение в двух независимых отказах при разной раскладке
// TRB. Известного ограничения для этого моста в unusual_uas.h ядра Linux
// нет, поэтому величина подбирается замером, а не берётся из документа.
// 128 секторов = 64 КБ — первая проверяемая точка.
// Проверено на железе 2026-09-07: снижение до 128 секторов (64 КБ) отказ
// НЕ убрало — передача так же вставала, только теперь за 16 КБ до конца
// 64 КБ вместо 16 КБ до конца 128 КБ. Признак оказался инвариантен к
// объёму, поэтому потолок возвращён в нерабочее положение (равен общему
// пределу), а сама механика дробления оставлена как готовая ручка.
// Секторов за ОДНУ SCSI-команду. Больше не привязано к bounce-буферу:
// передача из/в SHM идёт zero-copy (shm_paddr_for), bounce в ней не
// участвует вообще, и его размер её не ограничивает. Потолок задаёт
// область нагрузки VFS — больше неё за один вызов всё равно не приходит.
constexpr uint32_t UAS_MAX_XFER_SECTORS = VFS_PAYLOAD_MAX / 512u;

static inline volatile Trb*      uas_cmdring_vaddr(int idx)  { return (volatile Trb*)(PLAT_XHCI_UAS_CMDRING_VADDR + (uintptr_t)idx * PLAT_XHCI_RING_STRIDE); }
static inline volatile Trb*      uas_statring_vaddr(int idx) { return (volatile Trb*)(PLAT_XHCI_UAS_STATRING_VADDR + (uintptr_t)idx * PLAT_XHCI_RING_STRIDE); }
static inline volatile uint32_t* uas_streams_vaddr(int idx, uint32_t off) { return (volatile uint32_t*)(PLAT_XHCI_UAS_STREAMS_VADDR + (uintptr_t)idx * 4096 + off); }
// Один поток (Stream ID 1) — глубина очереди этой фазы. Массив всё равно
// не может быть меньше четырёх входов: поле MaxPStreams логарифмическое,
// p -> 2^(p+1). Вход 0 зарезервирован спекой, входы 2-3 остаются нулевыми
// (контроллер обращается к входу только по нашему доорбеллу либо по
// Stream ID, который мы сами устройству и назвали).
constexpr uint32_t UAS_STREAM_ID          = 1;
constexpr uint32_t UAS_MAX_PSTREAMS       = 1;   // 2^(1+1) = 4 входа
constexpr uint32_t UAS_STREAM_ARRAY_ENTRIES = 4;
static inline volatile uint8_t*  uas_cmd_iu_vaddr(int idx, int slot)   { return (volatile uint8_t*)(PLAT_XHCI_CBW_CSW_VADDR + (uintptr_t)idx * 4096 + UAS_CMD_IU_OFFSET + (uintptr_t)slot * UAS_CMD_IU_STRIDE); }
static inline volatile uint8_t*  uas_sense_iu_vaddr(int idx, int slot) { return (volatile uint8_t*)(PLAT_XHCI_CBW_CSW_VADDR + (uintptr_t)idx * 4096 + UAS_SENSE_IU_OFFSET + (uintptr_t)slot * UAS_SENSE_IU_STRIDE); }
// Шаг — USB_BOUNCE_PAGES страниц (2026-09-06 буфер расширен с одной): при
// шаге в 4096 устройства накладывались бы друг на друга.
static inline volatile uint8_t*  bounce_vaddr(int idx)      { return (volatile uint8_t*)(PLAT_XHCI_BOUNCE_VADDR + (uintptr_t)idx * USB_BOUNCE_PAGES * 4096); }

// Device Context — по одной странице на xHCI Slot ID (не на "наш" idx —
// хабы в Фазе B тоже получают Slot ID из того же пространства), см.
// USB_MAX_SLOTS_ENABLED/platform.h.
//
// ИНДЕКС СТРАНИЦЫ = Slot ID - 1, А НЕ Slot ID (аудит 2026-11-12).
// Контроллер выдаёт Slot ID из диапазона 1..MaxSlotsEn (xHCI 4.3.2, ноль
// не выдаётся никогда), а MaxSlotsEn мы ставим в USB_MAX_SLOTS_ENABLED
// (step3_setup_rings). Страниц под Device Context root выделяет ровно
// USB_MAX_SLOTS_ENABLED, с номерами 0..N-1 (main.cpp, devctx_frame[]).
// Прежняя формула "база + slot_id * 4096" поэтому не использовала
// страницу 0 вовсе, а Slot ID = N отправляла на страницу N — то есть ЗА
// выделенный массив. Следом за ним root выделяет страницу Input Context
// (и по виртуальным адресам она же: PLAT_XHCI_INPUTCTX_VADDR =
// PLAT_XHCI_DEVCTX_VADDR + N страниц), так что восьмому одновременно
// подключённому устройству контроллер получал в DCBAA адрес нашего
// транзитного Input Context и писал свой выходной контекст поверх того,
// из чего мы собираем КАЖДУЮ следующую команду, а мы затирали его контекст
// при сборке команды любому другому устройству. До восьми слотов дело
// доходит на обычном железе: встроенный хаб платы, внешний хаб (у него
// два слота — SuperSpeed и High Speed ипостаси) и пять устройств.
// Slot ID вне диапазона сюда не попадает (step6_enable_slot его
// отвергает); на случай нулевого slot_id от диагностического вызова по
// уже снятому устройству индекс прижимается к нулю, чтобы чтение
// осталось внутри своих страниц.
static inline uint32_t devctx_page_index(uint8_t slot_id) {
    return (slot_id >= 1 && slot_id <= USB_MAX_SLOTS_ENABLED) ? (uint32_t)slot_id - 1u : 0u;
}
static inline seL4_Word devctx_paddr_for(uint8_t slot_id) { return g_devctx_paddr_base + (seL4_Word)devctx_page_index(slot_id) * 4096; }
// Milestone B3 (Фаза 15, диагностика) — раньше vaddr-аксессор для Device
// Context был признан ненужным (software её не пишет, только paddr для
// dcbaa()) — понадобился ЖИВОЙ READBACK: после Configure Endpoint для
// хаба нужно убедиться, что контроллер РЕАЛЬНО записал туда Hub-бит/
// Number of Ports, а не гадать по одному коду завершения команды.
static inline volatile uint32_t* devctx_vaddr_for(uint8_t slot_id) { return (volatile uint32_t*)(PLAT_XHCI_DEVCTX_VADDR + (uintptr_t)devctx_page_index(slot_id) * 4096); }

constexpr int CMDRING_TRB_COUNT = 4096 / 16; // 256
constexpr int EVTRING_TRB_COUNT = 4096 / 16; // 256
constexpr int TRB_RING_COUNT    = 4096 / 16; // 256 — общий размер для любого производящего (не Event) кольца, см. TrbRing ниже
// issuse.txt №15 — НАЙДЕНО НА ЖИВОМ ЖЕЛЕЗЕ: живой тест поймал полный
// зависон системы БЕЗ единого дальнейшего сообщения в логе и БЕЗ
// срабатывания watchdog'а usb_driver'а — печать останавливалась ровно
// после чтения битмапа interrupt-эндпоинта хаба, ДО следующего печатного
// вызова (hub_get_port_status()). Единственный цикл между ними без
// собственного дедлайна — внутренний `while (dequeue_event_trb(ev))`
// внутри wait_transfer_completion()/wait_command_completion()/
// try_check_transfer_complete() (и одноразового дренажа в
// poll_hub_interrupts()) — если event ring когда-либо попадёт в
// состояние, где dequeue_event_trb() бесконечно возвращает true (не
// понят точный триггер, но это ЕДИНСТВЕННОЕ место без верхней границы
// на число итераций), внешний дедлайн по read_cntvct() никогда не
// перепроверяется — настоящий зависон, не просто долгое ожидание.
// Защитный потолок ниже НЕ объясняет первопричину, но переводит отказ
// из "весь стенд намертво, watchdog не помогает" в чистый, ограниченный
// по времени возврат false с диагностикой — и даёт данные для следующего
// живого теста (какая функция и с каким dev.slot_id/hp упёрлась).
constexpr int EVT_RING_DRAIN_SANITY_CAP = 20000;

static int g_evt_dequeue_idx = 0;
static uint32_t g_evt_ccs = 1;

// Milestone 1 (закрытие Фазы 14, см. ROADMAP.md/план) — обобщённое TRB-кольцо
// "производителя" (Command Ring, и с этого момента — EP0 Transfer Ring;
// в будущих milestone'ах — Bulk-OUT/Bulk-IN Transfer Rings). Раньше Command
// Ring был единственным таким кольцом и вся бухгалтерия (enqueue-индекс,
// PCS) жила в паре голых глобальных переменных `g_cmd_enqueue_idx`/
// `g_cmd_pcs` — при появлении второго (EP0) и будущих третьего-четвёртого
// колец копипаст этой логики стал бы источником рассинхронизации. Doorbell
// НЕ звонится отсюда — у разных колец разные doorbell-таргеты (Command
// Ring — DB[0], Transfer Ring эндпоинта X — DB[slot] с Target=DCI), поэтому
// это ответственность вызывающего кода. (Само определение struct TrbRing
// переехало ВЫШЕ, перед UsbDeviceSlot — она его использует как тип поля.)

static void init_trb_ring(TrbRing &ring, volatile Trb *vaddr_base, uint64_t paddr) {
    for (int i = 0; i < TRB_RING_COUNT; i++) {
        vaddr_base[i].parameter = 0; vaddr_base[i].status = 0; vaddr_base[i].control = 0;
    }
    uint64_t dev_base = to_dev_addr(paddr);
    // Последний слот сегмента — Link TRB обратно на начало (обязательно
    // даже для одного сегмента, см. xHCI 4.9.2), Toggle Cycle бит установлен.
    volatile Trb *link = &vaddr_base[TRB_RING_COUNT - 1];
    link->parameter = dev_base;
    link->status = 0;
    link->control = trb_type(TRB_TYPE_LINK) | TRB_TC | TRB_CYCLE; // cycle=1 (PCS стартует с 1)
    ring.base = vaddr_base;
    ring.dev_base = dev_base;
    ring.enqueue_idx = 0;
    ring.pcs = 1;
}

// Кладёт TRB в кольцо, возвращает device-видимый физический адрес
// enqueued-слота (нужен вызывающему, чтобы сверять с полем parameter
// пришедшего потом Event TRB). Doorbell — ответственность вызывающего.
static uint64_t ring_enqueue_trb(TrbRing &ring, uint64_t parameter, uint32_t status, uint32_t control_no_cycle) {
    volatile Trb *slot = &ring.base[ring.enqueue_idx];
    uint64_t slot_dev_addr = ring.dev_base + (uint64_t)ring.enqueue_idx * 16;
    slot->parameter = parameter;
    slot->status = status;
    slot->control = control_no_cycle | (ring.pcs & TRB_CYCLE);
    ring.enqueue_idx++;
    if (ring.enqueue_idx == TRB_RING_COUNT - 1) {
        // Последний слот зарезервирован под Link TRB (см. init_trb_ring).
        // Аппаратура реально ЧИТАЕТ этот слот (не просто "перепрыгивает" его,
        // как наш программный enqueue-указатель) — её cycle-бит должен
        // совпадать с ТЕКУЩИМ PCS в момент, когда она до него дойдёт, иначе
        // на втором круге контроллер решит, что Link TRB ещё не наш, и
        // остановится. Обновляем его перед каждым переключением PCS — не
        // страшно, что в первый круг мы уже написали то же самое значение
        // при init_trb_ring().
        volatile Trb *link = &ring.base[TRB_RING_COUNT - 1];
        // ПОРЯДОК ЗДЕСЬ КРИТИЧЕН, и раньше он был обратным — это и была
        // причина отказа «хаб перестаёт отвечать после ~54 циклов hotplug»
        // (см. old/situation.usb.old.txt, где он много раз списывался на
        // накопительную усталость железа).
        //
        // Аппаратура сверяет cycle-бит Link TRB со СВОИМ CCS, а её CCS на
        // этом круге равен ТЕКУЩЕМУ PCS — тому же, с которым записаны слоты
        // 0..254 перед ним. Значит Link надо отдать с текущим PCS, и только
        // ПОТОМ переключить PCS для следующего круга (сам переворот CCS у
        // потребителя делает бит TRB_TC внутри Link TRB, xHCI 4.9.2).
        // Прежний код переключал PCS первым и записывал в Link уже
        // ИНВЕРТИРОВАННОЕ значение — контроллер, дойдя до последнего слота,
        // видел «этот TRB ещё не мой» и вставал НАВСЕГДА. Отсюда все три
        // приметы отказа: он наступал строго после 255 TRB на кольце
        // (255 / ~4.7 TRB за цикл hotplug ≈ 54 цикла), был окончательным,
        // а не плавающим, и лечился ТОЛЬКО usbreset/перезагрузкой — то есть
        // повторным init_trb_ring(), потому что Reset Endpoint снимает halt,
        // но испорченный Link TRB не чинит.
        // Бит Chain на самом Link TRB. Если TD продолжается ЗА заворотом
        // (крупная передача разложена в цепочку TRB, и заворот пришёлся на
        // её середину), Link TRB обязан нести Chain=1 — иначе контроллер
        // считает, что TD кончился на завороте, а оставшиеся TRB
        // становятся отдельным, никем не ожидаемым TD (xHCI 4.11.7.1).
        // Ставим ровно тогда, когда только что положенный TRB сам был
        // звеном цепочки, и снимаем в остальных случаях — Chain на Link
        // TRB вне TD склеил бы два независимых TD в один.
        uint32_t link_ctl = (link->control & ~TRB_CYCLE) | (ring.pcs & TRB_CYCLE);
        if (control_no_cycle & TRB_CH) link_ctl |= TRB_CH; else link_ctl &= ~TRB_CH;
        link->control = link_ctl;
        ring.pcs ^= 1;
        ring.enqueue_idx = 0;
        // Заворот кольца печатался БЕЗ гейта LOG_USB, пока фикс порядка
        // выше не был подтверждён на железе: без этой строки «прогон в 150
        // циклов прошёл» неотличимо от «до заворота так и не дошли», и
        // успех не отличить от везения. Подтверждение получено 2026-09-06
        // (заворот пришёлся ровно на 55-ю итерацию — туда, где раньше
        // наступал отказ, — и был пережит; второй на 118-й), доказательство
        // зафиксировано в old/situation.usb.old.txt. Дальше это просто шум,
        // поэтому теперь под общим флагом.
        if (LOG_USB && g_console_ep) {
            sys_puts(g_console_ep, "[USB] TRB-кольцо завернулось на новый круг.\n");
        }
    }
    return slot_dev_addr;
}

static TrbRing g_cmd_ring; // общий, контроллерный уровень — не per-device
// Фаза 15 — ep0/bulkout/bulkin Transfer Ring'и переехали в
// g_usb_devices[idx].ep0_ring/bulkout_ring/bulkin_ring (по одному набору
// на устройство, было — единственный общий).

// Кладёт команду в Command Ring и звонит в дверной звонок (DB[0]).
static void ring_command_doorbell() {
    *reg32(g_db_base, 0) = 0; // Target=0, StreamID=0 — команда
}
static uint64_t enqueue_command_trb(uint64_t parameter, uint32_t status, uint32_t control_no_cycle) {
    uint64_t addr = ring_enqueue_trb(g_cmd_ring, parameter, status, control_no_cycle);
    ring_command_doorbell();
    return addr;
}

// Milestone 2 — доорбелл ЭНДПОИНТА (не команды): Doorbell Array индексирован
// Slot ID (смещение slot_id*4 от g_db_base, см. xHCI 5.6), значение в
// младшем байте — DCI целевого эндпоинта (DCI=1 для EP0, независимо от
// направления — управляющий эндпоинт двунаправленный; для bulk-эндпоинтов
// в будущих milestone'ах DCI = 2*номер + (1 если IN иначе 0), см. xHCI 4.5.1).
// stream_id != 0 — для потоковых (bulk streams) эндпоинтов: номер потока
// едет в старшей половине значения доорбелла (xHCI 5.6). Для обычных
// эндпоинтов остаётся 0, и поведение всех прежних вызовов не меняется.
// Ошибка VL805 с прошивкой старше 0x0138C0 (ядро Raspberry Pi,
// XHCI_VLI_HUB_TT_QUIRK / xhci_vl805_hub_tt_quirk()): TD, поставленный в
// простаивающее кольцо Full Speed устройства, которое сидит прямо на
// встроенном хабе (через его TT), рискует вызвать babble на порту хаба,
// если доорбелл пришёлся на конец микрокадра 7. Эталон ждёт, пока
// MFINDEX уйдёт из микрокадра 0 (MFINDEX указывает на СЛЕДУЮЩИЙ SOF), не
// дольше 20 x 10 мкс. В Linux через этот путь идут и control, и bulk, и
// interrupt (xhci_queue_intr_tx -> xhci_queue_bulk_tx). У нас каждое
// кольцо держит ровно один TD, то есть в момент доорбелла оно всегда
// простаивает. Флаг выставляет xhci_controller_init() по версии прошивки.
static bool g_vl805_hub_tt_quirk = false;
constexpr uint32_t VL805_FW_VER_0138C0 = 0x0138C0u;
constexpr uintptr_t XHCI_RT_MFINDEX = 0x00; // Microframe Index, от базы Runtime-регистров

static void vl805_hub_tt_quirk_wait(uint8_t slot_id) {
    for (int i = 0; i < USB_MAX_DEVICES; i++) {
        const UsbDeviceSlot &d = g_usb_devices[i];
        if (!d.in_use || d.slot_id != slot_id) continue;
        // Условие эталона: speed == FULL и route & 0xffff0 == 0, то есть
        // устройство прямо на порту хаба первого яруса (встроенного).
        if (d.link_speed != 1 || !d.behind_hub || d.hub_tier != 1) return;
        for (int t = 0; t < 20 && (*reg32(g_rt_base, XHCI_RT_MFINDEX) & 0x7u) == 0; t++) {
            uint64_t until = read_cntvct() + (uint64_t)g_cntfrq / 100000; // 10 мкс
            while (read_cntvct() < until) {}
        }
        return;
    }
}

static void ring_endpoint_doorbell(uint8_t slot_id, uint8_t dci, uint32_t stream_id = 0) {
    if (g_vl805_hub_tt_quirk && slot_id != 0) vl805_hub_tt_quirk_wait(slot_id);
    *reg32(g_db_base, (uintptr_t)slot_id * 4) = (uint32_t)dci | (stream_id << 16);
}

// Читает следующее событие из Event Ring, если оно готово (cycle-бит
// совпадает с текущим CCS). Возвращает false, если событий нет.
static bool dequeue_event_trb(Trb &out) {
    volatile Trb *slot = &evtring()[g_evt_dequeue_idx];
    uint32_t control = slot->control;
    if ((control & TRB_CYCLE) != (g_evt_ccs & TRB_CYCLE)) return false;
    out.parameter = slot->parameter;
    out.status = slot->status;
    out.control = control;
    g_evt_dequeue_idx++;
    if (g_evt_dequeue_idx == EVTRING_TRB_COUNT) {
        // Один сегмент — аппаратура сама заворачивает ERDP на начало
        // сегмента, но CCS переключаем мы (см. xHCI 4.9.4).
        g_evt_dequeue_idx = 0;
        g_evt_ccs ^= 1;
    }
    return true;
}

// Сообщает контроллеру, докуда мы дочитали Event Ring (пишет ERDP,
// сбрасывая Event Handler Busy — см. xHCI 5.5.2.3.3).
static void update_erdp() {
    uint64_t addr = to_dev_addr(g_evtring_paddr + (uint64_t)g_evt_dequeue_idx * 16);
    reg64_write_split(g_rt_base, XHCI_RT_IR0 + XHCI_IR_ERDP, addr | ERDP_EHB);
}
// issuse.txt №76 — ПОЧЕМУ ERDP ТЕПЕРЬ ПИШЕТСЯ ПАЧКОЙ, А НЕ НА КАЖДОЕ
// СОБЫТИЕ. update_erdp() — это запись в MMIO контроллера ЧЕРЕЗ PCIe, а
// seL4 отображает память устройств как Device-nGnRnE (vspace.c: attr_index
// = DEVICE_nGnRnE), то есть запись НЕ подтверждается заранее: инструкция
// store не завершается, пока транзакция не дойдёт до устройства. Если шина
// встала, ядро процессора залипает на этой самой инструкции и перестаёт
// отвечать на широковещательные операции обслуживания TLB. После этого
// ЛЮБОЕ переключение контекста на другом ядре упирается в `dsb` внутри
// setVMRoot и тоже встаёт — замерзает вся система (разбор и улики:
// issuse.txt №76, cpu0 пойман именно на этом `dsb`).
// Сам стопор шины — аппаратное поведение VL805, кодом его не вылечить.
// Но можно резко сократить ЧИСЛО обращений к шине на единицу работы, а
// значит и число шансов залипнуть: раньше на каждое снятое событие шла
// отдельная запись ERDP, то есть под нагрузкой на запись — на каждое
// завершение передачи.
// Почему пачками можно: ERDP сообщает контроллеру, докуда мы дочитали
// кольцо; спецификация не требует делать это после каждого TRB (так же
// поступает и эталонный драйвер Linux). Порог 32 при кольце на 256 записей
// держит представление контроллера в пределах одной восьмой кольца —
// запас на переполнение остаётся восьмикратный.
// Страж, а не "запись после цикла": внутри циклов разбора есть ранние
// return (найденное событие), и на успешном пути подтверждение
// потерялось бы.
constexpr int ERDP_BATCH_EVENTS = 32;
struct ErdpBatch {
    int pending = 0;
    void consumed() { if (++pending >= ERDP_BATCH_EVENTS) { update_erdp(); pending = 0; } }
    ~ErdpBatch() { if (pending > 0) update_erdp(); }
};


// Адрес — взведённая "слушающая" TRB асинхронного Interrupt-эндпоинта
// (хаб, клавиатура)? Их Transfer Event забирает ТОЛЬКО poll_hub_interrupts(),
// и если любой другой дренаж кольца его выбросит, TRB никто не
// перевооружит — эндпоинт замолчит навсегда. Поэтому все дренажи кладут
// такие события в кэш (uas_evt_cache_put), а не в мусор. Ровно такие,
// а не все подряд чужие: события ничьих TRB (например, отменённых
// командой Stop Endpoint) засоряли бы 8-местный кэш навсегда.
// TRB асинхронного control-запроса (AsyncCtrl — последовательность
// подключения за хабом, см. hub_conn_async_tick): Data и Status Stage.
// Такой же слушатель: его события забирает только async_ctrl_tick(), а
// между его тиками кольцо вычитывают и другие (опрос хабов и клавиатуры —
// на КАЖДОМ тике). Живой отказ 2026-09-11: как только опрос стал
// ежетиковым, он начал съедать события сброса порта — "SET_PORT_FEATURE
// (RESET) не удался", "порт не сообщил о завершении сброса". 0 — нет.
static uint64_t g_async_ctrl_data_trb = 0;
static uint64_t g_async_ctrl_status_trb = 0;

static bool is_async_listener_trb(uint64_t addr) {
    if (addr == 0) return false;
    if (addr == g_async_ctrl_data_trb || addr == g_async_ctrl_status_trb) return true;
    for (int i = 0; i < USB_MAX_DEVICES; i++) {
        const UsbDeviceSlot &d = g_usb_devices[i];
        if (!d.in_use) continue;
        if (d.hub_int_pending_trb == addr) return true;
        if (d.kbd && d.kbd_pending_trb == addr) return true;
    }
    return false;
}
static void uas_evt_cache_put(uint64_t addr, uint8_t cc, uint32_t res);

// Port Status Change Event, вычитанный из кольца НЕ основным дренажем
// (любое ожидание команды/передачи, опрос хаба, асинхронный control)
// раньше выбрасывался — подключение в корневом порту в такой момент
// замечал только редкий страховочный опрос. Теперь такие дренажи
// запоминают номер порта здесь, а разбирает его usb_service_event_ring()
// в чистой точке главного цикла (handle_port_status_change сам читает
// живой PORTSC, так что отложить его безопасно).
static uint32_t g_psc_pending_mask = 0;
static inline void note_port_status_change(const Trb &ev) {
    uint32_t port = (uint32_t)(ev.parameter >> 24) & 0xFFu;
    if (port >= 1 && port <= 32) g_psc_pending_mask |= 1u << (port - 1);
}

// Опрашивает Event Ring, пока не найдёт Command Completion Event (по
// адресу конкретного TRB команды) либо не истечёт таймаут. Используется
// ТОЛЬКО во время bring-up (шаги 6-7) — синхронно, с понятным таймаутом,
// как emmc_send_cmd()/emmc_wait_irpt_bit() в blk_driver.cpp; штатный,
// событийный путь (через USB_EVENT_XHCI_IRQ) — уже после bring-up, в
// главном цикле (см. main() ниже).
static bool wait_command_completion(seL4_CPtr console_ep, uint64_t cmd_trb_paddr, uint32_t timeout_ms, uint8_t &completion_code, uint8_t &slot_id) {
    // Врезка отказа: ровно то же, что видит драйвер при настоящем таймауте
    // (отрицательный возврат, completion_code не трогаем — штатный путь
    // таймаута ниже его тоже не выставляет). Отличие одно: отказ приходит
    // СРАЗУ, не отстояв timeout_ms. Проверяется путь восстановления, а не
    // длительность ожидания, и быстрый отказ честнее для вырванного кабеля.
    // ВРЕЗКА ОТКЛЮЧЕНА, И ЭТО НЕ ЗАБЫТАЯ СТРОКА.
    // Измерено 2026-11-27, по два проверенных прогона на каждый вариант:
    // с живой fault_tick() здесь образ НЕ доживает до конца загрузки
    // (usb_driver встаёт после опроса хаба, сторож перезагружает плату),
    // с обнулённой — грузится. Разница между вариантами — два чтения
    // статиков и ~512 байт в образе; семантически врезка безвредна.
    // Значит дело не в ней, а в ХРУПКОСТИ bring-up'а xHCI к мелким
    // возмущениям раскладки и таймингов. Это согласуется с тем, что уже
    // записано про LOG_USB в platform.h: «221 строка на 115200 заметно
    // меняет тайминги, а отказы здесь к ним чувствительны».
    // Кампания про обрыв USB ВО ВРЕМЯ ОПЕРАЦИЙ, а не во время поднятия,
    // поэтому правильное место врезки — путь данных
    // (hardware_usb_rw_generic_read/write), но и он в том же бинарнике,
    // то есть тоже сдвигает раскладку. Сначала — отдельная задача про
    // хрупкость bring-up'а, см. issuse.txt.
    // if (fault_tick(FAULT_SITE_USB_CMD)) return false;
    uint64_t deadline = read_cntvct() + (uint64_t)timeout_ms * g_cntfrq / 1000;
    int other_events = 0;
    uint32_t last_other_type = 0;
    uint64_t last_other_parameter = 0;
    uint32_t last_other_status = 0, last_other_control = 0;
    while (read_cntvct() < deadline) {
        Trb ev;
        ErdpBatch erdp_batch;
        while (dequeue_event_trb(ev)) {
            erdp_batch.consumed(); // issuse.txt №76: пачкой, не на каждое событие
            uint32_t type = (ev.control & TRB_TYPE_MASK) >> TRB_TYPE_SHIFT;
            if (type == TRB_TYPE_COMMAND_COMPLETION_EVENT && ev.parameter == cmd_trb_paddr) {
                completion_code = (uint8_t)(ev.status >> 24);
                slot_id = (uint8_t)(ev.control >> 24);
                return true;
            }
            // Событие слушающей TRB хаба/клавиатуры — в кэш, а не в мусор
            // (см. is_async_listener_trb). Команды идут при КАЖДОМ
            // перечислении и отключении любого устройства: без этого нажатие
            // клавиши в момент вставки флешки убивало бы клавиатуру, а
            // изменение порта хаба в тот же момент — горячее подключение за
            // этим хабом.
            if (type == TRB_TYPE_TRANSFER_EVENT && is_async_listener_trb(ev.parameter)) {
                uas_evt_cache_put(ev.parameter, (uint8_t)(ev.status >> 24), ev.status & 0xFFFFFFu);
                continue;
            }
            if (type == TRB_TYPE_PORT_STATUS_CHANGE_EVENT) note_port_status_change(ev);
            // Port Status Change Event и прочее — на этом этапе игнорируем,
            // просто продвигаем ERDP (уже сделано выше), чтобы не заблокировать
            // очередь событий. Считаем и запоминаем ВСЕ поля — пригодится в
            // диагностике на таймауте (Двадцать девятая попытка).
            other_events++;
            last_other_type = type;
            last_other_parameter = ev.parameter;
            last_other_status = ev.status;
            last_other_control = ev.control;
            if (other_events >= EVT_RING_DRAIN_SANITY_CAP) {
                sys_puts(console_ep, "[USB]   ОШИБКА: дренаж event ring превысил защитный потолок (см. EVT_RING_DRAIN_SANITY_CAP) — обрываю.\n");
                break;
            }
        }
        driver_state_progress(); // пошаговый watchdog: "я в цикле ожидания, но живой"
        seL4_Yield();
    }
    // Диагностика (Двадцать вторая попытка, см. ROADMAP.md) — на таймауте
    // печатаем USBSTS (HSE=bit2 — Host System Error, контроллер мог
    // молча остановиться после ошибки шины) и CRCR read-back (CRR=bit3 —
    // Command Ring Running, покажет, реально ли контроллер считает кольцо
    // запущенным), плюс сколько НЕ-completion событий видели (0 — кольцо
    // событий вообще молчит, >0 — какие-то события есть, но не наши).
    uint32_t usbsts = *reg32(g_op_base, XHCI_OP_USBSTS);
    uint64_t crcr = reg64_read_split(g_op_base, XHCI_OP_CRCR);
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG timeout: USBSTS = ", usbsts);
    if (LOG_USB) sys_puts(console_ep, (usbsts & USBSTS_HSE) ? "[USB]     HSE = 1 (Host System Error!)\n" : "[USB]     HSE = 0\n");
    if (LOG_USB) sys_puthex64(console_ep, "[USB]   DIAG timeout: CRCR читается обратно как ", crcr);
    if (LOG_USB) sys_puts(console_ep, (crcr & (1ull << 3)) ? "[USB]     CRR = 1 (кольцо считается запущенным)\n" : "[USB]     CRR = 0 (кольцо НЕ запущено!)\n");
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG прочих событий в кольце за время ожидания: ", (uint32_t)other_events);
    if (other_events > 0) {
        if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG   тип последнего прочего события: ", last_other_type);
        if (LOG_USB) sys_puthex64(console_ep, "[USB]   DIAG   parameter = ", last_other_parameter);
        if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG   status    = ", last_other_status);
        if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG   control   = ", last_other_control);
    }
    return false;
}

// Milestone 2 — та же схема, что wait_command_completion(), но матчит
// Transfer Event TRB (не Command Completion): parameter события — адрес
// Setup/Data/Status/Normal TRB, который его вызвал. residual_len — сколько
// байт ИЗ ЗАПРОШЕННОЙ длины НЕ было передано (см. xHCI 6.4.2.1, поле TRB
// Transfer Length события) — вызывающий сам вычитает из запрошенной длины,
// чтобы получить реально переданное количество байт. Код завершения 13
// (Short Packet) — НЕ ошибка (устройство прислало меньше данных, чем мы
// предложили буфером — законно для GET_DESCRIPTOR/INQUIRY/READ CAPACITY),
// вызывающий сам решает, считать ли это успехом.
// Кэш «событие пришло раньше, чем его начали ждать».
//
// wait_transfer_completion() ждёт ОДИН конкретный TRB и выбрасывает
// Transfer Event'ы всех остальных. Для Bulk-Only Transport это безвредно:
// его три фазы строго последовательны, второго TRB в полёте не бывает. У
// UAS не так — на трубе статуса ВСЕГДА висит взведённый приёмный TRB,
// пока идёт передача данных, и его событие законно может лечь в кольцо
// раньше, чем разобрано событие фазы данных. Выброшенное событие =
// ожидание Sense IU до полного таймаута на КАЖДОЙ команде.
//
// Поэтому wait_transfer_completion() теперь не выбрасывает чужие
// Transfer Event'ы, а кладёт их сюда. ЧИТАЕТ отсюда только UAS
// (uas_wait_trb) — путь BOT в кэш не заглядывает вообще, его поведение
// не меняется ни на бит. Кэш обнуляется в начале каждой UAS-команды,
// поэтому адрес TRB (слоты кольца переиспользуются по кругу) не может
// совпасть с записью от прошлой команды.
// Размер: 8 не хватало. Одновременных «слушателей» (см.
// is_async_listener_trb) бывает до USB_MAX_DEVICES = 8 — по одному на
// устройство, хаб ИЛИ клавиатура, — плюс два TRB асинхронного
// control-запроса (Data и Status), итого 10. Кэш на 8 записей при
// переполнении затирает самую старую по кругу, а затёртое событие = та
// передача «никогда не завершилась» -> таймаут -> лечение эндпоинта на
// ровном месте. Берём 16: с запасом, и память это 16*(8+1+4) байт.
constexpr int UAS_EVT_CACHE_SIZE = 16;
static uint64_t g_uas_evt_addr[UAS_EVT_CACHE_SIZE] = {0};
static uint8_t  g_uas_evt_cc[UAS_EVT_CACHE_SIZE] = {0};
static uint32_t g_uas_evt_res[UAS_EVT_CACHE_SIZE] = {0};
static int      g_uas_evt_put_idx = 0;
static uint64_t g_uas_evt_dropped = 0; // переполнений кэша — диагностика, в норме 0

static void uas_evt_cache_clear() {
    // События слушающих TRB хаба/клавиатуры не стираем: они лежат в
    // кольцах других устройств и совпасть с TRB команды UAS не могут, а
    // стереть их = клавиатура замолчала бы от нажатия во время
    // копирования на UAS-диск (кэш чистится в начале КАЖДОЙ команды).
    for (int i = 0; i < UAS_EVT_CACHE_SIZE; i++)
        if (!is_async_listener_trb(g_uas_evt_addr[i])) g_uas_evt_addr[i] = 0;
    g_uas_evt_put_idx = 0;
}
static void uas_evt_cache_put(uint64_t addr, uint8_t cc, uint32_t res) {
    for (int i = 0; i < UAS_EVT_CACHE_SIZE; i++) {
        if (g_uas_evt_addr[i] == 0) {
            g_uas_evt_addr[i] = addr; g_uas_evt_cc[i] = cc; g_uas_evt_res[i] = res;
            return;
        }
    }
    // Кэш полон — затираем по кругу. В штатной работе сюда не попадаем
    // (в полёте максимум пара TRB). Первый случай печатаем: молча
    // затирать событие — ровно тот отказ, ради которого кэш и заведён.
    if (g_uas_evt_dropped == 0 && g_console_ep) {
        sys_puts(g_console_ep, "[USB]   ПРЕДУПРЕЖДЕНИЕ UAS: кэш событий переполнен — событие затёрто (см. UAS_EVT_CACHE_SIZE).\n");
    }
    g_uas_evt_dropped++;
    g_uas_evt_addr[g_uas_evt_put_idx] = addr;
    g_uas_evt_cc[g_uas_evt_put_idx] = cc;
    g_uas_evt_res[g_uas_evt_put_idx] = res;
    g_uas_evt_put_idx = (g_uas_evt_put_idx + 1) % UAS_EVT_CACHE_SIZE;
}
// Выбросить запись кэша по адресу TRB, который мы СЕЙЧАС переиспользуем.
// Слоты кольца ходят по кругу, и событие давно брошенной передачи (её
// ожидающий сдался по таймауту) может лежать в кэше с тем же адресом. Без
// этой чистки новая передача по тому же слоту тут же "завершилась" бы
// чужим событием — программа пошла бы дальше, пока контроллер ещё владеет
// её TRB, и мы бы переписали их у него под руками.
static bool uas_evt_cache_take(uint64_t addr, uint8_t &cc, uint32_t &res);
static void uas_evt_cache_drop(uint64_t addr) {
    uint8_t cc = 0; uint32_t res = 0;
    if (addr != 0) uas_evt_cache_take(addr, cc, res);
}

static bool uas_evt_cache_take(uint64_t addr, uint8_t &cc, uint32_t &res) {
    for (int i = 0; i < UAS_EVT_CACHE_SIZE; i++) {
        if (g_uas_evt_addr[i] == addr) {
            cc = g_uas_evt_cc[i]; res = g_uas_evt_res[i];
            g_uas_evt_addr[i] = 0; // одноразовая запись
            return true;
        }
    }
    return false;
}

static bool wait_transfer_completion(seL4_CPtr console_ep, uint64_t trb_dev_addr, uint32_t timeout_ms,
                                      uint8_t &completion_code, uint32_t &residual_len) {
    // ВРЕЗКА ОТКЛЮЧЕНА по той же причине, что у FAULT_SITE_USB_CMD выше.
    // if (fault_tick(FAULT_SITE_USB_XFER)) return false;
    uint64_t deadline = read_cntvct() + (uint64_t)timeout_ms * g_cntfrq / 1000;
    int other_events = 0;
    uint32_t last_other_type = 0;
    uint64_t last_other_parameter = 0;
    uint32_t last_other_status = 0, last_other_control = 0;
    while (read_cntvct() < deadline) {
        Trb ev;
        ErdpBatch erdp_batch;
        while (dequeue_event_trb(ev)) {
            erdp_batch.consumed(); // issuse.txt №76: пачкой, не на каждое событие
            uint32_t type = (ev.control & TRB_TYPE_MASK) >> TRB_TYPE_SHIFT;
            if (type == TRB_TYPE_TRANSFER_EVENT && ev.parameter == trb_dev_addr) {
                completion_code = (uint8_t)(ev.status >> 24);
                residual_len = ev.status & 0xFFFFFFu;
                return true;
            }
            // Прочие события (Command Completion от предыдущих шагов, Port
            // Status Change, Transfer Event ДРУГОГО TRB — например,
            // "потерянное" событие от предыдущего устройства/передачи) —
            // пропускаем, курсор уже продвинут выше, но ЗАПОМИНАЕМ для
            // диагностики на таймауте (см. тот же приём в
            // wait_command_completion() — раньше здесь эта диагностика
            // отсутствовала, что мешало отличить "Event Ring реально
            // молчит" от "события есть, просто не те, что ждём").
            //
            // Transfer Event ЧУЖОГО TRB дополнительно кладём в кэш (см.
            // uas_evt_cache_put выше) — иначе UAS терял бы событие своей
            // трубы статуса, пришедшее во время фазы данных. Читает кэш
            // только UAS; для BOT это чистое добавление рядом.
            if (type == TRB_TYPE_TRANSFER_EVENT) {
                uas_evt_cache_put(ev.parameter, (uint8_t)(ev.status >> 24), ev.status & 0xFFFFFFu);
            }
            if (type == TRB_TYPE_PORT_STATUS_CHANGE_EVENT) note_port_status_change(ev);
            other_events++;
            last_other_type = type;
            last_other_parameter = ev.parameter;
            last_other_status = ev.status;
            last_other_control = ev.control;
            if (other_events >= EVT_RING_DRAIN_SANITY_CAP) {
                sys_puts(console_ep, "[USB]   ОШИБКА: дренаж event ring превысил защитный потолок (см. EVT_RING_DRAIN_SANITY_CAP) — обрываю.\n");
                break;
            }
        }
        driver_state_progress(); // пошаговый watchdog: "я в цикле ожидания, но живой"
        seL4_Yield();
    }
    uint32_t usbsts = *reg32(g_op_base, XHCI_OP_USBSTS);
    if (LOG_USB) sys_puthex64(console_ep, "[USB]   DIAG transfer timeout: ожидали TRB по адресу ", trb_dev_addr);
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG transfer timeout: USBSTS = ", usbsts);
    // HSE=1 — настоящая ошибка контроллера, её печатаем всегда; HSE=0 при
    // выключенном логе — просто шум от соседних, уже заглушённых DIAG-строк
    // (в логе 2026-09-06 он висел сиротой без контекста).
    if (usbsts & USBSTS_HSE) sys_puts(console_ep, "[USB]     HSE = 1 (Host System Error!)\n");
    else if (LOG_USB)        sys_puts(console_ep, "[USB]     HSE = 0\n");
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG прочих событий в кольце за время ожидания: ", (uint32_t)other_events);
    if (other_events > 0) {
        if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG   тип последнего прочего события: ", last_other_type);
        if (LOG_USB) sys_puthex64(console_ep, "[USB]   DIAG   parameter = ", last_other_parameter);
        if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG   status    = ", last_other_status);
        if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG   control   = ", last_other_control);
    }
    return false;
}

// Milestone B4 (Фаза 15) — НЕ-блокирующий вариант wait_transfer_completion():
// одна проверка Event Ring (весь готовый "урожай" сразу, не только
// первое совпадение — Port Status Change и прочие события тоже нужно
// продвинуть, курсор общий), БЕЗ ожидания/таймаута. Для periodic
// interrupt-эндпоинта хаба (статус downstream-портов) — опрашивается раз
// в heartbeat-тик (см. poll_hub_interrupts()), а не блокирующим
// wait_transfer_completion(), который держал бы весь usb_driver
// (единственный процесс, обслуживающий И VFS-команды, И hot-plug)
// колом до 1с на КАЖДЫЙ тик, даже когда хаб молчит (типичный случай).
// Хвост Event Ring глазами железа. Нужен ровно на один вопрос: событие
// нашего TRB вообще было сгенерировано или нет. Если оно в кольце есть, а
// мы его не увидели — виновата логика сопоставления; если его нет —
// контроллер TD не завершил. Печатаем окно вокруг текущего курсора, в обе
// стороны: события ПЕРЕД курсором уже разобраны, ПОСЛЕ — ещё нет.
static void dump_event_ring_tail(seL4_CPtr console_ep, uint64_t expect_trb) {
    sys_puthex64(console_ep, "[USB]   EVT: ждали событие TRB по адресу ", expect_trb);
    sys_puthex32(console_ep, "[USB]   EVT: курсор/CCS = ",
                 ((uint32_t)g_evt_dequeue_idx << 8) | (g_evt_ccs & 1u));
    for (int k = -4; k <= 3; k++) {
        int i = (g_evt_dequeue_idx + k + EVTRING_TRB_COUNT * 2) % EVTRING_TRB_COUNT;
        volatile Trb *e = &evtring()[i];
        uint32_t ctrl = e->control;
        uint32_t type = (ctrl & TRB_TYPE_MASK) >> TRB_TYPE_SHIFT;
        // индекс, тип события, cycle-бит и код завершения — в одном слове
        sys_puthex32(console_ep, "[USB]   EVT: idx/type/cycle/код = ",
                     ((uint32_t)i << 24) | (type << 16) | ((ctrl & TRB_CYCLE) << 8) | (uint8_t)(e->status >> 24));
        sys_puthex64(console_ep, "[USB]   EVT:   parameter = ", e->parameter);
    }
}

static bool try_check_transfer_complete(uint64_t trb_dev_addr, uint8_t &completion_code, uint32_t &residual_len) {
    bool found = false;
    Trb ev;
    int drained = 0;
    ErdpBatch erdp_batch;
    while (dequeue_event_trb(ev)) {
        erdp_batch.consumed(); // issuse.txt №76: пачкой, не на каждое событие
        uint32_t type = (ev.control & TRB_TYPE_MASK) >> TRB_TYPE_SHIFT;
        if (type == TRB_TYPE_TRANSFER_EVENT && ev.parameter == trb_dev_addr) {
            completion_code = (uint8_t)(ev.status >> 24);
            residual_len = ev.status & 0xFFFFFFu;
            found = true;
        }
        // Прочие события (Command Completion, Port Status Change,
        // Transfer Event другого TRB) — молча пропускаем, курсор уже
        // продвинут выше update_erdp(). Port Status Change событиям
        // от КОРНЕВЫХ портов это не мешает — их основной путь всё
        // равно polling (poll_ports_for_hotplug), не событийный (см.
        // Milestone 11, живая находка про ненадёжность событий).
        if (++drained >= EVT_RING_DRAIN_SANITY_CAP) {
            sys_puts(g_console_ep, "[USB]   ОШИБКА: дренаж event ring (try_check_transfer_complete) превысил защитный потолок — обрываю.\n");
            break;
        }
    }
    return found;
}

// issuse.txt №15 — асинхронный, тик-возобновляемый вариант control-
// transfer'а (ep0_control_in()/ep0_control_no_data() ЦЕЛИКОМ остаются
// нетронутыми, синхронными — этот код НИЧЕГО в них не меняет, чистое
// добавление рядом). Setup+Data+Status TRB енкьюжатся СРАЗУ (та же схема,
// что уже в ep0_control_in — контроллер сам проигрывает их по очереди,
// одного doorbell'а достаточно), поэтому "асинхронность" — это просто
// замена двух блокирующих wait_transfer_completion() на два тик-опроса
// try_check_transfer_complete() (уже существующий неблокирующий примитив,
// см. выше) с собственным дедлайном на каждой стадии. Мотивация — см.
// HubConnAsync ниже: настоящая причина issuse.txt №15 в том, что
// blocking control-transfer'ы происходят ВНУТРИ функции, которую
// poll_hub_interrupts() зовёт синхронно каждый heartbeat-тик, так что
// сделать "внутренний" wait неблокирующим бессмысленно, если вызывающая
// функция всё равно не возвращается в диспетчер между тиками — отсюда и
// необходимость поднять асинхронность на уровень ВСЕЙ последовательности
// (см. HubConnAsync), а не только одного control-transfer'а.
// Объявление нужно здесь: неудавшийся асинхронный запрос обязан убрать
// свои TRB с эндпоинта (см. async_ctrl_tick). Определение — ниже по файлу,
// значение по умолчанию у stream_id задано там же, в основном объявлении.
static void recover_bulk_endpoint(seL4_CPtr console_ep, uint8_t slot_id, uint8_t dci, TrbRing &ring, uint32_t stream_id = 0);

// Отложенная заявка на восстановление EP0 после провалившегося
// асинхронного control-запроса. Заполняется в async_ctrl_tick() (внутри
// дренажа событий, где блокироваться нельзя), исполняется в
// usb_int_recover_tick() в конце heartbeat-тика. Заявка одна: запрос в
// полёте тоже один (g_hub_conn_actrl), и пока EP0 не вылечен, новых мы
// не начинаем (см. HubConnSt::RETRY_WAIT).
static uint8_t  g_ep0_recover_slot = 0;
static TrbRing *g_ep0_recover_ring = nullptr;
static inline bool ep0_recover_pending() { return g_ep0_recover_slot != 0 && g_ep0_recover_ring != nullptr; }

struct AsyncCtrl {
    enum St : uint8_t { IDLE, WAITING, DONE, FAILED } state = IDLE;
    uint8_t slot_id = 0;          // чей EP0 — нужен, чтобы убрать TRB при отказе
    TrbRing *ring = nullptr;
    uint64_t data_trb_addr = 0;   // 0, если у запроса нет Data Stage
    uint64_t status_trb_addr = 0;
    uint64_t deadline = 0;        // cntvct-тики
    uint32_t wlength = 0;
    uint32_t actual_length = 0;   // валидно только при state==DONE
    bool data_done = false;       // true сразу при старте, если Data Stage нет вообще
    uint8_t data_cc = 0;
    uint32_t data_residual = 0;
    // Событие Status Stage может прийти (или быть взятым из кэша) в одном
    // тике, а решение по нему принимается, когда готов и Data Stage, —
    // поэтому храним его здесь, а не в локальной переменной тика.
    bool status_done = false;
    uint8_t status_cc = 0;
};

// issuse.txt №15 — НАЙДЕНО НА ЖИВОМ ЖЕЛЕЗЕ: Data и Status TRB енкьюжатся
// ВМЕСТЕ (см. *_start() ниже) и контроллер обычно завершает их почти
// одновременно — первая версия ждала ИХ ПООЧЕРЁДНО (WAIT_DATA, потом
// WAIT_STATUS), через try_check_transfer_complete(), который дренирует
// ВЕСЬ event ring за один вызов и ищет только ОДИН целевой адрес. Если
// оба события уже лежали в кольце к моменту первого опроса — событие
// Status Stage тихо ВЫБРАСЫВАЛОСЬ (не совпало с искомым Data-адресом),
// и второй, отдельный опрос на WAIT_STATUS никогда его не находил —
// висело до дедлайна на КАЖДОМ control-transfer'е с Data Stage (GET_
// PORT_STATUS). Фикс — один общий WAITING-статус, каждый тик дренирует
// кольцо ОДИН раз и проверяет ОБА адреса сразу (см. цикл ниже) — то же
// самое кольцо, тот же courtsor, но ни одно событие больше не теряется,
// в каком бы порядке/пачками они ни пришли.
static void async_ctrl_in_start(AsyncCtrl &x, TrbRing &ep0_ring, uint8_t slot_id, uint8_t bmRequestType,
                                 uint8_t bRequest, uint16_t wValue, uint16_t wIndex, uint16_t wLength,
                                 uint64_t buffer_paddr) {
    uint64_t setup = (uint64_t)bmRequestType | ((uint64_t)bRequest << 8) | ((uint64_t)wValue << 16)
                    | ((uint64_t)wIndex << 32) | ((uint64_t)wLength << 48);
    ring_enqueue_trb(ep0_ring, setup, 8u,
                      trb_type(TRB_TYPE_SETUP_STAGE) | (1u << 6) /*IDT*/ | (3u << 16) /*TRT=IN Data Stage*/);
    x.data_trb_addr = ring_enqueue_trb(ep0_ring, to_dev_addr(buffer_paddr), (uint32_t)wLength,
                      trb_type(TRB_TYPE_DATA_STAGE) | (1u << 16) /*DIR=IN*/ | (1u << 2) /*ISP*/ | TRB_IOC);
    x.status_trb_addr = ring_enqueue_trb(ep0_ring, 0, 0,
                      trb_type(TRB_TYPE_STATUS_STAGE) | TRB_IOC);
    // Объявить TRB слушателями ДО доорбелла: событие может лечь в кольцо
    // сразу, и первый же чужой дренаж должен его сохранить.
    uas_evt_cache_drop(x.data_trb_addr);
    uas_evt_cache_drop(x.status_trb_addr);
    g_async_ctrl_data_trb = x.data_trb_addr;
    g_async_ctrl_status_trb = x.status_trb_addr;
    x.status_done = false;
    x.slot_id = slot_id;
    x.ring = &ep0_ring;
    ring_endpoint_doorbell(slot_id, 1);
    x.wlength = wLength;
    x.data_done = false;
    x.deadline = read_cntvct() + 500ull * g_cntfrq / 1000;
    x.state = AsyncCtrl::WAITING;
}

static void async_ctrl_no_data_start(AsyncCtrl &x, TrbRing &ep0_ring, uint8_t slot_id, uint8_t bmRequestType,
                                      uint8_t bRequest, uint16_t wValue, uint16_t wIndex) {
    uint64_t setup = (uint64_t)bmRequestType | ((uint64_t)bRequest << 8) | ((uint64_t)wValue << 16)
                    | ((uint64_t)wIndex << 32);
    ring_enqueue_trb(ep0_ring, setup, 8u,
                      trb_type(TRB_TYPE_SETUP_STAGE) | (1u << 6) /*IDT*/ | (0u << 16) /*TRT=No Data Stage*/);
    x.data_trb_addr = 0;
    x.status_trb_addr = ring_enqueue_trb(ep0_ring, 0, 0,
                      trb_type(TRB_TYPE_STATUS_STAGE) | (1u << 16) /*DIR=IN — обязателен без Data Stage*/ | TRB_IOC);
    uas_evt_cache_drop(x.status_trb_addr);
    g_async_ctrl_data_trb = 0;
    g_async_ctrl_status_trb = x.status_trb_addr; // см. async_ctrl_in_start
    x.status_done = false;
    x.slot_id = slot_id;
    x.ring = &ep0_ring;
    ring_endpoint_doorbell(slot_id, 1);
    x.data_done = true; // нет Data Stage — нечего ждать
    x.deadline = read_cntvct() + 500ull * g_cntfrq / 1000;
    x.state = AsyncCtrl::WAITING;
}

// Один шаг вперёд. Возвращает true, когда state стал терминальным
// (DONE или FAILED) — вызывающий смотрит x.state, чтобы различить их.
// НЕ блокируется НИКОГДА — при "ещё не готово" просто возвращает false.
// Один проход по event ring'у за тик, проверяет ОБА адреса разом (см.
// комментарий у struct AsyncCtrl выше) — не теряет событие, даже если
// Data и Status Stage завершились в один и тот же дрейн.
static bool async_ctrl_tick(AsyncCtrl &x) {
    if (x.state != AsyncCtrl::WAITING) return true; // IDLE/DONE/FAILED — уже терминально

    // Событие могло быть вычитано чужим дренажем и лежать в кэше (см.
    // g_async_ctrl_data_trb). Data Stage — первым: Status физически
    // завершается после него.
    {
        uint8_t ccc = 0; uint32_t rres = 0;
        if (!x.data_done && x.data_trb_addr != 0 && uas_evt_cache_take(x.data_trb_addr, ccc, rres)) {
            x.data_done = true; x.data_cc = ccc; x.data_residual = rres;
        }
        if (!x.status_done && uas_evt_cache_take(x.status_trb_addr, ccc, rres)) {
            x.status_done = true; x.status_cc = ccc;
        }
    }
    Trb ev;
    int drained = 0;
    ErdpBatch erdp_batch;
    while (dequeue_event_trb(ev)) {
        erdp_batch.consumed(); // issuse.txt №76: пачкой, не на каждое событие
        uint32_t type = (ev.control & TRB_TYPE_MASK) >> TRB_TYPE_SHIFT;
        if (type == TRB_TYPE_PORT_STATUS_CHANGE_EVENT) note_port_status_change(ev);
        if (type != TRB_TYPE_TRANSFER_EVENT) continue;
        if (!x.data_done && x.data_trb_addr != 0 && ev.parameter == x.data_trb_addr) {
            x.data_done = true;
            x.data_cc = (uint8_t)(ev.status >> 24);
            x.data_residual = ev.status & 0xFFFFFFu;
        } else if (!x.status_done && ev.parameter == x.status_trb_addr) {
            x.status_done = true;
            x.status_cc = (uint8_t)(ev.status >> 24);
        } else if (is_async_listener_trb(ev.parameter)) {
            // Отчёт клавиатуры / событие другого хаба посреди подключения
            // за хабом — не выбрасываем, заберёт poll_hub_interrupts().
            uas_evt_cache_put(ev.parameter, (uint8_t)(ev.status >> 24), ev.status & 0xFFFFFFu);
        }
        if (++drained >= EVT_RING_DRAIN_SANITY_CAP) {
            sys_puts(g_console_ep, "[USB]   ОШИБКА: дренаж event ring (async_ctrl_tick) превысил защитный потолок — обрываю.\n");
            break;
        }
    }

    AsyncCtrl::St result;
    if (!x.data_done) {
        if (read_cntvct() < x.deadline) return false; // Data Stage ещё не завершился
        result = AsyncCtrl::FAILED;
    } else if (x.data_trb_addr != 0 && x.data_cc != 1 && x.data_cc != 13) { // код см. ep0_control_in()
        result = AsyncCtrl::FAILED;
    } else {
        if (x.data_trb_addr != 0) x.actual_length = x.wlength - x.data_residual;
        if (!x.status_done) {
            if (read_cntvct() < x.deadline) return false;
            result = AsyncCtrl::FAILED;
        } else {
            result = (x.status_cc == 1) ? AsyncCtrl::DONE : AsyncCtrl::FAILED;
        }
    }
    // Запрос завершён — его TRB больше не слушатели: запоздавшее событие
    // после таймаута должно выбрасываться, а не копиться в кэше.
    g_async_ctrl_data_trb = 0;
    g_async_ctrl_status_trb = 0;
    // Отказ (таймаут или плохой код завершения) означает, что TRB этого
    // запроса остались на эндпоинте незавершёнными: контроллер всё ещё
    // может их исполнять, а следующий запрос кладёт свои TRB прямо за
    // ними и переиспользует те же слоты кольца. Убираем их так же, как
    // это делает отмена URB в Linux: Stop Endpoint (если надо), Reset
    // Endpoint, Set TR Dequeue на текущую позицию кольца.
    //
    // НО НЕ ЗДЕСЬ. recover_bulk_endpoint() синхронный: до трёх ожиданий
    // команды по 500 мс, то есть до полутора секунд. Эта функция зовётся
    // из hub_conn_async_tick(), у которого в шапке написано "НЕ
    // блокируется никогда", а тот — из usb_service_event_ring(), то есть
    // и из обработчика прерывания. Вдобавок wait_command_completion()
    // сам дренирует кольцо событий — получался повторный вход в дренаж
    // прямо перед основным циклом. Поэтому только ЗАПИСЫВАЕМ заявку, а
    // выполняет её usb_int_recover_tick() в конце heartbeat-тика, вне
    // дренажа и вне прерывания (задержка максимум один тик, ~20 мс).
    if (result == AsyncCtrl::FAILED && x.ring != nullptr && x.slot_id != 0) {
        g_ep0_recover_slot = x.slot_id;
        g_ep0_recover_ring = x.ring;
    }
    x.state = result;
    return true;
}

// === Шаги bring-up (см. ROADMAP.md "Порядок bring-up") ===

// Шаг 0: раньше (Пятнадцатая-Семнадцатая попытки, см. ROADMAP.md)
// программировали ВТОРОЕ outbound-окно моста (индекс 1), потому что
// единственное окно U-Boot'а (индекс 0, bus 0xc0000000 -> CPU
// 0x600000000) считалось "недоступным seL4". Восемнадцатая попытка
// показала, что это было неверно (0x600000000 — обычный device-Untyped,
// KernelPaddrUserTop покрывает его) — используем окно 0 напрямую
// (PLAT_XHCI_PADDR = 0x600000000, см. platform.h), окно 1 и вся его
// регистровая арифметика (offsets/маски WIN1_*) больше не нужны.

static volatile uint8_t *g_pcie_rc_base = nullptr;

// Двадцать четвёртая попытка (см. ROADMAP.md) — ПРОБОВАЛИ читать
// PCIE_OUTB_ERR_VALID/ACC_INFO/MEM_CAUSE/MEM_ADDR_LO/HI (offset 0x6000+ от
// RPI4_PCIE_PADDR), взятые из АПСТРИМ Linux (drivers/pci/controller/
// pcie-brcmstb.c). Живое железо: САМО ЧТЕНИЕ PCIE_OUTB_ERR_VALID вызвало
// настоящий SError/halt ядра (тот же почерк, что при обращении по неверному
// PCIe-адресу в Пятнадцатой попытке) — этого регистрового блока физически
// НЕТ на BCM2711 (апстримный драйвер, судя по всему, покрывает более новые
// чипы, BCM2712+, а не только наш). НЕ ВОССТАНАВЛИВАТЬ без предварительной
// сверки конкретно под BCM2711 (см. память проекта "Check feasibility
// first") — код читающий этот диапазон полностью убран, PLAT_PCIE_ERR_*
// (platform.h) и связанный маппинг в main.cpp оставлены только как
// задокументированный, но НЕ вызываемый путь.

// Шаг 0 (Девятнадцатая попытка, см. ROADMAP.md) — БЫЛО: программирование
// второго outbound-окна (индекс 1) + подавление UBUS-ошибок
// (DECERR_DIS/ERR_DIS). С переходом на окно 0 (0x600000000, см.
// PLAT_XHCI_PADDR/platform.h) обе части оказались НЕ просто лишними, а
// вредными: (1) окно 1 программировалось на ТОТ ЖЕ bus-диапазон
// (0xC0000000), которым уже владеет окно 0 — два окна, одна и та же
// трансляция, прямо перед чтением через окно 0; (2) UBUS_CTRL.DECERR_DIS
// (бит 19) — по даташиту это буквально "подавлять decode error, возвращать
// 0 вместо него" — значит "мёртвые нули", которые читались в Восемнадцатой
// попытке (CAPLENGTH=0x00000000 и т.д.), могли быть НЕ живыми данными
// устройства, а ТИХО ПОДАВЛЕННОЙ ошибкой декодирования. Обе причины убраны
// целиком — оставлен только read-only опрос PCIE_MISC_PCIE_STATUS (линк),
// чтобы получить честный, неподавленный результат следующего чтения через
// окно 0 (реальные данные, классический PCI "0xFFFFFFFF", или настоящий
// SError — любой из трёх сигналов информативнее тихого нуля).
static void step0_check_link(seL4_CPtr console_ep) {
    if (LOG_USB) sys_puts(console_ep, "[USB] Шаг 0: проверяю статус линка PCIe (без модификации регистров моста) ...\n");
    uint32_t pcie_status = *reg32(g_pcie_rc_base, 0x4068 - 0x4000); // PCIE_MISC_PCIE_STATUS
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   PCIE_MISC_PCIE_STATUS = ", pcie_status);
    if (LOG_USB) sys_puts(console_ep, (pcie_status & (1u << 4)) ? "[USB]     PHYLINKUP = 1 (физический линк поднят)\n"
                                                     : "[USB]     PHYLINKUP = 0 (физического линка НЕТ)\n");
    if (LOG_USB) sys_puts(console_ep, (pcie_status & (1u << 5)) ? "[USB]     DL_ACTIVE = 1 (data link layer активен)\n"
                                                     : "[USB]     DL_ACTIVE = 0 (data link layer НЕ активен)\n");

    // Двадцать вторая попытка (см. ROADMAP.md) — HSE (Host System Error) на
    // Шаге 6 указывает на проблему ВХОДЯЩЕГО (xHCI -> RAM DMA) пути, не
    // исходящего (CPU -> xHCI регистры, уже подтверждённо рабочего).
    // Входящее окно PCIe RC — RC_BAR2_CONFIG_LO/HI (сверено с исходником
    // U-Boot, ~/u-boot/drivers/pci/pcie_brcmstb.c:
    // brcm_pcie_set_inbound_windows(), НЕ по памяти) — read-only, безопасно
    // всегда. Для BCM2711 CONFIG_LO хранит смещение (bus-cpu) в старших
    // битах + закодированный размер в младших 5 битах (см.
    // brcm_pcie_encode_ibar_size()); из dma-ranges DTB (bus=0x0, cpu=0x0,
    // size=0xC0000000) ожидаем смещение=0, размер округлён вверх до 4GB
    // (log2=32 -> код 0x11).
    uint32_t bar2_lo = *reg32(g_pcie_rc_base, 0x4034 - 0x4000);
    uint32_t bar2_hi = *reg32(g_pcie_rc_base, 0x4038 - 0x4000);
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG RC_BAR2_CONFIG_LO = ", bar2_lo);
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG RC_BAR2_CONFIG_HI = ", bar2_hi);
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG RC_BAR2 закодированный размер (низкие 5 бит) = ", bar2_lo & 0x1Fu);
    // MISC_CTRL (0x4008) — бит SCB_ACCESS_EN должен быть 1, иначе входящие
    // DMA-транзакции в системную память вообще запрещены на уровне моста.
    uint32_t misc_ctrl = *reg32(g_pcie_rc_base, 0x4008 - 0x4000);
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG PCIE_MISC_MISC_CTRL = ", misc_ctrl);
    if (LOG_USB) sys_puts(console_ep, (misc_ctrl & (1u << 12)) ? "[USB]     SCB_ACCESS_EN = 1\n" : "[USB]     SCB_ACCESS_EN = 0 (входящий DMA запрещён!)\n");

    // issuse.txt №74/в (см. situation.txt) — ИСХОДЯЩЕЕ (CPU -> xHCI
    // регистры) окно 0: тот самый механизм, который транслирует
    // PLAT_XHCI_PADDR (0x600000000) в PCI bus-адрес 0xC0000000 (см.
    // platform.h/PLAT_XHCI_PADDR — "Восемнадцатая попытка", "используем
    // ГОТОВОЕ окно U-Boot'а напрямую"). ДО СИХ ПОР этот проект НИКОГДА
    // не читал эти регистры сам (не было нужды — U-Boot настраивает их
    // один раз при cold boot, мы их не трогаем) — RC_BAR2/MISC_CTRL
    // (выше) уже доказали, что "bridge software init" (usbreset,
    // PCIE_RGR1_SW_INIT_1) сбрасывает НАМНОГО больше PCIE_MISC, чем
    // ожидалось — не проверено, входит ли ЭТО окно в тот же список.
    // Смещения сверены с реальным U-Boot (~/u-boot/arch/arm/mach-bcm283x/
    // include/mach/acpi/bcm2711.h, PCIE_MISC_CPU_2_PCIE_MEM_WIN0_* при
    // win=0), НЕ по памяти. Чисто диагностика, read-only, безопасно
    // всегда.
    uint32_t win0_lo = *reg32(g_pcie_rc_base, 0x400c - 0x4000);
    uint32_t win0_hi = *reg32(g_pcie_rc_base, 0x4010 - 0x4000);
    uint32_t win0_base_limit = *reg32(g_pcie_rc_base, 0x4070 - 0x4000);
    uint32_t win0_base_hi = *reg32(g_pcie_rc_base, 0x4080 - 0x4000);
    uint32_t win0_limit_hi = *reg32(g_pcie_rc_base, 0x4084 - 0x4000);
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG WIN0_LO = ", win0_lo);
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG WIN0_HI = ", win0_hi);
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG WIN0_BASE_LIMIT = ", win0_base_limit);
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG WIN0_BASE_HI = ", win0_base_hi);
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG WIN0_LIMIT_HI = ", win0_limit_hi);

    // Все 4 известных куска состояния моста (PCI config space, RC_BAR2,
    // MISC_CTRL, WIN0) уже подтверждены readback'ом совпадающими с
    // baseline — SError на CAPLENGTH ВСЁ РАВНО повторился (issuse.txt
    // №74/в, восьмая hw-попытка). Следующий кандидат — не конфигурация
    // самого моста, а его СОБСТВЕННЫЙ регистр статуса внутренних
    // прерываний/ошибок: PCIE_INTR2_CPU_STATUS/MASK_STATUS (U-Boot
    // pcie_brcmstb.c/bcm2711.h, 0x4300/0x430c от той же базы 0xfd500000,
    // что и WIN0 — тот же "-0x4000" пересчёт). Гипотеза: bridge software
    // init оставляет здесь защёлкнутый бит (например, из-за самого PERST/
    // link-retrain), который baseline (обычная загрузка, без PERST) не
    // может проявить в принципе — сравнение здесь ищет РАЗНИЦУ в наличии
    // события, а не в конфигурационном значении. Чисто диагностика,
    // read-only.
    uint32_t intr2_status = *reg32(g_pcie_rc_base, 0x4300 - 0x4000);
    uint32_t intr2_mask   = *reg32(g_pcie_rc_base, 0x430c - 0x4000);
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG PCIE_INTR2_CPU_STATUS = ", intr2_status);
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG PCIE_INTR2_CPU_MASK_STATUS = ", intr2_mask);

    // 13-я hw-попытка (issuse.txt №74/в) — CRS-таймауты (см. разбор в
    // platform.h у самих констант). К моменту ЭТОГО чтения root уже
    // восстановил их (root_pcie_fundamental_reset(), ДО release PERST)
    // — здесь только подтверждаем, что запись реально дошла и держится
    // до самого bring-up, а не просто "записалась и тут же слетела".
    uint32_t rc_config_retry_timeout = *reg32(g_pcie_rc_base, 0x405c - 0x4000);
    uint32_t ubus_timeout = *reg32(g_pcie_rc_base, 0x40a8 - 0x4000);
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG RC_CONFIG_RETRY_TIMEOUT = ", rc_config_retry_timeout);
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG UBUS_TIMEOUT = ", ubus_timeout);
}

// Шаг 1: регистры читаются осмысленно.
static bool step1_read_capabilities(seL4_CPtr console_ep, uint8_t &caplen, uint32_t &hcsparams1,
                                     uint32_t &hcsparams2, uint32_t &hccparams1) {
    // Печатаем ПЕРЕД каждым отдельным чтением (не одним блоком после всех
    // четырёх, как раньше) — первая живая попытка (см. ROADMAP.md) зависла
    // без единой строки "Шаг 1", а параллельно оборвалось на середине
    // сообщение ДРУГОГО процесса (timer_driver) — похоже на зависание всей
    // системы на шинном уровне при первом же обращении к xHCI, а не на
    // page fault (иначе root's watchdog успел бы что-то напечатать). Раз
    // так — нужна гранулярность "на каком именно регистре встали", а не
    // "дошли до Шага 1 или нет" целиком.
    // issuse.txt №74/в — 31-я hw-попытка, дискриминатор от внешней
    // консультации (агент "VL805/xHCI"): POSTED-ЗАПИСЬ (не требует
    // completion) в отличие от ЧТЕНИЯ ниже — если сама
    // маршрутизация/адресация к VL805 сломана, запись должна взвести
    // Unsupported Request Detected на VL805 (проверяем БЕЗОПАСНО, через
    // config-space readback у root, а не крашащим чтением). Если после
    // записи биты НЕ появились, а последующее чтение всё равно
    // крашится — проблема специфична для ЧТЕНИЯ/completion, а не общей
    // адресации. Пишем 0 по offset 0x20 от BAR0 (в штатной раскладке
    // это ==CAPLENGTH+операционные регистры, USBCMD=0 — безопасное
    // значение: Run/Stop и HCRST оба сняты, контроллер и так ещё не
    // запущен на этом этапе).
    {
        uint32_t dev_status_before = read_vl805_devstatus_direct();
        if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG Device Status VL805 до тестовой записи (offset 0x20, прямое чтение) = ", dev_status_before);
        *(volatile uint32_t*)(g_xhci_base + 0x20) = 0;
        uint32_t dev_status_after = read_vl805_devstatus_direct();
        if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG Device Status VL805 ПОСЛЕ тестовой записи (система не упала — запись прошла, прямое чтение) = ", dev_status_after);
    }

    if (LOG_USB) sys_puts(console_ep, "[USB] Шаг 1: читаю CAPLENGTH...\n");
    caplen = *(volatile uint8_t*)(g_xhci_base + XHCI_CAPLENGTH);
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   CAPLENGTH  = ", caplen);
    if (LOG_USB) sys_puts(console_ep, "[USB]   читаю HCSPARAMS1...\n");
    hcsparams1 = *reg32(g_xhci_base, XHCI_HCSPARAMS1);
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   HCSPARAMS1 = ", hcsparams1);
    if (LOG_USB) sys_puts(console_ep, "[USB]   читаю HCSPARAMS2...\n");
    hcsparams2 = *reg32(g_xhci_base, XHCI_HCSPARAMS2);
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   HCSPARAMS2 = ", hcsparams2);
    if (LOG_USB) sys_puts(console_ep, "[USB]   читаю HCCPARAMS1...\n");
    hccparams1 = *reg32(g_xhci_base, XHCI_HCCPARAMS1);
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   HCCPARAMS1 = ", hccparams1);
    // 0x00000000 и 0xFFFFFFFF — типичные признаки "MMIO-алиас не живой"
    // (не подключено/не запитано железо) — см. ROADMAP.md, проверка шага 1.
    if (caplen == 0 || hcsparams1 == 0 || hcsparams1 == 0xFFFFFFFFu) {
        sys_puts(console_ep, "[USB] ОШИБКА: capability-регистры выглядят мёртвыми (0 или 0xFFFFFFFF) — MMIO-алиас не отвечает.\n");
        return false;
    }
    return true;
}

// Шаг 2: HCRST, дождаться CNR==0.
static bool g_wait_cnr_flag;
static bool cond_cnr_clear() { return (*reg32(g_op_base, XHCI_OP_USBSTS) & USBSTS_CNR) == 0; }
static bool cond_hcrst_clear() { return (*reg32(g_op_base, XHCI_OP_USBCMD) & USBCMD_HCRST) == 0; }
static bool step2_reset(seL4_CPtr console_ep) {
    if (LOG_USB) sys_puts(console_ep, "[USB] Шаг 2: HCRST.\n");
    *reg32(g_op_base, XHCI_OP_USBCMD) |= USBCMD_HCRST;
    if (!wait_ms(1000, cond_hcrst_clear)) {
        sys_puts(console_ep, "[USB] ОШИБКА: USBCMD.HCRST не сбросился за 1с.\n");
        return false;
    }
    if (!wait_ms(1000, cond_cnr_clear)) {
        sys_puts(console_ep, "[USB] ОШИБКА: USBSTS.CNR не очистился за 1с (контроллер не готов).\n");
        return false;
    }
    if (LOG_USB) sys_puts(console_ep, "[USB]   HCRST завершён, CNR очищен.\n");
    return true;
}

// Инициализация Command Ring — теперь тонкая обёртка над общим init_trb_ring().
static void init_command_ring() {
    init_trb_ring(g_cmd_ring, cmdring(), g_cmdring_paddr);
}

// Инициализация Event Ring — 1 сегмент (256 TRB), ERST из одной записи.
static void init_event_ring() {
    for (int i = 0; i < EVTRING_TRB_COUNT; i++) {
        evtring()[i].parameter = 0; evtring()[i].status = 0; evtring()[i].control = 0;
    }
    // ERST-запись: Ring Segment Base Address(u64) + Ring Segment Size(u32, только младшие 16 бит) + резерв(u32)
    volatile uint64_t *erst_base = (volatile uint64_t*)erst();
    volatile uint32_t *erst_size = (volatile uint32_t*)(erst() + 8);
    erst_base[0] = to_dev_addr(g_evtring_paddr);
    erst_size[0] = EVTRING_TRB_COUNT;
    erst_size[1] = 0;
    g_evt_dequeue_idx = 0;
    g_evt_ccs = 1;

    *reg32(g_rt_base, XHCI_RT_IR0 + XHCI_IR_ERSTSZ) = 1; // один сегмент
    reg64_write_split(g_rt_base, XHCI_RT_IR0 + XHCI_IR_ERSTBA, to_dev_addr(g_erst_paddr));
    reg64_write_split(g_rt_base, XHCI_RT_IR0 + XHCI_IR_ERDP, to_dev_addr(g_evtring_paddr));
    *reg32(g_rt_base, XHCI_RT_IR0 + XHCI_IR_IMAN) |= IMAN_IE; // включить прерывания интерраптера 0
}

// Шаг 3: DCBAAP/Command Ring/ERST/ERDP.
static bool step3_setup_rings(seL4_CPtr console_ep, uint32_t hcsparams2) {
    if (LOG_USB) sys_puts(console_ep, "[USB] Шаг 3: DCBAAP/Command Ring/Event Ring.\n");

    for (int i = 0; i < 512; i++) dcbaa()[i] = 0;

    // Scratchpad Buffer Array — нужен, только если контроллер просит (см.
    // HCSPARAMS2, Max Scratchpad Buffers = Hi[25:21]<<5 | Lo[31:27]>>27).
    uint32_t max_scratch = ((hcsparams2 >> 27) & 0x1F) | (((hcsparams2 >> 21) & 0x1F) << 5);
    if (max_scratch > 0) {
        if ((int)max_scratch > g_scratchpad_supplied) {
            sys_puthex32(console_ep, "[USB] ОШИБКА: scratchpad-страниц нужно больше бюджета: ", max_scratch);
            if (LOG_USB) sys_puts(console_ep, "[USB]   см. USB_MAX_SCRATCHPAD_PAGES в platform.h — отказ, а не динамический аллокатор.\n");
            return false;
        }
        for (uint32_t i = 0; i < max_scratch; i++) {
            scratchpad_arr()[i] = to_dev_addr(g_scratchpad_buf_paddr[i]);
        }
        dcbaa()[0] = to_dev_addr(g_scratchpad_arr_paddr); // запись 0 DCBAA — указатель на scratchpad-массив (см. xHCI 6.1)
    }

    init_command_ring();
    init_event_ring();

    reg64_write_split(g_op_base, XHCI_OP_DCBAAP, to_dev_addr(g_dcbaa_paddr));
    reg64_write_split(g_op_base, XHCI_OP_CRCR, to_dev_addr(g_cmdring_paddr) | 1); // RCS=1 (Ring Cycle State стартует с 1, см. xHCI 5.4.5)
    // Фаза 15 (несколько накопителей, см. ROADMAP.md/план) — было
    // MaxSlotsEn=1 (ровно один слот единовременно); теперь
    // USB_MAX_SLOTS_ENABLED (см. platform.h) — с запасом сверх
    // USB_MAX_DEVICES под сами хабы (Фаза B, у хаба тоже есть свой Slot ID).
    *reg32(g_op_base, XHCI_OP_CONFIG) = USB_MAX_SLOTS_ENABLED;

    // Двадцать пятая попытка (см. ROADMAP.md) — читаем DCBAAP/CRCR ОБРАТНО
    // СРАЗУ после записи, ДО HCRST-смежных операций/доорбелла — обе
    // предыдущие гипотезы про адрес (сырой и +16GiB) дали ПОБАЙТОВО
    // идентичный HSE, что подозрительно похоже на "проблема не в значении
    // адреса вообще". Это ещё исходящее направление (те же регистры,
    // которые уже подтверждённо читаются/пишутся нормально в Шагах 1-2) —
    // безопасно, риска повторить крах Двадцать четвёртой попытки нет.
    uint64_t dcbaap_rb = reg64_read_split(g_op_base, XHCI_OP_DCBAAP);
    uint64_t crcr_rb = reg64_read_split(g_op_base, XHCI_OP_CRCR);
    if (LOG_USB) sys_puthex64(console_ep, "[USB]   DIAG DCBAAP сразу после записи = ", dcbaap_rb);
    if (LOG_USB) sys_puthex64(console_ep, "[USB]   DIAG CRCR сразу после записи   = ", crcr_rb);

    if (LOG_USB) sys_puts(console_ep, "[USB]   Кольца настроены.\n");
    return true;
}

// Шаг 4: USBCMD.RS=1, дождаться HCH==0.
static bool cond_hch_clear() { return (*reg32(g_op_base, XHCI_OP_USBSTS) & USBSTS_HCH) == 0; }
static bool step4_run(seL4_CPtr console_ep) {
    if (LOG_USB) sys_puts(console_ep, "[USB] Шаг 4: USBCMD.RS=1 (run).\n");
    // USBCMD.INTE (бит 2) — общее разрешение прерываний контроллера,
    // отдельно от IMAN.IE конкретного интерраптера (уже включён в
    // init_event_ring()) — оба нужны, чтобы реальный IRQ дошёл до GIC.
    *reg32(g_op_base, XHCI_OP_USBCMD) |= USBCMD_RS | USBCMD_INTE;
    if (!wait_ms(1000, cond_hch_clear)) {
        sys_puts(console_ep, "[USB] ОШИБКА: USBSTS.HCH не погас за 1с — контроллер не запустился.\n");
        return false;
    }
    if (LOG_USB) sys_puts(console_ep, "[USB]   Контроллер запущен (HCH=0).\n");
    return true;
}

// Шаг 5: PORTSC КОНКРЕТНОГО порта — Port Reset, дождаться PED.
//
// Milestone 1 (закрытие Фазы 14, см. ROADMAP.md/план) — раньше эта функция
// САМА сканировала все порты и брала первый с CCS=1 (сканирование теперь
// отдельно, см. run_bring_up()/try_enumerate_port() ниже). Параметризация
// конкретным портом
// нужна для hot-plug (будущий Milestone 11): там порт уже известен из
// Port Status Change Event, повторное сканирование всех портов было бы не
// просто лишним, а НЕВЕРНЫМ на живой системе с несколькими портами (другие
// порты с CCS=1 — это уже смонтированные устройства, не кандидаты на
// "попробовать вместо этого"). Раньше при неудаче PED-ожидания код пробовал
// СЛЕДУЮЩИЙ порт со сканирования — сейчас просто возвращает false; в
// реальности (одна флешка, один порт) это не меняет наблюдаемое поведение.
static int g_wait_port;
static bool cond_port_ped() { return (*reg32(g_op_base, XHCI_OP_PORTSC_BASE + (uintptr_t)(g_wait_port - 1) * 0x10) & PORTSC_PED) != 0; }
static bool step5_port_reset(seL4_CPtr console_ep, int port) {
    driver_state_step(USB_STEP_PORT_RESET); // пошаговый watchdog, см. common.h/UsbStep
    uintptr_t off = XHCI_OP_PORTSC_BASE + (uintptr_t)(port - 1) * 0x10;
    uint32_t portsc = *reg32(g_op_base, off);
    g_wait_port = port;

    // Milestone 2 (находка на живом железе, см. ROADMAP.md) — порт 2
    // (SuperSpeed, PLS сразу после подключения показывал 5=RxDetect —
    // переходное состояние link-training) НЕ перешёл в PED=1 за 500мс
    // после явного Port Reset. SS-порты xHCI включаются АВТОМАТИЧЕСКИ по
    // завершении link-training (переход в U0), БЕЗ явного Port Reset —
    // это принципиально не то же самое, что USB2, где reset обязателен
    // для перехода в Default-состояние. Даём порту время дойти до
    // PED=1 САМО ПО СЕБЕ первым; явный Port Reset — только если этого не
    // случилось (покрывает USB2-путь, ровно как раньше).
    if (portsc & PORTSC_PED) {
        if (LOG_USB) sys_puts(console_ep, "[USB]   Порт уже включён (PED=1), явный сброс не нужен.\n");
    } else if (wait_ms(200, cond_port_ped)) {
        if (LOG_USB) sys_puts(console_ep, "[USB]   Порт включился сам (PED=1) — SuperSpeed auto-enable, без явного Port Reset.\n");
    } else {
        if (LOG_USB) sys_puts(console_ep, "[USB]   Порт не включился сам за 200мс — пробую явный Port Reset (USB2-путь).\n");
        portsc = *reg32(g_op_base, off);
        // Port Reset — RW1C-биты сохраняем нетронутыми (не пишем 0 в PP/PED).
        *reg32(g_op_base, off) = (portsc & ~PORTSC_RW1C_MASK) | PORTSC_PR;
        if (!wait_ms(500, cond_port_ped)) {
            sys_puts(console_ep, "[USB]   ОШИБКА: порт не перешёл в Enabled (PED) за 500мс после сброса.\n");
            return false;
        }
    }
    // Снимаем CSC/PRC (RW1C), если они успели выставиться — иначе первое
    // же событие смены статуса порта будет "залипшим" со старым значением.
    //
    // Тридцатая попытка (см. ROADMAP.md) — БАГ: PED (бит 1) НЕ входит в
    // PORTSC_RW1C_MASK (это не RW1C-бит), но у него СВОЯ опасная
    // семантика — "запись 1 отключает порт" (не обычный сохраняемый
    // статус-бит). `cur` в этой точке уже содержит PED=1 (порт только
    // что включился, см. cond_port_ped() выше) — старая запись
    // `cur & ~PORTSC_RW1C_MASK` копировала этот РЕАЛЬНЫЙ PED=1 обратно
    // в регистр, а хардвер интерпретирует ЛЮБУЮ запись 1 в PED как
    // "отключить порт" — мы сами гасили порт, который только что
    // включили, ещё ДО Шага 6/7. Найдено по живому PORTSC (0x40000ee1,
    // PED=0) сразу после таймаута Address Device. Явно зануляем PED в
    // сохраняемой части — единственный безопасный вариант (запись 0 в
    // PED — гарантированный no-op по спеке).
    uint32_t cur = *reg32(g_op_base, off);
    *reg32(g_op_base, off) = (cur & ~PORTSC_RW1C_MASK & ~PORTSC_PED) | (cur & (PORTSC_CSC | PORTSC_PRC));
    if (LOG_USB) sys_puts(console_ep, "[USB]   Порт включён (PED=1).\n");
    return true;
}

// Печатает CCS всех портов подряд — чистая диагностика, поведение не меняет.
static void print_all_ports_ccs(seL4_CPtr console_ep, uint32_t max_ports) {
    for (uint32_t p = 1; p <= max_ports; p++) {
        uint32_t portsc = *reg32(g_op_base, XHCI_OP_PORTSC_BASE + (uintptr_t)(p - 1) * 0x10);
        if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG PORTSC порта ", p);
        if (LOG_USB) sys_puthex32(console_ep, "[USB]     = ", portsc);
        if (LOG_USB) sys_puts(console_ep, (portsc & PORTSC_CCS) ? "[USB]     CCS = 1 (подключено)\n" : "[USB]     CCS = 0\n");
    }
}

// Шаг 6: Enable Slot Command.
static bool step_disable_slot(seL4_CPtr console_ep, uint8_t slot_id); // определена сразу ниже, нужна для отказа от слота вне диапазона
static bool step6_enable_slot(seL4_CPtr console_ep, uint8_t &slot_id) {
    if (LOG_USB) sys_puts(console_ep, "[USB] Шаг 6: команда Enable Slot.\n");
    uint64_t cmd_paddr = enqueue_command_trb(0, 0, trb_type(TRB_TYPE_ENABLE_SLOT_CMD));
    uint8_t completion_code = 0;
    if (!wait_command_completion(console_ep, cmd_paddr, 500, completion_code, slot_id)) {
        sys_puts(console_ep, "[USB] ОШИБКА: Enable Slot не завершился за 500мс (нет Command Completion Event).\n");
        return false;
    }
    if (completion_code != 1) { // 1 = Success (см. xHCI Таблица 6.90)
        sys_puthex32(console_ep, "[USB] ОШИБКА: Enable Slot завершился с кодом ", completion_code);
        return false;
    }
    // Slot ID дальше служит ИНДЕКСОМ: в DCBAA и в массив страниц Device
    // Context (devctx_page_index). Число пришло от контроллера, и принимать
    // его на веру нельзя: за пределами 1..USB_MAX_SLOTS_ENABLED под него
    // нет страницы. Такой слот сразу возвращаем контроллеру, а вызывающий
    // видит обычный отказ перечисления.
    if (slot_id == 0 || slot_id > USB_MAX_SLOTS_ENABLED) {
        sys_puthex32(console_ep, "[USB] ОШИБКА: Enable Slot выдал Slot ID вне диапазона 1..MaxSlotsEn, получен = ", slot_id);
        if (slot_id != 0) step_disable_slot(console_ep, slot_id);
        slot_id = 0;
        return false;
    }
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   Slot ID получен: ", slot_id);
    return true;
}

// Milestone 2 (находка на живом железе, см. ROADMAP.md) — освобождает
// Slot ID. Обязателен перед тем, как пробовать другой порт в рамках одной
// попытки bring-up: MaxSlotsEn=1 (см. step3_setup_rings — этой фазе нужен
// РОВНО один одновременно активный слот) — контроллер выдаёт ОДИН слот,
// повторный Enable Slot без освобождения предыдущего завершается кодом 9
// (No Slots Available). Device/Input Context — тоже ОДНА физическая
// страница на оба места (см. platform.h): активным может быть только один
// слот единовременно, иначе следующий Address Device перезаписал бы
// память, которой контроллер всё ещё формально "владеет" для предыдущего
// (не освобождённого) слота.
static bool step_disable_slot(seL4_CPtr console_ep, uint8_t slot_id) {
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   Освобождаю Slot ID: ", slot_id);
    uint64_t cmd_paddr = enqueue_command_trb(0, 0, trb_type(TRB_TYPE_DISABLE_SLOT_CMD) | ((uint32_t)slot_id << 24));
    uint8_t completion_code = 0, ret_slot = 0;
    if (!wait_command_completion(console_ep, cmd_paddr, 500, completion_code, ret_slot)) {
        sys_puts(console_ep, "[USB]   ПРЕДУПРЕЖДЕНИЕ: Disable Slot не завершился за 500мс.\n");
        return false;
    }
    if (completion_code != 1) {
        sys_puthex32(console_ep, "[USB]   ПРЕДУПРЕЖДЕНИЕ: Disable Slot завершился с кодом ", completion_code);
        return false;
    }
    return true;
}

static void write_ctx_dword(volatile uint32_t *ctx_base, int ctx_index, int dword_index, uint32_t value) {
    ((volatile uint32_t*)((uintptr_t)ctx_base + (uintptr_t)ctx_index * g_ctx_size))[dword_index] = value;
}
static uint32_t read_ctx_dword(volatile uint32_t *ctx_base, int ctx_index, int dword_index) {
    return ((volatile uint32_t*)((uintptr_t)ctx_base + (uintptr_t)ctx_index * g_ctx_size))[dword_index];
}

// Milestone B3 (Фаза 15, диагностика) — печатает 4 dword'а Slot Context
// начиная с ctx_base. ctx_index различается по ИСТОЧНИКУ (НАЙДЕНО НА
// ЖИВОМ ЖЕЛЕЗЕ — не сразу учёл эту разницу, первый дамп Device Context
// читал не то поле): у Input Context ПЕРВАЯ запись — Input Control
// Context, поэтому Slot Context на ctx_index=1 (inputctx(), то, что мы
// СОБИРАЕМСЯ отправить); у Device Context ТАКОГО префикса нет вообще —
// Slot Context сразу на ctx_index=0 (devctx_vaddr_for(slot_id), то, что
// контроллер РЕАЛЬНО записал после предыдущей команды).
static void dump_slot_context(seL4_CPtr console_ep, const char *label, volatile uint32_t *ctx_base, int ctx_index) {
    sys_puts(console_ep, label);
    sys_puts(console_ep, "\n");
    if (LOG_USB) sys_puthex32(console_ep, "[USB]     dword0 (RouteString/Speed/MTT/Hub/CtxEntries) = ", read_ctx_dword(ctx_base, ctx_index, 0));
    if (LOG_USB) sys_puthex32(console_ep, "[USB]     dword1 (MaxExitLat/RootHubPort/NumPorts)      = ", read_ctx_dword(ctx_base, ctx_index, 1));
    if (LOG_USB) sys_puthex32(console_ep, "[USB]     dword2 (ParentHubSlot/ParentPort/TTT)         = ", read_ctx_dword(ctx_base, ctx_index, 2));
    if (LOG_USB) sys_puthex32(console_ep, "[USB]     dword3 (DeviceAddress/SlotState)              = ", read_ctx_dword(ctx_base, ctx_index, 3));
}

// Двадцать седьмая попытка (см. ROADMAP.md) — Max Packet Size EP0 был
// захардкожен в 64 независимо от реальной скорости порта. По USB/xHCI
// спеке control-эндпоинт 0 ДО чтения дескриптора устройства должен
// использовать: Low Speed — строго 8 (единственное валидное значение),
// Full Speed — 8 (безопасный начальный дефолт, реальное значение 8/16/32/64
// уточняется позже через Evaluate Context), High Speed — строго 64,
// SuperSpeed (Gen1 x1 и быстрее) — строго 512. Несовпадение может сорвать
// неявный SET_ADDRESS, который контроллер сам выполняет на шине при
// обработке Address Device — именно то место, где сейчас таймаут.
static uint32_t ep0_max_packet_size_for_speed(uint32_t speed) {
    switch (speed) {
        case 1: return 8;   // Full Speed
        case 2: return 8;   // Low Speed
        case 3: return 64;  // High Speed
        default: return 512; // SuperSpeed Gen1 x1 и быстрее (значения 4+)
    }
}

// Шаг 7: Address Device — минимальный Input Context (Slot + EP0), команда
// Address Device, control-эндпоинт 0 становится рабочим.
// --- Transaction Translator ---
// Full/Low Speed устройство за High Speed хабом ходит через TT этого хаба
// (split-транзакции), и xHCI должен знать, через какой именно: Slot
// Context dword2 [7:0] = Slot ID хаба с TT, [15:8] = номер его downstream-
// порта (xHCI 1.1, раздел 6.2.2).
//
// ДЛЯ HIGH/SUPER SPEED УСТРОЙСТВА ЭТИ ПОЛЯ ОБЯЗАНЫ БЫТЬ НУЛЁМ — это не
// предосторожность, а находка на железе (Milestone B3, см. step7 и
// step10): прямое сравнение Input Context рабочего и падающего случаев
// показало, что заполненный dword2 у High Speed устройства за хабом
// ломает Address Device. Поэтому helper возвращает не ноль ТОЛЬКО для
// Full/Low Speed, и путь накопителей не меняется ни на бит.
static inline uint32_t slot_ctx_tt(const UsbDeviceSlot &d, uint32_t port_speed) {
    if (!d.behind_hub || !(port_speed == 1 || port_speed == 2)) return 0;
    return (uint32_t)d.tt_hub_slot_id | ((uint32_t)d.tt_port << 8);
}

// Поле Interval контекста Interrupt-эндпоинта (xHCI 6.2.3.6), единицы —
// 2^Interval * 125 мкс. У High/Super Speed bInterval уже степень двойки в
// микрокадрах: поле = bInterval - 1 (xhci_parse_microframe_interval в
// Linux). У Full/Low Speed bInterval — МИЛЛИСЕКУНДЫ (кадры): поле =
// floor(log2(8 * bInterval)) в пределах [3, 10] (xhci_parse_frame_interval).
// Формула High Speed на Full Speed устройстве дала бы вместо 8 мс опроса
// 64 мс (bInterval 10) — или, у Full Speed хаба с bInterval 255, поле 15,
// вне допустимых для Full/Low Speed 3..10.
static uint32_t xhci_int_interval_field(uint8_t bInterval, uint32_t port_speed) {
    if (port_speed == 1 || port_speed == 2) {
        uint32_t v = 8u * (bInterval ? bInterval : 1u);
        uint32_t fls = 0;
        while (v) { fls++; v >>= 1; }
        uint32_t f = fls ? fls - 1 : 0;
        if (f < 3) f = 3;
        if (f > 10) f = 10;
        return f;
    }
    uint32_t f = bInterval ? (uint32_t)bInterval - 1u : 0u;
    return f > 15 ? 15 : f;
}

// Бит MTT (dword0 [25]) у Full/Low Speed устройства обязан отражать режим,
// в котором хаб РАБОТАЕТ, а не тот, который он умеет: multi-TT включается
// только SET_INTERFACE на альтернативную настройку 1 (так делает Linux в
// hub_configure()), а мы её не делаем — хаб остаётся в single-TT, и MTT
// для его Full/Low Speed детей должен быть 0. У High/Super Speed устройств
// бит смысла не имеет — для них оставлено прежнее поведение.
static inline uint32_t slot_ctx_mtt(const UsbDeviceSlot &d, uint32_t port_speed) {
    if (!d.behind_hub || !d.parent_multi_tt) return 0;
    if (port_speed == 1 || port_speed == 2) return 0;
    return 1u << 25;
}

static bool step7_address_device(seL4_CPtr console_ep, int idx, uint8_t slot_id, int port, uint32_t port_speed) {
    driver_state_step(USB_STEP_ADDRESS_DEVICE); // пошаговый watchdog, см. common.h/UsbStep
    if (LOG_USB) sys_puts(console_ep, "[USB] Шаг 7: Address Device.\n");
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   port_speed (PSIV) = ", port_speed);

    // Input Context: [0]=Input Control Context, [1]=Slot Context, [2]=EP0 Context
    for (int i = 0; i < 3; i++) for (int d = 0; d < g_ctx_size / 4; d++) write_ctx_dword(inputctx(), i, d, 0);
    // Input Control Context: A0 (Slot) + A1 (EP0) — добавляем оба.
    write_ctx_dword(inputctx(), 0, 1, (1u << 0) | (1u << 1));
    // Slot Context (dword0: Route String в [19:0] — НАЙДЕНО НА ЖИВОМ
    // ЖЕЛЕЗЕ (Milestone B3): раньше считал, что Route String нужен
    // ТОЛЬКО для SuperSpeed hub-топологии, а для устройства за обычным
    // (не-SS) хабом остаётся 0 — Address Device падал с кодом 0x11
    // (Parameter Error). На самом деле xHCI spec 4.3.3 требует Route
    // String для ЛЮБОГО хаб-подключённого устройства, независимо от
    // скорости промежуточного хаба — по нибблу (4 бита) на каждый ярус
    // топологии, начиная с младшего; для устройства на ПЕРВОМ ярусе под
    // корнем-хабом (наш случай, глубже не поддерживаем) — просто номер
    // downstream-порта хаба. 0 для корневых устройств (уже 0 по
    // умолчанию — поведение A1-B2 не меняется). Context Entries=1 в
    // [31:27]; Speed в [23:20]; MTT в [25] — Milestone B3, только для
    // устройств ЗА Multi-TT хабом; dword1: Root Hub Port Number в
    // [23:16] — для устройства ЗА хабом это КОРНЕВОЙ порт ХАБА, не его
    // downstream-порт, вызывающий обязан передать именно его в `port`).
    UsbDeviceSlot &self = g_usb_devices[idx];
    // issuse.txt №15 — route_string_full уже полный (по нибблу на КАЖДЫЙ
    // ярус вложенности, см. UsbDeviceSlot/enumerate_device_behind_hub) —
    // раньше здесь пересчитывался ЗАНОВО из одного parent_port_number,
    // что верно только для 1 яруса.
    uint32_t route_string = self.behind_hub ? self.route_string_full : 0;
    write_ctx_dword(inputctx(), 1, 0, route_string | (1u << 27) | ((port_speed & 0xF) << 20) | slot_ctx_mtt(self, port_speed));
    write_ctx_dword(inputctx(), 1, 1, ((uint32_t)port << 16));
    write_ctx_dword(inputctx(), 1, 2, slot_ctx_tt(self, port_speed)); // ноль для всех, кроме Full/Low Speed за хабом
    // Milestone B3 (Фаза 15) — dword2: Parent Hub Slot ID [7:0], Parent
    // Port Number [15:8], TT Think Time [17:16] — НАЙДЕНО НА ЖИВОМ
    // ЖЕЛЕЗЕ (Milestone B3, прямое сравнение Input Context РАБОЧЕГО
    // (корневой порт) и ПАДАЮЩЕГО (за хабом) случаев байт-в-байт: только
    // Route String и dword2 отличались, EP0/Speed/Add-flags идентичны).
    // Эти поля — TT-ассоциация (нужна ТОЛЬКО когда САМО устройство
    // FS/LS, требует Transaction Translator хаба для split-транзакций),
    // а не общая топология — для High-Speed устройства за хабом (наш
    // единственный поддерживаемый случай, TT не реализован — см. план)
    // dword2 должен остаться 0, как и у корневых устройств. Route String
    // (dword0) — другое дело, нужен всегда для маршрутизации через
    // хаб-иерархию независимо от скорости, не трогаем.
    // EP0 Context (dword1: CErr=3 в [2:1] — Двадцать восьмая попытка, см.
    //              ROADMAP.md: было 0, стандартная xHCI-конвенция для
    //              control-эндпоинтов — 3 (2 повтора при ошибке), иначе
    //              поведение контроллера при первой же ошибке/ретрае на
    //              шине не определено нашим кодом; EP Type=4 (Control) в
    //              [5:3]; Max Packet Size — по реальной скорости порта, см.
    //              ep0_max_packet_size_for_speed;
    //              dword2: TR Dequeue Pointer | DCS=1)
    uint32_t ep0_mps = ep0_max_packet_size_for_speed(port_speed);
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   EP0 MaxPacketSize = ", ep0_mps);
    write_ctx_dword(inputctx(), 2, 1, (3u << 1) | (4u << 3) | (ep0_mps << 16));
    // Milestone 1 (закрытие Фазы 14, см. ROADMAP.md/план) — раньше TR
    // Dequeue Pointer EP0 указывал на страницу Device Context как временную
    // заглушку ("EP0 Transfer Ring" на самом деле не было вообще) — опасно
    // для настоящих Setup/Data/Status TRB (Milestone 2+), эта память
    // принадлежит железу. Теперь — честное отдельное кольцо (см.
    // g_usb_devices[idx].ep0_ring/ep0ring_vaddr(idx)), инициализируется
    // заново на каждую Address Device (в т.ч. hot-plug reconnect —
    // Milestone 11).
    init_trb_ring(g_usb_devices[idx].ep0_ring, ep0ring_vaddr(idx), g_usb_devices[idx].ep0_trring_paddr);
    uint64_t ep0_paddr = g_usb_devices[idx].ep0_ring.dev_base; // уже в device-видимом виде, см. init_trb_ring
    write_ctx_dword(inputctx(), 2, 2, (uint32_t)(ep0_paddr & 0xFFFFFFFFu) | 1u);
    write_ctx_dword(inputctx(), 2, 3, (uint32_t)(ep0_paddr >> 32));

    // Фаза 15 — Device Context по одной странице на Slot ID (не на idx —
    // см. devctx_paddr_for()/platform.h).
    dcbaa()[slot_id] = to_dev_addr(devctx_paddr_for(slot_id));

    // Milestone B3 (Фаза 15, диагностика) — печатает РЕАЛЬНЫЕ байты
    // перед КАЖДЫМ Address Device — использовалось для прямого сравнения
    // рабочего (корневой порт) и падающего (за хабом) случаев байт-в-байт.
    // Расследование закрыто (см. ROADMAP.md/память) — под LOG_USB, как и
    // остальная пошаговая диагностика.
    if (LOG_USB) {
        dump_slot_context(console_ep, self.behind_hub
                           ? "[USB]   DIAG Input Context (Slot) перед Address Device РЕБЁНКА:"
                           : "[USB]   DIAG Input Context (Slot) перед Address Device (корневой порт):",
                           inputctx(), 1);
        if (LOG_USB) sys_puthex32(console_ep, "[USB]     Input Control Context (Add flags) = ", read_ctx_dword(inputctx(), 0, 1));
        if (LOG_USB) sys_puthex32(console_ep, "[USB]     EP0 Context dword1 (CErr/Type/MPS) = ", read_ctx_dword(inputctx(), 2, 1));
    }

    uint64_t cmd_paddr = enqueue_command_trb(to_dev_addr(g_inputctx_paddr), 0, trb_type(TRB_TYPE_ADDRESS_DEVICE_CMD) | ((uint32_t)slot_id << 24));
    uint8_t completion_code = 0, ret_slot = 0;
    if (!wait_command_completion(console_ep, cmd_paddr, 500, completion_code, ret_slot)) {
        sys_puts(console_ep, "[USB] ОШИБКА: Address Device не завершился за 500мс.\n");
        // Двадцать девятая попытка (см. ROADMAP.md) — живой PORTSC порта
        // ПРЯМО СЕЙЧАС: если устройство отвалилось/перезапустило линию
        // во время неявного SET_ADDRESS, CCS погаснет или PRC/CSC
        // выставятся заново — прямое подтверждение или опровержение
        // гипотезы "устройство отключилось посреди команды".
        uint32_t portsc_now = *reg32(g_op_base, XHCI_OP_PORTSC_BASE + (uintptr_t)(port - 1) * 0x10);
        if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG живой PORTSC порта прямо сейчас = ", portsc_now);
        if (LOG_USB) sys_puts(console_ep, (portsc_now & PORTSC_CCS) ? "[USB]     CCS = 1 (устройство всё ещё подключено)\n" : "[USB]     CCS = 0 (устройство ОТКЛЮЧИЛОСЬ!)\n");
        return false;
    }
    if (completion_code != 1) {
        sys_puthex32(console_ep, "[USB] ОШИБКА: Address Device завершился с кодом ", completion_code);
        return false;
    }
    if (LOG_USB) sys_puts(console_ep, "[USB]   Устройство адресовано, control-эндпоинт готов.\n");
    return true;
}

// Восстановление эндпоинта после ошибки/таймаута — определение ниже по
// файлу (recover_bulk_endpoint). Нужно здесь, потому что control-путь
// EP0 обязан лечиться ровно тем же способом, что и bulk (см. обёртки
// ep0_control_* ниже).
// (объявлено выше, у AsyncCtrl — там же задано значение по умолчанию.)

// Объявить свой шаг для watchdog'а и ВЕРНУТЬ шаг вызывающего на выходе,
// каким бы из return'ов мы ни вышли. Нужно вложенным помощникам: без
// этого вызывающий, объявивший, скажем, "чтение дескриптора", после
// возврата оставался бы помечен шагом помощника ("ожидание ответа на
// control-запрос"), и при зависании дальше watchdog назвал бы в логе не
// ту операцию.
struct StepScope {
    seL4_Word saved;
    StepScope() : saved(driver_state_step_get()) {}
    ~StepScope() { driver_state_step(saved); }
};

// Milestone 2 (закрытие Фазы 14, см. ROADMAP.md/план) — IN control-transfer
// на EP0: Setup+Data+Status TRB, ОДИН звонок в doorbell (xHC сам проходит
// все три стадии подряд), два wait_transfer_completion() — на Data TRB
// (узнать реальную длину и подтвердить успех/short packet) и на Status TRB
// (подтвердить рукопожатие). buffer_paddr — физический адрес приёмного
// буфера (CPU-адрес, to_dev_addr применяется здесь же, вызывающему думать
// об этом не надо).
static bool ep0_control_in_once(seL4_CPtr console_ep, TrbRing &ep0_ring, uint8_t slot_id, uint8_t bmRequestType, uint8_t bRequest,
                            uint16_t wValue, uint16_t wIndex, uint16_t wLength,
                            uint64_t buffer_paddr, uint32_t &actual_length) {
    StepScope step_guard; // вернуть шаг вызывающего на любом из return'ов
    // USB Setup-пакет (8 байт, LE) упакован напрямую в Parameter TRB — IDT
    // (Immediate Data, см. control ниже) говорит контроллеру, что Parameter
    // это САМИ данные, а не указатель на них.
    uint64_t setup = (uint64_t)bmRequestType | ((uint64_t)bRequest << 8) | ((uint64_t)wValue << 16)
                    | ((uint64_t)wIndex << 32) | ((uint64_t)wLength << 48);
    ring_enqueue_trb(ep0_ring, setup, 8u /* TRB Transfer Length для Setup Stage — всегда 8, см. xHCI 6.4.1.2.1 */,
                      trb_type(TRB_TYPE_SETUP_STAGE) | (1u << 6) /*IDT*/ | (3u << 16) /*TRT=IN Data Stage*/);
    uint64_t data_trb_addr = ring_enqueue_trb(ep0_ring, to_dev_addr(buffer_paddr), (uint32_t)wLength,
                      trb_type(TRB_TYPE_DATA_STAGE) | (1u << 16) /*DIR=IN*/ | (1u << 2) /*ISP*/ | TRB_IOC);
    uint64_t status_trb_addr = ring_enqueue_trb(ep0_ring, 0, 0,
                      trb_type(TRB_TYPE_STATUS_STAGE) /*DIR=OUT(0) — противоположно Data Stage*/ | TRB_IOC);
    uas_evt_cache_drop(data_trb_addr);   // см. uas_evt_cache_drop: слоты кольца идут по кругу
    uas_evt_cache_drop(status_trb_addr);
    driver_state_step(USB_STEP_EP0_DOORBELL); // пошаговый watchdog: сама запись в регистр
    ring_endpoint_doorbell(slot_id, 1 /* DCI=1 — EP0, единственный управляющий эндпоинт */);
    driver_state_step(USB_STEP_EP0_WAIT);     // ...и отдельно ожидание события

    uint8_t cc = 0;
    uint32_t residual = 0;
    if (!wait_transfer_completion(console_ep, data_trb_addr, 500, cc, residual)) {
        if (LOG_USB) sys_puts(console_ep, "[USB]   Data Stage control-transfer'а не завершился за 500мс — будет повтор.\n");
        return false;
    }
    // Completion code 1 (Success) ИЛИ 13 (Short Packet) — оба означают
    // "данные реально пришли"; Short Packet — устройство прислало МЕНЬШЕ,
    // чем мы предложили буфером (законно, не ошибка, см. xHCI спецификацию).
    if (cc != 1 && cc != 13) {
        sys_puthex32(console_ep, "[USB] ОШИБКА: Data Stage control-transfer'а завершился с кодом ", cc);
        return false;
    }
    actual_length = (uint32_t)wLength - residual;

    uint32_t status_residual = 0;
    if (!wait_transfer_completion(console_ep, status_trb_addr, 500, cc, status_residual)) {
        if (LOG_USB) sys_puts(console_ep, "[USB]   Status Stage control-transfer'а не завершился за 500мс — будет повтор.\n");
        return false;
    }
    if (cc != 1) {
        sys_puthex32(console_ep, "[USB] ОШИБКА: Status Stage control-transfer'а завершился с кодом ", cc);
        return false;
    }
    return true;
}

// Milestone 4 — control-transfer БЕЗ Data Stage (TRT=0), нужен для
// SET_CONFIGURATION/SET_INTERFACE и т.п. (запрос без полезной нагрузки).
// Per xHCI/USB спек: если у запроса нет Data Stage, Status Stage ВСЕГДА
// идёт с DIR=IN (в отличие от ep0_control_in(), где Status — OUT,
// противоположно IN Data Stage).
static bool ep0_control_no_data_once(seL4_CPtr console_ep, TrbRing &ep0_ring, uint8_t slot_id, uint8_t bmRequestType, uint8_t bRequest,
                                 uint16_t wValue, uint16_t wIndex) {
    StepScope step_guard; // вернуть шаг вызывающего на любом из return'ов
    uint64_t setup = (uint64_t)bmRequestType | ((uint64_t)bRequest << 8) | ((uint64_t)wValue << 16)
                    | ((uint64_t)wIndex << 32); // wLength=0
    ring_enqueue_trb(ep0_ring, setup, 8u,
                      trb_type(TRB_TYPE_SETUP_STAGE) | (1u << 6) /*IDT*/ | (0u << 16) /*TRT=No Data Stage*/);
    uint64_t status_trb_addr = ring_enqueue_trb(ep0_ring, 0, 0,
                      trb_type(TRB_TYPE_STATUS_STAGE) | (1u << 16) /*DIR=IN — обязателен без Data Stage*/ | TRB_IOC);
    uas_evt_cache_drop(status_trb_addr); // см. uas_evt_cache_drop
    driver_state_step(USB_STEP_EP0_DOORBELL); // пошаговый watchdog: сама запись в регистр
    ring_endpoint_doorbell(slot_id, 1 /* DCI=1 — EP0 */);
    driver_state_step(USB_STEP_EP0_WAIT);     // ...и отдельно ожидание события

    uint8_t cc = 0;
    uint32_t residual = 0;
    if (!wait_transfer_completion(console_ep, status_trb_addr, 500, cc, residual)) {
        if (LOG_USB) sys_puts(console_ep, "[USB]   Status Stage control-transfer'а (без данных) не завершился за 500мс — будет повтор.\n");
        return false;
    }
    if (cc != 1) {
        sys_puthex32(console_ep, "[USB] ОШИБКА: Status Stage (без данных) завершился с кодом ", cc);
        return false;
    }
    return true;
}

// --- Эскалация: устройство перестало отвечать совсем ---
//
// Сброс эндпоинта (Reset Endpoint + Set TR Dequeue) лечит ЗАЛИПШИЙ
// эндпоинт. Но живой прогон 2026-09-06 показал случай, которого он не
// берёт: после ~54 переключений питания порта ХАБ перестал отвечать на
// control-запросы совсем — сброс эндпоинта отрабатывал, повтор всё равно
// таймаутил, и hot-plug за этим хабом оставался мёртвым до usbreset или
// перезагрузки. Молчал не эндпоинт, а само устройство.
//
// Следующая (и последняя доступная) ступень — переподключить устройство
// программно: освободить его Slot, сбросить порт, на котором оно сидит, и
// перечислить заново. Для устройства это равносильно тому, что его вынули
// и вставили, только без человека.
//
// ВАЖНО, почему здесь только ФЛАГ, а не сама починка: сюда мы попадаем из
// глубины стека (control-запрос внутри опроса хаба внутри обработки
// прерывания). Сносить и заново перечислять устройство, стоя внутри его
// же незавершённой операции, — верный способ получить обращение к уже
// освобождённому слоту. Флаг разбирается в главном цикле, в чистой точке
// (см. usb_service_reenum_requests()).
static bool    g_usb_reenum_request[USB_MAX_DEVICES] = {};
// Slot ID на момент постановки заявки. Пока заявка ждёт разбора, слот
// может успеть освободиться и достаться СОВСЕМ ДРУГОМУ устройству —
// чинить тогда нужно не его.
static uint8_t g_usb_reenum_slot_id[USB_MAX_DEVICES] = {};
// Сколько заявок поставлено за всё время. Нужен, чтобы отличить честное
// восстановление от "перечислилось и тут же снова развалилось": если во
// время восстановления появилась НОВАЯ заявка, попытка не удалась, чем бы
// ни закончился try_enumerate_port().
static uint32_t g_usb_reenum_seq = 0;
// Больше трёх попыток подряд смысла не имеют: если устройство не ожило
// после трёх полных переподключений, дело не в софте. Счётчик обнуляется,
// как только устройство успешно перечислилось.
constexpr int USB_REENUM_MAX_ATTEMPTS = 3;

// issuse.txt №3 — ЧЕСТНЫЙ ПРИЗНАК "УСТРОЙСТВО ДЕЙСТВИТЕЛЬНО МЕРТВО".
// Механизм автопереподключения выключен с 2026-09-06 не потому, что он
// плохо написан, а потому, что запускался по НЕВЕРНОМУ признаку:
// "control-запрос не прошёл дважды подряд". На этом железе это не значит
// "устройство мертво" — хаб на загрузке штатно молчит секунды, драйвер
// получает таймауты и сам доводит перечисление до конца. Механизм же на
// тех же таймаутах сносил УЖЕ РАБОТАВШУЮ конфигурацию, снос давал новые
// ошибки, те ставили новую заявку, и всё уходило по кругу.
// Теперь признак состоит из ДВУХ условий, и каждое закрывает свою часть
// того отказа:
//   1. неудачи идут НЕПРЕРЫВНО дольше USB_REENUM_DEAD_MS. Любой успешный
//      обмен обнуляет отсчёт, поэтому "помолчал и ожил" больше не
//      считается смертью;
//   2. устройство УЖЕ полностью поднялось раньше. Именно этого условия и
//      не хватало: молчание ДО конца перечисления — штатная часть
//      загрузки, а сносить можно только то, что реально работало.
constexpr uint32_t USB_REENUM_DEAD_MS = 8000;
static uint64_t g_usb_fail_since[USB_MAX_DEVICES] = {}; // 0 = прямо сейчас неудач нет

// Устройство ответило — значит чинить его не надо, даже если заявка была
// поставлена секунду назад.
//
// НАЙДЕНО НА ЖИВОМ ЖЕЛЕЗЕ 2026-09-06: при загрузке хаб отвечал не сразу,
// заявка на переподключение успела встать в очередь, потом хаб ожил сам,
// флешка за ним нормально смонтировалась — и ТОЛЬКО ПОСЛЕ ЭТОГО очередь
// дошла до разбора и снесла уже работавшую конфигурацию ("Переподключение:
// устройство сидит за хабом... Каскадно снимаю ребёнка хаба"). Заявка
// обязана протухать, а не ждать своего часа вечно.
static void usb_clear_reenumeration_request(uint8_t slot_id) {
    if (slot_id == 0) return;
    for (int i = 0; i < USB_MAX_DEVICES; i++) {
        if (g_usb_devices[i].in_use && g_usb_devices[i].slot_id == slot_id) {
            g_usb_fail_since[i] = 0; // issuse.txt №3 — успех обнуляет отсчёт непрерывных неудач
        }
        if (g_usb_reenum_request[i] && g_usb_reenum_slot_id[i] == slot_id) {
            g_usb_reenum_request[i] = false;
        }
    }
}

static void usb_request_reenumeration(seL4_CPtr console_ep, uint8_t slot_id, const char *reason) {
    // См. platform.h/USB_AUTO_REENUM_ENABLED — почему по умолчанию выключено.
    if (!USB_AUTO_REENUM_ENABLED) return;
    if (slot_id == 0) return;
    for (int i = 0; i < USB_MAX_DEVICES; i++) {
        if (!g_usb_devices[i].in_use || g_usb_devices[i].slot_id != slot_id) continue;
        if (g_usb_reenum_request[i]) return; // уже запрошено, не дублируем

        // issuse.txt №3, условие 2: сносить можно только то, что РАНЬШЕ
        // работало. Устройство, ещё не доведённое до конца перечисления,
        // молчит штатно — ровно на этом механизм и убивал загрузку.
        const UsbDeviceSlot &d = g_usb_devices[i];
        // Признак "поднялся" берём по ФАКТУ, а не по классу: том
        // смонтирован, у хаба прочитан дескриптор (число портов не ноль),
        // клавиатура настроена. Класс сам по себе означал бы лишь "мы
        // поняли, что это за устройство", а нам нужно "оно работало".
        bool was_up = d.found.found
                      && (d.storage_mounted
                          || d.hub_num_ports != 0
                          || (d.kbd && d.kbd_dci != 0));
        if (!was_up) return;

        // issuse.txt №3, условие 1: неудачи обязаны идти НЕПРЕРЫВНО.
        // Первая неудача только запускает отсчёт — заявки ещё нет.
        uint64_t now = read_cntvct();
        if (g_usb_fail_since[i] == 0) { g_usb_fail_since[i] = now; return; }
        if (now - g_usb_fail_since[i] < (uint64_t)USB_REENUM_DEAD_MS * g_cntfrq / 1000) return;

        g_usb_reenum_request[i] = true;
        g_usb_reenum_slot_id[i] = slot_id;
        g_usb_reenum_seq++;
        sys_puts(console_ep, "[USB] Устройство перестало отвечать (");
        sys_puts(console_ep, reason);
        sys_puts(console_ep, ") — ставлю в очередь на программное переподключение.\n");
        return;
    }
}

// --- Обёртки с восстановлением эндпоинта и ОДНИМ повтором.
//
// ПРО ЛОГ (важно, чтобы не вернули как было): САМ ПО СЕБЕ таймаут
// control-запроса здесь — ещё НЕ ошибка, а штатный повод повторить: на
// этом железе хаб на загрузке молчит несколько секунд, и повтор его
// обычно вытаскивает. Поэтому первый таймаут и факт повтора пишутся
// только под LOG_USB, а строка уровня ОШИБКА печатается ровно одна и
// только тогда, когда не помог и повтор. Раньше каждый такой эпизод
// давал три громкие строки (таймаут + повтор + снова таймаут) и выглядел
// в логе как авария, хотя перечисление успешно завершалось.
//
// НАЙДЕНО НА ЖИВОМ ЖЕЛЕЗЕ 2026-09-06 (hotplugtest, отказ на 34-м цикле из
// 50): CLEAR_FEATURE(PORT_POWER) к ХАБУ не дождался Status Stage за 500мс,
// и после этого хаб не отвечал ни на одну control-команду — hot-plug
// умирал до перезагрузки. Ровно та же болезнь, которую для BULK-эндпоинтов
// уже вылечили (см. комментарий у recover_bulk_endpoint: "без этого после
// ПЕРВОГО же таймаута ВСЕ последующие передачи проваливались"), — но EP0
// того же лечения тогда не получил, хотя халтится он точно так же.
//
// Reset Endpoint снимает Halted-состояние, Set TR Dequeue Pointer
// возвращает аппаратный курсор на текущую программную позицию кольца.
// Повтор ровно один: если и он не прошёл — устройство действительно не
// отвечает, и звонить дальше бессмысленно.
//
// Повторять безопасно: все control-запросы, которыми пользуется этот
// драйвер (GET_DESCRIPTOR, SET_CONFIGURATION, SET/CLEAR_FEATURE), по
// стандарту идемпотентны — повторная подача даёт тот же результат.
static bool ep0_control_no_data(seL4_CPtr console_ep, TrbRing &ep0_ring, uint8_t slot_id, uint8_t bmRequestType, uint8_t bRequest,
                                 uint16_t wValue, uint16_t wIndex) {
    if (ep0_control_no_data_once(console_ep, ep0_ring, slot_id, bmRequestType, bRequest, wValue, wIndex)) {
        usb_clear_reenumeration_request(slot_id);
        return true;
    }
    if (LOG_USB) sys_puts(console_ep, "[USB]   Control-эндпоинт (EP0) не ответил — сбрасываю его и повторяю запрос один раз.\n");
    recover_bulk_endpoint(console_ep, slot_id, 1 /* DCI=1, EP0 */, ep0_ring);
    if (ep0_control_no_data_once(console_ep, ep0_ring, slot_id, bmRequestType, bRequest, wValue, wIndex)) {
        usb_clear_reenumeration_request(slot_id);
        return true;
    }
    // Вот ТЕПЕРЬ это ошибка: не ответил ни с первого раза, ни после
    // сброса эндпоинта. Одна строка вместо трёх — см. комментарий у
    // первого таймаута выше.
    sys_puts(console_ep, "[USB] ОШИБКА: устройство не ответило на control-запрос (две попытки, сброс эндпоинта не помог).\n");
    usb_request_reenumeration(console_ep, slot_id, "не отвечает на control-запрос даже после сброса эндпоинта");
    return false;
}

static bool ep0_control_in(seL4_CPtr console_ep, TrbRing &ep0_ring, uint8_t slot_id, uint8_t bmRequestType, uint8_t bRequest,
                            uint16_t wValue, uint16_t wIndex, uint16_t wLength,
                            uint64_t buffer_paddr, uint32_t &actual_length) {
    if (ep0_control_in_once(console_ep, ep0_ring, slot_id, bmRequestType, bRequest, wValue, wIndex, wLength, buffer_paddr, actual_length)) {
        usb_clear_reenumeration_request(slot_id);
        return true;
    }
    if (LOG_USB) sys_puts(console_ep, "[USB]   Control-эндпоинт (EP0) не ответил — сбрасываю его и повторяю запрос один раз.\n");
    recover_bulk_endpoint(console_ep, slot_id, 1 /* DCI=1, EP0 */, ep0_ring);
    if (ep0_control_in_once(console_ep, ep0_ring, slot_id, bmRequestType, bRequest, wValue, wIndex, wLength, buffer_paddr, actual_length)) {
        usb_clear_reenumeration_request(slot_id);
        return true;
    }
    sys_puts(console_ep, "[USB] ОШИБКА: устройство не ответило на control-запрос (две попытки, сброс эндпоинта не помог).\n");
    usb_request_reenumeration(console_ep, slot_id, "не отвечает на control-запрос даже после сброса эндпоинта");
    return false;
}

// Шаг 8 — настоящий GET_DESCRIPTOR(Device) вместо заглушки с нулями.
// Device Descriptor (18 байт, см. USB 2.0 спецификацию 9.6.1):
//   offset 4=bDeviceClass, 5=bDeviceSubClass, 6=bDeviceProtocol,
//   8-9=idVendor(LE), 10-11=idProduct(LE).
// Обновить MaxPacketSize у EP0 командой Evaluate Context. Нужна только
// Full Speed: у неё bMaxPacketSize0 бывает 8, 16, 32 или 64 и становится
// известен лишь после чтения дескриптора, а step7 выставляет 8. У Low Speed
// он всегда 8, у High Speed всегда 64, у Super Speed всегда 512 — там
// обновлять нечего.
//
// EP0 Context копируется из ВЫХОДНОГО контекста устройства и меняется
// только поле размера пакета — ровно так делает Linux
// (xhci_check_maxpacket): контроллеру отдают его же текущий контекст, а не
// собранный заново, чтобы не зависеть от того, какие ещё поля он
// проверяет.
static bool ep0_update_max_packet(seL4_CPtr console_ep, uint8_t slot_id, uint32_t mps) {
    volatile uint32_t *out = devctx_vaddr_for(slot_id);
    for (int i = 0; i < 3; i++) for (int d = 0; d < g_ctx_size / 4; d++) write_ctx_dword(inputctx(), i, d, 0);
    write_ctx_dword(inputctx(), 0, 1, 1u << 1); // A1 — только EP0 (в выходном контексте он под индексом 1)
    for (int d = 0; d < g_ctx_size / 4; d++) write_ctx_dword(inputctx(), 2, d, read_ctx_dword(out, 1, d));
    uint32_t d1 = read_ctx_dword(inputctx(), 2, 1);
    write_ctx_dword(inputctx(), 2, 1, (d1 & 0x0000FFFFu) | (mps << 16));
    uint64_t cmd = enqueue_command_trb(to_dev_addr(g_inputctx_paddr), 0,
                                        trb_type(TRB_TYPE_EVALUATE_CONTEXT_CMD) | ((uint32_t)slot_id << 24));
    uint8_t cc = 0, rs = 0;
    if (!wait_command_completion(console_ep, cmd, 500, cc, rs)) return false;
    return cc == 1;
}

static void step8_get_device_descriptor(seL4_CPtr console_ep, int idx, uint8_t slot_id) {
    driver_state_step(USB_STEP_GET_DESCRIPTOR); // пошаговый watchdog, см. common.h/UsbStep
    if (LOG_USB) sys_puts(console_ep, "[USB] Шаг 8: GET_DESCRIPTOR(Device).\n");
    volatile uint8_t *buf = ctrlbuf_vaddr(idx);
    for (int i = 0; i < 18; i++) buf[i] = 0;

    // FULL SPEED: настоящий размер пакета EP0 до чтения дескриптора
    // неизвестен, а step7 выставил 8. Если устройство на самом деле шлёт по
    // 64, хост, ждущий 8, получит babble уже на полном 18-байтном чтении
    // ниже. Эталонный порядок (Linux): сначала 8 байт — они влезают в пакет
    // любого размера, — из них bMaxPacketSize0, обновление EP0, и только
    // потом полный дескриптор. Касается и корневого порта, не только хаба:
    // клавиатуры бывают Full Speed с пакетом 64.
    if (g_usb_devices[idx].link_speed == 1) {
        uint32_t got8 = 0;
        if (ep0_control_in(console_ep, g_usb_devices[idx].ep0_ring, slot_id, 0x80, 0x06, (0x01u << 8), 0, 8,
                           g_usb_devices[idx].ctrl_buf_paddr, got8) && got8 >= 8) {
            uint32_t mps0 = buf[7];
            if ((mps0 == 16 || mps0 == 32 || mps0 == 64) && !ep0_update_max_packet(console_ep, slot_id, mps0))
                sys_puthex32(console_ep, "[USB] не удалось обновить размер пакета EP0 до ", mps0);
        }
        for (int i = 0; i < 18; i++) buf[i] = 0;
    }

    uint32_t actual = 0;
    UsbFoundDevice &found = g_usb_devices[idx].found;
    // bmRequestType=0x80 (Device-to-Host|Standard|Device), bRequest=0x06
    // (GET_DESCRIPTOR), wValue=(тип<<8)|индекс = (0x01<<8)|0 (Device, #0).
    if (!ep0_control_in(console_ep, g_usb_devices[idx].ep0_ring, slot_id, 0x80, 0x06, (0x01u << 8), 0, 18, g_usb_devices[idx].ctrl_buf_paddr, actual)) {
        sys_puts(console_ep, "[USB] ОШИБКА: GET_DESCRIPTOR(Device) не удался (см. лог выше).\n");
        return;
    }
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   получено байт: ", actual);
    if (actual < 18) {
        sys_puts(console_ep, "[USB]   ПРЕДУПРЕЖДЕНИЕ: получено меньше 18 байт — дескриптор может быть неполным.\n");
    }

    found.found = true;
    found.device_class    = buf[4];
    found.device_subclass = buf[5];
    found.device_protocol = buf[6];
    found.vendor_id  = (uint16_t)buf[8]  | ((uint16_t)buf[9]  << 8);
    found.product_id = (uint16_t)buf[10] | ((uint16_t)buf[11] << 8);
    if (LOG_USB) sys_puthex16(console_ep, "[USB]   idVendor  = ", found.vendor_id);
    if (LOG_USB) sys_puthex16(console_ep, "[USB]   idProduct = ", found.product_id);
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   bDeviceClass/SubClass/Protocol = ",
                 ((uint32_t)found.device_class << 16) | ((uint32_t)found.device_subclass << 8) | found.device_protocol);
    // ДИАГНОСТИКА скорости — печатается всегда. bMaxPacketSize0 (buf[7])
    // однозначно называет РАБОЧУЮ скорость: на SuperSpeed он обязан быть
    // 9 (то есть 2^9 = 512 байт, поле логарифмическое), на High-Speed —
    // 64, на Full-Speed — 8/16/32/64. Это единственный байт, который
    // нельзя ни с чем перепутать, в отличие от bcdUSB (тот говорит лишь,
    // какой стандарт устройство поддерживает, а не на чём оно сейчас).
    if (LOG_USB) {
        sys_puthex32(console_ep, "[USB]   DIAG bcdUSB / bMaxPacketSize0 = ",
                     ((uint32_t)buf[3] << 24) | ((uint32_t)buf[2] << 16) | buf[7]);
    }
}

// USB-класс, которого ищем в этой фазе: Mass Storage / SCSI Transparent /
// Bulk-Only Transport (см. USB Mass Storage Class спецификацию).
constexpr uint8_t USB_CLASS_MASS_STORAGE = 0x08;
constexpr uint8_t USB_SUBCLASS_SCSI      = 0x06;
constexpr uint8_t USB_PROTOCOL_BOT       = 0x50;
// UAS (USB Attached SCSI) — альтернативный транспорт того же SCSI поверх
// USB. В отличие от BOT держит НЕСКОЛЬКО команд в полёте, за счёт чего
// накопитель совмещает программирование памяти с приёмом следующего
// куска. Замер 2026-09-06: чтение у нас идёт 14.4 МБ/с (практически
// потолок флешки), запись 5.5 — вся разница от того, что BOT ждёт статус
// перед следующей командой.
// ВАЖНО: UAS работает и на High-Speed — в Linux (drivers/usb/storage/uas.c)
// при скорости ниже SuperSpeed просто use_streams=0 и глубина очереди 32;
// bulk streams нужны только для SuperSpeed. Но устройство ОБЯЗАНО
// объявлять отдельный интерфейс с этим протоколом — дешёвые USB 2.0
// флешки часто только BOT, и тогда путь закрыт.
constexpr uint8_t USB_PROTOCOL_UAS       = 0x62;
// Транспорт по умолчанию для накопителей, которые объявляют UAS-интерфейс.
// false — принудительно остаться на Bulk-Only Transport (кнопка отката,
// если UAS окажется медленнее или нестабильнее на конкретном железе).
// Отказ ЛЮБОГО шага включения UAS автоматически откатывает устройство на
// BOT и без этого флага — см. step_uas_setup()/uas_fallback_to_bot().
constexpr bool USB_UAS_ENABLE = true;
// Milestone B1 (Фаза 15) — перенесено выше (было объявлено ниже,
// step9_get_configuration_descriptor() теперь тоже на него ссылается).
constexpr uint8_t USB_CLASS_HUB = 0x09;
// HID boot-клавиатура (USB HID 1.11, раздел 4.2 и приложение B): класс 3,
// подкласс 1 (Boot Interface), протокол 1 (Keyboard). Boot-протокол даёт
// фиксированный 8-байтный отчёт [модификаторы, резерв, 6 кодов клавиш] и
// избавляет от разбора HID Report Descriptor — ровно так работает и
// common/usb_kbd.c в U-Boot, который уже обслуживает эту клавиатуру на
// этой плате ("In: serial,usbkbd" в логе загрузки).
constexpr uint8_t USB_CLASS_HID          = 0x03;
constexpr uint8_t USB_SUBCLASS_HID_BOOT  = 0x01;
constexpr uint8_t USB_PROTOCOL_KEYBOARD  = 0x01;
constexpr uint8_t USB_HID_REQ_SET_IDLE     = 0x0A;
constexpr uint8_t USB_HID_REQ_SET_PROTOCOL = 0x0B;

constexpr uint8_t USB_DESC_TYPE_CONFIGURATION   = 0x02;
constexpr uint8_t USB_DESC_TYPE_INTERFACE       = 0x04;
constexpr uint8_t USB_DESC_TYPE_ENDPOINT        = 0x05;
constexpr uint8_t USB_DESC_TYPE_SS_EP_COMPANION = 0x30; // только для SuperSpeed (port_speed>=4)
constexpr uint8_t USB_DESC_TYPE_HUB             = 0x29; // class-специфичный HS/FS хаб, см. step_hub_enumerate()
constexpr uint8_t USB_DESC_TYPE_SS_HUB          = 0x2A; // Milestone B5 (доп.) — SuperSpeed хаб (USB 3.x spec Table 10-13) требует ДРУГОЙ тип дескриптора — 0x29 STALL'ит на SS-хабе (найдено на живом железе, внешний 4-портовый донгл)

// issuse.txt №57 — КЛАМП bulk MaxPacketSize ПО СКОРОСТИ ЛИНКА.
// НАЙДЕНО НА ЖЕЛЕЗЕ 2026-11-08: после горячего возврата хаба
// SuperSpeed-накопитель перечислился как High Speed (PSIV = 3, EP0 MPS =
// 0x40), но набор дескрипторов отдал SUPERSPEED'овый — bulk
// wMaxPacketSize = 1024 и SS Endpoint Companion (тип 0x30), которых при
// High Speed быть не должно. Набор противоречит сам себе; плата встала
// сразу после Configure Endpoint. Валидации MPS против скорости линка в
// коде не было НИГДЕ — размер брался из дескриптора как есть, а xHCI для
// HS bulk допускает максимум 512, для FS — 64 (USB 2.0 spec 5.8.3).
// Кладём 1024 в контекст эндпоинта при HS-линке — и получаем ровно то
// мёртвое молчание, что наблюдали.
// Заодно маскируем биты [12:11]: у bulk размер лежит в [10:0], а [12:11]
// — число доп. транзакций за микрокадр (только isoch/interrupt). Ветка
// клавиатуры маскирует так же, у bulk этого не делали.
static uint16_t bulk_mps_for_speed(seL4_CPtr console_ep, uint16_t raw_mps, uint32_t port_speed, bool is_in) {
    uint16_t mps = raw_mps & 0x7FFu;
    uint16_t limit;
    switch (port_speed) {
        case 4: case 5: limit = 1024; break; // SuperSpeed / SuperSpeedPlus
        case 3:         limit = 512;  break; // High Speed
        case 2:         limit = 64;   break; // Low Speed — bulk у него вообще не бывает, но не падаем
        default:        limit = 64;   break; // Full Speed
    }
    if (mps == 0 || mps > limit) {
        // Печатаем ВСЕГДА, не под LOG_USB: это признак противоречивого
        // устройства или неверно определённой скорости, и он обязан быть
        // виден в обычном логе.
        sys_puthex32(console_ep, is_in ? "[USB]     ВНИМАНИЕ: bulk IN MPS не по скорости линка, был = "
                                      : "[USB]     ВНИМАНИЕ: bulk OUT MPS не по скорости линка, был = ", raw_mps);
        sys_puthex32(console_ep, "[USB]       скорость линка (4=SS, 3=HS, 1=FS) = ", port_speed);
        sys_puthex32(console_ep, "[USB]       беру допустимый максимум = ", limit);
        mps = limit;
    }
    return mps;
}

// Milestone 3 (закрытие Фазы 14, см. ROADMAP.md/план) — GET_DESCRIPTOR
// (Configuration): bDeviceClass у Шага 8 часто равен 0 (класс определён на
// уровне Interface, не Device — типичный паттерн для Mass Storage, ровно
// то, что нашли на живом железе) — окончательно класс устройства
// определяется только здесь. Запрашиваем буфер целиком одним запросом (с
// запасом — 512 байт; реальная цепочка Configuration+Interface+
// Endpoint(+SS Companion) для простого MSC-устройства обычно куда
// компактнее), затем обходим TLV-цепочку по bLength/bDescriptorType.
static bool step9_get_configuration_descriptor(seL4_CPtr console_ep, int idx, uint8_t slot_id, uint32_t port_speed, bool is_hub = false) {
    driver_state_step(USB_STEP_GET_DESCRIPTOR); // пошаговый watchdog, см. common.h/UsbStep
    if (LOG_USB) sys_puts(console_ep, "[USB] Шаг 9: GET_DESCRIPTOR(Configuration).\n");
    volatile uint8_t *buf = ctrlbuf_vaddr(idx);
    // issuse.txt №16: ctrlbuf_vaddr() выделяет ЦЕЛУЮ страницу (4096 байт,
    // см. PLAT_XHCI_CTRL_BUF_VADDR/idx*4096) на устройство, но раньше
    // читалось (и парсилось) только первые 512 — у составного/
    // многоинтерфейсного устройства с полной цепочкой дескрипторов длиннее
    // 512 байт интерфейсы/эндпоинты дальше этой границы никогда не
    // разбирались. Память уже выделена и замаплена — используем всю
    // страницу, без второго запроса.
    constexpr uint32_t BUF_LEN = 4096;
    for (uint32_t i = 0; i < BUF_LEN; i++) buf[i] = 0;

    UsbBulkEndpoints &bulk_eps = g_usb_devices[idx].bulk_eps;
    uint32_t actual = 0;
    // bmRequestType=0x80, bRequest=0x06, wValue=(тип<<8)|индекс = (0x02<<8)|0
    // (Configuration, #0).
    if (!ep0_control_in(console_ep, g_usb_devices[idx].ep0_ring, slot_id, 0x80, 0x06, ((uint16_t)USB_DESC_TYPE_CONFIGURATION << 8), 0,
                         (uint16_t)BUF_LEN, g_usb_devices[idx].ctrl_buf_paddr, actual)) {
        sys_puts(console_ep, "[USB] ОШИБКА: GET_DESCRIPTOR(Configuration) не удался (см. лог выше).\n");
        return false;
    }
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   получено байт: ", actual);
    if (actual < 9) {
        sys_puts(console_ep, "[USB] ОШИБКА: меньше 9 байт — даже заголовок Configuration Descriptor не поместился.\n");
        return false;
    }
    uint16_t total_length = (uint16_t)buf[2] | ((uint16_t)buf[3] << 8);
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   wTotalLength = ", total_length);
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   bNumInterfaces = ", buf[4]);
    bulk_eps.config_value = buf[5]; // bConfigurationValue — нужен для SET_CONFIGURATION (Milestone 4)

    uint32_t parse_limit = (total_length < actual) ? total_length : actual;
    if (parse_limit > BUF_LEN) parse_limit = BUF_LEN;

    bool in_target_interface = false;
    // Гейт для очереди команд: есть ли у устройства UAS-интерфейс вообще.
    bool uas_found = false; uint8_t uas_if = 0, uas_alt = 0;
    UsbUasPipes uas; // конвейеры UAS-интерфейса, см. UsbUasPipes
    bool in_uas_interface = false;
    bool in_kbd_interface = false; // HID boot-клавиатура, см. USB_CLASS_HID
    uint8_t last_uas_ep_addr = 0; uint16_t last_uas_ep_mps = 0; uint8_t last_uas_ep_burst = 0; uint8_t last_uas_ep_attr = 0; uint8_t last_uas_ep_ss_attr = 0;
    uint32_t off = 9; // сразу после 9-байтного Configuration Descriptor
    while (off + 2 <= parse_limit) {
        uint8_t desc_len = buf[off];
        uint8_t desc_type = buf[off + 1];
        if (desc_len == 0 || off + desc_len > parse_limit) break; // защита от битой/усечённой цепочки

        if (desc_type == USB_DESC_TYPE_INTERFACE && desc_len >= 9) {
            uint8_t if_num = buf[off + 2], if_alt = buf[off + 3], if_numeps = buf[off + 4];
            uint8_t if_class = buf[off + 5], if_subclass = buf[off + 6], if_protocol = buf[off + 7];
            // Под LOG_USB — раньше было безусловно (зацепка при отладке
            // UAS-only адаптера без Bulk-Only alt-setting), но после
            // закрытия того расследования решили не захламлять обычный
            // (тихий) лог — см. пользовательский запрос.
            if (LOG_USB) sys_puthex32(console_ep, "[USB]   Interface # / AltSetting / NumEndpoints = ",
                         ((uint32_t)if_num << 16) | ((uint32_t)if_alt << 8) | if_numeps);
            if (LOG_USB) sys_puthex32(console_ep, "[USB]   Interface класс/подкласс/протокол = ",
                         ((uint32_t)if_class << 16) | ((uint32_t)if_subclass << 8) | if_protocol);
            // Milestone B3 (доп.) — у хаба класс интерфейса заведомо не
            // Mass Storage (проверка ниже осмысленна только для
            // накопителей) — нужен его Interrupt-эндпоинт (см. ниже), не
            // bulk, поэтому для is_hub считаем интерфейс "целевым" всегда.
            in_kbd_interface = (!is_hub && if_class == USB_CLASS_HID
                                && if_subclass == USB_SUBCLASS_HID_BOOT && if_protocol == USB_PROTOCOL_KEYBOARD);
            if (in_kbd_interface) g_usb_devices[idx].kbd_if = if_num;
            in_uas_interface = (!is_hub && if_class == USB_CLASS_MASS_STORAGE
                                && if_subclass == USB_SUBCLASS_SCSI && if_protocol == USB_PROTOCOL_UAS);
            if (in_uas_interface) {
                uas_found = true; uas_if = if_num; uas_alt = if_alt;
                uas.interface_num = if_num; uas.alt_setting = if_alt;
            }
            in_target_interface = is_hub || (if_class == USB_CLASS_MASS_STORAGE && if_subclass == USB_SUBCLASS_SCSI
                                    && if_protocol == USB_PROTOCOL_BOT);
            if (in_target_interface && !is_hub) bulk_eps.interface_num = if_num; // нужен для BOT Reset (issuse.txt №14)
            if (in_target_interface && !is_hub) {
                if (LOG_USB) sys_puts(console_ep, "[USB]     Mass Storage / SCSI Transparent / Bulk-Only Transport — то, что нужно.\n");
            }
        } else if (desc_type == USB_DESC_TYPE_ENDPOINT && desc_len >= 7 && in_uas_interface) {
            // Запоминаем эндпоинт; назначение станет известно из идущего
            // следом Pipe Usage Descriptor. Порядок записей в цепочке —
            // Endpoint, затем (на SuperSpeed) SS Endpoint Companion,
            // затем Pipe Usage; MaxBurst забираем сразу, здесь, пока
            // известно, к какому эндпоинту относится companion.
            last_uas_ep_addr = buf[off + 2];
            last_uas_ep_attr = buf[off + 3];
            // issuse.txt №57 — у UAS все четыре трубы тоже bulk, кламп тот же.
            last_uas_ep_mps  = bulk_mps_for_speed(console_ep,
                                   (uint16_t)buf[off + 4] | ((uint16_t)buf[off + 5] << 8),
                                   port_speed, (buf[off + 2] & 0x80u) != 0);
            last_uas_ep_burst = 0;
            {
                uint32_t next_off = off + desc_len;
                last_uas_ep_ss_attr = 0;
                // Граница +4, а не +2: ниже читаются next_off+2 (MaxBurst) и
                // next_off+3 (bmAttributes). Было +2 — то есть проверялись
                // только два первых байта, а читались четыре, и на цепочке,
                // усечённой ровно по границе companion-дескриптора, число
                // потоков UAS бралось из чужой памяти (буферы соседних
                // устройств лежат вплотную, по 4096 байт, см. ctrlbuf_vaddr).
                if (port_speed >= 4 && next_off + 4 <= parse_limit
                    && buf[next_off + 1] == USB_DESC_TYPE_SS_EP_COMPANION && buf[next_off] >= 6) {
                    last_uas_ep_burst = buf[next_off + 2];
                    last_uas_ep_ss_attr = buf[next_off + 3]; // bmAttributes: биты[4:0] = log2(число потоков)
                }
            }
        } else if (desc_type == USB_DESC_TYPE_PIPE_USAGE && desc_len >= 3 && in_uas_interface) {
            uint8_t pipe_id = buf[off + 2];
            switch (pipe_id) {
                case UAS_PIPE_ID_CMD:      uas.cmd_addr = last_uas_ep_addr;    uas.cmd_mps = last_uas_ep_mps;    uas.cmd_burst = last_uas_ep_burst; uas.cmd_attr = last_uas_ep_attr; uas.cmd_streams = (uint8_t)(last_uas_ep_ss_attr & 0x1Fu);    break;
                case UAS_PIPE_ID_STATUS:   uas.status_addr = last_uas_ep_addr; uas.status_mps = last_uas_ep_mps; uas.status_burst = last_uas_ep_burst; uas.status_attr = last_uas_ep_attr; uas.status_streams = (uint8_t)(last_uas_ep_ss_attr & 0x1Fu); break;
                case UAS_PIPE_ID_DATA_IN:  uas.in_addr = last_uas_ep_addr;     uas.in_mps = last_uas_ep_mps;     uas.in_burst = last_uas_ep_burst; uas.in_attr = last_uas_ep_attr; uas.in_streams = (uint8_t)(last_uas_ep_ss_attr & 0x1Fu);     break;
                case UAS_PIPE_ID_DATA_OUT: uas.out_addr = last_uas_ep_addr;    uas.out_mps = last_uas_ep_mps;    uas.out_burst = last_uas_ep_burst; uas.out_attr = last_uas_ep_attr; uas.out_streams = (uint8_t)(last_uas_ep_ss_attr & 0x1Fu);    break;
                default: break;
            }
        } else if (desc_type == USB_DESC_TYPE_ENDPOINT && desc_len >= 7 && in_kbd_interface) {
            // У клавиатуры нужен ровно один — первый Interrupt IN. Бывают
            // клавиатуры с Interrupt OUT для лампочек; его не трогаем.
            uint8_t ep_addr = buf[off + 2];
            uint8_t ep_attr = buf[off + 3];
            if ((ep_attr & 0x03u) == 0x03u && (ep_addr & 0x80u) && g_usb_devices[idx].kbd_ep_addr == 0) {
                g_usb_devices[idx].kbd_ep_addr = ep_addr;
                // Биты [12:11] wMaxPacketSize у High Speed — число доп.
                // транзакций за микрокадр, не размер (usb_endpoint_maxp()
                // в Linux маскирует так же).
                g_usb_devices[idx].kbd_ep_mps = ((uint16_t)buf[off + 4] | ((uint16_t)buf[off + 5] << 8)) & 0x7FFu;
                g_usb_devices[idx].kbd_ep_interval = buf[off + 6];
            }
        } else if (desc_type == USB_DESC_TYPE_ENDPOINT && desc_len >= 7 && in_target_interface) {
            uint8_t ep_addr = buf[off + 2];
            uint8_t ep_attr = buf[off + 3];
            uint16_t ep_mps = (uint16_t)buf[off + 4] | ((uint16_t)buf[off + 5] << 8);
            if (is_hub && (ep_attr & 0x03u) == 0x03u) { // Interrupt — эндпоинт статуса портов хаба (используется в B4, EP Context настраивается уже здесь в B3, см. step_hub_configure_slot())
                uint8_t ep_interval = buf[off + 6];
                if (LOG_USB) sys_puthex32(console_ep, "[USB]   Хаб: Interrupt-эндпоинт, адрес = ", ep_addr);
                if (LOG_USB) sys_puthex32(console_ep, "[USB]     MaxPacketSize/bInterval = ", ((uint32_t)ep_mps << 8) | ep_interval);
                g_usb_devices[idx].hub_int_ep_addr = ep_addr;
                g_usb_devices[idx].hub_int_ep_mps = ep_mps;
                g_usb_devices[idx].hub_int_ep_interval = ep_interval;
            } else if ((ep_attr & 0x03u) == 0x02u) { // Bulk (00=Control,01=Isoch,10=Bulk,11=Interrupt)
                bool is_in = (ep_addr & 0x80u) != 0;
                if (LOG_USB) sys_puthex32(console_ep, is_in ? "[USB]   Bulk IN эндпоинт, адрес = " : "[USB]   Bulk OUT эндпоинт, адрес = ", ep_addr);
                if (LOG_USB) sys_puthex32(console_ep, "[USB]     MaxPacketSize = ", ep_mps);
                uint16_t ep_mps_ok = bulk_mps_for_speed(console_ep, ep_mps, port_speed, is_in); // issuse.txt №57
                if (is_in) { bulk_eps.bulk_in_addr = ep_addr; bulk_eps.bulk_in_mps = ep_mps_ok; }
                else       { bulk_eps.bulk_out_addr = ep_addr; bulk_eps.bulk_out_mps = ep_mps_ok; }

                // SuperSpeed Endpoint Companion Descriptor — следующая
                // запись СРАЗУ за этим Endpoint Descriptor в ТОЙ ЖЕ
                // цепочке (не отдельный проход), только если порт SS.
                uint32_t next_off = off + desc_len;
                // Граница +3: ниже читается next_off+2 (MaxBurst). См.
                // такую же правку у UAS-ветки выше.
                if (port_speed >= 4 && next_off + 3 <= parse_limit
                    && buf[next_off + 1] == USB_DESC_TYPE_SS_EP_COMPANION && buf[next_off] >= 6) {
                    uint8_t max_burst = buf[next_off + 2];
                    if (LOG_USB) sys_puthex32(console_ep, "[USB]     MaxBurst (SS Companion) = ", max_burst);
                    if (is_in) bulk_eps.bulk_in_max_burst = max_burst;
                    else       bulk_eps.bulk_out_max_burst = max_burst;
                }
            }
        }
        off += desc_len;
    }

    bulk_eps.found = (bulk_eps.bulk_in_addr != 0 && bulk_eps.bulk_out_addr != 0);
    // Накопитель важнее клавиатуры. Бывают флешки с дополнительным HID-
    // интерфейсом (аппаратные ключи, "автозапуск"); ветка клавиатуры в
    // continue_enumeration_after_address() идёт раньше накопителя и
    // заканчивается return — без этого условия такая флешка перестала бы
    // монтироваться, став "клавиатурой".
    g_usb_devices[idx].kbd = (g_usb_devices[idx].kbd_ep_addr != 0) && !bulk_eps.found;
    if (!bulk_eps.found) {
        // Milestone B1 (Фаза 15) — у хаба ЗАКОНОМЕРНО нет Mass Storage
        // bulk-эндпоинтов (не ошибка) — вызывающий уже знает это по
        // device_class и пойдёт своей веткой (step_hub_enumerate()), не
        // печатаем вводящую в заблуждение "ОШИБКУ". bConfigurationValue
        // (buf[5], записан выше) остаётся валидным в любом случае.
        // У клавиатуры bulk-эндпоинтов тоже законно нет — та же логика, что у хаба.
        if (!is_hub && !g_usb_devices[idx].kbd)
            sys_puts(console_ep, "[USB] ОШИБКА: не нашёл оба bulk-эндпоинта (IN и OUT) у Mass Storage интерфейса.\n");
        return false;
    }
    // Печатается БЕЗ гейта LOG_USB и один раз на устройство: это ответ на
    // вопрос, есть ли смысл вообще браться за очередь команд (см.
    // USB_PROTOCOL_UAS выше). Пока не увидим здесь "поддерживает" —
    // реализовывать UAS бессмысленно, накопитель его не примет.
    if (!is_hub) {
        // Скорость, с которой МЫ работаем с этим устройством, и путь
        // перечисления. Сравнивать с bMaxPacketSize0 из Шага 8: если
        // расходятся — мы программируем контексты не под ту скорость.
        // Значения поля Slot Context Speed (xHCI): 1=Full, 2=Low,
        // 3=High, 4=SuperSpeed.
        if (LOG_USB) {
            sys_puthex32(console_ep, "[USB] DIAG наша port_speed для этого устройства = ", port_speed);
        }
        if (LOG_USB) {
            sys_puthex32(console_ep, "[USB] DIAG за хабом? (1=да) / ярус = ",
                         ((uint32_t)(g_usb_devices[idx].behind_hub ? 1u : 0u) << 8) | g_usb_devices[idx].hub_tier);
        }
        if (uas_found) {
            bool all_bulk = ((uas.cmd_attr & 0x03u) == 0x02u) && ((uas.status_attr & 0x03u) == 0x02u)
                            && ((uas.in_attr & 0x03u) == 0x02u) && ((uas.out_attr & 0x03u) == 0x02u);
            uas.found = (uas.cmd_addr && uas.status_addr && uas.in_addr && uas.out_addr && all_bulk);
            if (uas.cmd_addr && uas.status_addr && uas.in_addr && uas.out_addr && !all_bulk) {
                sys_puts(console_ep, "[USB] UAS: одна из четырёх труб не bulk — очередь команд не включаем.\n");
            }
            if (LOG_USB) sys_puthex32(console_ep, "[USB] UAS: устройство ПОДДЕРЖИВАЕТ, интерфейс/alt = ",
                         ((uint32_t)uas_if << 8) | uas_alt);
            if (uas.found) {
                if (LOG_USB) {
                    sys_puthex32(console_ep, "[USB] UAS: трубы cmd/status = ",
                                 ((uint32_t)uas.cmd_addr << 8) | uas.status_addr);
                }
                if (LOG_USB) {
                    sys_puthex32(console_ep, "[USB] UAS: трубы data-in/data-out = ",
                                 ((uint32_t)uas.in_addr << 8) | uas.out_addr);
                }
            } else {
                sys_puts(console_ep, "[USB] UAS: не удалось разобрать все четыре трубы — очередь команд не включаем.\n");
            }
            // ДИАГНОСТИКА (живой отказ 2026-09-07: труба статуса отвечает
            // USB Transaction Error). Печатаем СЫРУЮ цепочку дескрипторов
            // UAS-интерфейса, а не только итог разбора: только так видно,
            // действительно ли bPipeID расставлены так, как мы решили.
            // Формат слова: bLength<<24 | bDescriptorType<<16 | байт2<<8 | байт3.
            // Для эндпоинта байт2/3 = bEndpointAddress/bmAttributes,
            // для Pipe Usage (0x24) байт2 = bPipeID.
            {
                // Дамп ВСЕЙ конфигурации, а не только alt-настройки UAS.
                // Смысл в сравнении: если Bulk-Only alt объявляет
                // MaxPacketSize 512, а UAS alt — 1024, то различие в
                // поведении двух транспортов объясняется этим одним
                // числом, и искать в протоколе UAS нечего.
                if (!LOG_USB) { /* сырой дамп дескрипторов — только при включённом логе */ }
                else {
                sys_puts(console_ep, "[USB] UAS DIAG: сырая цепочка ВСЕГО дескриптора конфигурации:\n");
                uint32_t o = 9;
                while (o + 2 <= parse_limit) {
                    uint8_t dl = buf[o], dt = buf[o + 1];
                    if (dl == 0 || o + dl > parse_limit) break;
                    if (dt == USB_DESC_TYPE_INTERFACE && dl >= 9) {
                        // номер/alt/число эндпоинтов и класс/подкласс/протокол
                        sys_puthex32(console_ep, "[USB]   IF num/alt/nEP = ",
                                     ((uint32_t)buf[o + 2] << 16) | ((uint32_t)buf[o + 3] << 8) | buf[o + 4]);
                        sys_puthex32(console_ep, "[USB]      class/sub/proto = ",
                                     ((uint32_t)buf[o + 5] << 16) | ((uint32_t)buf[o + 6] << 8) | buf[o + 7]);
                    } else {
                        sys_puthex32(console_ep, "[USB]   len/type/b2/b3 = ",
                                     ((uint32_t)dl << 24) | ((uint32_t)dt << 16)
                                     | ((uint32_t)(dl > 2 ? buf[o + 2] : 0) << 8) | (dl > 3 ? buf[o + 3] : 0));
                        if (dt == USB_DESC_TYPE_ENDPOINT && dl >= 7) {
                            sys_puthex32(console_ep, "[USB]     wMaxPacketSize = ",
                                         (uint32_t)buf[o + 4] | ((uint32_t)buf[o + 5] << 8));
                        }
                    }
                    o += dl;
                }
                }
            }
            g_usb_devices[idx].uas = uas;
        } else {
            if (LOG_USB) sys_puts(console_ep, "[USB] UAS: устройство НЕ поддерживает (только Bulk-Only) — очередь команд невозможна.\n");
        }
    }
    return true;
}

// Milestone B1 (Фаза 15) — раньше ЛЮБОЙ хаб (bDeviceClass=0x09, включая
// встроенный VL805 на порту 1 этой платы) отбрасывался сразу после Шага 8
// как "не то, что ищем". Теперь: SET_CONFIGURATION (bConfigurationValue
// уже захвачен в Шаге 9 — buf[5] читается ДО разбора интерфейсов,
// одинаково для любого класса устройства) + class-специфичный
// GET_DESCRIPTOR(Hub) — bmRequestType=0xA0 (Device-to-Host|Class|Device,
// см. USB 2.0 spec 11.24.2), bRequest=0x06, wValue=(тип<<8)|0 (без
// индекса — у устройства ровно один Hub Descriptor). Milestone B5 (доп.,
// найдено на живом железе — внешний 4-портовый донгл в USB3.0-порт) —
// тип зависит от bDeviceProtocol (Шаг 8): 3 = SuperSpeed-хаб (spec USB
// 3.x), иначе — HS/FS-хаб (spec USB 2.0). Байты 0-6 (bNbrPorts@2,
// wHubCharacteristics@3-4, bPwrOn2PwrGood@5) ИДЕНТИЧНЫ в обоих форматах
// (SS-версия добавляет bHubHdrDecLat/wHubDelay ПОСЛЕ них) — разбор ниже
// общий, менять не пришлось. Разбираем только bNbrPorts и
// bPwrOn2PwrGood — DeviceRemovable/PortPwrCtrlMask (переменной длины,
// зависят от числа портов) не нужны для этого шага, понадобились в B2
// (перечисление downstream-портов).
static void step_hub_enumerate(seL4_CPtr console_ep, int idx, uint8_t slot_id) {
    UsbDeviceSlot &dev = g_usb_devices[idx];
    if (!ep0_control_no_data(console_ep, dev.ep0_ring, slot_id, 0x00, 0x09, dev.bulk_eps.config_value, 0)) {
        sys_puts(console_ep, "[USB] ОШИБКА (хаб): SET_CONFIGURATION не удался.\n");
        return;
    }
    volatile uint8_t *buf = ctrlbuf_vaddr(idx);
    for (int i = 0; i < 16; i++) buf[i] = 0;
    uint32_t actual = 0;
    bool is_ss_hub = (dev.found.device_protocol == 3);
    uint8_t desc_type = is_ss_hub ? USB_DESC_TYPE_SS_HUB : USB_DESC_TYPE_HUB;
    if (!ep0_control_in(console_ep, dev.ep0_ring, slot_id, 0xA0, 0x06, ((uint16_t)desc_type << 8), 0,
                         16, dev.ctrl_buf_paddr, actual)) {
        sys_puts(console_ep, "[USB] ОШИБКА (хаб): GET_DESCRIPTOR(Hub) не удался.\n");
        return;
    }
    if (actual < 7) {
        sys_puts(console_ep, "[USB] ОШИБКА (хаб): Hub Descriptor короче ожидаемых 7 байт.\n");
        return;
    }
    // ОГРАНИЧЕНИЕ ДИАПАЗОНА ОБЯЗАТЕЛЬНО, И ВОТ ПОЧЕМУ. bNbrPorts — один
    // байт, целиком подконтрольный устройству. Все три цикла по портам
    // этого хаба написаны как `for (uint8_t hp = 1; hp <= hub_num_ports;
    // hp++)`, и при значении РОВНО 255 инкремент uint8_t заворачивается в
    // 0, условие 0 <= 255 остаётся истинным — цикл становится вечным, а
    // usb_driver занят навсегда. Сторож такой клин НЕ поймает: тело цикла
    // двигает счётчик прогресса через wait_ms(), а ветка таймаута живости
    // в root'е сознательно уступает недавнему прогрессу ("занят, а не
    // завис"). То есть неисправный или враждебный хаб вешал бы драйвер
    // без единого сообщения.
    // Предел 15 — столько downstream-портов максимум у реального хаба
    // (физические хабы бывают на 4-7). Если встретится больше, это видно
    // в журнале, а не тихо.
    if (buf[2] > USB_HUB_MAX_PORTS) {
        sys_puthex32(console_ep, "[USB] ВНИМАНИЕ (хаб): дескриптор заявляет портов = ", buf[2]);
        sys_puthex32(console_ep, "[USB]   это больше поддерживаемого максимума, ограничиваю до ", USB_HUB_MAX_PORTS);
        dev.hub_num_ports = USB_HUB_MAX_PORTS;
    } else {
        dev.hub_num_ports = buf[2];
    }
    dev.hub_pwr_on_to_pwr_good = buf[5];
    // wHubCharacteristics (offset 3-4, LE) — биты 5-6 = TT Think Time
    // (00=8 FS bit times .. 11=32), нужно детям этого хаба (Milestone B3).
    uint16_t hub_chars = (uint16_t)buf[3] | ((uint16_t)buf[4] << 8);
    dev.hub_tt_think_time = (uint8_t)((hub_chars >> 5) & 0x3u);
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   Хаб: портов = ", dev.hub_num_ports);
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   Хаб: PwrOn2PwrGood (x2мс) = ", dev.hub_pwr_on_to_pwr_good);
}

// Milestone B3 (Фаза 15) — НАЙДЕНО НА ЖИВОМ ЖЕЛЕЗЕ, несколько попыток
// подряд: (1) Evaluate Context (TRB Type 13) для хаба формально
// завершался успешно, но xHCI spec (4.6.7) явно ЗАПРЕЩАЕТ менять
// Hub/Number of Ports/Route String/Speed/TTT через эту команду — молча
// проигнорировано; (2) переход на Configure Endpoint (TRB Type 12) с
// ТОЛЬКО A0 (Slot), без единого добавленного DCI — Hub-бит/Number of
// Ports ПОДТВЕРЖДЁННО применились (живой Device Context readback), но
// Slot State остался 2 (Addressed), не 3 (Configured) — Address Device
// ребёнка всё равно падал с кодом 0x11. Настоящая причина — Configure
// Endpoint БЕЗ единого добавленного эндпоинта не переводит Slot State в
// Configured (несмотря на успешный код завершения команды). Реальный
// Interrupt-эндпоинт хаба (статус портов) теперь конфигурируется ЗДЕСЬ,
// той же командой — Transfer Ring переиспользует bulkin_ring/
// bulkin_trring_paddr (у хаба нет bulk-эндпоинтов, страница иначе
// простаивала бы); фактический опрос данных с него — Milestone B4.
constexpr uint8_t USB_HUB_REQ_SET_HUB_DEPTH = 0x0C; // USB3 spec 10.14.2.6 — ТОЛЬКО для SS-хабов, recipient=Device (0x20), не Other

static bool step_hub_configure_slot(seL4_CPtr console_ep, int idx, uint8_t slot_id, int root_port, uint32_t port_speed) {
    UsbDeviceSlot &dev = g_usb_devices[idx];

    // issuse.txt №18: hub_int_ep_addr==0 (дескриптор хаба не дал interrupt
    // IN endpoint — нестандартный/необычный хаб) раньше молча проваливался
    // в ТОТ ЖЕ путь (Configure Endpoint только с A0, без единого DCI),
    // который сам комментарий выше документирует как ПОДТВЕРЖДЁННО битый
    // (Slot State остаётся Addressed несмотря на успешный код завершения
    // команды) — отказываем сразу, с понятной причиной, вместо повторения
    // уже известного бага молча.
    if (dev.hub_int_ep_addr == 0) {
        sys_puts(console_ep, "[USB]   ОШИБКА (хаб): не найден interrupt IN endpoint статуса портов в дескрипторе — Configure Endpoint только со Slot'ом не переводит Slot State в Configured (см. issuse.txt №18), хаб не поддержан.\n");
        return false;
    }

    // issuse.txt №15 — НАЙДЕНО НА ЖИВОМ ЖЕЛЕЗЕ (первый раз, когда хаб-за-
    // хабом реально дошёл до этого шага): раньше port_speed бралась ЖИВЫМ
    // чтением PORTSC(dev.port-1) — корректно ТОЛЬКО для хаба на корневом
    // порту. Для хаба ЗА хабом dev.port умышленно 0 (см. behind_hub в
    // UsbDeviceSlot) — (dev.port-1) уходил в wraparound и читал МУСОР из
    // MMIO по случайному смещению вместо PORTSC. Теперь port_speed —
    // параметр, тот же device_speed, что уже корректно определила
    // предшествующая асинхронная (или синхронная, root-port) стадия
    // сброса/скорости и передала через step7_address_device() — та же
    // логика, что уже применяется в step10_configure_endpoints() для
    // Mass Storage за хабом (см. её же route_string ниже — тот же
    // источник живой находки Milestone B3).
    uint32_t route_string = dev.behind_hub ? dev.route_string_full : 0;

    bool have_int_ep = (dev.hub_int_ep_addr != 0);
    uint8_t int_epnum = dev.hub_int_ep_addr & 0x0Fu;
    uint8_t int_dci = have_int_ep ? (uint8_t)(2u * int_epnum + 1u) : 0; // хаб-эндпоинт статуса всегда IN (адрес & 0x80)
    dev.hub_int_dci = int_dci;
    uint32_t ctx_entries = have_int_ep ? int_dci : 1;

    for (int i = 0; i < 3; i++) for (int d = 0; d < g_ctx_size / 4; d++) write_ctx_dword(inputctx(), i, d, 0);
    write_ctx_dword(inputctx(), 0, 1, (1u << 0) | (have_int_ep ? (1u << int_dci) : 0)); // A0 (Slot) [+ A(int_dci)]
    // MTT у СЛОТА ХАБА — режим самого этого хаба, а не его родителя
    // (xHCI 6.2.2): "High-speed hub, который поддерживает Multiple TT И у
    // которого multi-TT включён ПО". Включается он только SET_INTERFACE на
    // альтернативную настройку 1 (Linux: hub_configure() -> tt.multi = 1,
    // затем xhci_update_hub_device() ставит DEV_MTT лишь при tt->multi), а
    // мы её не делаем ни одному хабу — значит 0. Раньше бит брался от
    // родителя: хаб пользователя за multi-TT хабом объявлялся multi-TT, а
    // его Full/Low Speed дети (slot_ctx_mtt) — single-TT, и контроллер
    // получал противоречивую картину TT. High Speed устройства за хабом TT
    // не используют, для них ничего не меняется.
    write_ctx_dword(inputctx(), 1, 0, route_string | (ctx_entries << 27) | ((port_speed & 0xF) << 20) | (1u << 26) /*Hub*/);
    write_ctx_dword(inputctx(), 1, 1, ((uint32_t)root_port << 16) | ((uint32_t)dev.hub_num_ports << 24));
    // dword2: TT Think Time [17:16] — только у High Speed хаба (xHCI 1.0:
    // "0, если это не High-speed hub"), значение прямо из wHubCharacteristics
    // [6:5] (0 = 8 FS bit times ... 3 = 32) — ровно так делает
    // xhci_update_hub_device() в Linux. По этому времени контроллер
    // расставляет split-транзакции Full/Low Speed детей; оставленный ноль
    // для хаба с большим временем = split'ы чаще, чем TT успевает.
    // Плюс адрес TT, если это Full Speed хаб за High Speed хабом
    // (slot_ctx_tt; для High Speed там ноль — см. находку у slot_ctx_tt).
    write_ctx_dword(inputctx(), 1, 2, slot_ctx_tt(dev, port_speed)
                     | (port_speed == 3 ? ((uint32_t)dev.hub_tt_think_time << 16) : 0u));

    if (have_int_ep) {
        init_trb_ring(dev.bulkin_ring, bulkinring_vaddr(idx), dev.bulkin_trring_paddr);
        // Для High/Super Speed хаба — прежняя формула бит в бит; Full Speed
        // хаб (за High Speed, через TT) считается по кадрам.
        uint32_t interval_field = xhci_int_interval_field(dev.hub_int_ep_interval, port_speed);
        int ctx_index = (int)int_dci + 1;
        for (int d = 0; d < g_ctx_size / 4; d++) write_ctx_dword(inputctx(), ctx_index, d, 0);
        write_ctx_dword(inputctx(), ctx_index, 0, interval_field << 16); // Interval, см. xHCI EP Context dword0
        write_ctx_dword(inputctx(), ctx_index, 1, (3u << 1) /*CErr*/ | (7u << 3) /*EP Type=Interrupt In*/ | ((uint32_t)dev.hub_int_ep_mps << 16));
        write_ctx_dword(inputctx(), ctx_index, 2, (uint32_t)(dev.bulkin_ring.dev_base & 0xFFFFFFFFu) | 1u /*DCS*/);
        write_ctx_dword(inputctx(), ctx_index, 3, (uint32_t)(dev.bulkin_ring.dev_base >> 32));
        write_ctx_dword(inputctx(), ctx_index, 4, dev.hub_int_ep_mps); // Average TRB Length
    }

    uint64_t cmd_paddr = enqueue_command_trb(to_dev_addr(g_inputctx_paddr), 0,
                                              trb_type(TRB_TYPE_CONFIGURE_ENDPOINT_CMD) | ((uint32_t)slot_id << 24));
    uint8_t completion_code = 0, ret_slot = 0;
    if (!wait_command_completion(console_ep, cmd_paddr, 500, completion_code, ret_slot)) {
        sys_puts(console_ep, "[USB]   ОШИБКА (хаб): Configure Endpoint (слот) не завершился за 500мс.\n");
        return false;
    }
    if (completion_code != 1) {
        sys_puthex32(console_ep, "[USB]   ОШИБКА (хаб): Configure Endpoint (слот) завершился с кодом ", completion_code);
        return false;
    }
    // Milestone B3 (Фаза 15, диагностика) — команда завершилась успешно,
    // но три попытки подряд показали, что "успешный код завершения" НЕ
    // значит "поля реально применились" — читаем ЖИВОЙ Device Context
    // хаба (не Input Context, который мы только что ОТПРАВИЛИ) и
    // печатаем то, что контроллер РЕАЛЬНО туда записал.
    if (LOG_USB) dump_slot_context(console_ep, "[USB]   DIAG живой Device Context хаба ПОСЛЕ Configure Endpoint:", devctx_vaddr_for(slot_id), 0);
    // issuse.txt №15 — НАЙДЕНО ЧТЕНИЕМ СПЕКИ (USB 3.x spec 10.14.2.6):
    // SS-хаб ОБЯЗАН получить SET_HUB_DEPTH (bRequest=12, recipient=Device,
    // не Other — не путать с SET/CLEAR_FEATURE на порт) ДО того, как его
    // downstream-порты можно адресовать — без этого хаб не знает свою
    // позицию в топологии и не может корректно маршрутизировать/линковать
    // трафик к устройствам за собой, что на практике даёт Transaction
    // Error на Address Device ребёнка (см. issuse.txt, Milestone B5).
    // Раньше этот запрос не отправлялся вообще, ни для одного SS-хаба.
    // Значение — hub_tier ЭТОГО хаба (0, если хаб сам на корневом порту —
    // ровно то же число, что USB3 spec называет Hub Depth: "0 хабов
    // ВЫШЕ меня", см. hub_tier в UsbDeviceSlot).
    if (dev.found.device_protocol == 3) {
        if (!ep0_control_no_data(console_ep, dev.ep0_ring, slot_id, 0x20, USB_HUB_REQ_SET_HUB_DEPTH, dev.hub_tier, 0)) {
            sys_puts(console_ep, "[USB]   ПРЕДУПРЕЖДЕНИЕ (хаб): SET_HUB_DEPTH не удался — устройства за этим SS-хабом могут не адресоваться.\n");
        }
    }
    return true;
}

// Milestone B4 (Фаза 15) — ставит ОДНУ "слушающую" Normal TRB на
// Interrupt-эндпоинт хаба (статус downstream-портов) и звонит в
// доорбелл — сама передача завершится АСИНХРОННО, когда хаб реально
// заметит изменение (Transfer Event появится в Event Ring когда-то
// потом). Landing-буфер — bounce_paddr(idx) (хаб не делает SCSI,
// страница иначе простаивала бы), размер — реальный MaxPacketSize
// эндпоинта (обычно 1 байт на ≤7-портовый хаб). dev.hub_int_pending_trb
// запоминает device-адрес ЭТОЙ TRB — poll_hub_interrupts() не блокируясь
// проверяет его try_check_transfer_complete()'ом на каждом
// heartbeat-тике. Перезаряжается заново после каждого обработанного
// события (см. poll_hub_interrupts()).
static void hub_enqueue_interrupt_listen(int idx) {
    UsbDeviceSlot &dev = g_usb_devices[idx];
    if (dev.hub_int_dci == 0) return; // не было Interrupt-эндпоинта — нечего слушать
    // Метку ставим ПОСЛЕ проверки выхода: иначе при раннем return шаг
    // остался бы чужим, и watchdog назвал бы не ту операцию (в
    // kbd_enqueue_listen порядок такой же).
    driver_state_step(USB_STEP_HUB_LISTEN); // пошаговый watchdog, см. common.h/UsbStep
    uint32_t len = dev.hub_int_ep_mps ? dev.hub_int_ep_mps : 1;
    uint64_t trb_addr = ring_enqueue_trb(dev.bulkin_ring, to_dev_addr(dev.bounce_paddr), len,
                                          trb_type(TRB_TYPE_NORMAL) | (1u << 2) /*ISP*/ | TRB_IOC);
    uas_evt_cache_drop(trb_addr);
    dev.hub_int_pending_trb = trb_addr;
    ring_endpoint_doorbell(dev.slot_id, dev.hub_int_dci);
}

// ============================================================================
// === USB HID-КЛАВИАТУРА (boot protocol) ===
// ============================================================================
// Нажатия уходят в uart_driver (SYS_KBD_INJECT) — в тот же кольцевой буфер,
// куда падают байты с UART RX. Шелл и любая программа, читающая stdin, не
// отличают эту клавиатуру от набора в minicom, и именно это требовалось.

// Одна "слушающая" TRB на Interrupt IN клавиатуры — та же схема, что у хаба
// (hub_enqueue_interrupt_listen выше). Длина — min(MaxPacketSize, 8): boot-
// отчёт ровно 8 байт, так делает и U-Boot.
// Сколько байт просим у клавиатуры: min(MaxPacketSize, 8), boot-отчёт
// ровно 8 байт. Вынесено, потому что нужно и при вооружении, и при
// разборе ответа (фактическая длина = запрошенная - остаток).
static inline uint32_t kbd_report_len(const UsbDeviceSlot &dev) {
    uint32_t len = dev.kbd_ep_mps ? dev.kbd_ep_mps : 8;
    return len > 8 ? 8 : len;
}

static void kbd_enqueue_listen(int idx) {
    UsbDeviceSlot &dev = g_usb_devices[idx];
    if (dev.kbd_dci == 0) return;
    driver_state_step(USB_STEP_KBD_LISTEN); // пошаговый watchdog, см. common.h/UsbStep
    uint32_t len = kbd_report_len(dev);
    // Обнуляем буфер приземления ДО вооружения. Это страница bounce слота,
    // и в ней может лежать всё что угодно от прежнего устройства в этом
    // слоте (например, сектор накопителя). Короткий или пустой отчёт иначе
    // был бы разобран вместе с этими остатками — фантомные нажатия.
    volatile uint8_t *landing = bounce_vaddr(idx);
    for (uint32_t i = 0; i < 8; i++) landing[i] = 0;
    uint64_t trb_addr = ring_enqueue_trb(dev.bulkin_ring, to_dev_addr(dev.bounce_paddr), len,
                                          trb_type(TRB_TYPE_NORMAL) | (1u << 2) /*ISP*/ | TRB_IOC);
    uas_evt_cache_drop(trb_addr);
    dev.kbd_pending_trb = trb_addr;
    ring_endpoint_doorbell(dev.slot_id, dev.kbd_dci);
}

// Байты — в консоль. Кусками по 16: столько заведомо влезает в регистры
// сообщения seL4 вместе с номером команды.
static void kbd_inject(const char *buf, int n) {
    if (!g_console_ep) return;
    while (n > 0) {
        int chunk = n > 16 ? 16 : n;
        seL4_SetMR(0, SYS_KBD_INJECT);
        for (int i = 0; i < chunk; i++) seL4_SetMR(i + 1, (seL4_Word)(uint8_t)buf[i]);
        seL4_Call(g_console_ep, seL4_MessageInfo_new(0, 0, 0, (seL4_Word)(chunk + 1)));
        buf += chunk; n -= chunk;
    }
}

// Таблицы кодов — из common/usb_kbd.c U-Boot, с ОДНОЙ правкой: Backspace
// даёт 0x7F, а не '\b'. Именно 0x7F по умолчанию шлёт minicom, а задача в
// том, чтобы клавиатура была от него неотличима (шелл понимает оба).
// Индекс = код клавиши - 0x1E.
static const char kbd_numkey[] = {
    '1','2','3','4','5','6','7','8','9','0',
    '\r', 0x1b, 0x7f, '\t', ' ', '-', '=', '[', ']', '\\', '#', ';', '\'', '`', ',', '.', '/' };
static const char kbd_numkey_shift[] = {
    '!','@','#','$','%','^','&','*','(',')',
    '\r', 0x1b, 0x7f, '\t', ' ', '_', '+', '{', '}', '|', '~', ':', '"', '~', '<', '>', '?' };
// Цифровая клавиатура, индекс = код - 0x54. NumLock, как и в U-Boot, не
// учитывается: цифровой блок всегда даёт цифры.
static const char kbd_keypad[] = {
    '/','*','-','+','\r','1','2','3','4','5','6','7','8','9','0','.', 0, 0, 0, '=' };

constexpr uint8_t KBD_MOD_CTRL  = 0x11; // левый | правый Ctrl
constexpr uint8_t KBD_MOD_SHIFT = 0x22; // левый | правый Shift
// Биты совпадают с битовым полем Output Report HID-клавиатуры (bit0
// NumLock, bit1 CapsLock, bit2 ScrollLock) — так состояние замков
// отправляется на индикаторы без перекладывания, см. kbd_leds_flush().
constexpr uint8_t KBD_LOCK_NUM    = 0x01;
constexpr uint8_t KBD_LOCK_CAPS   = 0x02;
constexpr uint8_t KBD_LOCK_SCROLL = 0x04;
constexpr uint32_t KBD_REPEAT_DELAY_MS = 400; // те же 400/40 мс, что у U-Boot
constexpr uint32_t KBD_REPEAT_RATE_MS  = 40;
// Пауза перед восстановлением Interrupt-эндпоинта после ошибки и предел
// попыток подряд — общие для клавиатуры и хаба, см. usb_int_recover_tick и
// ветки ошибок в poll_hub_interrupts.
constexpr uint32_t KBD_RECOVER_DELAY_MS = 250;
constexpr uint8_t  KBD_MAX_RECOVERIES   = 3;
// Клавиатуру, в отличие от накопителя, не бросаем совсем: после нескольких
// быстрых попыток просто переходим на редкие. Восстановление её эндпоинта
// стоит двух команд контроллеру, а "замолчала до переподключения" —
// худшее, что может случиться с устройством ввода: пользователю нечем
// даже дать команду. У хаба поведение прежнее (см. usb_int_recover_tick).
constexpr uint32_t KBD_RECOVER_SLOW_MS  = 2000;

// Навигация и функциональные клавиши. Раньше коды 0x3a-0x4e просто
// проваливались в "return 0" и клавиша молчала (issuse.txt №8). Кодировка
// взята та же, что присылают xterm и Linux-консоль, — иначе шелл их не
// узнает, а вся ценность в том, чтобы вход с клавиатуры был неотличим от
// входа из minicom.
//
// Home/End отданы как ESC [ H / ESC [ F (трёхбайтная форма) СОЗНАТЕЛЬНО:
// редактор строки в шелле читает после ESC ровно два байта, и короткая
// форма разбирается им без удлинения разбора. Остальные клавиши короткой
// формы не имеют — они идут как ESC [ <число> ~, и разбор под них в
// шелле расширен (см. shell.cpp, ветка ESC).
struct KbdSeq { uint8_t code; const char *seq; };
static const KbdSeq kbd_special[] = {
    { 0x3a, "\x1bOP"    }, // F1
    { 0x3b, "\x1bOQ"    }, // F2
    { 0x3c, "\x1bOR"    }, // F3
    { 0x3d, "\x1bOS"    }, // F4
    { 0x3e, "\x1b[15~"  }, // F5   (14~ не существует — так в xterm)
    { 0x3f, "\x1b[17~"  }, // F6   (16~ тоже пропущен)
    { 0x40, "\x1b[18~"  }, // F7
    { 0x41, "\x1b[19~"  }, // F8
    { 0x42, "\x1b[20~"  }, // F9
    { 0x43, "\x1b[21~"  }, // F10
    { 0x44, "\x1b[23~"  }, // F11  (22~ пропущен)
    { 0x45, "\x1b[24~"  }, // F12
    { 0x49, "\x1b[2~"   }, // Insert
    { 0x4a, "\x1b[H"    }, // Home
    { 0x4b, "\x1b[5~"   }, // PageUp
    { 0x4c, "\x1b[3~"   }, // Delete
    { 0x4d, "\x1b[F"    }, // End
    { 0x4e, "\x1b[6~"   }, // PageDown
};

// Цифровой блок при ВЫКЛЮЧЕННОМ NumLock. Клавиатура в boot-протоколе
// присылает одни и те же коды независимо от NumLock — раскладку
// применяет хост, и раньше мы её не применяли вовсе (всегда цифры).
// Индекс = код - 0x59.
static const KbdSeq kbd_keypad_nav[] = {
    { 0x59, "\x1b[F"  }, // KP1 -> End
    { 0x5a, "\x1b[B"  }, // KP2 -> вниз
    { 0x5b, "\x1b[6~" }, // KP3 -> PageDown
    { 0x5c, "\x1b[D"  }, // KP4 -> влево
    { 0x5e, "\x1b[C"  }, // KP6 -> вправо
    { 0x5f, "\x1b[H"  }, // KP7 -> Home
    { 0x60, "\x1b[A"  }, // KP8 -> вверх
    { 0x61, "\x1b[5~" }, // KP9 -> PageUp
    { 0x62, "\x1b[2~" }, // KP0 -> Insert
    { 0x63, "\x1b[3~" }, // KP. -> Delete
    // KP5 (0x5d) при выключенном NumLock не даёт ничего — как в терминале.
};

static int kbd_emit_seq(const char *seq, char *out) {
    int n = 0;
    while (seq[n] && n < 7) { out[n] = seq[n]; n++; }
    return n;
}

// Код клавиши -> байты, как их прислал бы терминал. Возвращает число байт.
// Замки (CapsLock/NumLock) переключаются здесь же и символов не дают.
// Буфер out[] — 8 байт, а не 4: самая длинная последовательность это
// ESC [ 1 5 ~ (5 байт, F5-F12). При четырёх байтах запись такой
// клавиши затирала бы стек вызывающего.
static int kbd_translate(UsbDeviceSlot &dev, uint8_t code, uint8_t mods, char out[8]) {
    bool shift = (mods & KBD_MOD_SHIFT) != 0;
    bool ctrl  = (mods & KBD_MOD_CTRL) != 0;
    if (code >= 0x04 && code <= 0x1d) { // буквы
        char c = (char)('a' + (code - 0x04));
        // Ctrl+буква — управляющий код (Ctrl+C = 0x03), как у терминала.
        // U-Boot вычитает 3 из кода ЛЮБОЙ клавиши при зажатом Ctrl и для
        // не-букв получает мусор; здесь — только для букв.
        if (ctrl) { out[0] = (char)(c - 'a' + 1); return 1; }
        bool upper = shift != ((dev.kbd_locks & KBD_LOCK_CAPS) != 0);
        out[0] = upper ? (char)(c - 'a' + 'A') : c;
        return 1;
    }
    if (code >= 0x1e && code <= 0x38) {
        out[0] = shift ? kbd_numkey_shift[code - 0x1e] : kbd_numkey[code - 0x1e];
        return 1;
    }
    // 0x64 — клавиша ISO-раскладки между левым Shift и Z (\ и |). Попадает
    // в диапазон цифрового блока, где у U-Boot на её месте ноль, и на
    // европейских/русских клавиатурах просто молчала бы.
    if (code == 0x64) { out[0] = shift ? '|' : '\\'; return 1; }
    // Цифровой блок: при выключенном NumLock это навигация, а не цифры.
    // Арифметические клавиши (/ * - + Enter) и KP= от NumLock не зависят —
    // они обрабатываются общей таблицей ниже в любом случае.
    if (code >= 0x59 && code <= 0x63 && !(dev.kbd_locks & KBD_LOCK_NUM)) {
        for (unsigned i = 0; i < sizeof(kbd_keypad_nav) / sizeof(kbd_keypad_nav[0]); i++) {
            if (kbd_keypad_nav[i].code == code) return kbd_emit_seq(kbd_keypad_nav[i].seq, out);
        }
        return 0; // KP5 при выключенном NumLock молчит
    }
    if (code >= 0x54 && code <= 0x67) {
        char c = kbd_keypad[code - 0x54];
        if (!c) return 0;
        out[0] = c;
        return 1;
    }
    // Функциональные и навигационные — таблица kbd_special выше.
    for (unsigned i = 0; i < sizeof(kbd_special) / sizeof(kbd_special[0]); i++) {
        if (kbd_special[i].code == code) return kbd_emit_seq(kbd_special[i].seq, out);
    }
    if (code >= 0x4f && code <= 0x52) { // стрелки -> ESC [ C/D/B/A, их шелл уже разбирает
        static const char dir[4] = { 'C', 'D', 'B', 'A' }; // вправо, влево, вниз, вверх
        out[0] = 0x1b; out[1] = '['; out[2] = dir[code - 0x4f];
        return 3;
    }
    // Замки сами ничего не печатают, но меняют состояние, которое надо
    // отразить на индикаторах. Сам control-запрос отсюда НЕ делаем: эта
    // функция зовётся и из разбора отчёта, и из автоповтора, оба раза
    // внутри тика, где блокироваться нельзя. Ставим флаг — отправит
    // kbd_leds_flush() из usb_int_recover_tick().
    if (code == 0x39) { dev.kbd_locks ^= KBD_LOCK_CAPS; dev.kbd_leds_dirty = true; return 0; }
    if (code == 0x47) { dev.kbd_locks ^= KBD_LOCK_SCROLL; dev.kbd_leds_dirty = true; return 0; }
    if (code == 0x53) { dev.kbd_locks ^= KBD_LOCK_NUM;  dev.kbd_leds_dirty = true; return 0; }
    return 0;
}

// Разбор 8-байтного boot-отчёта. Отчёт — это СОСТОЯНИЕ ("какие клавиши
// сейчас нажаты"), а не событие, поэтому новые нажатия — это коды, которых
// не было в прошлом отчёте.
static void kbd_process_report(int idx, uint32_t actual) {
    driver_state_step(USB_STEP_KBD_REPORT); // пошаговый watchdog, см. common.h/UsbStep
    UsbDeviceSlot &dev = g_usb_devices[idx];
    volatile uint8_t *rep = bounce_vaddr(idx);
    uint8_t now[8];
    // Байты за пределами фактически пришедших — ноль ("клавиша не нажата"),
    // а не то, что осталось в буфере.
    for (int i = 0; i < 8; i++) now[i] = ((uint32_t)i < actual) ? rep[i] : 0;
    // ErrorRollOver: нажато больше клавиш, чем помещается в отчёт, и
    // клавиатура заполняет все шесть мест кодом 0x01. Информации в таком
    // отчёте нет — пропускаем, не трогая прошлое состояние.
    if (now[2] == 0x01) return;

    uint8_t mods = now[0];
    char out[64]; // до шести новых клавиш за отчёт, по 5 байт каждая
    int n = 0;
    uint8_t newest = 0;
    for (int i = 2; i < 8; i++) {
        uint8_t k = now[i];
        if (k < 0x04) continue;
        bool was = false;
        for (int j = 2; j < 8; j++) if (dev.kbd_old[j] == k) { was = true; break; }
        if (was) continue;
        char tmp[8]; // см. kbd_translate: до 5 байт на одну клавишу
        int m = kbd_translate(dev, k, mods, tmp);
        for (int t = 0; t < m && n < (int)sizeof(out); t++) out[n++] = tmp[t];
        if (m > 0) newest = k; // замки в автоповтор не попадают — они ничего не печатают
    }
    // Автоповтор ведётся по нашим часам (heartbeat), а не по SET_IDLE:
    // клавиатура шлёт отчёт только при изменении, и повторять надо самим.
    if (newest) {
        dev.kbd_repeat_key = newest;
        dev.kbd_repeat_mods = mods;
        dev.kbd_repeat_at = read_cntvct() + (uint64_t)KBD_REPEAT_DELAY_MS * g_cntfrq / 1000;
    } else if (dev.kbd_repeat_key) {
        bool still = false;
        for (int i = 2; i < 8; i++) if (now[i] == dev.kbd_repeat_key) { still = true; break; }
        if (!still) dev.kbd_repeat_key = 0;
        else dev.kbd_repeat_mods = mods; // Shift могли отпустить, а букву держать
    }
    for (int i = 0; i < 8; i++) dev.kbd_old[i] = now[i];
    if (n > 0) kbd_inject(out, n);
}

// Автоповтор зажатой клавиши. Зовётся на каждом heartbeat-тике (~20 мс) и
// к железу не обращается — только часы и память.
static void kbd_repeat_tick(void) {
    uint64_t now = read_cntvct();
    for (int idx = 0; idx < USB_MAX_DEVICES; idx++) {
        UsbDeviceSlot &dev = g_usb_devices[idx];
        if (!dev.in_use || !dev.kbd || dev.kbd_repeat_key == 0) continue;
        if (now < dev.kbd_repeat_at) continue;
        char tmp[8]; // см. kbd_translate
        int m = kbd_translate(dev, dev.kbd_repeat_key, dev.kbd_repeat_mods, tmp);
        if (m > 0) kbd_inject(tmp, m);
        dev.kbd_repeat_at = now + (uint64_t)KBD_REPEAT_RATE_MS * g_cntfrq / 1000;
    }
}

// Milestone B2 (Фаза 15) — class-специфичные запросы К ПОРТУ хаба (не к
// самому хабу) — bmRequestType для recipient="Other" (см. USB 2.0 spec
// 9.4/11.24.2): 0xA3 (Device-to-Host|Class|Other) для GET_STATUS, 0x23
// (Host-to-Device|Class|Other) для SET/CLEAR_FEATURE. wIndex = номер
// порта хаба (1..bNbrPorts, НЕ 0-based).
constexpr uint8_t  USB_HUB_REQ_GET_STATUS    = 0x00;
constexpr uint8_t  USB_HUB_REQ_CLEAR_FEATURE = 0x01;
constexpr uint8_t  USB_HUB_REQ_SET_FEATURE   = 0x03;
constexpr uint16_t USB_PORT_FEAT_POWER             = 8;  // см. USB 2.0 spec Table 11-17
constexpr uint16_t USB_PORT_FEAT_RESET             = 4;
constexpr uint16_t USB_PORT_FEAT_C_PORT_CONNECTION = 16;
constexpr uint16_t USB_PORT_FEAT_C_PORT_RESET      = 20;
// issuse.txt №15 — НАЙДЕНО НА ЖИВОМ ЖЕЛЕЗЕ: у SS-порта wPortChange несёт
// ещё и C_PORT_LINK_STATE (бит6, USB 3.x spec Table 10-12/10-7) —
// меняется, например, при отключении SS-устройства (линк уходит из U0).
// Раньше код чистил только C_PORT_CONNECTION — если реальное событие
// несло ТОЛЬКО этот бит (что и происходит после отключения), хаб
// продолжал репортить его на КАЖДОМ interrupt-опросе бесконечно (см.
// живой лог — один и тот же bitmap/DIAG на каждом тике без остановки).
constexpr uint16_t USB_PORT_FEAT_C_PORT_LINK_STATE = 25;
// issuse.txt №27 — НАЙДЕНО НА ЖИВОМ ЖЕЛЕЗЕ 2026-11-08, ТОТ ЖЕ КЛАСС, что
// C_PORT_LINK_STATE выше. У SS-порта wPortChange несёт ещё и
// C_BH_PORT_RESET (бит5, USB 3.x spec Table 10-12) — "Warm Reset
// завершён". Его в коде не было ВООБЩЕ, снять было нечем.
constexpr uint16_t USB_PORT_FEAT_C_BH_PORT_RESET   = 29;
constexpr uint16_t USB_PORT_STAT_CONNECTION = 0x0001; // wPortStatus, бит0
constexpr uint16_t USB_PORT_STAT_LOW_SPEED  = 0x0200;  // wPortStatus, бит9
constexpr uint16_t USB_PORT_STAT_HIGH_SPEED = 0x0400;  // wPortStatus, бит10 (ни один из двух = Full-Speed)
constexpr uint16_t USB_PORT_STAT_C_RESET    = 0x0010;  // wPortChange, бит4
constexpr uint16_t USB_PORT_STAT_C_LINK_STATE = 0x0040; // wPortChange, бит6 (SS)
constexpr uint16_t USB_PORT_STAT_C_BH_RESET  = 0x0020;  // wPortChange, бит5 (SS) — см. USB_PORT_FEAT_C_BH_PORT_RESET
// Остальные биты изменения порта (USB 2.0 Table 11-22, USB 3.x Table 10-12)
// и их селекторы CLEAR_FEATURE (Table 11-17 / 10-9). Бит изменения, который
// никто не сбросил, хаб репортит на КАЖДОМ опросе своего Interrupt-
// эндпоинта — та же ловушка, что уже была с C_PORT_LINK_STATE.
constexpr uint16_t USB_PORT_STAT_ENABLE          = 0x0002; // wPortStatus, бит1
constexpr uint16_t USB_PORT_STAT_C_ENABLE        = 0x0002; // wPortChange (USB 2.0)
constexpr uint16_t USB_PORT_STAT_C_SUSPEND       = 0x0004; // wPortChange (USB 2.0)
constexpr uint16_t USB_PORT_STAT_C_OVER_CURRENT  = 0x0008; // wPortChange
constexpr uint16_t USB_PORT_STAT_C_CONFIG_ERROR  = 0x0080; // wPortChange (SS)
constexpr uint16_t USB_PORT_FEAT_C_PORT_ENABLE       = 17;
constexpr uint16_t USB_PORT_FEAT_C_PORT_SUSPEND      = 18;
constexpr uint16_t USB_PORT_FEAT_C_PORT_OVER_CURRENT = 19;
constexpr uint16_t USB_PORT_FEAT_C_PORT_CONFIG_ERROR = 26;

// GET_PORT_STATUS возвращает 4 байта: wPortStatus (0-1), wPortChange
// (2-3) — тот же ctrlbuf(idx), что и у GET_DESCRIPTOR (переиспользуем,
// хаб не делает ничего параллельно с этим control-transfer'ом).
static bool hub_get_port_status(seL4_CPtr console_ep, int idx, uint8_t slot_id, uint8_t hub_port,
                                 uint16_t &status, uint16_t &change) {
    volatile uint8_t *buf = ctrlbuf_vaddr(idx);
    buf[0] = buf[1] = buf[2] = buf[3] = 0;
    uint32_t actual = 0;
    if (!ep0_control_in(console_ep, g_usb_devices[idx].ep0_ring, slot_id, 0xA3, USB_HUB_REQ_GET_STATUS,
                         0, hub_port, 4, g_usb_devices[idx].ctrl_buf_paddr, actual)) return false;
    if (actual < 4) return false;
    status = (uint16_t)buf[0] | ((uint16_t)buf[1] << 8);
    change = (uint16_t)buf[2] | ((uint16_t)buf[3] << 8);
    return true;
}
static bool hub_set_port_feature(seL4_CPtr console_ep, int idx, uint8_t slot_id, uint8_t hub_port, uint16_t feature) {
    return ep0_control_no_data(console_ep, g_usb_devices[idx].ep0_ring, slot_id, 0x23, USB_HUB_REQ_SET_FEATURE, feature, hub_port);
}
static bool hub_clear_port_feature(seL4_CPtr console_ep, int idx, uint8_t slot_id, uint8_t hub_port, uint16_t feature) {
    return ep0_control_no_data(console_ep, g_usb_devices[idx].ep0_ring, slot_id, 0x23, USB_HUB_REQ_CLEAR_FEATURE, feature, hub_port);
}

// wait_ms() (см. выше) зовёт предикат БЕЗ параметров — состояние
// передаём через глобалы, тот же приём, что g_wait_port/cond_port_ped()
// у step5_port_reset() (корневые порты).
static int g_hub_wait_idx = 0;
static uint8_t g_hub_wait_slot_id = 0, g_hub_wait_port = 0;
static uint16_t g_hub_wait_status = 0, g_hub_wait_change = 0;
static bool cond_hub_port_c_reset() {
    if (!hub_get_port_status(g_console_ep, g_hub_wait_idx, g_hub_wait_slot_id, g_hub_wait_port,
                              g_hub_wait_status, g_hub_wait_change)) return false;
    return (g_hub_wait_change & USB_PORT_STAT_C_RESET) != 0;
}
// Пауза, которая НЕ выглядит для сторожа зависанием: wait_ms() на каждом
// витке дёргает driver_state_progress(). Предикат, который никогда не
// истинен, превращает её в честный sleep на весь бюджет.
static bool cond_never() { return false; }

// issuse.txt №33 — результат ОДНОЙ попытки синхронного подключения порта
// хаба. RETRY — отказ, который в эталоне (hub_port_connect в Linux)
// лечится повтором всей последовательности; FINAL — отказ, который
// повтором не лечится (кончились слоты устройств, том не exFAT), и
// повторять его значит молча терять время при каждом скане.
enum class HubSyncRes : uint8_t { OK, RETRY, FINAL };

// Форвард-декларации — определены значительно ниже по файлу (рядом с
// try_enumerate_port()/enumerate_and_mount_device(), см. Milestone A1/B3/B4),
// но нужны уже здесь, в hub_handle_port_connect()/poll_hub_interrupts().
static int find_free_device_slot();
static void enumerate_device_behind_hub(seL4_CPtr console_ep, int hub_idx, uint8_t hub_port, int idx, uint8_t &out_slot_id, uint32_t device_speed);
// issuse.txt №74/в — hardware_alive=false (см. её единственный
// вызывающий с этим значением, DRIVER_SIGNAL_RESTART) означает "ниже
// звонить дверным звонком/ждать Command Completion Event НЕЛЬЗЯ —
// Command Ring Control Register/Event Ring контроллера ещё не
// переинициализированы (см. run_bring_up(), который выполняется СРАЗУ
// ПОСЛЕ этого цикла) — контроллер только что пережил fundamental reset
// (usbreset, PLAT_PCIE_RGR1_PADDR), а не штатный HCRST этого же
// run_bring_up(), которого мы ещё не достигли". По умолчанию true —
// поведение ВСЕХ остальных вызывающих не меняется.
static void unmount_usb_storage(seL4_CPtr console_ep, int idx, bool hardware_alive = true);
// Итоговая строка про устройство (определена ниже, у step15_mount_filesystem).
static void usb_print_device_summary(seL4_CPtr console_ep, int idx);
// ЕДИНСТВЕННЫЙ способ отпустить слот после НЕУДАЧНОГО подключения.
// Раньше каждая точка отказа чистила поля руками и своим набором (два
// почти одинаковых блока по 5 присваиваний в разных местах) — а полей у
// слота под два десятка, и любое забытое переживало отключение и портило
// СЛЕДУЮЩЕЕ подключение в тот же слот. Отсюда и репутация монтирования
// как "пизанской башни": ломалось не текущее подключение, а следующее,
// мусором от предыдущего.
static void usb_slot_release_failed(seL4_CPtr console_ep, int idx, const char *reason);

// Milestone B3/B4/B5 (Фаза 15) — общая обработка "на этом порту хаба
// подтверждён PORT_CONNECTION" (вызывающий уже проверил бит) — сброс
// порта (SET_PORT_FEATURE(RESET), тот же смысл, что step5_port_reset()
// для корневых портов: переводит устройство из Powered в Default
// state — без этого никакого ответа на Address Device не будет), ждём
// C_PORT_RESET (ограниченное число попыток — wait_ms). Дальше — развилка
// по типу САМОГО хаба (не ребёнка — тип ребёнка ещё не известен):
// SuperSpeed-хаб (Milestone B5, доп.) — читаем Port Link State (биты
// [8:5] wPortStatus, USB 3.x spec Table 10-9) — 0=U0 значит линк реально
// поднялся; HS/FS-хаб — как раньше, LOW_SPEED/HIGH_SPEED биты (ни один
// не установлен = Full-Speed), не-HS честно отклоняем (Transaction
// Translator не реализован). Дальше — общий код-путь: адресуем и
// монтируем (enumerate_device_behind_hub()) с уже определённой
// скоростью. Используется и статическим сканом при перечислении хаба
// (step_hub_scan_downstream_ports, B2/B3), и динамическим опросом
// interrupt-эндпоинта (poll_hub_interrupts, B4) — не дублируем.
static HubSyncRes hub_handle_port_connect_once(seL4_CPtr console_ep, int idx, uint8_t hp) {
    UsbDeviceSlot &dev = g_usb_devices[idx];
    bool hub_is_ss = (dev.found.device_protocol == 3);
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   Хаб-порт с устройством: ", hp);

    uint32_t device_speed;
    if (hub_is_ss) {
        // Milestone B5 (доп.) — НАЙДЕНО НА ЖИВОМ ЖЕЛЕЗЕ: settle-задержка
        // после явного Hot Reset не помогла (Address Device всё равно
        // падал с кодом 0x04, USB Transaction Error). Гипотеза №2 — та
        // же логика, что УЖЕ подтверждена для КОРНЕВЫХ SS-портов (см.
        // step5_port_reset(): "SS-порты xHCI включаются АВТОМАТИЧЕСКИ по
        // завершении link-training, БЕЗ явного Port Reset"): SS-линк за
        // хабом ТОЖЕ тренируется сам при физическом подключении, явный
        // Hot Reset на УЖЕ поднятом до U0 линке — лишний и, похоже,
        // вредный шаг. Сначала смотрим ТЕКУЩИЙ Port Link State БЕЗ
        // сброса; сбрасываем ТОЛЬКО если реально не поднялся сам.
        uint16_t status = 0, change = 0;
        if (!hub_get_port_status(console_ep, idx, dev.slot_id, hp, status, change)) {
            // issuse.txt №9/№33 — НЕ ПОВТОРЯТЬ. Это отказ САМОГО ХАБА на
            // control-уровне, а не "устройство не успело": повтор добавит
            // ещё control-запросов к тому, кто уже не отвечает. Ровно
            // накопление таких запросов и описано как спусковой крючок
            // стопора PCIe (см. №9 и закрытый №27).
            sys_puts(console_ep, "[USB]     ОШИБКА: GET_PORT_STATUS не удался.\n");
            return HubSyncRes::FINAL;
        }
        uint16_t pls = (status >> 5) & 0xFu; // Port Link State, биты [8:5]
        if (LOG_USB) sys_puthex32(console_ep, "[USB]     Port Link State ДО сброса = ", pls);
        if (pls != 0) { // не поднялся сам — пробуем явный Hot Reset как раньше (запасной путь)
            if (!hub_set_port_feature(console_ep, idx, dev.slot_id, hp, USB_PORT_FEAT_RESET)) {
                // issuse.txt №9/№33 — отказ хаба, не устройства: не повторяем.
                sys_puts(console_ep, "[USB]     ОШИБКА: SET_PORT_FEATURE(RESET) не удался.\n");
                return HubSyncRes::FINAL;
            }
            g_hub_wait_idx = idx; g_hub_wait_slot_id = dev.slot_id; g_hub_wait_port = hp;
            bool reset_done = wait_ms(500, cond_hub_port_c_reset);
            status = g_hub_wait_status;
            hub_clear_port_feature(console_ep, idx, dev.slot_id, hp, USB_PORT_FEAT_C_PORT_RESET);
            if (!reset_done) {
                sys_puts(console_ep, "[USB]     ОШИБКА: порт не сообщил о завершении сброса за 500мс.\n");
                hub_clear_port_feature(console_ep, idx, dev.slot_id, hp, USB_PORT_FEAT_C_PORT_CONNECTION);
                return HubSyncRes::RETRY;
            }
            pls = (status >> 5) & 0xFu;
            if (LOG_USB) sys_puthex32(console_ep, "[USB]     Port Link State ПОСЛЕ сброса = ", pls);
        }
        hub_clear_port_feature(console_ep, idx, dev.slot_id, hp, USB_PORT_FEAT_C_PORT_CONNECTION);
        if (pls != 0) { // 0 = U0 (линк активен) — см. USB 3.x spec Table 10-11
            sys_puts(console_ep, "[USB]     ПРЕДУПРЕЖДЕНИЕ: SuperSpeed-порт не поднялся до U0.\n");
            return HubSyncRes::RETRY;
        }
        if (LOG_USB) sys_puts(console_ep, "[USB]     Скорость: SuperSpeed\n");
        device_speed = 4;
    } else {
        if (!hub_set_port_feature(console_ep, idx, dev.slot_id, hp, USB_PORT_FEAT_RESET)) {
            // issuse.txt №9/№33 — отказ хаба, не устройства: не повторяем.
            sys_puts(console_ep, "[USB]     ОШИБКА: SET_PORT_FEATURE(RESET) не удался.\n");
            return HubSyncRes::FINAL;
        }
        g_hub_wait_idx = idx; g_hub_wait_slot_id = dev.slot_id; g_hub_wait_port = hp;
        bool reset_done = wait_ms(500, cond_hub_port_c_reset);
        uint16_t status = g_hub_wait_status;
        // Очищаем change-биты в ЛЮБОМ случае — иначе следующий скан/опрос
        // увидит "залипший" C_PORT_RESET/C_PORT_CONNECTION с этого раза.
        hub_clear_port_feature(console_ep, idx, dev.slot_id, hp, USB_PORT_FEAT_C_PORT_RESET);
        hub_clear_port_feature(console_ep, idx, dev.slot_id, hp, USB_PORT_FEAT_C_PORT_CONNECTION);
        if (!reset_done) {
            sys_puts(console_ep, "[USB]     ОШИБКА: порт не сообщил о завершении сброса за 500мс.\n");
            return HubSyncRes::RETRY;
        }
        bool low_speed = (status & USB_PORT_STAT_LOW_SPEED) != 0;
        bool high_speed = (status & USB_PORT_STAT_HIGH_SPEED) != 0;
        if (LOG_USB) sys_puts(console_ep, low_speed ? "[USB]     Скорость: Low-Speed\n"
                                        : (high_speed ? "[USB]     Скорость: High-Speed\n" : "[USB]     Скорость: Full-Speed\n"));
        // Full/Low Speed за High Speed хабом теперь поддержаны: хаб
        // проводит их через свой Transaction Translator, а драйвер
        // сообщает xHCI, через какой хаб и порт это идёт (поля TT в Slot
        // Context, см. slot_ctx_tt()). Раньше здесь был отказ.
        device_speed = low_speed ? 2u : (high_speed ? 3u : 1u);
    }
    // Milestone B3 (Фаза 15) — устройство за хабом: тот же приём
    // выделения слота/освобождения при неудаче, что try_enumerate_port()
    // использует для корневых портов.
    int child_idx = find_free_device_slot();
    if (child_idx < 0) {
        sys_puts(console_ep, "[USB]     ПРЕДУПРЕЖДЕНИЕ: нет свободных слотов под устройство за хабом (USB_MAX_DEVICES исчерпан).\n");
        return HubSyncRes::FINAL;
    }
    g_usb_devices[child_idx].found = UsbFoundDevice{};
    g_usb_devices[child_idx].bulk_eps = UsbBulkEndpoints{};
    // Milestone B4 — резервируем idx СРАЗУ (тот же фикс, что и у самого
    // хаба в try_enumerate_port() — иначе повторная гонка индексов,
    // если два порта хаба меняются между соседними heartbeat-тиками).
    g_usb_devices[child_idx].in_use = true;
    g_usb_devices[child_idx].port = 0; // не корневой порт — см. комментарий у behind_hub в UsbDeviceSlot
    uint8_t child_slot_id = 0;
    enumerate_device_behind_hub(console_ep, idx, hp, child_idx, child_slot_id, device_speed);
    // Milestone B5 (доп.) — НАЙДЕНО НА ЖИВОМ ЖЕЛЕЗЕ: комбо-донгл (SS-хаб
    // на отдельном корневом порту + отдельная HS-ипостась ТОГО ЖЕ
    // донгла, видна ЗА уже известным хабом) — успех означает ЛИБО хаб
    // (continue_enumeration_after_address() уже честно и рекурсивно
    // прошла Hub Descriptor/Configure Endpoint/downstream-скан для НЕГО
    // ЖЕ, тот же общий код-путь), ЛИБО накопитель (bulk_eps.found) — та
    // же логика, что try_enumerate_port() уже использует для корневых
    // портов (is_hub || is_storage), раньше здесь проверялся только
    // накопитель, и хаб-за-хабом ошибочно считался неудачей.
    bool child_is_hub = (g_usb_devices[child_idx].found.device_class == USB_CLASS_HUB);
    bool child_ok = g_usb_devices[child_idx].found.found && (child_is_hub || g_usb_devices[child_idx].bulk_eps.found
                    || (g_usb_devices[child_idx].kbd && g_usb_devices[child_idx].kbd_dci != 0));
    if (!child_ok) {
        usb_slot_release_failed(console_ep, child_idx, "устройство за хабом не перечислилось");
        return HubSyncRes::RETRY;
    }
    if (child_is_hub) {
        // Хаб-за-хабом — не "смонтирован" в exFAT-смысле, отдельное
        // honest-сообщение (та же логика, что уже есть в
        // poll_ports_for_hotplug() для хаба на корневом порту).
        if (LOG_USB) sys_puthex32(console_ep, "[USB]     Хаб за хабом подключён и опрошен, портов = ", g_usb_devices[child_idx].hub_num_ports);
    } else if (g_usb_devices[child_idx].kbd) {
        // Клавиатура — не накопитель, exFAT у неё нет и быть не может.
        // Без этой ветки её, успешно настроенную, тут же освобождала бы
        // проверка ниже — а на RPi4 клавиатура ВСЕГДА за хабом (весь USB2
        // идёт через встроенный VIA-хаб). Сообщение уже напечатал
        // step_kbd_configure().
    } else if (!g_usb_devices[child_idx].storage_mounted) {
        usb_slot_release_failed(console_ep, child_idx, "exFAT не смонтировался: не exFAT / повреждён / не тот раздел");
        return HubSyncRes::FINAL;
    } else {
        usb_print_device_summary(console_ep, child_idx);
    }
    return HubSyncRes::OK;
}

// issuse.txt №33 — ПОВТОРЫ И В СИНХРОННОМ ПУТИ.
// Весь механизм повторов (HUB_CONN_MAX_ATTEMPTS, RETRY_WAIT/RETRY_CHECK)
// жил ТОЛЬКО в асинхронной стейт-машине, то есть работал только на
// горячем подключении. Синхронным путём идёт статический скан
// downstream-портов хаба (step_hub_scan_downstream_ports) — то есть
// накопитель, уже стоящий за хабом НА ЗАГРУЗКЕ, сдавался с ПЕРВОЙ
// попытки. Живая улика: "порт не сообщил о завершении сброса за 500мс"
// БЕЗ добавки "— исчерпаны все попытки подряд" (её печатает только
// hub_conn_fail() асинхронного пути), и плата после этой строки встала.
// Эталон (hub_port_connect в Linux) гоняет PORT_INIT_TRIES для ЛЮБОГО
// подключения и не различает "при загрузке" и "на горячую".
// Повторяем ровно то же и в том же количестве, что асинхронный путь, с
// той же паузой и с той же проверкой "устройство ещё на порту" (иначе
// три попытки подряд на ПУСТОМ порту — чистая потеря 1.5 с на каждом
// скане). Число попыток держим в отдельной константе, потому что
// HUB_CONN_MAX_ATTEMPTS объявлена НИЖЕ по файлу; static_assert рядом с
// ней не даст им разъехаться.
constexpr uint8_t HUB_SYNC_MAX_ATTEMPTS = 3;
constexpr uint32_t HUB_SYNC_RETRY_DELAY_MS = 200; // как msleep(200) в эталоне

// ПОВТОРЯЕМ ТОЛЬКО ОТКАЗЫ УСТРОЙСТВА, НЕ ХАБА (уточнено 2026-11-09 по
// живому регрессу). Первая версия возвращала RETRY на любой отказ, включая
// "хаб не ответил на GET_PORT_STATUS/SET_PORT_FEATURE" — и втрое
// увеличивала число control-запросов к хабу, который уже не отвечает. На
// холодной загрузке с двумя накопителями за хабом это дало стопор PCIe при
// перечислении ВТОРОГО устройства (до правки оба тома поднимались). Эталон
// различает так же: он повторяет port_init, а не общение с хабом.
static void hub_handle_port_connect(seL4_CPtr console_ep, int idx, uint8_t hp) {
    UsbDeviceSlot &dev = g_usb_devices[idx];
    for (uint8_t attempt = 1; ; attempt++) {
        HubSyncRes r = hub_handle_port_connect_once(console_ep, idx, hp);
        if (r == HubSyncRes::OK || r == HubSyncRes::FINAL) return;
        if (attempt >= HUB_SYNC_MAX_ATTEMPTS) {
            // Текст ровно как у hub_conn_fail(): по логу должно быть
            // видно, что попытки БЫЛИ и кончились, а не что сдались сразу.
            sys_puts(console_ep, "[USB]     ОШИБКА: подключение порта хаба — исчерпаны все попытки подряд.\n");
            return;
        }
        // Пауза перед повтором — и проверка, что устройство вообще ещё
        // там. Ушло — это штатный исход, молчим.
        wait_ms(HUB_SYNC_RETRY_DELAY_MS, cond_never);
        uint16_t status = 0, change = 0;
        if (!hub_get_port_status(console_ep, idx, dev.slot_id, hp, status, change)) {
            sys_puts(console_ep, "[USB]     ОШИБКА: хаб не ответил на GET_PORT_STATUS перед повтором.\n");
            return;
        }
        if (!(status & USB_PORT_STAT_CONNECTION)) return;
        sys_puthex32(console_ep, "[USB]     повтор подключения порта хаба, попытка ", attempt + 1);
    }
}

// issuse.txt №15 — асинхронный, тик-возобновляемый аналог
// hub_handle_port_connect() ВЫШЕ (та функция оставлена нетронутой,
// используется только статическим сканом step_hub_scan_downstream_ports()
// при ПЕРВОМ подключении хаба — одноразовое событие при bring-up, не тот
// повторяющийся источник задержки, о котором issuse.txt №15). Этот путь
// используется ТОЛЬКО из poll_hub_interrupts() (динамический опрос
// interrupt-эндпоинта хаба, каждый heartbeat-тик) — именно там
// нестабильный/медленный нижестоящий порт даёт повторные ретраи,
// синхронно державшие ВЕСЬ usb_driver (и VFS-команды ко ВСЕМ другим
// смонтированным томам) колом на секунды.
//
// Фаза 1 этого фикса: сама последовательность сброса порта + определения
// скорости (то, что issuse.txt №15 явно называет — hub_get_port_status/
// hub_handle_port_connect) — асинхронная, тик-возобновляемая. Финальное
// перечисление устройства (enumerate_device_behind_hub() — Enable Slot/
// Address Device/дескрипторы/SCSI/монтирование exFAT, общий "стержень" с
// root-port путём, см. continue_enumeration_after_address()) НАМЕРЕННО
// остаётся ОДНИМ синхронным вызовом здесь — это одноразовый блокирующий
// вызов НА УСПЕШНОЕ подключение (не повторяющиеся ретраи нестабильного
// порта — та часть, что реально копится в секунды), и полная асинхронная
// переделка ~15 функций общего движка (используемого И root-port путём)
// — отдельная, более крупная следующая фаза, не в этом заходе.
//
// Однопоточность: как и оригинал (см. g_hub_wait_* выше), это ОДИН
// активный процесс подключения за раз — hub_conn_async_start() молча
// игнорирует новый вызов, если уже что-то в процессе; бит изменения
// порта на хабе НЕ чистится, пока мы не дойдём до него, поэтому хаб
// продолжит репортить его на каждом interrupt-опросе — событие не
// теряется, просто откладывается до освобождения (см. poll_hub_interrupts()).
enum class HubConnSt : uint8_t {
    IDLE,
    SS_PRECHECK, SS_RESET_SET, SS_RESET_POLL, SS_CLEAR_C_RESET, SS_CLEAR_C_CONN,
    NONSS_RESET_SET, NONSS_RESET_POLL, NONSS_CLEAR_C_RESET, NONSS_CLEAR_C_CONN,
    START_ENUM,
    RETRY_WAIT,  // пауза перед повтором всей последовательности, см. hub_conn_fail()
    RETRY_CHECK, // ...и проверка, что устройство вообще ещё на порту
};
static HubConnSt g_hub_conn_state = HubConnSt::IDLE;
static AsyncCtrl  g_hub_conn_actrl;
static int        g_hub_conn_idx = 0;
static uint8_t    g_hub_conn_port = 0;
static bool       g_hub_conn_is_ss = false;
static uint32_t   g_hub_conn_nonss_speed = 3; // скорость не-SS устройства: 1 Full, 2 Low, 3 High — решается в NONSS_CLEAR_C_CONN
static bool       g_hub_conn_reset_needed = true; // (SS) false, если Port Link State уже 0 до всякого сброса
static bool       g_hub_conn_reset_ok = false;
static uint16_t   g_hub_conn_status = 0;          // последний прочитанный wPortStatus (для финального speed-check)
static uint16_t   g_hub_conn_pls = 0;              // (SS) Port Link State, биты[8:5]
static uint64_t   g_hub_conn_poll_deadline = 0;    // общий бюджет цикла RESET_POLL — как у исходного wait_ms(500,...)
// Повторы всей последовательности подключения. Эталон (hub_port_connect в
// Linux) гоняет её до PORT_INIT_TRIES = 4 раз, а внутри ещё дважды
// пробует SET_ADDRESS: устройство сплошь и рядом не отвечает с первого
// раза. Мы сдавались с первой попытки — живой отказ 2026-09-12: флешка,
// воткнутая в хаб, давала "Address Device завершился с кодом 4" и не
// появлялась вовсе, хотя та же флешка нормально поднималась при usbreset.
constexpr uint8_t HUB_CONN_MAX_ATTEMPTS = 3;
constexpr uint32_t HUB_CONN_RETRY_DELAY_MS = 200; // пауза между попытками, как msleep(200) в эталоне
// issuse.txt №33 — синхронный путь повторяет ровно столько же и с той же
// паузой. Константы там объявлены раньше по файлу (нужны выше), поэтому
// сверяем их здесь — иначе правка одной из пар разъедется молча.
static_assert(HUB_SYNC_MAX_ATTEMPTS == HUB_CONN_MAX_ATTEMPTS, "повторы синхронного и асинхронного путей разъехались");
static_assert(HUB_SYNC_RETRY_DELAY_MS == HUB_CONN_RETRY_DELAY_MS, "паузы между повторами разъехались");
static uint8_t    g_hub_conn_attempt = 0;
static uint64_t   g_hub_conn_retry_at = 0;

// Первый запрос последовательности для уже выбранных g_hub_conn_idx/port.
// Отдельно от hub_conn_async_start(), потому что повтор попытки заходит
// сюда же, не трогая счётчик попыток.
static void hub_conn_issue_first_request(seL4_CPtr console_ep) {
    UsbDeviceSlot &dev = g_usb_devices[g_hub_conn_idx];
    uint8_t hp = g_hub_conn_port;
    g_hub_conn_is_ss = (dev.found.device_protocol == 3);
    g_hub_conn_reset_needed = true;
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   Хаб-порт с устройством: ", hp);
    volatile uint8_t *buf = ctrlbuf_vaddr(g_hub_conn_idx);
    buf[0] = buf[1] = buf[2] = buf[3] = 0;
    if (g_hub_conn_is_ss) {
        async_ctrl_in_start(g_hub_conn_actrl, dev.ep0_ring, dev.slot_id, 0xA3, USB_HUB_REQ_GET_STATUS, 0, hp, 4, dev.ctrl_buf_paddr);
        g_hub_conn_state = HubConnSt::SS_PRECHECK;
    } else {
        async_ctrl_no_data_start(g_hub_conn_actrl, dev.ep0_ring, dev.slot_id, 0x23, USB_HUB_REQ_SET_FEATURE, USB_PORT_FEAT_RESET, hp);
        g_hub_conn_state = HubConnSt::NONSS_RESET_SET;
    }
}

// Неудача текущей попытки: пока попытки есть — пауза и вся
// последовательность заново (со сбросом порта, как в эталоне), иначе
// честное сообщение и выход. Сообщение печатается ТОЛЬКО на последней
// попытке: промежуточная неудача — штатная часть подключения.
static void hub_conn_fail(seL4_CPtr console_ep, const char *reason) {
    g_hub_conn_attempt++;
    if (g_hub_conn_attempt < HUB_CONN_MAX_ATTEMPTS) {
        g_hub_conn_retry_at = read_cntvct() + (uint64_t)HUB_CONN_RETRY_DELAY_MS * g_cntfrq / 1000;
        g_hub_conn_state = HubConnSt::RETRY_WAIT;
        return;
    }
    sys_puts(console_ep, "[USB]     ОШИБКА: ");
    sys_puts(console_ep, reason);
    // Без числа прописью: раньше здесь было "(три попытки подряд)", и при
    // изменении HUB_CONN_MAX_ATTEMPTS текст начал бы врать.
    sys_puts(console_ep, " — исчерпаны все попытки подряд.\n");
    g_hub_conn_state = HubConnSt::IDLE;
}

// "Сейчас начинать подключение нельзя". Два повода, и оба обязаны
// учитываться ВЕЗДЕ, где решается, снимать ли C_PORT_CONNECTION: сама
// стейт-машина занята, либо ещё не исполнена заявка на лечение EP0 после
// прошлого провала (класть TRB в кольцо, которому вот-вот переставят
// dequeue-указатель, значит потерять их сразу).
static inline bool hub_conn_busy() {
    return g_hub_conn_state != HubConnSt::IDLE || ep0_recover_pending();
}

static void hub_conn_async_start(seL4_CPtr console_ep, int idx, uint8_t hp) {
    if (hub_conn_busy()) return; // уже что-то в процессе, см. комментарий выше
    g_hub_conn_idx = idx;
    g_hub_conn_port = hp;
    g_hub_conn_attempt = 0;
    hub_conn_issue_first_request(console_ep);
}

// Вызывается КАЖДЫЙ heartbeat-тик из main() — НЕ блокируется никогда,
// продвигает текущий шаг ровно на один tick вперёд (или ничего не делает,
// если IDLE — большинство тиков).
static void hub_conn_async_tick(seL4_CPtr console_ep) {
    driver_state_step(USB_STEP_HUB_ENUMERATE); // пошаговый watchdog, см. common.h/UsbStep
    if (g_hub_conn_state == HubConnSt::IDLE) return;
    int idx = g_hub_conn_idx;
    UsbDeviceSlot &dev = g_usb_devices[idx];
    uint8_t hp = g_hub_conn_port;

    switch (g_hub_conn_state) {

    case HubConnSt::SS_PRECHECK: {
        if (!async_ctrl_tick(g_hub_conn_actrl)) return;
        if (g_hub_conn_actrl.state != AsyncCtrl::DONE || g_hub_conn_actrl.actual_length < 4) {
            // Первый шаг последовательности для SS-хаба — такой же повод
            // повторить, как и все остальные (раньше единственный тут
            // сдавался сразу, мимо hub_conn_fail).
            hub_conn_fail(console_ep, "GET_PORT_STATUS не удался"); return;
        }
        volatile uint8_t *buf = ctrlbuf_vaddr(idx);
        g_hub_conn_status = (uint16_t)buf[0] | ((uint16_t)buf[1] << 8);
        g_hub_conn_pls = (g_hub_conn_status >> 5) & 0xFu;
        if (LOG_USB) sys_puthex32(console_ep, "[USB]     Port Link State ДО сброса = ", g_hub_conn_pls);
        if (g_hub_conn_pls != 0) {
            async_ctrl_no_data_start(g_hub_conn_actrl, dev.ep0_ring, dev.slot_id, 0x23, USB_HUB_REQ_SET_FEATURE, USB_PORT_FEAT_RESET, hp);
            g_hub_conn_state = HubConnSt::SS_RESET_SET;
        } else {
            g_hub_conn_reset_needed = false;
            async_ctrl_no_data_start(g_hub_conn_actrl, dev.ep0_ring, dev.slot_id, 0x23, USB_HUB_REQ_CLEAR_FEATURE, USB_PORT_FEAT_C_PORT_CONNECTION, hp);
            g_hub_conn_state = HubConnSt::SS_CLEAR_C_CONN;
        }
        return;
    }

    case HubConnSt::SS_RESET_SET: {
        if (!async_ctrl_tick(g_hub_conn_actrl)) return;
        if (g_hub_conn_actrl.state != AsyncCtrl::DONE) {
            hub_conn_fail(console_ep, "SET_PORT_FEATURE(RESET) не удался"); return;
        }
        g_hub_conn_poll_deadline = read_cntvct() + 500ull * g_cntfrq / 1000;
        volatile uint8_t *buf = ctrlbuf_vaddr(idx);
        buf[0] = buf[1] = buf[2] = buf[3] = 0;
        async_ctrl_in_start(g_hub_conn_actrl, dev.ep0_ring, dev.slot_id, 0xA3, USB_HUB_REQ_GET_STATUS, 0, hp, 4, dev.ctrl_buf_paddr);
        g_hub_conn_state = HubConnSt::SS_RESET_POLL;
        return;
    }
    case HubConnSt::SS_RESET_POLL: {
        if (!async_ctrl_tick(g_hub_conn_actrl)) {
            if (read_cntvct() >= g_hub_conn_poll_deadline) {
                g_hub_conn_reset_ok = false;
                async_ctrl_no_data_start(g_hub_conn_actrl, dev.ep0_ring, dev.slot_id, 0x23, USB_HUB_REQ_CLEAR_FEATURE, USB_PORT_FEAT_C_PORT_RESET, hp);
                g_hub_conn_state = HubConnSt::SS_CLEAR_C_RESET;
            }
            return;
        }
        volatile uint8_t *buf = ctrlbuf_vaddr(idx);
        bool ok = (g_hub_conn_actrl.state == AsyncCtrl::DONE && g_hub_conn_actrl.actual_length >= 4);
        uint16_t change = 0;
        if (ok) {
            g_hub_conn_status = (uint16_t)buf[0] | ((uint16_t)buf[1] << 8);
            change = (uint16_t)buf[2] | ((uint16_t)buf[3] << 8);
        }
        if ((ok && (change & USB_PORT_STAT_C_RESET)) || read_cntvct() >= g_hub_conn_poll_deadline) {
            g_hub_conn_reset_ok = ok && (change & USB_PORT_STAT_C_RESET) != 0;
            async_ctrl_no_data_start(g_hub_conn_actrl, dev.ep0_ring, dev.slot_id, 0x23, USB_HUB_REQ_CLEAR_FEATURE, USB_PORT_FEAT_C_PORT_RESET, hp);
            g_hub_conn_state = HubConnSt::SS_CLEAR_C_RESET;
            return;
        }
        // Ни C_PORT_RESET, ни дедлайн — повторяем опрос (см. cond_hub_port_c_reset()).
        buf[0] = buf[1] = buf[2] = buf[3] = 0;
        async_ctrl_in_start(g_hub_conn_actrl, dev.ep0_ring, dev.slot_id, 0xA3, USB_HUB_REQ_GET_STATUS, 0, hp, 4, dev.ctrl_buf_paddr);
        return;
    }
    case HubConnSt::SS_CLEAR_C_RESET: {
        if (!async_ctrl_tick(g_hub_conn_actrl)) return; // код завершения самого CLEAR не критичен, оригинал его тоже не проверял
        async_ctrl_no_data_start(g_hub_conn_actrl, dev.ep0_ring, dev.slot_id, 0x23, USB_HUB_REQ_CLEAR_FEATURE, USB_PORT_FEAT_C_PORT_CONNECTION, hp);
        g_hub_conn_state = HubConnSt::SS_CLEAR_C_CONN;
        return;
    }
    case HubConnSt::SS_CLEAR_C_CONN: {
        if (!async_ctrl_tick(g_hub_conn_actrl)) return;
        if (g_hub_conn_reset_needed && !g_hub_conn_reset_ok) {
            hub_conn_fail(console_ep, "порт не сообщил о завершении сброса за 500мс"); return;
        }
        if (g_hub_conn_reset_needed) g_hub_conn_pls = (g_hub_conn_status >> 5) & 0xFu;
        if (LOG_USB) sys_puthex32(console_ep, "[USB]     Port Link State ПОСЛЕ сброса = ", g_hub_conn_pls);
        if (g_hub_conn_pls != 0) {
            sys_puts(console_ep, "[USB]     ПРЕДУПРЕЖДЕНИЕ: SuperSpeed-порт не поднялся до U0 — устройство честно пропущено.\n");
            g_hub_conn_state = HubConnSt::IDLE; return;
        }
        if (LOG_USB) sys_puts(console_ep, "[USB]     Скорость: SuperSpeed\n");
        g_hub_conn_state = HubConnSt::START_ENUM;
        return;
    }

    case HubConnSt::NONSS_RESET_SET: {
        if (!async_ctrl_tick(g_hub_conn_actrl)) return;
        if (g_hub_conn_actrl.state != AsyncCtrl::DONE) {
            hub_conn_fail(console_ep, "SET_PORT_FEATURE(RESET) не удался"); return;
        }
        g_hub_conn_poll_deadline = read_cntvct() + 500ull * g_cntfrq / 1000;
        volatile uint8_t *buf = ctrlbuf_vaddr(idx);
        buf[0] = buf[1] = buf[2] = buf[3] = 0;
        async_ctrl_in_start(g_hub_conn_actrl, dev.ep0_ring, dev.slot_id, 0xA3, USB_HUB_REQ_GET_STATUS, 0, hp, 4, dev.ctrl_buf_paddr);
        g_hub_conn_state = HubConnSt::NONSS_RESET_POLL;
        return;
    }
    case HubConnSt::NONSS_RESET_POLL: {
        if (!async_ctrl_tick(g_hub_conn_actrl)) {
            if (read_cntvct() >= g_hub_conn_poll_deadline) {
                g_hub_conn_reset_ok = false;
                async_ctrl_no_data_start(g_hub_conn_actrl, dev.ep0_ring, dev.slot_id, 0x23, USB_HUB_REQ_CLEAR_FEATURE, USB_PORT_FEAT_C_PORT_RESET, hp);
                g_hub_conn_state = HubConnSt::NONSS_CLEAR_C_RESET;
            }
            return;
        }
        volatile uint8_t *buf = ctrlbuf_vaddr(idx);
        bool ok = (g_hub_conn_actrl.state == AsyncCtrl::DONE && g_hub_conn_actrl.actual_length >= 4);
        uint16_t change = 0;
        if (ok) {
            g_hub_conn_status = (uint16_t)buf[0] | ((uint16_t)buf[1] << 8);
            change = (uint16_t)buf[2] | ((uint16_t)buf[3] << 8);
        }
        if ((ok && (change & USB_PORT_STAT_C_RESET)) || read_cntvct() >= g_hub_conn_poll_deadline) {
            g_hub_conn_reset_ok = ok && (change & USB_PORT_STAT_C_RESET) != 0;
            async_ctrl_no_data_start(g_hub_conn_actrl, dev.ep0_ring, dev.slot_id, 0x23, USB_HUB_REQ_CLEAR_FEATURE, USB_PORT_FEAT_C_PORT_RESET, hp);
            g_hub_conn_state = HubConnSt::NONSS_CLEAR_C_RESET;
            return;
        }
        buf[0] = buf[1] = buf[2] = buf[3] = 0;
        async_ctrl_in_start(g_hub_conn_actrl, dev.ep0_ring, dev.slot_id, 0xA3, USB_HUB_REQ_GET_STATUS, 0, hp, 4, dev.ctrl_buf_paddr);
        return;
    }
    case HubConnSt::NONSS_CLEAR_C_RESET: {
        if (!async_ctrl_tick(g_hub_conn_actrl)) return;
        async_ctrl_no_data_start(g_hub_conn_actrl, dev.ep0_ring, dev.slot_id, 0x23, USB_HUB_REQ_CLEAR_FEATURE, USB_PORT_FEAT_C_PORT_CONNECTION, hp);
        g_hub_conn_state = HubConnSt::NONSS_CLEAR_C_CONN;
        return;
    }
    case HubConnSt::NONSS_CLEAR_C_CONN: {
        if (!async_ctrl_tick(g_hub_conn_actrl)) return;
        if (!g_hub_conn_reset_ok) {
            hub_conn_fail(console_ep, "порт не сообщил о завершении сброса за 500мс"); return;
        }
        bool low_speed = (g_hub_conn_status & USB_PORT_STAT_LOW_SPEED) != 0;
        bool high_speed = (g_hub_conn_status & USB_PORT_STAT_HIGH_SPEED) != 0;
        if (LOG_USB) sys_puts(console_ep, low_speed ? "[USB]     Скорость: Low-Speed\n"
                                        : (high_speed ? "[USB]     Скорость: High-Speed\n" : "[USB]     Скорость: Full-Speed\n"));
        // См. тот же выбор в синхронном пути (hub_handle_port_connect):
        // Full/Low Speed больше не отвергаются, их ведёт TT хаба.
        g_hub_conn_nonss_speed = low_speed ? 2u : (high_speed ? 3u : 1u);
        g_hub_conn_state = HubConnSt::START_ENUM;
        return;
    }

    case HubConnSt::START_ENUM: {
        // Фаза 1 (см. комментарий у enum выше) — отсюда и глубже всё ещё
        // ОДИН синхронный блокирующий вызов, как в оригинальном
        // hub_handle_port_connect() (см. её же копию этого хвоста).
        uint32_t device_speed = g_hub_conn_is_ss ? 4u : g_hub_conn_nonss_speed;
        int child_idx = find_free_device_slot();
        if (child_idx < 0) {
            sys_puts(console_ep, "[USB]     ПРЕДУПРЕЖДЕНИЕ: нет свободных слотов под устройство за хабом (USB_MAX_DEVICES исчерпан).\n");
            g_hub_conn_state = HubConnSt::IDLE; return;
        }
        g_usb_devices[child_idx].found = UsbFoundDevice{};
        g_usb_devices[child_idx].bulk_eps = UsbBulkEndpoints{};
        g_usb_devices[child_idx].in_use = true;
        g_usb_devices[child_idx].port = 0;
        uint8_t child_slot_id = 0;
        enumerate_device_behind_hub(console_ep, idx, hp, child_idx, child_slot_id, device_speed);
        // issuse.txt №15 — диагностика (временная, до выяснения находки
        // "флешка за хабом определилась как хаб за хабом"): что реально
        // прочитал Device Descriptor для child_idx, и на каком slot_id —
        // плюс VID/PID/slot_id САМОГО РОДИТЕЛЬСКОГО хаба (idx) рядом, для
        // прямого сравнения на предмет "child читает данные parent'а".
        if (LOG_USB) sys_puthex32(console_ep, "[USB]     DIAG parent_idx=", (uint32_t)idx);
        if (LOG_USB) sys_puthex32(console_ep, "[USB]     DIAG parent_slot_id=", (uint32_t)dev.slot_id);
        if (LOG_USB) sys_puthex32(console_ep, "[USB]     DIAG parent_vendor=", dev.found.vendor_id);
        if (LOG_USB) sys_puthex32(console_ep, "[USB]     DIAG parent_product=", dev.found.product_id);
        if (LOG_USB) sys_puthex32(console_ep, "[USB]     DIAG child_idx=", (uint32_t)child_idx);
        if (LOG_USB) sys_puthex32(console_ep, "[USB]     DIAG child_slot_id=", (uint32_t)child_slot_id);
        if (LOG_USB) sys_puthex32(console_ep, "[USB]     DIAG vendor=", g_usb_devices[child_idx].found.vendor_id);
        if (LOG_USB) sys_puthex32(console_ep, "[USB]     DIAG product=", g_usb_devices[child_idx].found.product_id);
        if (LOG_USB) sys_puthex32(console_ep, "[USB]     DIAG device_class=", g_usb_devices[child_idx].found.device_class);
        if (LOG_USB) sys_puthex32(console_ep, "[USB]     DIAG device_subclass=", g_usb_devices[child_idx].found.device_subclass);
        if (LOG_USB) sys_puthex32(console_ep, "[USB]     DIAG device_protocol=", g_usb_devices[child_idx].found.device_protocol);
        if (LOG_USB) sys_puthex32(console_ep, "[USB]     DIAG found.found=", (uint32_t)g_usb_devices[child_idx].found.found);
        bool child_is_hub = (g_usb_devices[child_idx].found.device_class == USB_CLASS_HUB);
        bool child_ok = g_usb_devices[child_idx].found.found && (child_is_hub || g_usb_devices[child_idx].bulk_eps.found
                    || (g_usb_devices[child_idx].kbd && g_usb_devices[child_idx].kbd_dci != 0));
        if (!child_ok) {
            // Слот отдаём молча: про неудачу скажет hub_conn_fail(), и только
            // когда кончились попытки (см. HUB_CONN_MAX_ATTEMPTS).
            unmount_usb_storage(console_ep, child_idx, /*hardware_alive=*/true);
            hub_conn_fail(console_ep, "устройство за хабом не перечислилось");
            return;
        } else if (child_is_hub) {
            if (LOG_USB) sys_puthex32(console_ep, "[USB]     Хаб за хабом подключён и опрошен, портов = ", g_usb_devices[child_idx].hub_num_ports);
        } else if (g_usb_devices[child_idx].kbd) {
            // Клавиатура — см. ту же ветку в hub_handle_port_connect():
            // exFAT у неё нет, освобождать слот нельзя.
        } else if (!g_usb_devices[child_idx].storage_mounted) {
            // Перечислилось, но ФС не поднялась. Держать за это слот
            // занятым бессмысленно и вредно: он не отдаст ни одной
            // команды, зато переживёт отключение и испортит следующую
            // попытку. Отпускаем полностью.
            usb_slot_release_failed(console_ep, child_idx, "exFAT не смонтировался: не exFAT / повреждён / не тот раздел");
        } else {
            usb_print_device_summary(console_ep, child_idx);
        }
        g_hub_conn_state = HubConnSt::IDLE;
        return;
    }

    case HubConnSt::RETRY_WAIT: {
        if (read_cntvct() < g_hub_conn_retry_at) return;
        // Хаб ещё на месте? Если его самого выдернули, повторять нечего.
        if (!dev.in_use) { g_hub_conn_state = HubConnSt::IDLE; return; }
        // EP0 хаба ещё лечат после провала прошлой попытки (заявку
        // оставил async_ctrl_tick, исполняет usb_int_recover_tick) —
        // ждём. Положить новые TRB в кольцо, у которого сейчас переставят
        // dequeue-указатель, значит потерять их сразу.
        if (ep0_recover_pending()) return;
        // Устройство ещё на порту? Самая частая причина неудачи
        // энумерации — его просто выдернули. Раньше мы этого не
        // проверяли и делали все оставшиеся попытки по ~700 мс каждая,
        // всё это время блокируя разбор битовой карты ЭТОГО хаба целиком
        // (см. poll_hub_interrupts) — то есть и подключения на других
        // его портах. Спрашиваем хаб напрямую, тем же асинхронным
        // GET_PORT_STATUS, что и SS-ветка.
        volatile uint8_t *buf = ctrlbuf_vaddr(idx);
        buf[0] = buf[1] = buf[2] = buf[3] = 0;
        async_ctrl_in_start(g_hub_conn_actrl, dev.ep0_ring, dev.slot_id, 0xA3, USB_HUB_REQ_GET_STATUS, 0, hp, 4, dev.ctrl_buf_paddr);
        g_hub_conn_state = HubConnSt::RETRY_CHECK;
        return;
    }

    case HubConnSt::RETRY_CHECK: {
        if (!async_ctrl_tick(g_hub_conn_actrl)) return;
        if (g_hub_conn_actrl.state != AsyncCtrl::DONE || g_hub_conn_actrl.actual_length < 4) {
            // Не смогли даже спросить — хаб сам плох, повторять смысла нет.
            sys_puts(console_ep, "[USB]     ОШИБКА: хаб не ответил на GET_PORT_STATUS перед повтором.\n");
            g_hub_conn_state = HubConnSt::IDLE; return;
        }
        volatile uint8_t *buf = ctrlbuf_vaddr(idx);
        uint16_t st = (uint16_t)buf[0] | ((uint16_t)buf[1] << 8);
        if (!(st & USB_PORT_STAT_CONNECTION)) {
            // Устройство ушло — это не ошибка, а штатный исход: молча в IDLE.
            g_hub_conn_state = HubConnSt::IDLE; return;
        }
        hub_conn_issue_first_request(console_ep);
        return;
    }

    default:
        g_hub_conn_state = HubConnSt::IDLE;
        return;
    }
}

// Milestone B2/B3 (Фаза 15) — статический скан downstream-портов хаба
// (один раз, при перечислении САМОГО хаба): GET_PORT_STATUS на КАЖДОМ
// порту (1..hub_num_ports — хаб-порты нумеруются с 1, не с 0), если
// PORT_CONNECTION установлен — hub_handle_port_connect() (общая с B4
// логика сброса/скорости/адресации).
static void step_hub_scan_downstream_ports(seL4_CPtr console_ep, int idx, uint8_t slot_id) {
    UsbDeviceSlot &dev = g_usb_devices[idx];
    // НАЙДЕНО НА ЖИВОМ ЖЕЛЕЗЕ — первая версия этого скана молча не видела
    // НИЧЕГО ни на одном порту (даже физически подключённую флешку) — по
    // USB 2.0 spec (11.11, Power Switching) порт с выключенным питанием
    // физически не может почувствовать подключение (пул-апы на D+/D- не
    // запитаны), GET_PORT_STATUS честно вернёт PORT_CONNECTION=0. Порты
    // НЕ включаются автоматически сами (ни в ganged, ни в individual
    // режиме питания — хост обязан явно послать SET_PORT_FEATURE(POWER),
    // см. ту же логику в hub-драйвере Linux) — раньше это было пропущено.
    // Шлём POWER на КАЖДЫЙ порт (безопасно для обоих режимов ganged/
    // individual — избыточно для ganged, но не вредно), затем ОДНА пауза
    // bPwrOn2PwrGood*2мс (не на каждый порт — она покрывает все разом).
    for (uint8_t hp = 1; hp <= dev.hub_num_ports; hp++) {
        if (!hub_set_port_feature(console_ep, idx, slot_id, hp, USB_PORT_FEAT_POWER)) {
            sys_puthex32(console_ep, "[USB]   ОШИБКА (хаб): SET_PORT_FEATURE(POWER) порта ", hp);
        }
    }
    uint32_t pwr_wait_ms = (uint32_t)dev.hub_pwr_on_to_pwr_good * 2;
    if (pwr_wait_ms < 20) pwr_wait_ms = 20; // подстраховка на случай нулевого/бракованного значения в дескрипторе
    {
        uint64_t deadline = read_cntvct() + (uint64_t)pwr_wait_ms * g_cntfrq / 1000;
        while (read_cntvct() < deadline) { driver_state_progress(); seL4_Yield(); }
    }
    for (uint8_t hp = 1; hp <= dev.hub_num_ports; hp++) {
        uint16_t status = 0, change = 0;
        if (!hub_get_port_status(console_ep, idx, slot_id, hp, status, change)) {
            sys_puthex32(console_ep, "[USB]   ОШИБКА (хаб): GET_PORT_STATUS порта ", hp);
            continue;
        }
        if (!(status & USB_PORT_STAT_CONNECTION)) {
            // issuse.txt №15 — НАЙДЕНО ЧТЕНИЕМ КОДА: SET_FEATURE(POWER) на
            // всех портах разом — известный триггер паразитного
            // C_PORT_CONNECTION даже без физического устройства (settle
            // переходного процесса на D+/D-, см. USB 2.0 spec 11.11).
            // Раньше для "ничего не подключено" change-биты НЕ чистились —
            // паразитный C_PORT_CONNECTION оставался висеть и хаб report'ил
            // бы его ПОЗЖЕ через interrupt-эндпоинт, как будто это новое
            // событие (см. poll_hub_interrupts() — не различает "новое
            // событие" от "старый непрочищенный change-бит").
            if (change & USB_PORT_STAT_CONNECTION) {
                hub_clear_port_feature(console_ep, idx, slot_id, hp, USB_PORT_FEAT_C_PORT_CONNECTION);
            }
            continue; // ничего не подключено
        }
        hub_handle_port_connect(console_ep, idx, hp);
    }
}

// Milestone B4 (Фаза 15) — находит устройство ЗА хабом (idx в
// g_usb_devices[]) по (hub_idx, hub_port) — нужно и на отключение
// конкретного downstream-порта, и на каскадное отключение ВСЕХ детей,
// когда хаб уходит целиком (см. poll_ports_for_hotplug()).
static int find_device_behind_hub(int hub_idx, uint8_t hub_port) {
    for (int i = 0; i < USB_MAX_DEVICES; i++) {
        if (g_usb_devices[i].in_use && g_usb_devices[i].behind_hub &&
            g_usb_devices[i].parent_hub_idx == hub_idx && g_usb_devices[i].parent_port_number == hub_port) {
            return i;
        }
    }
    return -1;
}

// Снять ВСЁ, что висит ЗА устройством idx, не снимая самого idx.
// Нужна везде, где исчезает целая ветка дерева: выдернули хаб с
// корневого порта, или порт хаба сменил состояние подключения.
//
// Почему в два проезда. Сначала помечаем поддерево целиком, и только
// потом сносим — от самых глубоких к корню. Иначе
// find_device_behind_hub() перестаёт находить потомков в тот момент,
// когда у их родителя сбросили in_use, и внуки остаются навсегда
// in_use с мёртвыми слотами xHCI. Именно этот пробел давал дубликаты
// тома в df (issuse.txt №45): слот живёт, имя тома у него то же, а
// VFS разрешает имя в ПЕРВЫЙ подходящий слот — то есть в мёртвый.
//
// Сам idx оставляем вызывающему: у корневого порта и у порта хаба
// разный текст сообщения, и печатать его здесь значило бы соврать в
// одном из двух случаев.
static void release_children_of(seL4_CPtr console_ep, int idx) {
    bool dying[USB_MAX_DEVICES] = {false};
    dying[idx] = true;
    for (int pass = 0; pass < USB_MAX_DEVICES; pass++) {
        bool grew = false;
        for (int c = 0; c < USB_MAX_DEVICES; c++) {
            if (dying[c] || !g_usb_devices[c].in_use) continue;
            if (!g_usb_devices[c].behind_hub) continue;
            int par = g_usb_devices[c].parent_hub_idx;
            if (par >= 0 && par < USB_MAX_DEVICES && dying[par]) { dying[c] = true; grew = true; }
        }
        if (!grew) break;
    }
    for (int tier = USB_MAX_DEVICES; tier >= 1; tier--) {
        for (int c = 0; c < USB_MAX_DEVICES; c++) {
            if (c == idx || !dying[c] || !g_usb_devices[c].in_use) continue;
            if (g_usb_devices[c].hub_tier != tier) continue;
            if (g_usb_devices[c].kbd) {
                sys_puts(console_ep, "[USB]   Каскадное отключение: клавиатура\n");
            } else if (g_usb_devices[c].found.device_class == USB_CLASS_HUB) {
                sys_puts(console_ep, "[USB]   Каскадное отключение: хаб\n");
            } else {
                char cname[32];
                my_strcpy(cname, g_usb_devices[c].volume_name);
                sys_puts(console_ep, "[USB]   Каскадное отключение: /mnt/");
                sys_puts(console_ep, cname);
                sys_puts(console_ep, "\n");
            }
            unmount_usb_storage(console_ep, c);
        }
    }
}

// Milestone B4 (Фаза 15) — отключение НА КОНКРЕТНОМ downstream-порту
// хаба (не сам хаб). Если на этом порту ничего не было смонтировано
// (например, был FS/LS и честно пропущен — см. hub_handle_port_connect())
// — молча ничего не делаем, отключать нечего.
static void hub_handle_port_disconnect(seL4_CPtr console_ep, int hub_idx, uint8_t hub_port) {
    int idx = find_device_behind_hub(hub_idx, hub_port);
    if (idx < 0) return;
    // У клавиатуры точки монтирования нет, а volume_name слота может
    // остаться от прежнего накопителя — печатать его значило бы соврать.
    if (g_usb_devices[idx].kbd) {
        unmount_usb_storage(console_ep, idx);
        sys_puts(console_ep, "[USB]   Клавиатура за хабом отключена.\n");
        return;
    }
    // За этим устройством может висеть ещё ветка (хаб за хабом) — её
    // надо снять ДО него, см. release_children_of().
    release_children_of(console_ep, idx);
    if (g_usb_devices[idx].found.device_class == USB_CLASS_HUB) {
        sys_puts(console_ep, "[USB]   Обнаружено отключение хаба за хабом.\n");
        unmount_usb_storage(console_ep, idx);
        return;
    }
    char old_name[32];
    my_strcpy(old_name, g_usb_devices[idx].volume_name);
    sys_puts(console_ep, "[USB]   Обнаружено отключение устройства за хабом — размонтирую /mnt/");
    sys_puts(console_ep, old_name);
    sys_puts(console_ep, "\n");
    unmount_usb_storage(console_ep, idx);
    sys_puts(console_ep, "[USB]   Точка монтирования удалена.\n");
}

// Восстановление Interrupt-эндпоинта (клавиатура или хаб) после ошибки
// передачи (см. poll_hub_interrupts). Зовётся на каждом heartbeat-тике.
// Команды xHCI синхронные, поэтому не во время асинхронного подключения
// за хабом: пока его стейт-машина ждёт свою control-передачу, чужое
// ожидание команды вычитало бы её событие.
// Определена ниже (рядом с kbd_set_leds) — нужна здесь по порядку вызова.
static void kbd_leds_flush(seL4_CPtr console_ep);

static void usb_int_recover_tick(seL4_CPtr console_ep) {
    // Заявка от async_ctrl_tick() — ПЕРВЫМ делом и НЕ под общим гейтом
    // "стейт-машина простаивает" ниже: как раз она её и оставила, и как
    // раз она ждёт, пока EP0 вылечат, чтобы повторить попытку. Здесь
    // блокироваться уже можно — мы вне дренажа событий и вне прерывания.
    if (ep0_recover_pending()) {
        uint8_t slot = g_ep0_recover_slot;
        TrbRing *ring = g_ep0_recover_ring;
        g_ep0_recover_slot = 0;
        g_ep0_recover_ring = nullptr;
        recover_bulk_endpoint(console_ep, slot, 1 /* DCI=1, EP0 */, *ring, 0);
    }
    if (g_hub_conn_state != HubConnSt::IDLE) return;
    kbd_leds_flush(console_ep); // индикаторы замков, см. kbd_set_leds
    uint64_t now = read_cntvct();
    for (int idx = 0; idx < USB_MAX_DEVICES; idx++) {
        UsbDeviceSlot &dev = g_usb_devices[idx];
        if (!dev.in_use) continue;
        if (dev.kbd && dev.kbd_dci != 0 && dev.kbd_recover_at != 0 && now >= dev.kbd_recover_at) {
            dev.kbd_recover_at = 0;
            // Печатаем только первые попытки: редкие фоновые повторы не
            // должны заливать консоль (см. KBD_RECOVER_SLOW_MS).
            if (dev.kbd_errors <= KBD_MAX_RECOVERIES)
                sys_puthex32(console_ep, "[USB] клавиатура: ошибка отчёта, восстанавливаю EP, код ", dev.kbd_err_cc);
            recover_bulk_endpoint(console_ep, dev.slot_id, dev.kbd_dci, dev.bulkin_ring, 0);
            kbd_enqueue_listen(idx);
        }
        if (dev.found.device_class == USB_CLASS_HUB && dev.hub_int_dci != 0
            && dev.hub_recover_at != 0 && now >= dev.hub_recover_at) {
            dev.hub_recover_at = 0;
            // Как и у клавиатуры: редкие фоновые повторы молчат.
            if (dev.hub_int_errors <= KBD_MAX_RECOVERIES)
                sys_puthex32(console_ep, "[USB] хаб: ошибка interrupt-передачи, восстанавливаю EP, код ", dev.hub_int_err_cc);
            recover_bulk_endpoint(console_ep, dev.slot_id, dev.hub_int_dci, dev.bulkin_ring, 0);
            hub_enqueue_interrupt_listen(idx);
        }
    }
}

// Milestone B4 (Фаза 15) — динамический опрос interrupt-эндпоинтов ВСЕХ
// смонтированных хабов, раз в heartbeat-тик (тот же каданс, что
// poll_ports_for_hotplug(), см. main()). НЕ блокируясь (try_check_transfer_complete)
// проверяет "слушающую" TRB (см. hub_enqueue_interrupt_listen()); если
// пришла — читает битовую карту статуса из bounce-буфера хаба (бит0 =
// сам хаб, биты 1..N = downstream-порты, см. USB 2.0 spec 11.12.4),
// для каждого установленного бита порта — GET_PORT_STATUS (текущее
// состояние решает: подключение или отключение), обрабатывает, чистит
// C_PORT_CONNECTION, и в САМОМ КОНЦЕ перевооружает эндпоинт заново
// (одна новая слушающая TRB) — без этого второе изменение порта
// никогда не заметили бы.
static void poll_hub_interrupts(seL4_CPtr console_ep) {
    driver_state_step(USB_STEP_HUB_POLL); // пошаговый watchdog, см. common.h/UsbStep
    // issuse.txt №15 — НАЙДЕНО НА ЖИВОМ ЖЕЛЕЗЕ: тот же класс бага, что уже
    // чинили в AsyncCtrl (Data+Status stage теряли друг друга). Раньше
    // try_check_transfer_complete() звался ОТДЕЛЬНО на каждый хаб в
    // цикле — а эта функция дренирует ВЕСЬ event ring за один вызов и
    // матчит только ОДИН целевой адрес, молча выбрасывая всё остальное.
    // Если события ДВУХ хабов (например, встроенного root-hub'а VL805 и
    // хаба пользователя, висящего у него на порту) оказывались в кольце
    // ОДНОВРЕМЕННО — первый по индексу хаб дренировал кольцо и МОЛЧА
    // терял событие второго, пока искал только своё. На живом тесте это
    // проявилось как "нулевая реакция" на устройство, воткнутое в хаб
    // пользователя, сразу после того, как встроенный VL805-хаб получил
    // СВОЁ собственное событие (апстрим-линк хаба пользователя мигнул в
    // момент вставки) — событие хаба пользователя терялось безвозвратно.
    // Фикс — ОДИН проход по кольцу за тик, матчим СРАЗУ все армированные
    // hub_int_pending_trb, обрабатываем результаты уже ПОСЛЕ дренажа.
    uint8_t hub_cc[USB_MAX_DEVICES];
    uint32_t hub_residual[USB_MAX_DEVICES];
    bool hub_completed[USB_MAX_DEVICES];
    // Клавиатура ловится ЗДЕСЬ ЖЕ, в одном проходе с хабами, и иначе нельзя:
    // дренаж ниже вычитывает кольцо целиком и оставляет себе только свои
    // TRB — отчёт клавиатуры, пришедший тем же прерыванием, был бы молча
    // выброшен, и клавиатура замолчала бы после первого нажатия.
    uint8_t kbd_cc[USB_MAX_DEVICES];
    uint32_t kbd_res[USB_MAX_DEVICES];
    bool kbd_completed[USB_MAX_DEVICES];
    bool any_target = false;
    for (int i = 0; i < USB_MAX_DEVICES; i++) {
        hub_completed[i] = false;
        kbd_completed[i] = false;
        UsbDeviceSlot &d = g_usb_devices[i];
        if (d.in_use && d.kbd && d.kbd_dci != 0 && d.kbd_pending_trb != 0) {
            any_target = true;
            // Событие могло прийти, пока драйвер синхронно ждал передачу
            // накопителя: тогда wait_transfer_completion() положила его в
            // кэш чужих событий, а не выбросила. Без этой проверки нажатие
            // во время копирования файла останавливало бы клавиатуру.
            if (uas_evt_cache_take(d.kbd_pending_trb, kbd_cc[i], kbd_res[i])) kbd_completed[i] = true;
        }
        if (d.in_use && d.found.device_class == USB_CLASS_HUB && d.hub_int_dci != 0 && d.hub_int_pending_trb != 0) {
            any_target = true;
            // То же для хаба: его событие могло осесть в кэше, пока шла
            // команда (см. wait_command_completion) или синхронная передача.
            if (uas_evt_cache_take(d.hub_int_pending_trb, hub_cc[i], hub_residual[i])) hub_completed[i] = true;
        }
    }
    if (any_target) {
        Trb ev;
        int drained = 0;
        ErdpBatch erdp_batch;
        while (dequeue_event_trb(ev)) {
            erdp_batch.consumed(); // issuse.txt №76: пачкой, не на каждое событие
            uint32_t type = (ev.control & TRB_TYPE_MASK) >> TRB_TYPE_SHIFT;
            if (type == TRB_TYPE_PORT_STATUS_CHANGE_EVENT) note_port_status_change(ev);
            if (type != TRB_TYPE_TRANSFER_EVENT) continue;
            bool matched = false;
            for (int i = 0; i < USB_MAX_DEVICES && !matched; i++) {
                UsbDeviceSlot &d = g_usb_devices[i];
                if (!d.in_use || d.found.device_class != USB_CLASS_HUB || d.hub_int_dci == 0) continue;
                if (ev.parameter == d.hub_int_pending_trb) {
                    hub_cc[i] = (uint8_t)(ev.status >> 24);
                    hub_residual[i] = ev.status & 0xFFFFFFu;
                    hub_completed[i] = true;
                    matched = true;
                }
            }
            for (int i = 0; i < USB_MAX_DEVICES && !matched; i++) {
                UsbDeviceSlot &d = g_usb_devices[i];
                if (!d.in_use || !d.kbd || d.kbd_pending_trb == 0) continue;
                if (ev.parameter == d.kbd_pending_trb) {
                    kbd_cc[i] = (uint8_t)(ev.status >> 24);
                    kbd_res[i] = ev.status & 0xFFFFFFu;
                    kbd_completed[i] = true;
                    matched = true;
                }
            }
            // Событие асинхронного control-запроса подключения за хабом
            // (см. g_async_ctrl_data_trb) — в кэш, его заберёт
            // async_ctrl_tick() на следующем тике.
            if (!matched && is_async_listener_trb(ev.parameter)) {
                uas_evt_cache_put(ev.parameter, (uint8_t)(ev.status >> 24), ev.status & 0xFFFFFFu);
            }
            if (++drained >= EVT_RING_DRAIN_SANITY_CAP) {
                sys_puts(console_ep, "[USB]   ОШИБКА: дренаж event ring (poll_hub_interrupts) превысил защитный потолок — обрываю.\n");
                break;
            }
        }
    }
    for (int idx = 0; idx < USB_MAX_DEVICES; idx++) {
        UsbDeviceSlot &dev = g_usb_devices[idx];
        if (!dev.in_use || !dev.kbd || !kbd_completed[idx]) continue;
        uint8_t cc = kbd_cc[idx];
        if (cc == 1 || cc == 13) { // 13 = Short Packet, не ошибка
            dev.kbd_errors = 0;
            uint32_t len = kbd_report_len(dev);
            uint32_t actual = (kbd_res[idx] <= len) ? len - kbd_res[idx] : 0;
            // Пустой отчёт — не событие: так бывает на первом вооружении
            // после Configure Endpoint (та же находка, что записана у хаба
            // ниже). Разбирать нечего, просто перевооружаем.
            if (actual > 0) kbd_process_report(idx, actual);
            kbd_enqueue_listen(idx);
        } else {
            // Ошибка передачи переводит эндпоинт в Halted, а TRB на
            // остановленном эндпоинте не исполняется — простое
            // перевооружение оставило бы клавиатуру мёртвой до
            // переподключения от одной помехи в кабеле. Нужны Reset Endpoint
            // и Set TR Dequeue (recover_bulk_endpoint универсален).
            //
            // Не сразу, а через KBD_RECOVER_DELAY_MS (делает usb_int_recover_tick):
            // та же ошибка приходит и при выдёргивании, раньше, чем хаб
            // сообщит об отключении. За паузу отключение успевает снять слот,
            // и восстанавливать (и шуметь в лог) не приходится. И с пределом
            // попыток подряд — иначе бесконечный цикл отказов.
            dev.kbd_pending_trb = 0; // эта TRB завершена, взведённой больше нет
            dev.kbd_repeat_key = 0;  // не "нажимать" зажатую клавишу, пока опрос стоит
            dev.kbd_err_cc = cc;
            dev.kbd_errors++;
            if (dev.kbd_errors == KBD_MAX_RECOVERIES + 1) {
                sys_puthex32(console_ep, "[USB] клавиатура: ошибки подряд, перехожу на редкие, код ", cc);
            }
            uint32_t delay_ms = (dev.kbd_errors <= KBD_MAX_RECOVERIES) ? KBD_RECOVER_DELAY_MS : KBD_RECOVER_SLOW_MS;
            dev.kbd_recover_at = read_cntvct() + (uint64_t)delay_ms * g_cntfrq / 1000;
            if (dev.kbd_recover_at == 0) dev.kbd_recover_at = 1;
            if (dev.kbd_errors > 200) dev.kbd_errors = KBD_MAX_RECOVERIES + 1; // счётчик не должен переполниться
        }
    }
    for (int idx = 0; idx < USB_MAX_DEVICES; idx++) {
        UsbDeviceSlot &dev = g_usb_devices[idx];
        if (!dev.in_use || dev.found.device_class != USB_CLASS_HUB || dev.hub_int_dci == 0) continue;
        if (!hub_completed[idx]) continue;
        uint8_t cc = hub_cc[idx]; uint32_t residual = hub_residual[idx];
        if (cc != 1 && cc != 13) { // 13 = Short Packet, не ошибка (см. bulk_transfer)
            // Раньше здесь было простое перевооружение. Но ошибка передачи
            // переводит эндпоинт в Halted, и TRB на нём не исполняется —
            // хаб замолкал навсегда, а вместе с ним горячее подключение
            // за ним. Та же схема, что у клавиатуры: восстановление через
            // паузу (за неё успевает прийти отключение самого хаба) — см.
            // usb_int_recover_tick().
            //
            // issuse.txt №15 — СДАВАТЬСЯ СОВСЕМ НЕЛЬЗЯ. Раньше после
            // KBD_MAX_RECOVERIES попыток hub_recover_at не выставлялся, и
            // usb_int_recover_tick больше никогда не перевооружал этот
            // эндпоинт: горячее подключение на этом хабе выключалось до
            // ручного usbreset, с одной строкой в лог. Теперь ровно та же
            // политика, что у клавиатуры (решение пользователя от
            // 2026-09-11): несколько быстрых попыток, дальше редкие, но
            // ВЕЧНО. Цена редкой попытки — две команды контроллеру раз в
            // 2 секунды; цена отказа — мёртвый хот-плаг до перезагрузки.
            dev.hub_int_pending_trb = 0;
            dev.hub_int_err_cc = cc;
            dev.hub_int_errors++;
            if (dev.hub_int_errors == KBD_MAX_RECOVERIES + 1) {
                sys_puthex32(console_ep, "[USB] хаб: ошибки подряд, перехожу на редкие попытки, код ", cc);
            }
            uint32_t hub_delay_ms = (dev.hub_int_errors <= KBD_MAX_RECOVERIES) ? KBD_RECOVER_DELAY_MS : KBD_RECOVER_SLOW_MS;
            dev.hub_recover_at = read_cntvct() + (uint64_t)hub_delay_ms * g_cntfrq / 1000;
            if (dev.hub_recover_at == 0) dev.hub_recover_at = 1;
            // Счётчик uint8_t — не даём ему завернуться через 255 обратно
            // в "быстрые попытки" (та же защита, что у клавиатуры).
            if (dev.hub_int_errors > 200) dev.hub_int_errors = KBD_MAX_RECOVERIES + 1;
            continue;
        }
        dev.hub_int_errors = 0;
        volatile uint8_t *bitmap = bounce_vaddr(idx);
        uint32_t mps = dev.hub_int_ep_mps ? dev.hub_int_ep_mps : 1;
        // issuse.txt №15 — НАЙДЕНО ЧТЕНИЕМ КОДА (ждёт hw-подтверждения):
        // cc==13 (Short Packet) означает "пришло МЕНЬШЕ, чем mps байт", а не
        // "пришло 0 байт" — но раньше это тоже принималось как "пришло 0
        // байт". Настоящий actual = mps - residual; если он 0, xHC не
        // записал в bounce-буфер ВООБЩЕ НИЧЕГО — читать его как битмап
        // означает читать неинициализированную/старую DMA-страницу.
        // ПОДОЗРЕНИЕ: именно так объясняется "флешка за хабом определилась
        // как хаб за хабом" при пустом хабе — первое вооружение interrupt-
        // эндпоинта после Configure Endpoint у некоторых хабов завершается
        // 0-байтным Short Packet'ом ещё до реального события на порту.
        uint32_t actual_bytes = (residual <= mps) ? (mps - residual) : 0;
        if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG hub interrupt: mps=", mps);
        if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG hub interrupt: residual=", residual);
        if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG hub interrupt: actual_bytes=", actual_bytes);
        if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG hub interrupt: bitmap[0]=", bitmap[0]);
        if (actual_bytes == 0) {
            if (LOG_USB) sys_puts(console_ep, "[USB]   DIAG hub interrupt: 0 реальных байт — битмап НЕ доверяем, пропускаем.\n");
            hub_enqueue_interrupt_listen(idx);
            continue;
        }
        // Пока асинхронная последовательность подключения работает с ЭТИМ
        // хабом, не лезем к нему сами. Иначе два независимых пользователя
        // пишут TRB в ОДНО кольцо EP0 хаба: наш синхронный GET_PORT_STATUS
        // встаёт за её незавершённым запросом, по таймауту делает Reset
        // Endpoint + Set TR Dequeue и выбрасывает её TRB — она таймаутит
        // ("SET_PORT_FEATURE(RESET) не удался"), а контроллер получает
        // брошенные на полпути передачи. Ничего при этом не теряется: биты
        // изменения в хабе держатся, пока их не снимут, и он повторит тот
        // же отчёт на следующем опросе, когда мы освободимся.
        if (g_hub_conn_state != HubConnSt::IDLE && g_hub_conn_idx == idx) {
            hub_enqueue_interrupt_listen(idx);
            continue;
        }
        for (uint8_t hp = 1; hp <= dev.hub_num_ports; hp++) {
            uint32_t byte_idx = (uint32_t)hp / 8, bit_idx = (uint32_t)hp % 8;
            if (byte_idx >= mps) break; // защита от битой/усечённой карты
            if (byte_idx >= actual_bytes) break; // за пределами реально пришедших байт
            if (!((bitmap[byte_idx] >> bit_idx) & 1u)) continue; // этот порт не менялся
            uint16_t status = 0, change = 0;
            driver_state_step(USB_STEP_HUB_PORT_STATUS); // пошаговый watchdog, см. common.h/UsbStep
            if (!hub_get_port_status(console_ep, idx, dev.slot_id, hp, status, change)) {
                sys_puthex32(console_ep, "[USB]   ОШИБКА (хаб): GET_PORT_STATUS порта ", hp);
                continue;
            }
            if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG живой wPortStatus порта = ", status);
            if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG живой wPortChange порта = ", change);
            // Подключение, а стейт-машина занята другим портом: НИЧЕГО не
            // сбрасываем и уходим. Раньше C_PORT_CONNECTION снимался ДО
            // вызова hub_conn_async_start(), а та при занятости молча
            // выходила — бит уже снят, хаб о подключении больше не
            // напомнит, и устройство не появлялось до физического
            // переподключения. Теперь бит остаётся, отчёт повторится.
            if ((change & USB_PORT_STAT_CONNECTION) && (status & USB_PORT_STAT_CONNECTION)
                && hub_conn_busy()) {
                continue;
            }
            hub_clear_port_feature(console_ep, idx, dev.slot_id, hp, USB_PORT_FEAT_C_PORT_CONNECTION);
            // issuse.txt №15 — см. комментарий у USB_PORT_FEAT_C_PORT_LINK_STATE:
            // без этого хаб бесконечно репортит один и тот же C_PORT_LINK_STATE
            // (например, после отключения SS-устройства) на каждом опросе.
            if (change & USB_PORT_STAT_C_LINK_STATE) {
                hub_clear_port_feature(console_ep, idx, dev.slot_id, hp, USB_PORT_FEAT_C_PORT_LINK_STATE);
            }
            // issuse.txt №27 — ПРИЧИНА ОТКАЗА "холодная загрузка + за хабом",
            // найдена на железе 2026-11-08 по живому логу с LOG_USB.
            //
            // ЧТО ВИДНО В ЛОГЕ: порт исправен (wPortStatus = 0x0203 —
            // подключён, включён, PLS = 0), а wPortChange = 0x0030, то есть
            // взведены C_PORT_RESET (бит4) и C_BH_PORT_RESET (бит5). Хаб
            // из-за них рапортует этот порт в своей битовой карте БЕСКОНЕЧНО
            // (один и тот же DIAG каждые ~42 мс), драйвер крутит control-
            // запросы без остановки, и рано или поздно один из них не
            // возвращается — шина встаёт, а за ней и вся плата.
            //
            // ОТКУДА ЗАЩЁЛКИ. Их оставляет U-BOOT: он сам перечисляет
            // накопитель за хабом на холодной загрузке ("1 Storage Device(s)
            // found"), а значит сбрасывает порт. К моменту старта нашего
            // драйвера оба бита уже взведены. Наш SS-путь при PLS = 0
            // (линк натренировался сам, сброс не нужен) снимал ТОЛЬКО
            // C_PORT_CONNECTION — и обе защёлки оставались навсегда.
            // Поэтому отказ бьёт ТОЛЬКО по холодной загрузке: при горячем
            // подключении никакого предшествующего сброса нет, защёлкивается
            // один бит подключения, он снимается, и цикла не возникает.
            // A/B на железе: корневой порт холодно и горячо — работает,
            // за хабом горячо — работает, за хабом холодно — отказ.
            //
            // ПОЧЕМУ ГЕЙТ ПО IDLE. Комментарий ниже верно говорит, что
            // C_PORT_RESET ждёт асинхронная последовательность подключения
            // (NONSS/SS_CLEAR_C_RESET) и снимать его из опроса нельзя —
            // украли бы у неё признак конца сброса. Но это верно ТОЛЬКО
            // пока последовательность идёт. Если её нет, защёлка не
            // принадлежит никому, и снять её больше некому.
            if (g_hub_conn_state == HubConnSt::IDLE) {
                if (change & USB_PORT_STAT_C_RESET) {
                    hub_clear_port_feature(console_ep, idx, dev.slot_id, hp, USB_PORT_FEAT_C_PORT_RESET);
                }
                if (change & USB_PORT_STAT_C_BH_RESET) {
                    hub_clear_port_feature(console_ep, idx, dev.slot_id, hp, USB_PORT_FEAT_C_BH_PORT_RESET);
                }
            }
            // Остальные биты изменения — ровно как hub_event() в Linux: иначе
            // хаб репортит порт на каждом опросе бесконечно. C_PORT_RESET
            // здесь НЕ трогаем: его ждёт и снимает асинхронная
            // последовательность подключения (NONSS/SS_CLEAR_C_RESET), и
            // сброс отсюда мог бы украсть у неё признак конца сброса.
            bool ss_hub = (dev.link_speed == 4);
            bool reenum_disabled_port = false;
            if (!ss_hub && (change & USB_PORT_STAT_C_ENABLE)) {
                // Хаб сам выключил порт при живом подключении (babble,
                // помеха). Эталон (hub_event, "disabled by hub (EMI?),
                // re-enabling...") считает это сменой подключения: снять
                // устройство и перечислить заново. Если подключение за
                // хабом уже идёт, бит не сбрасываем — хаб повторит событие,
                // и разберём его, когда стейт-машина освободится.
                bool disabled_by_hub = !(status & USB_PORT_STAT_ENABLE) && (status & USB_PORT_STAT_CONNECTION)
                                       && !(change & USB_PORT_STAT_CONNECTION) && find_device_behind_hub(idx, hp) >= 0;
                if (!(disabled_by_hub && g_hub_conn_state != HubConnSt::IDLE)) {
                    hub_clear_port_feature(console_ep, idx, dev.slot_id, hp, USB_PORT_FEAT_C_PORT_ENABLE);
                    reenum_disabled_port = disabled_by_hub;
                }
            }
            if (!ss_hub && (change & USB_PORT_STAT_C_SUSPEND)) {
                hub_clear_port_feature(console_ep, idx, dev.slot_id, hp, USB_PORT_FEAT_C_PORT_SUSPEND);
            }
            if (change & USB_PORT_STAT_C_OVER_CURRENT) {
                sys_puthex32(console_ep, "[USB] Хаб: перегрузка по току на порту ", hp);
                hub_clear_port_feature(console_ep, idx, dev.slot_id, hp, USB_PORT_FEAT_C_PORT_OVER_CURRENT);
            }
            if (ss_hub && (change & USB_PORT_STAT_C_CONFIG_ERROR)) {
                hub_clear_port_feature(console_ep, idx, dev.slot_id, hp, USB_PORT_FEAT_C_PORT_CONFIG_ERROR);
            }
            if (reenum_disabled_port) {
                sys_puthex32(console_ep, "[USB] Хаб выключил порт, переподключаю, порт = ", hp);
                hub_handle_port_disconnect(console_ep, idx, hp);
                hub_conn_async_start(console_ep, idx, hp);
                continue;
            }
            // issuse.txt №15 — НАЙДЕНО НА ЖИВОМ ЖЕЛЕЗЕ: раньше решение
            // "подключение или отключение" принималось ТОЛЬКО по текущему
            // status.CONNECTION — но событие могло быть чисто Link-State
            // (мигнул линк уже смонтированного устройства, change.CONNECTION
            // не установлен, status.CONNECTION всё ещё 1, потому что кабель
            // никуда не делся). Раньше это ошибочно трактовалось как "новое
            // устройство" — пере-перечисление уже смонтированного слота,
            // тратящее ещё один g_usb_devices[]-слот впустую и в итоге
            // приводящее к "нет свободных слотов". Реагируем ТОЛЬКО если
            // change.CONNECTION реально установлен — сам факт смены статуса
            // подключения, а не любое шевеление на порту.
            if (change & USB_PORT_STAT_CONNECTION) {
                if (status & USB_PORT_STAT_CONNECTION) {
                    if (LOG_USB) sys_puthex32(console_ep, "[USB] Хаб: обнаружено подключение (опрос interrupt-эндпоинта), порт = ", hp);
                    // issuse.txt №45 — ПЕРЕД перечислением снять то, что на
                    // этом порту уже числится.
                    //
                    // C_PORT_CONNECTION — это ЗАЩЁЛКА "состояние подключения
                    // менялось", а не "подключено сейчас". Если устройство
                    // успело уйти и вернуться между двумя опросами (а это
                    // ровно то, что делает hotplugtest, снимая питание с
                    // порта на 800 мс), хаб защёлкивает бит ОДИН раз, и
                    // PORT_CONNECTION при чтении уже снова 1. Мы попадали в
                    // ветку "подключение" и выделяли НОВЫЙ слот, не
                    // освободив прежний: тот оставался in_use с тем же
                    // именем тома, df показывал том дважды и трижды, а VFS
                    // разрешал имя в ПЕРВЫЙ подходящий слот — то есть в
                    // мёртвый, и чтение падало с USB Transaction Error при
                    // живых (Running) трубах.
                    //
                    // Эталон (hub_event в Linux) поступает так же: смена
                    // подключения при уже существующем udev — это сначала
                    // отключение, потом новое подключение. Для КОРНЕВЫХ
                    // портов это у нас уже сделано (handle_port_status_change),
                    // а для портов хаба симметричной проверки не было.
                    if (find_device_behind_hub(idx, hp) >= 0) {
                        sys_puthex32(console_ep, "[USB] Хаб: порт сменил подключение при живом устройстве — снимаю старое, порт = ", hp);
                        hub_handle_port_disconnect(console_ep, idx, hp);
                    }
                    // issuse.txt №15 — асинхронный, тик-возобновляемый путь
                    // (см. hub_conn_async_start()/hub_conn_async_tick() выше)
                    // вместо синхронного hub_handle_port_connect(), который
                    // держал бы весь usb_driver колом на секунды при
                    // нестабильном/медленном нижестоящем порту.
                    hub_conn_async_start(console_ep, idx, hp);
                } else {
                    hub_handle_port_disconnect(console_ep, idx, hp);
                }
            }
        }
        hub_enqueue_interrupt_listen(idx); // перевооружаем — ждём следующее изменение
    }
}

// Milestone 4 (закрытие Фазы 14, см. ROADMAP.md/план) — Configure Endpoint:
// активирует bulk OUT/IN эндпоинты (найдены в Шаге 9) — команда xHCI,
// ничего не уходит на шину, контроллер просто начинает принимать доорбеллы
// для этих DCI. DCI = 2*номер_эндпоинта + (1 если IN иначе 0), см. xHCI
// 4.5.1 — вычисляется из bEndpointAddress, НЕ жёстко фиксирован (варьируется
// по устройству/вендору). bulk_out_dci/bulk_in_dci (переиспользуются
// каждой bulk-передачей, см. Milestone 5) теперь поля g_usb_devices[idx].
// extra_drop_flags — биты A(DCI) эндпоинтов, которые надо СБРОСИТЬ этой
// же командой. На обычном перечислении 0 (сбрасывать нечего). Нужны
// откату с UAS: xHCI требует Drop+Add, чтобы переконфигурировать
// эндпоинт, который сейчас НЕ в Disabled-состоянии — в Linux это прямо
// оговорено ("Trying to add endpoint without dropping it",
// drivers/usb/host/xhci.c), а usb_hcd_alloc_bandwidth() при смене
// alt-настройки сначала дропает эндпоинты старой, потом добавляет новые.
static bool step10_configure_endpoints(seL4_CPtr console_ep, int idx, uint8_t slot_id, int port, uint32_t port_speed,
                                        uint32_t extra_drop_flags = 0) {
    driver_state_step(USB_STEP_SET_CONFIG); // пошаговый watchdog, см. common.h/UsbStep
    if (LOG_USB) sys_puts(console_ep, "[USB] Шаг 10: Configure Endpoint.\n");

    UsbDeviceSlot &dev = g_usb_devices[idx];
    uint8_t out_epnum = dev.bulk_eps.bulk_out_addr & 0x0Fu;
    uint8_t in_epnum  = dev.bulk_eps.bulk_in_addr & 0x0Fu;
    uint8_t out_dci = (uint8_t)(2u * out_epnum + 0u); // OUT
    uint8_t in_dci  = (uint8_t)(2u * in_epnum + 1u);  // IN
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   DCI bulk OUT = ", out_dci);
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   DCI bulk IN  = ", in_dci);
    uint8_t max_dci = out_dci > in_dci ? out_dci : in_dci;
    dev.bulk_out_dci = out_dci; // для доорбеллов будущих bulk-передач (Milestone 5)
    dev.bulk_in_dci = in_dci;

    // Input Control Context (ctx_index=0): Drop=0, Add = A0 (Slot,
    // обязателен при изменении Context Entries) | A(out_dci) | A(in_dci).
    // EP0 (A1) НЕ трогаем — не во флагах, контроллер его текущее
    // состояние не изменит.
    for (int d = 0; d < g_ctx_size / 4; d++) write_ctx_dword(inputctx(), 0, d, 0);
    // Биты 0 (Slot) и 1 (EP0) в Drop-флагах запрещены спекой — маскируем.
    write_ctx_dword(inputctx(), 0, 0, extra_drop_flags & ~0x3u);
    write_ctx_dword(inputctx(), 0, 1, (1u << 0) | (1u << out_dci) | (1u << in_dci));

    // Slot Context (ctx_index=1) — ПОЛНОСТЬЮ переписывается заново (раз A0
    // установлен), поэтому нужны ВСЕ поля, не только Context Entries —
    // иначе затрём Speed/Root Hub Port Number нулями (те же поля, что и
    // Шаг 7 писал для Address Device).
    for (int d = 0; d < g_ctx_size / 4; d++) write_ctx_dword(inputctx(), 1, d, 0);
    // Route String — см. подробный комментарий в step7_address_device()
    // (Milestone B3, живая находка) — та же логика, обязана совпадать с
    // тем, что было записано на Address Device, иначе Parameter Error.
    uint32_t route_string = dev.behind_hub ? dev.route_string_full : 0;
    write_ctx_dword(inputctx(), 1, 0, route_string | ((uint32_t)max_dci << 27) | ((port_speed & 0xF) << 20) | slot_ctx_mtt(dev, port_speed));
    write_ctx_dword(inputctx(), 1, 1, ((uint32_t)port << 16));
    write_ctx_dword(inputctx(), 1, 2, slot_ctx_tt(dev, port_speed)); // ноль для всех, кроме Full/Low Speed за хабом
    // dword2 (Parent Hub Slot ID/Port/TT Think Time) — НАЙДЕНО НА ЖИВОМ
    // ЖЕЛЕЗЕ (Milestone B3, см. тот же комментарий в step7_address_device()):
    // эти поля — TT-ассоциация, нужна только для FS/LS устройств за
    // хабом (не наш случай, только High-Speed) — остаётся 0, как и у
    // корневых устройств, дальше не пишем.

    // EP Context'ы bulk-эндпоинтов (ctx_index = DCI+1, тот же приём, что
    // EP0 в Шаге 7). EP Type: 2=Bulk OUT, 6=Bulk IN (см. xHCI Таблица 6.9).
    // CErr=3 — та же конвенция, что EP0 (Двадцать восьмая попытка).
    // Average TRB Length (dword4) — не нулевой, разумное значение —
    // MaxPacketSize (некоторые реализации ведут себя непредсказуемо при
    // первой передаче, если это поле осталось нулём).
    init_trb_ring(dev.bulkout_ring, bulkoutring_vaddr(idx), dev.bulkout_trring_paddr);
    init_trb_ring(dev.bulkin_ring, bulkinring_vaddr(idx), dev.bulkin_trring_paddr);
    auto write_bulk_ep = [&](uint8_t dci, uint32_t ep_type, uint16_t mps, uint8_t max_burst, uint64_t trring_dev_base) {
        int ctx_index = (int)dci + 1;
        for (int d = 0; d < g_ctx_size / 4; d++) write_ctx_dword(inputctx(), ctx_index, d, 0);
        write_ctx_dword(inputctx(), ctx_index, 1,
                         (3u << 1) /*CErr*/ | (ep_type << 3) | ((uint32_t)max_burst << 8) | ((uint32_t)mps << 16));
        write_ctx_dword(inputctx(), ctx_index, 2, (uint32_t)(trring_dev_base & 0xFFFFFFFFu) | 1u /*DCS*/);
        write_ctx_dword(inputctx(), ctx_index, 3, (uint32_t)(trring_dev_base >> 32));
        write_ctx_dword(inputctx(), ctx_index, 4, mps); // Average TRB Length
    };
    // Ошибка VL805 (ядро Raspberry Pi, XHCI_VLI_SS_BULK_OUT_BUG, включена
    // для этого контроллера всегда): пачки (burst) на трубе Bulk OUT к
    // SuperSpeed-накопителю, который сидит ЗА ХАБОМ, ломают передачу.
    // Эталон в этом случае просто обнуляет MaxBurst у ВСЕХ OUT-труб
    // накопителя. Живой отказ 2026-09-12: запись на Netac (SuperSpeed,
    // Bulk-Only, за хабом) не проходила вовсе — "bulk-передача не
    // завершилась за 1с" на первой же итерации.
    // link_speed == 4 — SuperSpeed: эталон ставит этот обход только для
    // него. Раньше условие было просто "за хабом" — шире эталона. Вреда
    // это не приносило (у HS/FS MaxBurst и так обязан быть нулём), но
    // условие должно совпадать с источником, иначе через год непонятно,
    // где обход, а где наша самодеятельность.
    uint8_t out_burst = (dev.behind_hub && dev.link_speed == 4) ? 0 : dev.bulk_eps.bulk_out_max_burst;
    // issuse.txt №57 — печатается ВСЕГДА, не под LOG_USB (тот же приём, что
    // у диагностики скорости в step8). Причина: 2026-11-08 после горячего
    // возврата хаба SS-накопитель перечислился как High Speed (PSIV=3), но
    // с SUPERSPEED'овым набором дескрипторов (bulk MPS 1024 и Endpoint
    // Companion), и плата встала ровно на этой команде. Фактический MPS,
    // уехавший в контекст, в логе отсутствовал — и гипотезу "в контекст
    // ушло 1024 при HS-линке, а xHCI допускает максимум 512" подтвердить
    // было нечем. Теперь есть чем: эти три значения решают вопрос за один
    // прогон. Валидации MPS по скорости в драйвере НЕТ НИГДЕ — если
    // гипотеза верна, кламп ставить здесь же.
    sys_puthex32(console_ep, "[USB]   DIAG bulk MPS OUT = ", dev.bulk_eps.bulk_out_mps);
    sys_puthex32(console_ep, "[USB]   DIAG bulk MPS IN = ", dev.bulk_eps.bulk_in_mps);
    sys_puthex32(console_ep, "[USB]   DIAG link_speed (4=SS, 3=HS, 1=FS) = ", dev.link_speed);
    write_bulk_ep(out_dci, 2 /*Bulk Out*/, dev.bulk_eps.bulk_out_mps, out_burst, dev.bulkout_ring.dev_base);
    write_bulk_ep(in_dci, 6 /*Bulk In*/, dev.bulk_eps.bulk_in_mps, dev.bulk_eps.bulk_in_max_burst, dev.bulkin_ring.dev_base);

    uint64_t cmd_paddr = enqueue_command_trb(to_dev_addr(g_inputctx_paddr), 0,
                                              trb_type(TRB_TYPE_CONFIGURE_ENDPOINT_CMD) | ((uint32_t)slot_id << 24));
    uint8_t completion_code = 0, ret_slot = 0;
    if (!wait_command_completion(console_ep, cmd_paddr, 500, completion_code, ret_slot)) {
        sys_puts(console_ep, "[USB] ОШИБКА: Configure Endpoint не завершился за 500мс.\n");
        return false;
    }
    if (completion_code != 1) {
        sys_puthex32(console_ep, "[USB] ОШИБКА: Configure Endpoint завершился с кодом ", completion_code);
        return false;
    }
    if (LOG_USB) sys_puts(console_ep, "[USB]   Bulk-эндпоинты активированы.\n");
    return true;
}

// Шаг 11 — SET_CONFIGURATION: control-transfer без Data Stage,
// wValue=bConfigurationValue (захвачен в Шаге 9).
static bool step11_set_configuration(seL4_CPtr console_ep, int idx, uint8_t slot_id) {
    driver_state_step(USB_STEP_SET_CONFIG); // пошаговый watchdog, см. common.h/UsbStep
    if (LOG_USB) sys_puts(console_ep, "[USB] Шаг 11: SET_CONFIGURATION.\n");
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   bConfigurationValue = ", g_usb_devices[idx].bulk_eps.config_value);
    // bmRequestType=0x00 (Host-to-Device|Standard|Device), bRequest=0x09.
    if (!ep0_control_no_data(console_ep, g_usb_devices[idx].ep0_ring, slot_id, 0x00, 0x09, g_usb_devices[idx].bulk_eps.config_value, 0)) {
        sys_puts(console_ep, "[USB] ОШИБКА: SET_CONFIGURATION не удался.\n");
        return false;
    }
    if (LOG_USB) sys_puts(console_ep, "[USB]   Устройство сконфигурировано, bulk-эндпоинты готовы к передачам.\n");
    return true;
}

// Необязательный HID-запрос класса без данных (SET_PROTOCOL(0), SET_IDLE(0))
// к интерфейсу клавиатуры. НЕ через ep0_control_no_data(): та на любой
// отказ печатает ОШИБКУ, повторяет запрос и ставит устройство в очередь на
// программное переподключение, а STALL на SET_IDLE — штатный ответ многих
// клавиатур (U-Boot результат не проверяет вовсе). Но STALL переводит EP0
// в Halted (xHCI 4.10.2.1), и следующий control-запрос на нём просто не
// исполнился бы — поэтому при любом отказе эндпоинт сразу восстанавливаем,
// тихо и без повтора.
// Индикаторы клавиатуры (CapsLock/NumLock/ScrollLock). HID требует для
// этого SET_REPORT — control-запрос класса С ДАННЫМИ (один байт битовой
// маски), а такого пути в драйвере не было вовсе: все control-OUT здесь
// были без данных. Отсюда и пункт issuse.txt №8 "индикаторы не горят".
//
// Структура ровно как у ep0_control_in_once, но Data Stage развёрнут в
// другую сторону: TRT=2 (OUT Data Stage), DIR=0 у данных и DIR=1 у
// статуса (он всегда противоположен данным, xHCI 6.4.1.2.2). Данные
// кладём в тот же ctrl-буфер устройства, что и все остальные
// control-запросы, — отдельный не нужен, одновременных запросов на EP0 у
// нас не бывает по построению.
//
// Возвращает false молча: не горящий индикатор — не причина ругаться в
// консоль, но эндпоинт после отказа обязан быть вылечен, иначе следующий
// запрос встанет за брошенными TRB.
static bool kbd_set_leds(seL4_CPtr console_ep, int idx, uint8_t slot_id) {
    UsbDeviceSlot &dev = g_usb_devices[idx];
    if (dev.kbd_dci == 0 || slot_id == 0) return false;
    volatile uint8_t *buf = ctrlbuf_vaddr(idx);
    buf[0] = (uint8_t)(dev.kbd_locks & (KBD_LOCK_NUM | KBD_LOCK_CAPS | KBD_LOCK_SCROLL));

    StepScope step_guard;
    // bmRequestType=0x21 (Host->Device|Class|Interface), bRequest=0x09
    // (SET_REPORT), wValue=(тип 0x02 Output << 8)|ID 0, wIndex=интерфейс,
    // wLength=1.
    uint64_t setup = 0x21ull | (0x09ull << 8) | ((uint64_t)0x0200u << 16)
                    | ((uint64_t)dev.kbd_if << 32) | (1ull << 48);
    ring_enqueue_trb(dev.ep0_ring, setup, 8u,
                      trb_type(TRB_TYPE_SETUP_STAGE) | (1u << 6) /*IDT*/ | (2u << 16) /*TRT=OUT Data Stage*/);
    uint64_t data_trb_addr = ring_enqueue_trb(dev.ep0_ring, to_dev_addr(dev.ctrl_buf_paddr), 1u,
                      trb_type(TRB_TYPE_DATA_STAGE) | (0u << 16) /*DIR=OUT*/ | TRB_IOC);
    uint64_t status_trb_addr = ring_enqueue_trb(dev.ep0_ring, 0, 0,
                      trb_type(TRB_TYPE_STATUS_STAGE) | (1u << 16) /*DIR=IN — противоположно данным*/ | TRB_IOC);
    uas_evt_cache_drop(data_trb_addr);
    uas_evt_cache_drop(status_trb_addr);
    driver_state_step(USB_STEP_EP0_DOORBELL);
    ring_endpoint_doorbell(slot_id, 1 /* DCI=1 — EP0 */);
    driver_state_step(USB_STEP_EP0_WAIT);

    uint8_t cc = 0; uint32_t residual = 0;
    if (!wait_transfer_completion(console_ep, data_trb_addr, 500, cc, residual) || (cc != 1 && cc != 13)) {
        recover_bulk_endpoint(console_ep, slot_id, 1, dev.ep0_ring);
        return false;
    }
    if (!wait_transfer_completion(console_ep, status_trb_addr, 500, cc, residual) || cc != 1) {
        recover_bulk_endpoint(console_ep, slot_id, 1, dev.ep0_ring);
        return false;
    }
    return true;
}

// Отправить индикаторы тем клавиатурам, у которых состояние замков
// изменилось. Зовётся из usb_int_recover_tick() — то есть в той же
// точке тика, где уже разрешены синхронные обращения к контроллеру
// (стейт-машина подключения простаивает, мы вне дренажа событий).
static void kbd_leds_flush(seL4_CPtr console_ep) {
    for (int idx = 0; idx < USB_MAX_DEVICES; idx++) {
        UsbDeviceSlot &dev = g_usb_devices[idx];
        if (!dev.in_use || !dev.kbd || !dev.kbd_leds_dirty) continue;
        dev.kbd_leds_dirty = false; // одна попытка на изменение: мигать нечем, если не вышло
        kbd_set_leds(console_ep, idx, dev.slot_id);
    }
}

static bool kbd_optional_request(seL4_CPtr console_ep, int idx, uint8_t slot_id, uint8_t bRequest) {
    UsbDeviceSlot &dev = g_usb_devices[idx];
    uint64_t setup = 0x21ull /*Host-to-Device|Class|Interface*/ | ((uint64_t)bRequest << 8)
                    | ((uint64_t)dev.kbd_if << 32); // wValue=0, wLength=0
    ring_enqueue_trb(dev.ep0_ring, setup, 8u,
                      trb_type(TRB_TYPE_SETUP_STAGE) | (1u << 6) /*IDT*/ | (0u << 16) /*TRT=No Data Stage*/);
    uint64_t status_trb_addr = ring_enqueue_trb(dev.ep0_ring, 0, 0,
                      trb_type(TRB_TYPE_STATUS_STAGE) | (1u << 16) /*DIR=IN*/ | TRB_IOC);
    uas_evt_cache_drop(status_trb_addr); // как во всех прочих постановках, см. uas_evt_cache_drop
    ring_endpoint_doorbell(slot_id, 1 /* DCI=1 — EP0 */);
    uint8_t cc = 0;
    uint32_t residual = 0;
    if (wait_transfer_completion(console_ep, status_trb_addr, 500, cc, residual) && cc == 1) return true;
    recover_bulk_endpoint(console_ep, slot_id, 1 /* DCI=1, EP0 */, dev.ep0_ring);
    return false;
}

// Настройка HID-клавиатуры: Configure Endpoint (Interrupt IN), затем
// SET_CONFIGURATION, SET_PROTOCOL(boot), SET_IDLE(0) и первая слушающая TRB.
// Порядок "сначала xHCI, потом устройство" — тот же, что у накопителя
// (step10 -> step11).
static bool step_kbd_configure(seL4_CPtr console_ep, int idx, uint8_t slot_id, int root_port, uint32_t port_speed) {
    UsbDeviceSlot &dev = g_usb_devices[idx];
    uint8_t epnum = dev.kbd_ep_addr & 0x0Fu;
    uint8_t dci = (uint8_t)(2u * epnum + 1u); // IN
    dev.kbd_dci = dci;

    // Интервал зависит от скорости (см. xhci_int_interval_field). Клавиатуры
    // почти всегда USB 1.x с bInterval около 10 мс, и формула High Speed
    // дала бы 64 мс опроса вместо 8, а boot-отчёт — это состояние, а не
    // событие: клавиша, нажатая и отпущенная между опросами, терялась бы.
    uint32_t interval_field = xhci_int_interval_field(dev.kbd_ep_interval, port_speed);
    // Клавиатуры просят опрос раз в 8 мс и чаще. Каждый такой опрос за
    // встроенным хабом — это пара split-транзакций через его TT, то есть
    // постоянная периодическая нагрузка на планировщик контроллера. Живая
    // находка 2026-09-12: именно она в паре с SuperSpeed-обменом за хабом
    // кладёт VL805. Ограничиваем снизу 16 мс (поле 7 = 2^7 * 125 мкс):
    // вдвое меньше split-транзакций, а на наборе это незаметно — автоповтор
    // и так идёт раз в 40 мс.
    if ((port_speed == 1 || port_speed == 2) && dev.behind_hub && interval_field < 7) interval_field = 7;
    uint16_t mps = dev.kbd_ep_mps ? dev.kbd_ep_mps : 8;

    // Input Context — как у хаба (step_hub_configure_slot), только без бита
    // Hub в Slot Context. Если клавиатура стоит за хабом, dword2 несёт поля
    // Transaction Translator (см. slot_ctx_tt); в корневом порту там ноль.
    uint32_t route_string = dev.behind_hub ? dev.route_string_full : 0;
    for (int i = 0; i < 3; i++) for (int d = 0; d < g_ctx_size / 4; d++) write_ctx_dword(inputctx(), i, d, 0);
    write_ctx_dword(inputctx(), 0, 1, (1u << 0) | (1u << dci)); // A0 (Slot) + A(dci)
    write_ctx_dword(inputctx(), 1, 0, route_string | ((uint32_t)dci << 27) | ((port_speed & 0xF) << 20)
                     | slot_ctx_mtt(dev, port_speed));
    write_ctx_dword(inputctx(), 1, 1, ((uint32_t)root_port << 16));
    write_ctx_dword(inputctx(), 1, 2, slot_ctx_tt(dev, port_speed)); // TT хаба, если клавиатура за ним

    init_trb_ring(dev.bulkin_ring, bulkinring_vaddr(idx), dev.bulkin_trring_paddr);
    int ctx_index = (int)dci + 1;
    for (int d = 0; d < g_ctx_size / 4; d++) write_ctx_dword(inputctx(), ctx_index, d, 0);
    write_ctx_dword(inputctx(), ctx_index, 0, interval_field << 16);
    write_ctx_dword(inputctx(), ctx_index, 1, (3u << 1) /*CErr*/ | (7u << 3) /*Interrupt In*/ | ((uint32_t)mps << 16));
    write_ctx_dword(inputctx(), ctx_index, 2, (uint32_t)(dev.bulkin_ring.dev_base & 0xFFFFFFFFu) | 1u /*DCS*/);
    write_ctx_dword(inputctx(), ctx_index, 3, (uint32_t)(dev.bulkin_ring.dev_base >> 32));
    // dword4: Max ESIT Payload [31:16] и Average TRB Length [15:0]. Для
    // периодического эндпоинта контроллер резервирует полосу по Max ESIT
    // Payload (байт за интервал обслуживания); Linux (xhci_endpoint_init)
    // кладёт в оба поля max_esit_payload = MaxPacketSize * (доп. транзакции
    // + 1), у клавиатуры это просто MaxPacketSize.
    write_ctx_dword(inputctx(), ctx_index, 4, ((uint32_t)mps << 16) | mps);

    uint64_t cmd_paddr = enqueue_command_trb(to_dev_addr(g_inputctx_paddr), 0,
                                              trb_type(TRB_TYPE_CONFIGURE_ENDPOINT_CMD) | ((uint32_t)slot_id << 24));
    uint8_t completion_code = 0, ret_slot = 0;
    if (!wait_command_completion(console_ep, cmd_paddr, 500, completion_code, ret_slot)) {
        sys_puts(console_ep, "[USB] клавиатура: Configure Endpoint не завершился за 500 мс\n");
        return false;
    }
    if (completion_code != 1) {
        sys_puthex32(console_ep, "[USB] клавиатура: Configure Endpoint завершился с кодом ", completion_code);
        return false;
    }
    if (!step11_set_configuration(console_ep, idx, slot_id)) return false;

    // SET_PROTOCOL(0 = boot) и SET_IDLE(0 = отчёт только при изменении).
    // Отказ ни того, ни другого не фатален: многие клавиатуры и так в boot-
    // режиме после сброса, а SET_IDLE часть из них отвергает STALL'ом. Тот
    // же принцип у U-Boot — он не проверяет результат ни одного из двух.
    // SET_IDLE(0), а не U-Boot'овские 40 мс: автоповтор ведём сами по
    // heartbeat (kbd_repeat_tick), и незачем получать 25 одинаковых
    // отчётов в секунду, пока клавиша зажата.
    if (!kbd_optional_request(console_ep, idx, slot_id, USB_HID_REQ_SET_PROTOCOL))
        sys_puts(console_ep, "[USB] клавиатура: SET_PROTOCOL отклонён — работаю с тем протоколом, что есть\n");
    kbd_optional_request(console_ep, idx, slot_id, USB_HID_REQ_SET_IDLE); // STALL здесь — норма

    kbd_enqueue_listen(idx);
    // Одна строка: где стоит и на какой скорости — по ней сразу видно,
    // сработал ли путь через Transaction Translator (за хабом, Low/Full).
    static const char *spd[5] = { "?", "Full", "Low", "High", "Super" };
    sys_puts(console_ep, "[USB] клавиатура подключена: ");
    sys_puts(console_ep, dev.behind_hub ? "за хабом (через TT), " : "в корневом порту, ");
    sys_puts(console_ep, spd[port_speed <= 4 ? port_speed : 0]);
    sys_puts(console_ep, " Speed\n");
    return true;
}

// Фаза 8 (df) — восстановление bulk-эндпоинта после ошибки/таймаута
// передачи. НАЙДЕНО НА ЖИВОМ ЖЕЛЕЗЕ: без этого после ПЕРВОГО же таймаута/
// ошибки ВСЕ последующие bulk-передачи на этот эндпоинт (даже отправка
// самого CBW) немедленно проваливались — устройство оставалось
// зависшим до перезагрузки, ни один следующий df не восстанавливался
// сам. Reset Endpoint (xHCI 6.4.3.9) снимает Halted-состояние
// эндпоинта; Set TR Dequeue Pointer (6.4.3.10), СРАЗУ следом — переводит
// аппаратный dequeue на ТЕКУЩУЮ программную позицию нашего кольца
// (ring.enqueue_idx/pcs), иначе контроллер продолжит ждать TRB там, где
// застрял. Best-effort: даже если сама команда вернёт не-успешный код
// (например, эндпоинт и не был реально Halted) — не фатально, исходная
// передача уже провалена в любом случае, хуже не станет.
static void recover_bulk_endpoint(seL4_CPtr console_ep, uint8_t slot_id, uint8_t dci, TrbRing &ring, uint32_t stream_id) {
    // Живой Device Context ДО восстановления — dword0 бит[2:0] = Endpoint
    // State (0=Disabled,1=Running,2=Halted,3=Stopped,4=Error). В Device
    // Context (в отличие от Input Context) префикса Input Control Context
    // нет — индекс контекста эндпоинта РАВЕН его DCI напрямую (Slot=0).
    // НЕ гейтим LOG_USB — первая попытка восстановления не сработала на
    // живом железе (см. ROADMAP.md/issuse.txt), это диагностический проход.
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG восстановление: EP dword0 ДО reset = ", read_ctx_dword(devctx_vaddr_for(slot_id), dci, 0));
    // USBSTS на таймауте показывал PCD=1 (Port Change Detect) — читаем
    // живой PORTSC КОРНЕВОГО порта этого устройства, чтобы понять,
    // реальный ли это дисконнект/link-событие, а не просто залипший,
    // никогда не сбрасываемый RW1C-бит с более раннего события. Slot
    // Context dword1 биты[23:16] (см. step7_address_device()/write_ctx_dword
    // (inputctx(), 1, 1, (port << 16)) — НЕ биты[15:8], это исправление
    // предыдущей попытки: там был байт из Max Exit Latency, не порт).
    {
        uint32_t root_port = (read_ctx_dword(devctx_vaddr_for(slot_id), 0, 1) >> 16) & 0xFFu;
        if (root_port >= 1) {
            uint32_t portsc = *reg32(g_op_base, XHCI_OP_PORTSC_BASE + (uintptr_t)(root_port - 1) * 0x10);
            if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG восстановление: корневой порт = ", root_port);
            if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG восстановление: PORTSC этого порта = ", portsc);
        }
    }

    // Reset Endpoint снимает ТОЛЬКО Halted. Если эндпоинт застрял, оставаясь
    // Running (живой отказ 2026-09-07: передача не завершилась за 1с, а
    // состояние труб 0x0101 — все Running), то и Reset Endpoint, и идущий
    // следом Set TR Dequeue Pointer завершатся Context State Error и НЕ
    // сделают ничего: Set TR Dequeue по спеке (xHCI 4.6.10) требует
    // состояния Stopped или Error. Поэтому не-Halted эндпоинт сначала
    // ЯВНО останавливаем командой Stop Endpoint (6.4.3.6) — иначе первый
    // же таймаут отравляет все последующие передачи на этой трубе.
    {
        uint32_t ep_state = read_ctx_dword(devctx_vaddr_for(slot_id), dci, 0) & 0x7u;
        if (ep_state != 2 /*Halted*/ && ep_state != 3 /*Stopped*/) {
            uint64_t stop_paddr = enqueue_command_trb(0, 0,
                trb_type(TRB_TYPE_STOP_ENDPOINT_CMD) | ((uint32_t)dci << 16) | ((uint32_t)slot_id << 24));
            uint8_t scc = 0, sslot = 0;
            if (!wait_command_completion(console_ep, stop_paddr, 500, scc, sslot)) {
                sys_puts(console_ep, "[USB]   DIAG восстановление: Stop Endpoint не завершился за 500мс.\n");
            } else {
                sys_puthex32(console_ep, "[USB]   DIAG восстановление: Stop Endpoint код завершения = ", scc);
            }
        }
    }

    uint64_t cmd_paddr = enqueue_command_trb(0, 0,
        trb_type(TRB_TYPE_RESET_ENDPOINT_CMD) | ((uint32_t)dci << 16) | ((uint32_t)slot_id << 24));
    uint8_t cc = 0, ret_slot = 0;
    if (!wait_command_completion(console_ep, cmd_paddr, 500, cc, ret_slot)) {
        if (LOG_USB) sys_puts(console_ep, "[USB]   DIAG восстановление: Reset Endpoint не завершился за 500мс.\n");
        return;
    }
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG восстановление: Reset Endpoint код завершения = ", cc);
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG восстановление: EP dword0 после Reset Endpoint = ", read_ctx_dword(devctx_vaddr_for(slot_id), dci, 0));

    uint64_t deq_addr = ring.dev_base + (uint64_t)ring.enqueue_idx * 16;
    // Биты[3:1] — Stream Context Type: 0 для обычного эндпоинта, 1
    // (Primary Transfer Ring) для входа линейного массива потоков.
    // Сам номер потока едет в поле status команды, биты[31:16]
    // (xHCI 6.4.3.10).
    uint64_t param = (deq_addr & ~0xFull) | (stream_id ? (1ull << 1) : 0ull) | (ring.pcs & 1u);
    uint64_t cmd2_paddr = enqueue_command_trb(param, stream_id << 16,
        trb_type(TRB_TYPE_SET_TR_DEQUEUE_CMD) | ((uint32_t)dci << 16) | ((uint32_t)slot_id << 24));
    if (!wait_command_completion(console_ep, cmd2_paddr, 500, cc, ret_slot)) {
        if (LOG_USB) sys_puts(console_ep, "[USB]   DIAG восстановление: Set TR Dequeue Pointer не завершился за 500мс.\n");
        return;
    }
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG восстановление: Set TR Dequeue Pointer код завершения = ", cc);
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG восстановление: EP dword0 после Set TR Dequeue = ", read_ctx_dword(devctx_vaddr_for(slot_id), dci, 0));
}

// Milestone 5 (закрытие Фазы 14, см. ROADMAP.md/план) — одна bulk-передача
// (Normal TRB) + ожидание её Transfer Event. ring — bulkout_ring или
// bulkin_ring вызывающего устройства (g_usb_devices[idx].*), dci —
// соответствующий доорбелл-таргет (bulk_out_dci/bulk_in_dci, вычислены в
// Шаге 10). ISP — тот же приём, что Data Stage у control-transfer'ов:
// получаем событие даже на short packet.
// defer_recovery — НЕ восстанавливать эндпоинт самому на отказе, оставить
// это вызывающему. Нужно ровно для одного: recover_bulk_endpoint() делает
// Set TR Dequeue на наш enqueue_idx и тем самым ЗАТИРАЕТ то состояние, ради
// чтения которого мы и разбираемся (живая ошибка диагностики 2026-09-07:
// указатель в Stream Context совпал с enqueue_idx, и это было принято за
// "контроллер всё дочитал", хотя туда только что записали мы сами).
// Постановка TD в кольцо + доорбелл, БЕЗ ожидания. Выделена из
// bulk_transfer(), чтобы фазу данных UAS можно было поставить в поток ДО
// отправки Command IU — именно такой порядок у эталона (uas_submit_urbs:
// сперва sense URB, затем data URB'ы, и только потом cmd URB). Иначе есть
// окно, в котором устройство уже получило команду и просит поток, а TRB в
// этом потоке ещё нет.
static uint64_t bulk_enqueue_td(TrbRing &ring, uint8_t slot_id, uint8_t dci,
                                 uint64_t buffer_paddr, uint32_t length,
                                 uint32_t stream_id, uint16_t mps, uint32_t &pieces_out) {
    uint64_t trb_addr = 0;
    uint32_t pieces = 0;
    uint64_t pa = buffer_paddr;
    uint32_t left = length;
    while (left > 0) {
        uint32_t to_boundary = (uint32_t)(0x10000u - (uint32_t)(pa & 0xFFFFu));
        uint32_t piece = left < to_boundary ? left : to_boundary;
        bool last = (piece == left);
        uint32_t ctrl = trb_type(TRB_TYPE_NORMAL) | (1u << 2) /*ISP*/;
        ctrl |= last ? TRB_IOC : TRB_CH;
        // TD Size (биты[21:17]) — сколько ПАКЕТОВ остаётся после этого TRB;
        // формула из xhci_td_remainder() ядра Linux для xHCI 1.x, потолок 31.
        uint32_t td_size = 0;
        if (!last && mps != 0) {
            uint32_t total_packets = (length + mps - 1u) / mps;
            uint32_t done_packets  = ((length - left) + piece) / mps;
            uint32_t rem = total_packets > done_packets ? total_packets - done_packets : 0u;
            td_size = rem > 31u ? 31u : rem;
        }
        uint64_t a = ring_enqueue_trb(ring, to_dev_addr(pa), piece | (td_size << 17), ctrl);
        if (last) trb_addr = a; // событие придёт на ПОСЛЕДНИЙ TRB цепочки
        pieces++;
        pa += piece;
        left -= piece;
    }
    ring_endpoint_doorbell(slot_id, dci, stream_id);
    pieces_out = pieces;
    return trb_addr;
}

// Объявлена ниже (рядом с кэшем событий UAS): ожидание TRB, которое сперва
// смотрит в кэш уже разобранных событий, а потом идёт в кольцо.
static bool uas_wait_trb(seL4_CPtr console_ep, uint64_t trb_addr, uint32_t timeout_ms,
                          uint8_t &cc, uint32_t &res);

// Ожидание TD, поставленного заранее через bulk_enqueue_td(). Диагностика
// и трактовка кодов завершения — те же, что у bulk_transfer().
static bool bulk_wait_td(seL4_CPtr console_ep, uint8_t slot_id, TrbRing &ring, uint8_t dci,
                          uint64_t trb_addr, uint32_t length, uint32_t &actual_length,
                          uint32_t stream_id, uint32_t pieces, uint16_t mps, bool defer_recovery) {
    uint8_t cc = 0;
    uint32_t residual = 0;
    if (!uas_wait_trb(console_ep, trb_addr, USB_BULK_TIMEOUT_MS, cc, residual)) {
        sys_puts(console_ep, "[USB] ОШИБКА: bulk-передача не уложилась в таймаут.\n");
        sys_puthex32(console_ep, "[USB]   звеньев в цепочке TRB / MaxPacketSize = ", (pieces << 16) | mps);
        dump_event_ring_tail(console_ep, trb_addr);
        if (!defer_recovery) recover_bulk_endpoint(console_ep, slot_id, dci, ring, stream_id);
        return false;
    }
    if (cc != 1 && cc != 13) { // 13 = Short Packet, не ошибка
        sys_puthex32(console_ep, "[USB] ОШИБКА: bulk-передача завершилась с кодом ", cc);
        if (!defer_recovery) recover_bulk_endpoint(console_ep, slot_id, dci, ring, stream_id);
        return false;
    }
    actual_length = length - residual;
    return true;
}

static bool bulk_transfer(seL4_CPtr console_ep, uint8_t slot_id, TrbRing &ring, uint8_t dci,
                           uint64_t buffer_paddr, uint32_t length, uint32_t &actual_length,
                           uint32_t stream_id = 0, bool defer_recovery = false,
                           uint16_t mps = 512) {
    // Передача больше 64 КБ раскладывается в ЦЕПОЧКУ TRB одного TD.
    //
    // Почему нельзя одним TRB: буфер одного TRB не может пересекать границу
    // 64 КБ (требование xHCI; на этом уже вставали — контроллер молча
    // замирал). Поэтому режем по границам 64 КБ и связываем куски битом
    // Chain: для устройства это ОДНА передача, событие придёт одно, на
    // последнем TRB. Так же это делает Linux для больших запросов.
    //
    // Зачем: при 64 КБ на команду мы платим полную задержку записи флешки
    // на каждой команде и ничего не перекрываем — замер дал 10.36 мс на
    // команду, то есть 6.3 МБ/с при паспортных 16. Крупные команды эту
    // задержку амортизируют.
    uint32_t pieces = 0; // сколько звеньев вышло в цепочке — печатается на отказе
    uint64_t trb_addr = bulk_enqueue_td(ring, slot_id, dci, buffer_paddr, length, stream_id, mps, pieces);

    uint8_t cc = 0;
    uint32_t residual = 0;
    if (!wait_transfer_completion(console_ep, trb_addr, USB_BULK_TIMEOUT_MS, cc, residual)) {
        sys_puts(console_ep, "[USB] ОШИБКА: bulk-передача не уложилась в таймаут.\n");
        // Число звеньев решает судьбу версии про TD Size: у одиночного TRB
        // это поле обязано быть нулём в любом случае, и тогда оно ни при чём.
        sys_puthex32(console_ep, "[USB]   звеньев в цепочке TRB / MaxPacketSize = ",
                     (pieces << 16) | mps);
        dump_event_ring_tail(console_ep, trb_addr);
        if (!defer_recovery) recover_bulk_endpoint(console_ep, slot_id, dci, ring, stream_id);
        return false;
    }
    if (cc != 1 && cc != 13) { // 13 = Short Packet, не ошибка
        sys_puthex32(console_ep, "[USB] ОШИБКА: bulk-передача завершилась с кодом ", cc);
        if (!defer_recovery) recover_bulk_endpoint(console_ep, slot_id, dci, ring, stream_id);
        return false;
    }
    actual_length = length - residual;
    return true;
}

// ===================== UAS (USB Attached SCSI) =====================
//
// Зачем: Bulk-Only Transport держит РОВНО ОДНУ команду в полёте и гоняет
// её по двум трубам (OUT: CBW и данные записи, IN: данные чтения и CSW).
// UAS разводит четыре независимых конвейера — команда, статус, данные-IN,
// данные-OUT — и помечает каждую команду тегом, так что статус приходит
// по своей трубе и не занимает трубу данных.
//
// Раскладка Information Unit'ов — калька include/linux/usb/uas.h ядра
// Linux (struct command_iu / struct sense_iu). Поля tag / status_qual /
// len — BIG-endian (__be16), в отличие от little-endian CBW/CSW у BOT.
constexpr uint8_t UAS_IU_ID_COMMAND     = 0x01;
constexpr uint8_t UAS_IU_ID_STATUS      = 0x03;
constexpr uint8_t UAS_IU_ID_RESPONSE    = 0x04;
constexpr uint8_t UAS_IU_ID_READ_READY  = 0x06;
constexpr uint8_t UAS_IU_ID_WRITE_READY = 0x07;
constexpr uint8_t UAS_TASK_ATTR_SIMPLE  = 0x00; // UAS_SIMPLE_TAG в uas.h
constexpr uint32_t UAS_CMD_IU_LEN = 32;         // 4 (заголовок) + 4 + 8 (LUN) + 16 (CDB)

// Ставит ОДИН приёмный буфер на трубу статуса и звонит в её звонок.
// Буферы ставятся по одному, а не пачкой заранее: устройство законно
// может ответить сразу Sense IU вместо Ready IU (например CHECK
// CONDITION ещё до передачи данных), и лишний заранее поставленный TRB
// остался бы висеть в кольце и перехватил бы ответ СЛЕДУЮЩЕЙ команды.
// Опоздать при этом нельзя: bulk IN — труба, которую опрашивает хост,
// устройство физически не может прислать данные, пока в кольце нет TRB.
// Ожидание TRB для UAS: сперва смотрим кэш (событие могло прийти и быть
// разобрано, пока мы ждали другой TRB — типично для трубы статуса,
// взведённой на время фазы данных), и только потом идём в кольцо.
// Неблокирующая проверка: пришло ли событие этого TRB прямо сейчас.
// В отличие от try_check_transfer_complete() чужие Transfer Event'ы не
// выбрасывает, а складывает в кэш — иначе опрос трубы статуса съедал бы
// событие фазы данных.
static bool uas_poll_trb(uint64_t trb_addr, uint8_t &cc, uint32_t &res) {
    if (uas_evt_cache_take(trb_addr, cc, res)) return true;
    bool found = false;
    Trb ev;
    int drained = 0;
    ErdpBatch erdp_batch;
    while (dequeue_event_trb(ev)) {
        erdp_batch.consumed(); // issuse.txt №76: пачкой, не на каждое событие
        uint32_t type = (ev.control & TRB_TYPE_MASK) >> TRB_TYPE_SHIFT;
        if (type == TRB_TYPE_TRANSFER_EVENT) {
            if (!found && ev.parameter == trb_addr) {
                cc = (uint8_t)(ev.status >> 24);
                res = ev.status & 0xFFFFFFu;
                found = true;
            } else {
                uas_evt_cache_put(ev.parameter, (uint8_t)(ev.status >> 24), ev.status & 0xFFFFFFu);
            }
        } else if (type == TRB_TYPE_PORT_STATUS_CHANGE_EVENT) {
            note_port_status_change(ev);
        }
        if (++drained >= EVT_RING_DRAIN_SANITY_CAP) break;
    }
    return found;
}

static bool uas_wait_trb(seL4_CPtr console_ep, uint64_t trb_addr, uint32_t timeout_ms,
                          uint8_t &cc, uint32_t &res) {
    if (uas_evt_cache_take(trb_addr, cc, res)) return true;
    return wait_transfer_completion(console_ep, trb_addr, timeout_ms, cc, res);
}

static uint64_t uas_arm_status(int idx, uint8_t slot_id, int buf_slot) {
    UsbDeviceSlot &dev = g_usb_devices[idx];
    uint64_t a = ring_enqueue_trb(dev.uas_status_ring,
        to_dev_addr(dev.cbw_csw_paddr + UAS_SENSE_IU_OFFSET + (uint64_t)buf_slot * UAS_SENSE_IU_STRIDE),
        UAS_SENSE_IU_STRIDE,
        trb_type(TRB_TYPE_NORMAL) | (1u << 2) /*ISP — событие и на коротком пакете*/ | TRB_IOC);
    ring_endpoint_doorbell(slot_id, dev.uas_status_dci, dev.uas_use_streams ? UAS_STREAM_ID : 0u);
    return a;
}

// Полное восстановление всех четырёх труб после сбоя обмена: иначе на
// трубе статуса остаётся висеть неотработанный приёмный TRB, и ответ
// следующей команды уедет в чужой буфер.
// Живое состояние всех четырёх труб из Device Context. dword0 биты[2:0]:
// 0=Disabled, 1=Running, 2=Halted, 3=Stopped, 4=Error (xHCI 6.2.3). В
// Device Context (в отличие от Input Context) индекс контекста РАВЕН DCI.
// Печатается на КАЖДОМ отказе обмена: код завершения говорит, что пошло
// не так на шине, а это — во что превратился сам эндпоинт.
static void uas_dump_ep_states(seL4_CPtr console_ep, int idx, uint8_t slot_id) {
    UsbDeviceSlot &dev = g_usb_devices[idx];
    volatile uint32_t *dc = devctx_vaddr_for(slot_id);
    sys_puthex32(console_ep, "[USB]   UAS состояние труб cmd/status = ",
                 ((read_ctx_dword(dc, dev.uas_cmd_dci, 0) & 0x7u) << 8)
                 | (read_ctx_dword(dc, dev.uas_status_dci, 0) & 0x7u));
    sys_puthex32(console_ep, "[USB]   UAS состояние труб data-in/data-out = ",
                 ((read_ctx_dword(dc, dev.bulk_in_dci, 0) & 0x7u) << 8)
                 | (read_ctx_dword(dc, dev.bulk_out_dci, 0) & 0x7u));
}

static void uas_recover_all_pipes(seL4_CPtr console_ep, int idx, uint8_t slot_id) {
    UsbDeviceSlot &dev = g_usb_devices[idx];
    uas_evt_cache_clear(); // события отменённых передач больше не относятся ни к чему
    recover_bulk_endpoint(console_ep, slot_id, dev.uas_cmd_dci, dev.uas_cmd_ring);
    recover_bulk_endpoint(console_ep, slot_id, dev.uas_status_dci, dev.uas_status_ring,
                          dev.uas_use_streams ? UAS_STREAM_ID : 0u);
}

// Один SCSI-обмен по UAS. Порядок «сначала Ready IU от устройства, потом
// данные» — не наша выдумка: в эталонной реализации
// (drivers/usb/storage/uas.c) при use_streams == 0 URB'ы данных
// отправляются ИЗ обработчика IU_ID_READ_READY / IU_ID_WRITE_READY в
// uas_stat_cmplt(). Bulk streams (единственный способ отправить данные,
// не дожидаясь Ready) нужны только на SuperSpeed; там же в uas.c для
// скорости ниже SuperSpeed выставляется use_streams = 0 и глубина 32.
// Мы идём тем же путём без streams — он работает на любой скорости.
static bool uas_scsi_command(seL4_CPtr console_ep, int idx, uint8_t slot_id, const uint8_t *cdb, uint8_t cdb_len,
                              bool data_dir_in, uint64_t data_paddr, uint32_t data_len,
                              uint32_t &actual_data_len, uint8_t &scsi_status) {
    driver_state_step(USB_STEP_SCSI_COMMAND); // пошаговый watchdog, см. common.h/UsbStep
    UsbDeviceSlot &dev = g_usb_devices[idx];
    actual_data_len = 0;
    scsi_status = 0xFFu;
    // Слоты колец переиспользуются по кругу, поэтому кэш событий не должен
    // переживать команду: иначе адрес TRB из прошлой команды совпал бы с
    // адресом нового TRB в том же слоте.
    uas_evt_cache_clear();

    // В режиме потоков тег команды ОБЯЗАН совпадать со Stream ID: именно
    // по нему устройство адресует ответные передачи (в эталоне —
    // urb->stream_id = cmdinfo->uas_tag). При глубине очереди 1 занят
    // единственный поток, поэтому тег всегда UAS_STREAM_ID.
    uint16_t tag = dev.uas_use_streams ? (uint16_t)UAS_STREAM_ID : dev.uas_next_tag++;
    if (dev.uas_next_tag > UAS_MAX_TAGS) dev.uas_next_tag = 1;

    // --- Command IU ---
    volatile uint8_t *iu = uas_cmd_iu_vaddr(idx, 0);
    for (uint32_t i = 0; i < UAS_CMD_IU_LEN; i++) iu[i] = 0;
    iu[0] = UAS_IU_ID_COMMAND;
    iu[2] = (uint8_t)(tag >> 8); iu[3] = (uint8_t)tag; // big-endian
    iu[4] = UAS_TASK_ATTR_SIMPLE;
    iu[6] = 0;   // ADDITIONAL CDB LENGTH — 0 при CDB <= 16 байт (в uas.c: ALIGN(cmd_len-16,4))
    // iu[8..15] — LUN; int_to_scsilun(0) даёт восемь нулей, уже обнулено выше.
    for (int i = 0; i < cdb_len && i < 16; i++) iu[16 + i] = cdb[i];

    // Приёмный буфер под ПЕРВЫЙ ответ ставим ДО отправки команды — тот же
    // порядок, что uas_submit_urbs() в Linux (sense URB раньше cmd URB).
    uint64_t stat_trb = uas_arm_status(idx, slot_id, 0);

    // ...и в потоковом режиме ТУДА ЖЕ, до команды, ставим TD данных.
    // Эталон отправляет URB'ы именно в порядке статус -> данные -> команда
    // (uas_submit_urbs). Прежний порядок (команда, дождались её, потом
    // данные) оставлял окно: устройство уже получило команду и просит
    // поток, а TRB в этом потоке ещё нет. Живой отказ 2026-09-07 —
    // передача вставала, не добрав ровно один burst, при полностью
    // исправном (Running) эндпоинте и без единого события.
    uint64_t data_trb = 0;
    uint32_t data_pieces = 0;
    uint16_t data_mps = data_dir_in ? dev.uas.in_mps : dev.uas.out_mps;
    if (data_len > 0 && dev.uas_use_streams) {
        TrbRing &dr = data_dir_in ? dev.bulkin_ring : dev.bulkout_ring;
        uint8_t ddci = data_dir_in ? dev.bulk_in_dci : dev.bulk_out_dci;
        data_trb = bulk_enqueue_td(dr, slot_id, ddci, data_paddr, data_len,
                                    UAS_STREAM_ID, data_mps, data_pieces);
    }

    uint64_t t_phase = read_cntvct();
    uint64_t cmd_trb = ring_enqueue_trb(dev.uas_cmd_ring, to_dev_addr(dev.cbw_csw_paddr + UAS_CMD_IU_OFFSET),
                                        UAS_CMD_IU_LEN, trb_type(TRB_TYPE_NORMAL) | TRB_IOC);
    ring_endpoint_doorbell(slot_id, dev.uas_cmd_dci);
    uint8_t cc = 0; uint32_t residual = 0;
    cc = 0xFFu; residual = 0xFFFFFFFFu; // 0xFF = события не было вовсе (иначе печатался бы код прошлой фазы)
    if (!uas_wait_trb(console_ep, cmd_trb, USB_BULK_TIMEOUT_MS, cc, residual) || (cc != 1 && cc != 13)) {
        sys_puthex32(console_ep, "[USB] ОШИБКА UAS: Command IU не ушёл, код завершения ", cc);
        uas_dump_ep_states(console_ep, idx, slot_id);
        uas_recover_all_pipes(console_ep, idx, slot_id);
        return false;
    }
    g_scsi_us_cbw += scsi_us_since(t_phase); // фаза 1: команда (аналог CBW у BOT)

    // --- фаза данных ---
    //
    // РАЗВИЛКА ПО РЕЖИМУ, и она принципиальная. Read Ready / Write Ready
    // IU — механизм ТОЛЬКО не-потокового режима: без Stream ID устройству
    // больше нечем связать пакет данных с командой, поэтому оно сначала
    // отдельным IU разрешает передачу. В потоковом режиме связь даёт сам
    // Stream ID, и Ready IU не присылается ВООБЩЕ — данные отправляются
    // вместе с командой. В эталоне это одна строка в uas_queuecommand_lck:
    //     if (!devinfo->use_streams)
    //         cmdinfo->state &= ~(SUBMIT_DATA_IN_URB | SUBMIT_DATA_OUT_URB);
    // то есть флаги отправки данных снимаются ТОЛЬКО без потоков.
    //
    // Живой отказ 2026-09-07: в потоковом режиме я всё равно ждал Ready IU
    // — таймаут, тег оставался занятым на устройстве, и следующая команда
    // получала Response IU с кодом 0x0a (RC_OVERLAPPED_TAG).
    t_phase = read_cntvct();
    int sense_buf = 0; // куда придёт ИТОГОВЫЙ Sense IU
    if (data_len > 0 && !dev.uas_use_streams) {
        cc = 0xFFu; residual = 0xFFFFFFFFu; // 0xFF = события не было вовсе (иначе печатался бы код прошлой фазы)
        if (!uas_wait_trb(console_ep, stat_trb, USB_BULK_TIMEOUT_MS, cc, residual) || (cc != 1 && cc != 13)) {
            sys_puthex32(console_ep, "[USB] ОШИБКА UAS: не дождался Ready IU, код завершения ", cc);
            // Сколько байт устройство всё-таки успело отдать (запрошено
            // UAS_SENSE_IU_STRIDE) и первые байты буфера — даже частичный
            // ответ отличает "труба мертва" от "ответ пришёл, но кривой".
            sys_puthex32(console_ep, "[USB]   UAS: остаток невыбранного буфера = ", residual);
            {
                volatile uint8_t *st = uas_sense_iu_vaddr(idx, 0);
                sys_puthex32(console_ep, "[USB]   UAS: первые 4 байта буфера статуса = ",
                             ((uint32_t)st[0] << 24) | ((uint32_t)st[1] << 16) | ((uint32_t)st[2] << 8) | st[3]);
            }
            uas_dump_ep_states(console_ep, idx, slot_id);
            uas_recover_all_pipes(console_ep, idx, slot_id);
            return false;
        }
        volatile uint8_t *st = uas_sense_iu_vaddr(idx, 0);
        uint8_t iu_id = st[0];
        uint16_t rtag = ((uint16_t)st[2] << 8) | st[3];
        uint8_t expect = data_dir_in ? UAS_IU_ID_READ_READY : UAS_IU_ID_WRITE_READY;
        if (iu_id == UAS_IU_ID_STATUS) {
            // Законный исход: устройство отказало команде ещё до данных
            // (CHECK CONDITION и т.п.) — Ready IU не будет вовсе.
            scsi_status = st[6];
            if (rtag != tag) {
                sys_puthex32(console_ep, "[USB] ОШИБКА UAS: тег Sense IU не совпал с тегом команды, тег = ", rtag);
                uas_recover_all_pipes(console_ep, idx, slot_id);
                return false;
            }
            g_scsi_cmds++;
            return true; // транспорт отработал; ненулевой scsi_status разбирает вызывающий
        }
        if (iu_id != expect) {
            if (iu_id == UAS_IU_ID_RESPONSE) {
                sys_puthex32(console_ep, "[USB] ОШИБКА UAS: устройство отвергло команду, Response IU код = ", st[7]);
            } else {
                sys_puthex32(console_ep, "[USB] ОШИБКА UAS: по трубе статуса пришёл неожиданный IU, id = ", iu_id);
            }
            uas_recover_all_pipes(console_ep, idx, slot_id);
            return false;
        }
        if (rtag != tag) {
            sys_puthex32(console_ep, "[USB] ОШИБКА UAS: тег Ready IU не совпал с тегом команды, тег = ", rtag);
            uas_recover_all_pipes(console_ep, idx, slot_id);
            return false;
        }
        // Не-потоковый режим: первый приёмный буфер израсходован на Ready
        // IU, под итоговый Sense IU нужен следующий. Ставим его ДО
        // передачи данных — он «взводится» на время всей передачи.
        sense_buf = 1;
        stat_trb = uas_arm_status(idx, slot_id, sense_buf);
    }
    // Потоковый режим: устройство МОГЛО ответить по трубе статуса ещё до
    // фазы данных — например, отвергнуть команду Response IU. Тогда
    // данные ему уже не нужны, и слепая отправка 128 КБ в трубу
    // заканчивается таймаутом (живой отказ 2026-09-07 на 6554-й команде).
    // В эталоне это делается само собой: uas_stat_cmplt() на Response IU
    // отменяет передачи данных. Здесь — явная неблокирующая проверка.
    if (data_len > 0 && dev.uas_use_streams) {
        uint8_t pcc = 0; uint32_t pres = 0;
        if (uas_poll_trb(stat_trb, pcc, pres)) {
            volatile uint8_t *st = uas_sense_iu_vaddr(idx, sense_buf);
            uint8_t iu_id = st[0];
            sys_puthex32(console_ep, "[USB] UAS: труба статуса ответила ДО фазы данных, IU id = ", iu_id);
            if (iu_id == UAS_IU_ID_RESPONSE) {
                sys_puthex32(console_ep, "[USB]   UAS: Response IU код = ", st[7]);
            } else if (iu_id == UAS_IU_ID_STATUS) {
                scsi_status = st[6];
                sys_puthex32(console_ep, "[USB]   UAS: SCSI-статус = ", scsi_status);
            }
            // Данные не отправляем: устройство их уже не ждёт. Команда
            // считается неуспешной — вызывающий увидит нулевую длину.
            uas_dump_ep_states(console_ep, idx, slot_id);
            uas_recover_all_pipes(console_ep, idx, slot_id);
            return false;
        }
    }
    if (data_len > 0) {
        TrbRing &dring = data_dir_in ? dev.bulkin_ring : dev.bulkout_ring;
        uint8_t  ddci_ = data_dir_in ? dev.bulk_in_dci : dev.bulk_out_dci;
        bool ok;
        if (dev.uas_use_streams) {
            // TD уже стоит в потоке (см. выше) — осталось дождаться.
            ok = bulk_wait_td(console_ep, slot_id, dring, ddci_, data_trb, data_len, actual_data_len,
                               UAS_STREAM_ID, data_pieces, data_mps, /*defer_recovery=*/true);
        } else {
            ok = bulk_transfer(console_ep, slot_id, dring, ddci_, data_paddr, data_len, actual_data_len,
                                0u, /*defer_recovery=*/true, data_mps);
        }
        if (!ok) {
            sys_puts(console_ep, "[USB] ОШИБКА UAS: фаза данных не удалась.\n");
            sys_puthex64(console_ep, "[USB]   UAS: успешных команд до отказа = ", g_uas_cmds_ok);
            sys_puthex32(console_ep, "[USB]   UAS: длина передачи = ", data_len);
            {
                // Куда смотрит НАШ программный указатель кольца и куда —
                // аппаратный. Расхождение показывает, что контроллер встал,
                // а не что устройство молчит.
                TrbRing &dr = data_dir_in ? dev.bulkin_ring : dev.bulkout_ring;
                uint8_t ddci = data_dir_in ? dev.bulk_in_dci : dev.bulk_out_dci;
                sys_puthex32(console_ep, "[USB]   UAS: кольцо данных enqueue_idx/pcs = ",
                             ((uint32_t)dr.enqueue_idx << 8) | (dr.pcs & 1u));
                volatile uint32_t *dc = devctx_vaddr_for(slot_id);
                sys_puthex32(console_ep, "[USB]   UAS: EP dword0 трубы данных (ДО восстановления) = ", read_ctx_dword(dc, ddci, 0));
                sys_puthex32(console_ep, "[USB]   UAS: EP dword2 (указатель на массив потоков) = ", read_ctx_dword(dc, ddci, 2));
                // Живой Stream Context потока 1 этой трубы: биты[63:4] —
                // куда контроллер дочитал, бит0 — DCS.
                volatile uint32_t *sa = uas_streams_vaddr(idx, data_dir_in ? UAS_STREAM_ARRAY_DATA_IN_OFF
                                                                          : UAS_STREAM_ARRAY_DATA_OUT_OFF);
                // ДО восстановления: сюда ещё не писал наш Set TR Dequeue,
                // поэтому указатель показывает, докуда реально дочитал
                // контроллер. Сравнивать с адресом кольца + enqueue_idx*16.
                sys_puthex32(console_ep, "[USB]   UAS: Stream Context[1] dword0 (ДО восстановления) = ", sa[UAS_STREAM_ID * 4 + 0]);
                sys_puthex32(console_ep, "[USB]   UAS: Stream Context[1] dword2 = ", sa[UAS_STREAM_ID * 4 + 2]);
                sys_puthex64(console_ep, "[USB]   UAS: база кольца данных (device-адрес) = ", dr.dev_base);
                // Теперь, когда состояние прочитано, восстанавливаем трубу
                // данных — bulk_transfer это делать не стал (defer_recovery).
                recover_bulk_endpoint(console_ep, slot_id, ddci, dr,
                                      dev.uas_use_streams ? UAS_STREAM_ID : 0u);
            }
            uas_dump_ep_states(console_ep, idx, slot_id);
            uas_recover_all_pipes(console_ep, idx, slot_id);
            return false;
        }
    }
    { uint64_t d = scsi_us_since(t_phase); g_scsi_us_data += d;
      if (g_scsi_cur_is_read) { g_scsi_us_data_rd += d;
          if (g_scsi_cur_bytes >= 16384u) { g_scsi_big_rd_us += d; g_scsi_big_rd_bytes += g_scsi_cur_bytes; } }
      else g_scsi_us_data_wr += d; } // фаза 2 завершена
    g_scsi_bytes += data_len;

    // --- итоговый Sense IU ---
    // Таймаут больше, чем на остальных фазах: устройство может честно
    // «думать» уже ПОСЛЕ приёма данных (внутреннее программирование
    // флеш-памяти), и это не признак зависания.
    t_phase = read_cntvct();
    cc = 0xFFu; residual = 0xFFFFFFFFu; // 0xFF = события не было вовсе (иначе печатался бы код прошлой фазы)
    if (!uas_wait_trb(console_ep, stat_trb, 5000, cc, residual) || (cc != 1 && cc != 13)) {
        sys_puthex32(console_ep, "[USB] ОШИБКА UAS: не дождался Sense IU, код завершения ", cc);
        uas_dump_ep_states(console_ep, idx, slot_id);
        uas_recover_all_pipes(console_ep, idx, slot_id);
        return false;
    }
    {
        volatile uint8_t *st = uas_sense_iu_vaddr(idx, sense_buf);
        uint8_t iu_id = st[0];
        uint16_t rtag = ((uint16_t)st[2] << 8) | st[3];
        if (iu_id == UAS_IU_ID_RESPONSE) {
            sys_puthex32(console_ep, "[USB] ОШИБКА UAS: Response IU вместо Sense IU, код = ", st[7]);
            uas_recover_all_pipes(console_ep, idx, slot_id);
            return false;
        }
        if (iu_id != UAS_IU_ID_STATUS) {
            sys_puthex32(console_ep, "[USB] ОШИБКА UAS: вместо Sense IU пришёл id = ", iu_id);
            uas_recover_all_pipes(console_ep, idx, slot_id);
            return false;
        }
        if (rtag != tag) {
            // Тот же класс отказа, что несовпадение dCSWTag у BOT
            // (issuse.txt №13): ответ относится не к этой команде,
            // доверять его статусу нельзя.
            sys_puthex32(console_ep, "[USB] ОШИБКА UAS: тег Sense IU не совпал с тегом команды, тег = ", rtag);
            uas_recover_all_pipes(console_ep, idx, slot_id);
            return false;
        }
        scsi_status = st[6]; // SCSI STATUS, 0 = GOOD
        if (scsi_status != 0) {
            uint16_t sense_len = ((uint16_t)st[14] << 8) | st[15];
            sys_puthex32(console_ep, "[USB]   UAS: SCSI-статус не GOOD, статус = ", scsi_status);
            if (sense_len >= 14) {
                // Fixed-format sense data (SPC): [2] бит[3:0] = Sense Key,
                // [12] = ASC, [13] = ASCQ.
                sys_puthex32(console_ep, "[USB]   UAS: sense key/ASC/ASCQ = ",
                             ((uint32_t)(st[16 + 2] & 0x0Fu) << 16) | ((uint32_t)st[16 + 12] << 8) | st[16 + 13]);
            }
        }
    }
    g_scsi_us_csw += scsi_us_since(t_phase); // фаза 3: статус (аналог CSW у BOT)
    g_scsi_cmds++;
    g_uas_cmds_ok++;
    return true;
}

// Переключение накопителя в режим UAS: SET_INTERFACE на alt-setting
// UAS-интерфейса + Configure Endpoint уже на ЧЕТЫРЕ трубы вместо двух.
// Зовётся ПОСЛЕ Шага 11 (SET_CONFIGURATION): до него устройство ещё не в
// Configured-состоянии и SET_INTERFACE законно отвергается.
static bool step_uas_setup(seL4_CPtr console_ep, int idx, uint8_t slot_id, int port, uint32_t port_speed) {
    driver_state_step(USB_STEP_SET_CONFIG); // пошаговый watchdog, см. common.h/UsbStep
    UsbDeviceSlot &dev = g_usb_devices[idx];
    const UsbUasPipes &u = dev.uas;

    // DCI = 2*номер эндпоинта + (1 для IN), см. xHCI 4.5.1.
    uint8_t cmd_dci    = (uint8_t)(2u * (u.cmd_addr    & 0x0Fu));
    uint8_t status_dci = (uint8_t)(2u * (u.status_addr & 0x0Fu) + 1u);
    uint8_t in_dci     = (uint8_t)(2u * (u.in_addr     & 0x0Fu) + 1u);
    uint8_t out_dci    = (uint8_t)(2u * (u.out_addr    & 0x0Fu));
    uint8_t max_dci = cmd_dci;
    if (status_dci > max_dci) max_dci = status_dci;
    if (in_dci  > max_dci) max_dci = in_dci;
    if (out_dci > max_dci) max_dci = out_dci;

    // ПОРЯДОК ЗДЕСЬ ВАЖЕН И БЫЛ ОБРАТНЫМ — это и был отказ первого живого
    // прогона (труба статуса возвращала USB Transaction Error, следом
    // переставал отвечать и EP0). В эталоне (usb_set_interface(),
    // drivers/usb/core/message.c) управляющий запрос SET_INTERFACE идёт
    // ПОСЛЕ usb_hcd_alloc_bandwidth(), то есть после Configure Endpoint:
    // «usb3 hosts configure the interface in usb_hcd_alloc_bandwidth»
    // — контроллер обязан узнать о новых трубах ДО того, как устройство
    // на них переключится, иначе есть окно, где устройство уже на alt 1,
    // а у контроллера сконфигурированы трубы alt 0.
    init_trb_ring(dev.bulkout_ring,    bulkoutring_vaddr(idx),  dev.bulkout_trring_paddr);
    init_trb_ring(dev.bulkin_ring,     bulkinring_vaddr(idx),   dev.bulkin_trring_paddr);
    init_trb_ring(dev.uas_cmd_ring,    uas_cmdring_vaddr(idx),  dev.uas_cmdring_paddr);
    init_trb_ring(dev.uas_status_ring, uas_statring_vaddr(idx), dev.uas_statring_paddr);

    // Input Control Context: Add = A0 (Slot — обязателен, меняем Context
    // Entries) + все четыре трубы. Трубы данных перенастраиваются заново
    // вместе с остальными: их кольца только что переинициализированы, и
    // аппаратный dequeue-указатель обязан на это переинициализированное
    // начало и показывать.
    // Drop — эндпоинты ТЕКУЩЕЙ (Bulk-Only) alt-настройки: они сейчас в
    // Running-состоянии, а xHCI требует Drop+Add, чтобы переконфигурировать
    // не-Disabled эндпоинт. Ровно это делает usb_hcd_alloc_bandwidth():
    // «Drop all the endpoints in the current alt setting» -> «Add all the
    // endpoints in the new alt setting». Первый живой прогон ставил только
    // Add — контроллер команду принял (код 1), но трубы остались в
    // рассогласованном состоянии.
    uint32_t drop_flags = ((1u << dev.bulk_out_dci) | (1u << dev.bulk_in_dci)) & ~0x3u;
    for (int d = 0; d < g_ctx_size / 4; d++) write_ctx_dword(inputctx(), 0, d, 0);
    write_ctx_dword(inputctx(), 0, 0, drop_flags);
    write_ctx_dword(inputctx(), 0, 1, (1u << 0) | (1u << cmd_dci) | (1u << status_dci) | (1u << in_dci) | (1u << out_dci));

    // Slot Context переписывается ЦЕЛИКОМ (раз A0 установлен) — те же
    // поля и та же логика Route String, что в step10_configure_endpoints().
    for (int d = 0; d < g_ctx_size / 4; d++) write_ctx_dword(inputctx(), 1, d, 0);
    uint32_t route_string = dev.behind_hub ? dev.route_string_full : 0;
    write_ctx_dword(inputctx(), 1, 0, route_string | ((uint32_t)max_dci << 27) | ((port_speed & 0xF) << 20) | slot_ctx_mtt(dev, port_speed));
    write_ctx_dword(inputctx(), 1, 1, ((uint32_t)port << 16));
    write_ctx_dword(inputctx(), 1, 2, slot_ctx_tt(dev, port_speed)); // ноль для всех, кроме Full/Low Speed за хабом

    // Нужны ли bulk streams. Решает НЕ наше желание, а связка "скорость +
    // что объявило устройство": на SuperSpeed трубы статуса и данных
    // объявляют потоки, и без Stream ID устройство их обмен не
    // обслуживает (живой отказ 2026-09-07: труба статуса -> USB
    // Transaction Error -> Halted). Та же развилка в эталоне:
    // uas_configure_endpoints() ниже SuperSpeed ставит use_streams=0, на
    // SuperSpeed зовёт usb_alloc_streams() на три трубы (eps+1).
    bool want_streams = (port_speed >= 4) && (u.status_streams > 0 || u.in_streams > 0 || u.out_streams > 0);
    if (want_streams && g_max_psa_size < UAS_MAX_PSTREAMS) {
        // Тот же отказ, что в uas-detect.h: на SuperSpeed без потоков у
        // контроллера UAS не поднимают, а честно уходят на Bulk-Only.
        sys_puts(console_ep, "[USB] UAS: устройство требует bulk streams, а контроллер их не поддерживает — UAS не включаем.\n");
        return false;
    }
    dev.uas_use_streams = want_streams;
    if (LOG_USB) {
        sys_puthex32(console_ep, "[USB] UAS: потоки на трубах status/in/out (log2) = ",
                     ((uint32_t)u.status_streams << 16) | ((uint32_t)u.in_streams << 8) | u.out_streams);
    }
    if (LOG_USB) {
        sys_puthex32(console_ep, "[USB] UAS: режим потоков включён (1=да) = ", dev.uas_use_streams ? 1u : 0u);
    }

    // Stream Context Array трубы: линейный массив (LSA=1), адресуемый
    // Stream ID напрямую. Вход 0 зарезервирован спекой, вход UAS_STREAM_ID
    // указывает на кольцо этой трубы, остальные остаются нулевыми.
    auto build_stream_array = [&](uint32_t array_off, uint64_t trring_dev_base) -> uint64_t {
        volatile uint32_t *arr = uas_streams_vaddr(idx, array_off);
        for (uint32_t e = 0; e < UAS_STREAM_ARRAY_ENTRIES * 4; e++) arr[e] = 0;
        volatile uint32_t *sc = arr + UAS_STREAM_ID * 4;
        // dword0: биты[63:4] — TR Dequeue Pointer, биты[3:1] — Stream
        // Context Type (1 = Primary Transfer Ring), бит0 — DCS.
        sc[0] = (uint32_t)(trring_dev_base & 0xFFFFFFF0u) | (1u << 1) | 1u;
        sc[1] = (uint32_t)(trring_dev_base >> 32);
        return to_dev_addr(dev.uas_streams_paddr + array_off);
    };

    // stream_array_dev_base != 0 — эндпоинт потоковый: TR Dequeue Pointer
    // указывает не на кольцо, а на Stream Context Array, и в dword0
    // выставляются MaxPStreams и LSA (xHCI 6.2.3). DCS при MaxPStreams>0
    // не используется — он свой у каждого Stream Context.
    auto write_bulk_ep = [&](uint8_t dci, uint32_t ep_type, uint16_t mps, uint8_t max_burst,
                              uint64_t trring_dev_base, uint64_t stream_array_dev_base) {
        int ctx_index = (int)dci + 1;
        for (int d = 0; d < g_ctx_size / 4; d++) write_ctx_dword(inputctx(), ctx_index, d, 0);
        if (stream_array_dev_base) {
            write_ctx_dword(inputctx(), ctx_index, 0, (UAS_MAX_PSTREAMS << 10) | (1u << 15) /*LSA*/);
        }
        write_ctx_dword(inputctx(), ctx_index, 1,
                         (3u << 1) /*CErr*/ | (ep_type << 3) | ((uint32_t)max_burst << 8) | ((uint32_t)mps << 16));
        uint64_t deq = stream_array_dev_base ? stream_array_dev_base : trring_dev_base;
        write_ctx_dword(inputctx(), ctx_index, 2,
                         (uint32_t)(deq & 0xFFFFFFFFu) | (stream_array_dev_base ? 0u : 1u /*DCS*/));
        write_ctx_dword(inputctx(), ctx_index, 3, (uint32_t)(deq >> 32));
        write_ctx_dword(inputctx(), ctx_index, 4, mps); // Average TRB Length
    };
    uint64_t sa_out = 0, sa_in = 0, sa_status = 0;
    if (dev.uas_use_streams) {
        sa_out    = build_stream_array(UAS_STREAM_ARRAY_DATA_OUT_OFF, dev.bulkout_ring.dev_base);
        sa_in     = build_stream_array(UAS_STREAM_ARRAY_DATA_IN_OFF,  dev.bulkin_ring.dev_base);
        sa_status = build_stream_array(UAS_STREAM_ARRAY_STATUS_OFF,   dev.uas_status_ring.dev_base);
    }
    // Та же ошибка VL805, что в step10_configure_endpoints: у накопителя за
    // хабом обнуляем MaxBurst на ВСЕХ трубах OUT (данные и команды).
    // Условие то же, что в step10_configure_endpoints: за хабом И
    // SuperSpeed (link_speed == 4), как в эталоне.
    bool vli_out_bug = dev.behind_hub && dev.link_speed == 4;
    uint8_t uas_out_burst = vli_out_bug ? 0 : u.out_burst;
    uint8_t uas_cmd_burst = vli_out_bug ? 0 : u.cmd_burst;
    write_bulk_ep(out_dci,    2 /*Bulk Out*/, u.out_mps,    uas_out_burst, dev.bulkout_ring.dev_base,    sa_out);
    write_bulk_ep(in_dci,     6 /*Bulk In*/,  u.in_mps,     u.in_burst,     dev.bulkin_ring.dev_base,     sa_in);
    // Труба КОМАНД потоков не объявляет — всегда обычный эндпоинт.
    write_bulk_ep(cmd_dci,    2 /*Bulk Out*/, u.cmd_mps,    uas_cmd_burst, dev.uas_cmd_ring.dev_base,    0);
    write_bulk_ep(status_dci, 6 /*Bulk In*/,  u.status_mps, u.status_burst, dev.uas_status_ring.dev_base, sa_status);

    uint64_t cmd_paddr = enqueue_command_trb(to_dev_addr(g_inputctx_paddr), 0,
                                              trb_type(TRB_TYPE_CONFIGURE_ENDPOINT_CMD) | ((uint32_t)slot_id << 24));
    uint8_t completion_code = 0, ret_slot = 0;
    if (!wait_command_completion(console_ep, cmd_paddr, 500, completion_code, ret_slot)) {
        sys_puts(console_ep, "[USB] ОШИБКА UAS: Configure Endpoint не завершился за 500мс.\n");
        return false;
    }
    if (completion_code != 1) {
        sys_puthex32(console_ep, "[USB] ОШИБКА UAS: Configure Endpoint завершился с кодом ", completion_code);
        return false;
    }
    // Трубы приняты контроллером — с этого момента откат обязан сбрасывать
    // их Drop-флагами, даже если SET_INTERFACE ниже провалится.
    dev.uas_eps_configured = true;

    // ДИАГНОСТИКА: читаем ЖИВОЙ Device Context обратно. Код завершения 1 у
    // Configure Endpoint говорит только "команда принята"; реальное
    // состояние эндпоинта — dword0 биты[2:0] (0=Disabled, 1=Running,
    // 2=Halted, 3=Stopped, 4=Error). В Device Context индекс контекста
    // РАВЕН DCI (Input Control Context'а там нет), Slot Context = 0.
    {
        volatile uint32_t *dc = devctx_vaddr_for(slot_id);
        if (LOG_USB) {
            sys_puthex32(console_ep, "[USB] UAS DIAG: Slot Context dword0 = ", read_ctx_dword(dc, 0, 0));
        }
        if (LOG_USB) {
            sys_puthex32(console_ep, "[USB] UAS DIAG: EP dword0 data-out/data-in = ",
                         ((read_ctx_dword(dc, out_dci, 0) & 0x7u) << 8) | (read_ctx_dword(dc, in_dci, 0) & 0x7u));
        }
        if (LOG_USB) {
            sys_puthex32(console_ep, "[USB] UAS DIAG: EP dword0 status/cmd = ",
                         ((read_ctx_dword(dc, status_dci, 0) & 0x7u) << 8) | (read_ctx_dword(dc, cmd_dci, 0) & 0x7u));
        }
    }

    // И только теперь — сам управляющий запрос переключения интерфейса.
    if (LOG_USB) {
        sys_puthex32(console_ep, "[USB] UAS: SET_INTERFACE интерфейс/alt = ",
                     ((uint32_t)u.interface_num << 8) | u.alt_setting);
    }
    // bmRequestType=0x01 (Host-to-Device|Standard|Interface), bRequest=0x0B
    // (SET_INTERFACE), wValue=alt setting, wIndex=номер интерфейса.
    if (!ep0_control_no_data(console_ep, dev.ep0_ring, slot_id, 0x01, 0x0B, u.alt_setting, u.interface_num)) {
        sys_puts(console_ep, "[USB] ОШИБКА UAS: SET_INTERFACE не удался.\n");
        return false;
    }

    // Трубы ДАННЫХ у UAS — те же bulk IN/OUT, но номера эндпоинтов берутся
    // из UAS-дескрипторов, а не из Bulk-Only alt-setting'а: совпадение
    // адресов у конкретного накопителя ничего не гарантирует.
    dev.bulk_in_dci  = in_dci;
    dev.bulk_out_dci = out_dci;
    dev.uas_cmd_dci    = cmd_dci;
    dev.uas_status_dci = status_dci;
    dev.uas_next_tag = 1;
    dev.uas_active = true;
    // ДИАГНОСТИКА: спрашиваем У УСТРОЙСТВА, на какой alt-настройке оно
    // считает себя (GET_INTERFACE, bmRequestType=0x81
    // Device-to-Host|Standard|Interface, bRequest=0x0A, один байт ответа).
    // SET_INTERFACE выше вернул успех — но это ответ на управляющий
    // запрос, а не доказательство, что интерфейс реально переключился.
    {
        volatile uint8_t *cb = ctrlbuf_vaddr(idx);
        cb[0] = 0xEE; // заведомо невозможное значение — чтобы отличить "не записано"
        uint32_t got = 0;
        if (ep0_control_in(console_ep, dev.ep0_ring, slot_id, 0x81, 0x0A, 0, u.interface_num, 1,
                            dev.ctrl_buf_paddr, got)) {
            if (LOG_USB) {
                sys_puthex32(console_ep, "[USB] UAS DIAG: GET_INTERFACE вернул alt = ", cb[0]);
            }
        } else {
            if (LOG_USB) {
                sys_puts(console_ep, "[USB] UAS DIAG: GET_INTERFACE не удался.\n");
            }
        }
    }
    if (LOG_USB) {
        sys_puthex32(console_ep, "[USB] UAS: включён. DCI cmd/status = ", ((uint32_t)cmd_dci << 8) | status_dci);
    }
    if (LOG_USB) {
        sys_puthex32(console_ep, "[USB] UAS: DCI данных in/out = ", ((uint32_t)in_dci << 8) | out_dci);
    }
    return true;
}

// Первая проверка транспорта — команда БЕЗ фазы данных (TEST UNIT READY,
// шестибайтный CDB, opcode 0x00). Смысл именно в отсутствии данных: тогда
// устройство обязано ответить по трубе статуса СРАЗУ Sense IU, минуя
// Ready IU и фазу данных. Так отказ трубы статуса отделяется от всего
// остального: если не проходит и это, вопрос не в логике Ready IU и не в
// трубах данных, а в самой трубе статуса или в том, что устройство не в
// режиме UAS.
static bool uas_probe_no_data(seL4_CPtr console_ep, int idx, uint8_t slot_id) {
    if (LOG_USB) {
        sys_puts(console_ep, "[USB] UAS: пробная команда БЕЗ данных (TEST UNIT READY)...\n");
    }
    uint8_t cdb[16] = {0};
    cdb[0] = 0x00; // TEST UNIT READY
    uint32_t actual = 0;
    uint8_t status = 0xFFu;
    if (!uas_scsi_command(console_ep, idx, slot_id, cdb, 6, /*data_dir_in=*/false, 0, 0, actual, status)) {
        sys_puts(console_ep, "[USB] UAS: пробная команда без данных НЕ прошла — труба статуса не отвечает.\n");
        return false;
    }
    if (LOG_USB) {
        sys_puthex32(console_ep, "[USB] UAS: пробная команда без данных прошла, SCSI-статус = ", status);
    }
    return true;
}

// Откат на Bulk-Only Transport: SET_INTERFACE обратно на alt 0 и обычный
// Configure Endpoint на две трубы (step10 сам восстановит bulk_*_dci и
// переинициализирует кольца). Вызывается, если включение UAS не удалось
// ИЛИ если первая же SCSI-команда по нему не прошла.
static void uas_fallback_to_bot(seL4_CPtr console_ep, int idx, uint8_t slot_id, int port, uint32_t port_speed) {
    UsbDeviceSlot &dev = g_usb_devices[idx];
    dev.uas_active = false;
    sys_puts(console_ep, "[USB] UAS: откатываюсь на Bulk-Only Transport.\n");
    // Зеркало step_uas_setup(): сперва Configure Endpoint, сбрасывающий
    // трубы UAS и возвращающий bulk-эндпоинты, и только потом управляющий
    // запрос SET_INTERFACE(alt 0) — тот же порядок, что у эталонного
    // usb_set_interface().
    uint32_t drop_flags = 0;
    if (dev.uas_eps_configured) {
        const UsbUasPipes &u = dev.uas;
        drop_flags = (1u << (2u * (u.cmd_addr    & 0x0Fu)))
                   | (1u << (2u * (u.status_addr & 0x0Fu) + 1u))
                   | (1u << (2u * (u.in_addr     & 0x0Fu) + 1u))
                   | (1u << (2u * (u.out_addr    & 0x0Fu)));
        dev.uas_eps_configured = false;
    }
    if (!step10_configure_endpoints(console_ep, idx, slot_id, port, port_speed, drop_flags)) {
        sys_puts(console_ep, "[USB]   ОШИБКА: возврат bulk-эндпоинтов Bulk-Only не удался.\n");
    }
    if (!ep0_control_no_data(console_ep, dev.ep0_ring, slot_id, 0x01, 0x0B, 0 /*alt 0*/, dev.uas.interface_num)) {
        sys_puts(console_ep, "[USB]   ОШИБКА: SET_INTERFACE(alt 0) не удался — устройство может остаться нерабочим.\n");
    }
}

constexpr uint32_t BOT_CBW_SIGNATURE = 0x43425355u; // "USBC"
constexpr uint32_t BOT_CSW_SIGNATURE = 0x53425355u; // "USBS"
static uint32_t g_cbw_tag = 1; // инкрементируется на каждую команду, сверяется с dCSWTag

// issuse.txt №14 — Bulk-Only Mass Storage Reset (class-специфичный запрос,
// bmRequestType=0x21 Host-to-Device|Class|Interface, bRequest=0xFF, без
// данных, см. "USB Mass Storage Class — Bulk-Only Transport" spec, §3.1)
// + Clear Feature(ENDPOINT_HALT) на обоих bulk-эндпоинтах (bmRequestType=
// 0x02 Host-to-Device|Standard|Endpoint, bRequest=0x01, wValue=0
// ENDPOINT_HALT, wIndex=адрес эндпоинта, см. USB 2.0 spec 9.4.1/Table 9-6).
// По спеке BOT это единственный штатный способ ресинхронизировать
// состояние устройства после CSW status=2 (Phase Error) — xHCI-уровневый
// recover_bulk_endpoint() (см. выше) чинит только зависшее TRB-кольцо
// контроллера, но не знает о протоколе BOT самого устройства. Best-effort:
// вызывается уже на заведомо ошибочном пути (Phase Error), поэтому если
// сам reset тоже не удастся — хуже не станет, просто честно логируем.
static void bot_reset_recovery(seL4_CPtr console_ep, int idx, uint8_t slot_id, const char *reason) {
    UsbDeviceSlot &dev = g_usb_devices[idx];
    sys_puts(console_ep, "[USB]   ");
    sys_puts(console_ep, reason);
    sys_puts(console_ep, " — выполняю Bulk-Only Mass Storage Reset.\n");
    if (!ep0_control_no_data(console_ep, dev.ep0_ring, slot_id, 0x21, 0xFF, 0, dev.bulk_eps.interface_num)) {
        sys_puts(console_ep, "[USB]   ОШИБКА: Bulk-Only Mass Storage Reset не удался.\n");
    }
    if (!ep0_control_no_data(console_ep, dev.ep0_ring, slot_id, 0x02, 0x01, 0, dev.bulk_eps.bulk_out_addr)) {
        sys_puts(console_ep, "[USB]   ОШИБКА: Clear Feature(HALT) на bulk OUT не удался.\n");
    }
    if (!ep0_control_no_data(console_ep, dev.ep0_ring, slot_id, 0x02, 0x01, 0, dev.bulk_eps.bulk_in_addr)) {
        sys_puts(console_ep, "[USB]   ОШИБКА: Clear Feature(HALT) на bulk IN не удался.\n");
    }
}

// Milestone 5 — один SCSI-обмен через Bulk-Only Transport: CBW (31 байт,
// bulk OUT) -> опциональная Data-стадия (bulk IN/OUT, направление данных,
// НЕ CBW/CSW — у тех направление фиксировано спекой BOT) -> CSW (13 байт,
// bulk IN). CBW/CSW в ОДНОЙ странице (см. PLAT_XHCI_CBW_CSW_VADDR) —
// CBW на offset 0, CSW на offset 64.
static bool scsi_command_once(seL4_CPtr console_ep, int idx, uint8_t slot_id, const uint8_t *cdb, uint8_t cdb_len,
                          bool data_dir_in, uint64_t data_paddr, uint32_t data_len,
                          uint32_t &actual_data_len, uint8_t &csw_status) {
    // UAS — тот же SCSI поверх другого транспорта: вся вышележащая
    // логика (INQUIRY / TEST UNIT READY / READ CAPACITY / READ(10) /
    // WRITE(10)) не меняется ни на строку, подменяется только транспорт.
    if (g_usb_devices[idx].uas_active) {
        return uas_scsi_command(console_ep, idx, slot_id, cdb, cdb_len, data_dir_in,
                                 data_paddr, data_len, actual_data_len, csw_status);
    }
    driver_state_step(USB_STEP_SCSI_COMMAND); // пошаговый watchdog, см. common.h/UsbStep
    UsbDeviceSlot &dev = g_usb_devices[idx];
    volatile uint8_t *cbw = cbw_vaddr(idx);
    volatile uint8_t *csw = csw_vaddr(idx);
    uint32_t tag = g_cbw_tag++;

    for (int i = 0; i < 31; i++) cbw[i] = 0;
    cbw[0] = (uint8_t)BOT_CBW_SIGNATURE; cbw[1] = (uint8_t)(BOT_CBW_SIGNATURE >> 8);
    cbw[2] = (uint8_t)(BOT_CBW_SIGNATURE >> 16); cbw[3] = (uint8_t)(BOT_CBW_SIGNATURE >> 24);
    cbw[4] = (uint8_t)tag; cbw[5] = (uint8_t)(tag >> 8); cbw[6] = (uint8_t)(tag >> 16); cbw[7] = (uint8_t)(tag >> 24);
    cbw[8] = (uint8_t)data_len; cbw[9] = (uint8_t)(data_len >> 8);
    cbw[10] = (uint8_t)(data_len >> 16); cbw[11] = (uint8_t)(data_len >> 24);
    cbw[12] = data_dir_in ? 0x80u : 0x00u; // bmCBWFlags
    cbw[13] = 0;                            // bCBWLUN — единственный LUN этой фазы
    cbw[14] = cdb_len & 0x1Fu;              // bCBWCBLength
    for (int i = 0; i < cdb_len && i < 16; i++) cbw[15 + i] = cdb[i];

    uint32_t actual = 0;
    uint64_t t_phase = read_cntvct();
    if (!bulk_transfer(console_ep, slot_id, dev.bulkout_ring, dev.bulk_out_dci, dev.cbw_csw_paddr, 31, actual,
                        0, false, dev.bulk_eps.bulk_out_mps)) {
        sys_puts(console_ep, "[USB] ОШИБКА: отправка CBW не удалась.\n");
        return false;
    }

    g_scsi_us_cbw += scsi_us_since(t_phase); // фаза 1 завершена
    t_phase = read_cntvct();
    actual_data_len = 0;
    if (data_len > 0) {
        bool ok = data_dir_in
            ? bulk_transfer(console_ep, slot_id, dev.bulkin_ring, dev.bulk_in_dci, data_paddr, data_len, actual_data_len,
                             0, false, dev.bulk_eps.bulk_in_mps)
            : bulk_transfer(console_ep, slot_id, dev.bulkout_ring, dev.bulk_out_dci, data_paddr, data_len, actual_data_len,
                             0, false, dev.bulk_eps.bulk_out_mps);
        if (!ok) {
            sys_puts(console_ep, "[USB] ОШИБКА: Data-стадия SCSI-команды не удалась.\n");
            return false;
        }
    }

    uint32_t csw_actual = 0;
    { uint64_t d = scsi_us_since(t_phase); g_scsi_us_data += d;
      if (g_scsi_cur_is_read) { g_scsi_us_data_rd += d;
          if (g_scsi_cur_bytes >= 16384u) { g_scsi_big_rd_us += d; g_scsi_big_rd_bytes += g_scsi_cur_bytes; } }
      else g_scsi_us_data_wr += d; } // фаза 2 завершена
    g_scsi_bytes   += data_len;
    t_phase = read_cntvct();
    if (!bulk_transfer(console_ep, slot_id, dev.bulkin_ring, dev.bulk_in_dci, dev.cbw_csw_paddr + 64, 13, csw_actual,
                        0, false, dev.bulk_eps.bulk_in_mps)) {
        sys_puts(console_ep, "[USB] ОШИБКА: приём CSW не удался.\n");
        return false;
    }
    uint32_t csw_sig = (uint32_t)csw[0] | ((uint32_t)csw[1] << 8) | ((uint32_t)csw[2] << 16) | ((uint32_t)csw[3] << 24);
    uint32_t csw_tag = (uint32_t)csw[4] | ((uint32_t)csw[5] << 8) | ((uint32_t)csw[6] << 16) | ((uint32_t)csw[7] << 24);
    csw_status = csw[12];
    if (csw_sig != BOT_CSW_SIGNATURE) {
        sys_puthex32(console_ep, "[USB] ОШИБКА: CSW сигнатура неверна: ", csw_sig);
        return false;
    }
    if (csw_tag != tag) {
        // issuse.txt №13: раньше это было только предупреждением — csw_status
        // из ЧУЖОГО (несовпадающего tag) CSW всё равно применялся к текущей
        // команде. Несовпадение tag означает, что этому CSW вообще нельзя
        // доверять (например хвостовой CSW предыдущей команды после
        // таймаута/восстановления bulk-эндпоинта) — честная ошибка
        // транспорта, а не просто диагностика.
        sys_puts(console_ep, "[USB]   ОШИБКА: CSW tag не совпадает с CBW (устройство перепутало ответы?).\n");
        return false;
    }
    // issuse.txt №14 — csw_status=2 (Phase Error) требует по спеке BOT
    // полного reset-восстановления, иначе состояние устройства остаётся
    // рассинхронизированным для ВСЕХ последующих команд, не только этой.
    // Транспорт этого вызова формально успешен (CSW честно получен) —
    // csw_status=2 возвращается вызывающему как есть (уже трактуется им
    // как ошибка), reset — побочный эффект для БУДУЩИХ команд.
    if (csw_status == 2) bot_reset_recovery(console_ep, idx, slot_id, "CSW Phase Error");
    g_scsi_us_csw += scsi_us_since(t_phase); // фаза 3 завершена
    g_scsi_cmds++;
    return true;
}

// ОДИН ПОВТОР ПОСЛЕ ОТКАЗА ТРАНСПОРТА. Найдено на железе 2026-11-12:
// первая запись на накопитель после загрузки один раз отказала на
// Data-стадии (xHCI completion code 0x13 — Context State Error), драйвер
// успешно восстановил эндпоинт (Stop Endpoint вернул код 1), но команда
// всё равно вернула клиенту ошибку, и тест записи упал на первой же
// итерации. Повторить ту же команду немедленно нельзя: по спецификации
// Bulk-Only устройство после сбоя фазы ждёт остаток данных, и свежий CBW
// рассинхронизировал бы протокол. Штатный способ ресинхронизации уже
// есть — bot_reset_recovery() (Mass Storage Reset + Clear Feature(HALT)
// на обоих bulk-эндпоинтах), он применялся только к CSW Phase Error.
// Теперь он же применяется к отказу ЛЮБОЙ фазы, и после него команда
// повторяется РОВНО ОДИН РАЗ.
//
// Почему это безопасно: scsi_command_once() возвращает false ТОЛЬКО при
// отказе транспорта (CBW/данные/CSW не прошли, сигнатура или tag не те).
// Законные ошибки SCSI приходят вызывающему через csw_status и сюда не
// попадают — значит повтор не маскирует отказ носителя. Команды чтения и
// записи адресуются фиксированным LBA, поэтому повтор целой команды
// идемпотентен.
//
// Почему повтор ровно один и с громкой строкой: одиночный сбой шины
// лечится, а систематический остаётся виден в журнале и не превращается
// в бесконечные попытки.
static bool scsi_command(seL4_CPtr console_ep, int idx, uint8_t slot_id, const uint8_t *cdb, uint8_t cdb_len,
                          bool data_dir_in, uint64_t data_paddr, uint32_t data_len,
                          uint32_t &actual_data_len, uint8_t &csw_status) {
    if (scsi_command_once(console_ep, idx, slot_id, cdb, cdb_len, data_dir_in,
                          data_paddr, data_len, actual_data_len, csw_status)) {
        return true;
    }
    sys_puts(console_ep, "[USB] Отказ транспорта SCSI — восстанавливаю устройство и повторяю команду ОДИН раз.\n");
    bot_reset_recovery(console_ep, idx, slot_id, "отказ фазы обмена");
    actual_data_len = 0;
    csw_status = 0;
    bool ok = scsi_command_once(console_ep, idx, slot_id, cdb, cdb_len, data_dir_in,
                                data_paddr, data_len, actual_data_len, csw_status);
    sys_puts(console_ep, ok ? "[USB]   повтор удался — команда прошла со второй попытки.\n"
                            : "[USB]   повтор НЕ удался — отдаю ошибку вызывающему.\n");
    return ok;
}

// Шаг 12 — первая настоящая BOT/SCSI-транзакция: INQUIRY (6-байтный CDB,
// opcode 0x12). Первое доказательство, что bulk-данные реально ходят через
// устройство (не просто настройка регистров, как Шаги 1-11) — печатает
// vendor/product строки из ответа.
static bool step12_inquiry(seL4_CPtr console_ep, int idx, uint8_t slot_id) {
    if (LOG_USB) sys_puts(console_ep, "[USB] Шаг 12: SCSI INQUIRY.\n");
    uint8_t cdb[16] = {0};
    cdb[0] = 0x12; // INQUIRY
    cdb[4] = 36;   // Allocation Length

    volatile uint8_t *data = bounce_vaddr(idx);
    for (int i = 0; i < 36; i++) data[i] = 0;

    uint32_t actual_data_len = 0;
    uint8_t csw_status = 0xFFu;
    if (!scsi_command(console_ep, idx, slot_id, cdb, 6, /*data_dir_in=*/true, g_usb_devices[idx].bounce_paddr, 36, actual_data_len, csw_status)) {
        sys_puts(console_ep, "[USB] ОШИБКА: INQUIRY не удался (см. лог выше).\n");
        return false;
    }
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   CSW status = ", csw_status);
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   получено байт данных: ", actual_data_len);
    if (csw_status != 0) {
        sys_puts(console_ep, "[USB] ОШИБКА: INQUIRY завершился с ненулевым CSW status.\n");
        return false;
    }
    // INQUIRY-ответ (см. SCSI спецификацию): offset 8-15 = Vendor
    // Identification (8 ASCII байт), 16-31 = Product Identification (16
    // ASCII байт). Пробельно-дополненные, не гарантированно с нулевым
    // байтом — копируем в локальный буфер и сами ставим терминатор.
    char vendor[9]; for (int i = 0; i < 8; i++) vendor[i] = (char)data[8 + i]; vendor[8] = 0;
    char product[17]; for (int i = 0; i < 16; i++) product[i] = (char)data[16 + i]; product[16] = 0;
    if (LOG_USB) sys_puts(console_ep, "[USB]   Vendor:  "); if (LOG_USB) sys_puts(console_ep, vendor); if (LOG_USB) sys_puts(console_ep, "\n");
    if (LOG_USB) sys_puts(console_ep, "[USB]   Product: "); if (LOG_USB) sys_puts(console_ep, product); if (LOG_USB) sys_puts(console_ep, "\n");
    update_usb_volume_name(idx, vendor, product); // Milestone 10 (доп.) — имя точки монтирования = Vendor-Product
    return true;
}

// === REQUEST SENSE И РАЗБОР ПРИЧИНЫ ОТКАЗА (issuse.txt №76) ===============
// ЗАЧЕМ. До 2026-11-20 этой команды в драйвере не было ВООБЩЕ, и ненулевой
// CSW status означал просто "команда не удалась" — "устройство занято и
// доходит до готовности" было неотличимо от "устройство сломалось". Из-за
// этого TEST UNIT READY ждал готовности одну секунду (5 попыток по 200 мс) и
// дальше либо сдавался, либо мы сразу начинали валить на устройство запись.
// Это и объясняет парность сбросов, замеченную в прогонах: после сброса
// платы накопитель доделывает прерванную внутреннюю работу (сборку мусора
// флеш-памяти), а мы через секунду считаем его готовым и грузим на полную.
// ЭТАЛОН делает иначе: sd_spinup_disk() в Linux крутит TEST UNIT READY, на
// отказ посылает REQUEST SENSE и, увидев "Not Ready — становится готов",
// продолжает ждать ДЕСЯТКИ СЕКУНД, а не одну.
// Формат фиксированного sense (SPC, 18 байт): байт 2, младшие 4 бита —
// sense key; байт 12 — ASC; байт 13 — ASCQ.
constexpr uint8_t SCSI_SK_NOT_READY      = 0x02;
constexpr uint8_t SCSI_SK_UNIT_ATTENTION = 0x06;
constexpr uint8_t SCSI_ASC_BECOMING_READY = 0x04; // с ASCQ 0x01 — "в процессе перехода в готовность"
constexpr uint8_t SCSI_ASC_RESET_OCCURRED = 0x29; // "power on, reset or bus device reset occurred"

struct ScsiSense { uint8_t key, asc, ascq; bool valid; };

// Запрашивает причину отказа предыдущей команды. Сама может не удаться —
// тогда valid=false, и вызывающий обязан трактовать это как "причина
// неизвестна", а не как "всё хорошо".
static ScsiSense scsi_request_sense(seL4_CPtr console_ep, int idx, uint8_t slot_id) {
    ScsiSense out; out.key = 0; out.asc = 0; out.ascq = 0; out.valid = false;
    uint8_t cdb[16] = {0};
    cdb[0] = 0x03; // REQUEST SENSE
    cdb[4] = 18;   // Allocation Length — фиксированный формат
    volatile uint8_t *data = bounce_vaddr(idx);
    for (int i = 0; i < 18; i++) data[i] = 0;
    uint32_t got = 0;
    uint8_t csw = 0xFFu;
    if (!scsi_command_once(console_ep, idx, slot_id, cdb, 6, /*data_dir_in=*/true,
                           g_usb_devices[idx].bounce_paddr, 18, got, csw)) return out;
    if (csw != 0 || got < 14) return out;
    out.key  = (uint8_t)(data[2] & 0x0Fu);
    out.asc  = data[12];
    out.ascq = data[13];
    out.valid = true;
    return out;
}

// Стоит ли повторить команду, или отказ окончательный. Повторяем ровно два
// случая, оба — штатная занятость устройства, а не поломка:
//   * NOT READY + "становится готов" — доделывает внутреннюю работу;
//   * UNIT ATTENTION — состояние сброшено (после нашего же сброса шины или
//     Bulk-Only Reset устройство ОБЯЗАНО так ответить на первую команду;
//     эталон такие повторяет, а мы раньше принимали за отказ).
static bool scsi_sense_is_transient(const ScsiSense &s) {
    if (!s.valid) return false;
    if (s.key == SCSI_SK_UNIT_ATTENTION) return true;
    if (s.key == SCSI_SK_NOT_READY && s.asc == SCSI_ASC_BECOMING_READY) return true;
    if (s.key == SCSI_SK_NOT_READY && s.asc == SCSI_ASC_RESET_OCCURRED) return true;
    return false;
}

static void scsi_sense_report(seL4_CPtr console_ep, const char *what, const ScsiSense &s) {
    if (!s.valid) {
        sys_puts(console_ep, "[USB]   причина отказа неизвестна: REQUEST SENSE сам не удался.\n");
        return;
    }
    sys_puthex32(console_ep, "[USB]   sense key/ASC/ASCQ = ",
                 ((uint32_t)s.key << 16) | ((uint32_t)s.asc << 8) | s.ascq);
    if (s.key == SCSI_SK_NOT_READY && s.asc == SCSI_ASC_BECOMING_READY) {
        sys_puts(console_ep, "[USB]   устройство ЗАНЯТО и доходит до готовности — это не поломка, ждём.\n");
    } else if (s.key == SCSI_SK_UNIT_ATTENTION) {
        sys_puts(console_ep, "[USB]   UNIT ATTENTION: состояние устройства сброшено, команду надо повторить.\n");
    } else {
        sys_puts(console_ep, "[USB]   отказ окончательный, см. ключ выше (");
        sys_puts(console_ep, what);
        sys_puts(console_ep, ").\n");
    }
}

// Шаг 13 (Milestone 6, закрытие Фазы 14, см. ROADMAP.md/план) — SCSI TEST
// UNIT READY (6-байтный CDB, opcode 0x00, без данных). Не все устройства
// готовы сразу после SET_CONFIGURATION — опрашиваем с ограниченным (не
// бесконечным) числом попыток, тот же принцип, что везде в этой фазе.
static bool step13_test_unit_ready(seL4_CPtr console_ep, int idx, uint8_t slot_id) {
    if (LOG_USB) sys_puts(console_ep, "[USB] Шаг 13: SCSI TEST UNIT READY.\n");
    uint8_t cdb[16] = {0};
    cdb[0] = 0x00; // TEST UNIT READY

    // ОКНО ОЖИДАНИЯ — ДЕСЯТКИ СЕКУНД, А НЕ ОДНА (issuse.txt №76). Было 5
    // попыток по 200 мс, то есть секунда, и причину отказа мы прочитать не
    // могли. Теперь спрашиваем REQUEST SENSE: пока устройство отвечает
    // "занят, доходю до готовности" или "состояние сброшено", ждём до
    // USB_TUR_READY_WINDOW_MS; любой ДРУГОЙ ключ — отказ окончательный, и
    // ждать его бессмысленно, выходим сразу.
    // Так же устроен эталон (sd_spinup_disk в Linux), и именно этого нам не
    // хватало: после сброса платы накопитель доделывает прерванную сборку
    // мусора, а мы через секунду начинали грузить его записью — отсюда
    // парность сбросов в прогонах.
    constexpr uint32_t USB_TUR_READY_WINDOW_MS = 30000;
    constexpr uint32_t USB_TUR_POLL_MS = 200;
    uint64_t give_up_at = read_cntvct() + (uint64_t)USB_TUR_READY_WINDOW_MS * g_cntfrq / 1000;
    uint32_t attempt = 0;
    bool reported_wait = false;
    while (true) {
        attempt++;
        uint32_t actual = 0;
        uint8_t csw_status = 0xFFu;
        if (!scsi_command(console_ep, idx, slot_id, cdb, 6, /*data_dir_in=*/true, 0, 0, actual, csw_status)) {
            sys_puts(console_ep, "[USB] ОШИБКА: TEST UNIT READY — сбой транспорта (см. лог выше).\n");
            return false;
        }
        if (csw_status == 0) {
            if (attempt > 1) sys_puthex32(console_ep, "[USB]   устройство готово, попыток понадобилось ", attempt);
            else if (LOG_USB) sys_puts(console_ep, "[USB]   Устройство готово.\n");
            return true;
        }
        ScsiSense sn = scsi_request_sense(console_ep, idx, slot_id);
        if (!scsi_sense_is_transient(sn)) {
            sys_puts(console_ep, "[USB] ОШИБКА: TEST UNIT READY — устройство не готово, и причина НЕ временная.\n");
            scsi_sense_report(console_ep, "TEST UNIT READY", sn);
            return false;
        }
        if (!reported_wait) {
            reported_wait = true;
            sys_puts(console_ep, "[USB]   устройство ещё не готово по ВРЕМЕННОЙ причине — ждём, это не отказ.\n");
            scsi_sense_report(console_ep, "TEST UNIT READY", sn);
        }
        if (read_cntvct() >= give_up_at) {
            sys_puthex32(console_ep, "[USB] ОШИБКА: устройство не стало готовым за отведённое окно, мс = ", USB_TUR_READY_WINDOW_MS);
            return false;
        }
        uint64_t deadline = read_cntvct() + (uint64_t)USB_TUR_POLL_MS * g_cntfrq / 1000;
        while (read_cntvct() < deadline) { driver_state_progress(); seL4_Yield(); }
    }
}

// Milestone 7 монтировала exFAT только для чтения; Milestone 10 включает
// запись через SCSI WRITE(10) (см. hardware_usb_write() ниже) — тот же
// флаг, что RPI4_EMMC_ALLOW_WRITE в blk_driver.cpp (там всегда true,
// запись на SD-карту никогда не выключалась). Диспетчер (Milestone 8)
// перехватывает мутирующие VFS-команды ДО exfat.cpp, пока флаг false —
// см. комментарий в главном цикле ниже про находку "touch вешал шелл".
constexpr bool RPI4_USB_ALLOW_WRITE = true;
constexpr uint32_t USB_MAX_SECTORS_PER_IO = VFS_PAYLOAD_MAX / 512u;        // см. UAS_MAX_XFER_SECTORS выше
// А вот НЕ-SHM источник/приёмник (буфер copy_extent, сектор битмапа,
// запись каталога) по-прежнему едет через bounce, и кусок обязан в него
// влезть. Раньше эти два потолка совпадали и путать их было нечем.
constexpr uint32_t USB_BOUNCE_SECTORS = (uint32_t)USB_BOUNCE_PAGES * 8;

// hardware_usb_read/write вызываются exfat.cpp БЕЗ возможности передать ни
// console_ep, ни "какое устройство" (сигнатура block_read_fn/
// block_write_fn фиксирована в h/exfat.h, без параметра контекста) —
// console_ep (g_console_ep, объявлен в самом начале файла — см. Milestone
// B2 там же) остаётся глобалом, а "какое устройство" решается N тонкими
// функциями-обёртками ниже (см. hardware_usb_read_N/hardware_usb_write_N)
// — каждая жёстко зашивает свой индекс и делегирует общей
// hardware_usb_rw_generic(idx, ...). Остальное per-device состояние
// (slot_id/partition_start_sector/fs/mounted/port) — теперь поля
// g_usb_devices[idx] (см. struct UsbDeviceSlot выше).

// Milestone 8 — собственный VFS-диспетчер usb_driver'а, зеркалит
// g_shm_vaddr/BLK_SHM_STAGING_OFFSET у blk_driver.cpp. USB — опциональный
// модуль (см. SYS_DRIVER_READY в main.cpp) — если SYS_SHM_GET не выдаст
// страницы (case 6 в shm_pages_mask_for_role() почему-то не сработал),
// g_shm_vaddr останется nullptr, и диспетчер ниже честно отвечает ошибкой
// вместо разыменования null.
static char *g_shm_vaddr = nullptr;
// Физический адрес начала SHM. Вся SHM выделяется ОДНИМ непрерывным
// прогоном (см. цикл retype в main.cpp), поэтому физический адрес любого
// смещения = база + смещение. Это позволяет отдавать контроллеру данные
// ПРЯМО из SHM, без копирования в bounce — тот же приём, что net_driver
// уже использует для GENET DMA.
static uint64_t g_shm_paddr = 0;

// Шаг 14 — SCSI READ CAPACITY(10) (10-байтный CDB, opcode 0x25). Ответ
// (8 байт, см. SCSI спецификацию) — Last LBA + Block Size, ОБА
// BIG-ENDIAN — в отличие от USB-дескрипторов (little-endian), это другой
// протокол со своей разрядностью байт.
static bool step14_read_capacity(seL4_CPtr console_ep, int idx, uint8_t slot_id) {
    if (LOG_USB) sys_puts(console_ep, "[USB] Шаг 14: SCSI READ CAPACITY(10).\n");
    uint8_t cdb[16] = {0};
    cdb[0] = 0x25; // READ CAPACITY(10)

    volatile uint8_t *data = bounce_vaddr(idx);
    for (int i = 0; i < 8; i++) data[i] = 0;

    uint32_t actual = 0;
    uint8_t csw_status = 0xFFu;
    if (!scsi_command(console_ep, idx, slot_id, cdb, 10, /*data_dir_in=*/true, g_usb_devices[idx].bounce_paddr, 8, actual, csw_status)) {
        sys_puts(console_ep, "[USB] ОШИБКА: READ CAPACITY(10) — сбой транспорта (см. лог выше).\n");
        return false;
    }
    if (csw_status != 0) {
        sys_puthex32(console_ep, "[USB] ОШИБКА: READ CAPACITY(10) завершился с CSW status = ", csw_status);
        return false;
    }
    uint32_t last_lba = ((uint32_t)data[0] << 24) | ((uint32_t)data[1] << 16) | ((uint32_t)data[2] << 8) | data[3];
    uint32_t block_size = ((uint32_t)data[4] << 24) | ((uint32_t)data[5] << 16) | ((uint32_t)data[6] << 8) | data[7];
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   Last LBA = ", last_lba);
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   Block Size = ", block_size);
    if (block_size != 512) {
        sys_puts(console_ep, "[USB] ОШИБКА: размер блока не 512 байт — не поддерживается в этой фазе (честное ограничение).\n");
        return false;
    }
    UsbCapacity &cap = g_usb_devices[idx].capacity;
    cap.found = true;
    cap.last_lba = last_lba;
    cap.block_size = block_size;
    uint32_t capacity_mb = (uint32_t)(((uint64_t)(last_lba + 1) * block_size) / (1024ull * 1024ull));
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   Приблизительная ёмкость (МБ) = ", capacity_mb);
    return true;
}

// Milestone 7 — block_read_fn/block_write_fn для exFAT (см. h/exfat.h)
// поверх SCSI READ(10)/WRITE(10). Максимум USB_MAX_SECTORS_PER_IO секторов
// за вызов (размер bounce-буфера) — тот же бюджет/приём, что
// hardware_emmc_read/write() в blk_driver.cpp: один bounce-буфер, один
// my_memcpy в/из буфера вызывающего (может быть на стеке exfat.cpp),
// избегает риска кэш/DMA-алиасинга на некэшируемой Device-памяти.
// Если буфер лежит внутри SHM — вернуть его физический адрес, иначе 0.
//
// Зачем: копирование в bounce стоило ~558 мс на 13 МБ (замер 2026-09-06) —
// это ~20% всего времени записи, потраченные на перекладывание байтов по
// некэшируемой памяти. Контроллеру физический адрес самой SHM ничем не
// хуже: она некэшируемая у драйвера, физически непрерывная, и никакой
// другой DMA область полезной нагрузки не трогает.
static uint64_t shm_paddr_for(const void* p, uint32_t len) {
    if (g_shm_paddr == 0 || g_shm_vaddr == nullptr) return 0;
    const char* c = (const char*)p;
    if (c < g_shm_vaddr) return 0;
    uint64_t off = (uint64_t)(c - g_shm_vaddr);
    if (off + len > (uint64_t)SHM_TOTAL_PAGES * 4096ull) return 0;
    return g_shm_paddr + off;
}

static bool hardware_usb_rw_generic_read_inner(int idx, uint32_t sector, uint32_t count, void* buffer);
// Обёртка ради ОДНОГО: времени, разложенного по вызывающему (см. ExfatIoTag).
// Счётчиков команд для выбора, что оптимизировать, не хватает — команда на
// 512 байт и команда на 128 КБ стоят разного, и по количествам нельзя
// понять, где уходит время. Отдельной функцией, а не RAII-таймером внутри:
// деструктор тянет за собой раскрутку стека (__gxx_personality_v0), а
// образ линкуется -nostdlib, без поддержки исключений.
static bool hardware_usb_rw_generic_read(int idx, uint32_t sector, uint32_t count, void* buffer) {
    uint32_t tag = g_exfat_io_tag;
    uint64_t t0 = read_cntvct();
    bool ok = hardware_usb_rw_generic_read_inner(idx, sector, count, buffer);
    if (tag < EXFAT_IO_TAG_MAX) g_tag_us[tag] += scsi_us_since(t0);
    return ok;
}
static bool hardware_usb_rw_generic_read_inner(int idx, uint32_t sector, uint32_t count, void* buffer) {
    g_scsi_reads++; g_scsi_read_bytes += (uint64_t)count * 512u; if (count > g_scsi_rmax) g_scsi_rmax = count;
    driver_state_io_tick(); // DVFS: идёт реальный обмен с носителем (issuse.txt №59)
    g_scsi_cur_is_read = true; g_scsi_cur_bytes = count * 512u;
    if (g_exfat_io_tag < EXFAT_IO_TAG_MAX) { g_tag_cmds[g_exfat_io_tag]++; g_tag_bytes[g_exfat_io_tag] += (uint64_t)count * 512u; }
    driver_state_step(USB_STEP_READ_SECTORS); // пошаговый watchdog, см. common.h/UsbStep
    if (count == 0 || count > USB_MAX_SECTORS_PER_IO) return false;
    UsbDeviceSlot &dev = g_usb_devices[idx];
    uint8_t cdb[16] = {0};
    cdb[0] = 0x28; // READ(10)
    uint32_t lba = dev.partition_start_sector + sector;
    cdb[2] = (uint8_t)(lba >> 24); cdb[3] = (uint8_t)(lba >> 16);
    cdb[4] = (uint8_t)(lba >> 8);  cdb[5] = (uint8_t)lba;
    cdb[7] = (uint8_t)(count >> 8); cdb[8] = (uint8_t)count; // Transfer Length, big-endian

    // В режиме UAS крупная передача режется на несколько SCSI-команд (см.
    // UAS_MAX_XFER_SECTORS). Для Bulk-Only ничего не меняется: предел там
    // равен самому запросу, и цикл выполняется ровно один раз.
    uint32_t max_chunk = dev.uas_active ? UAS_MAX_XFER_SECTORS : USB_BOUNCE_SECTORS;
    // Zero-copy возможен, только если ВЕСЬ буфер лежит в SHM. Иначе кусок
    // поедет через bounce и обязан в него влезть — потолки разошлись, см.
    // USB_BOUNCE_SECTORS.
    if (!shm_paddr_for(buffer, (uint64_t)count * 512u) && max_chunk > USB_BOUNCE_SECTORS) max_chunk = USB_BOUNCE_SECTORS;
    int rd_retries = 0; // issuse.txt №76 — повторы ПО ВРЕМЕННОЙ причине
    for (uint32_t done = 0; done < count; ) {
        uint32_t n = count - done;
        if (n > max_chunk) n = max_chunk;
        uint32_t clba = lba + done;
        cdb[2] = (uint8_t)(clba >> 24); cdb[3] = (uint8_t)(clba >> 16);
        cdb[4] = (uint8_t)(clba >> 8);  cdb[5] = (uint8_t)clba;
        cdb[7] = (uint8_t)(n >> 8); cdb[8] = (uint8_t)n;
        void *dst = (void*)((char*)buffer + (uintptr_t)done * 512u);

        // Зеро-копи: если приёмник уже в SHM, читаем ПРЯМО в него.
        uint64_t direct_pa = shm_paddr_for(dst, n * 512u);
        uint64_t dma_pa = direct_pa ? direct_pa : dev.bounce_paddr;

        uint32_t actual = 0;
        uint8_t csw_status = 0xFFu;
        if (!scsi_command(g_console_ep, idx, dev.slot_id, cdb, 10, /*data_dir_in=*/true, dma_pa,
                           n * 512u, actual, csw_status)) {
            return false;
        }
        // issuse.txt №76 — симметрично записи: ненулевой CSW это ещё не
        // поломка. UNIT ATTENTION после сброса и "становится готов" у
        // занятого устройства — временные причины, их эталон повторяет.
        if (csw_status != 0) {
            ScsiSense sn = scsi_request_sense(g_console_ep, idx, dev.slot_id);
            if (scsi_sense_is_transient(sn) && rd_retries < 3) {
                rd_retries++;
                sys_puthex32(g_console_ep, "[USB] чтение: временный отказ, повторяю кусок, попытка ", rd_retries);
                scsi_sense_report(g_console_ep, "READ(10)", sn);
                continue; // тот же кусок, done не двигаем
            }
            sys_puts(g_console_ep, "[USB] ОШИБКА: чтение отвергнуто устройством.\n");
            scsi_sense_report(g_console_ep, "READ(10)", sn);
            return false;
        }
        // issuse.txt №11: короткий пакет означал бы, что хвост
        // bounce-буфера — не свежие данные, а мусор прошлого вызова.
        if (actual != n * 512u) return false;
        if (!direct_pa) my_memcpy(dst, (const void*)bounce_vaddr(idx), (int)(n * 512u));
        done += n;
    }
    // issuse.txt №66 — "занят, но жив" для watchdog'а, см. комментарий у
    // g_usb_liveness_ntfn выше.
    if (g_usb_liveness_ntfn != 0) seL4_Signal(g_usb_liveness_ntfn);
    return true;
}

// Milestone 10 — зеркалит hardware_usb_rw_generic_read() (тот же bounce-
// буфер, тот же лимит USB_MAX_SECTORS_PER_IO за вызов), но SCSI WRITE(10)
// (opcode 0x2A) и data_dir_in=false — scsi_command() уже умеет OUT-
// направление (см. bulk_transfer на bulkout_ring, используется и для
// CBW/CDB), реализовывать его отдельно не нужно.
static bool hardware_usb_rw_generic_write_inner(int idx, uint32_t sector, uint32_t count, const void* buffer);
// Обёртка ради ОДНОГО: времени, разложенного по вызывающему (см. ExfatIoTag).
// Счётчиков команд для выбора, что оптимизировать, не хватает — команда на
// 512 байт и команда на 128 КБ стоят разного, и по количествам нельзя
// понять, где уходит время. Отдельной функцией, а не RAII-таймером внутри:
// деструктор тянет за собой раскрутку стека (__gxx_personality_v0), а
// образ линкуется -nostdlib, без поддержки исключений.
static bool hardware_usb_rw_generic_write(int idx, uint32_t sector, uint32_t count, const void* buffer) {
    uint32_t tag = g_exfat_io_tag;
    uint64_t t0 = read_cntvct();
    bool ok = hardware_usb_rw_generic_write_inner(idx, sector, count, buffer);
    if (tag < EXFAT_IO_TAG_MAX) g_tag_us[tag] += scsi_us_since(t0);
    return ok;
}
static bool hardware_usb_rw_generic_write_inner(int idx, uint32_t sector, uint32_t count, const void* buffer) {
    g_scsi_writes++; g_scsi_write_bytes += (uint64_t)count * 512u; if (count > g_scsi_wmax) g_scsi_wmax = count;
    driver_state_io_tick(); // DVFS: идёт реальный обмен с носителем (issuse.txt №59)
    g_scsi_cur_is_read = false; g_scsi_cur_bytes = count * 512u;
    if (g_exfat_io_tag < EXFAT_IO_TAG_MAX) { g_tag_cmds[g_exfat_io_tag]++; g_tag_bytes[g_exfat_io_tag] += (uint64_t)count * 512u; }
    if (!RPI4_USB_ALLOW_WRITE) return false;
    if (count == 0 || count > USB_MAX_SECTORS_PER_IO) return false;
    UsbDeviceSlot &dev = g_usb_devices[idx];
    uint8_t cdb[16] = {0};
    cdb[0] = 0x2A; // WRITE(10)
    uint32_t lba = dev.partition_start_sector + sector;

    // Симметрично чтению: в режиме UAS крупная запись режется на несколько
    // SCSI-команд, для Bulk-Only цикл выполняется один раз.
    uint32_t max_chunk = dev.uas_active ? UAS_MAX_XFER_SECTORS : USB_BOUNCE_SECTORS;
    // Zero-copy возможен, только если ВЕСЬ буфер лежит в SHM. Иначе кусок
    // поедет через bounce и обязан в него влезть — потолки разошлись, см.
    // USB_BOUNCE_SECTORS.
    if (!shm_paddr_for(buffer, (uint64_t)count * 512u) && max_chunk > USB_BOUNCE_SECTORS) max_chunk = USB_BOUNCE_SECTORS;
    bool ok = true;
    int rw_retries = 0; // issuse.txt №76 — повторы ПО ВРЕМЕННОЙ причине, см. ниже
    for (uint32_t done = 0; done < count && ok; ) {
        uint32_t n = count - done;
        if (n > max_chunk) n = max_chunk;
        uint32_t clba = lba + done;
        cdb[2] = (uint8_t)(clba >> 24); cdb[3] = (uint8_t)(clba >> 16);
        cdb[4] = (uint8_t)(clba >> 8);  cdb[5] = (uint8_t)clba;
        cdb[7] = (uint8_t)(n >> 8); cdb[8] = (uint8_t)n; // Transfer Length, big-endian
        const void *src = (const void*)((const char*)buffer + (uintptr_t)done * 512u);

        // Зеро-копи: если источник уже в SHM, отдаём контроллеру его
        // физический адрес напрямую (см. shm_paddr_for).
        uint64_t direct_pa = shm_paddr_for(src, n * 512u);
        if (!direct_pa) my_memcpy((void*)bounce_vaddr(idx), src, (int)(n * 512u));

        uint32_t actual = 0;
        uint8_t csw_status = 0xFFu;
        if (!scsi_command(g_console_ep, idx, dev.slot_id, cdb, 10, /*data_dir_in=*/false,
                           direct_pa ? direct_pa : dev.bounce_paddr,
                           n * 512u, actual, csw_status)) {
            return false;
        }
        // issuse.txt №76 — ВРЕМЕННЫЙ отказ отличаем от окончательного.
        // Ненулевой CSW это ещё не поломка: после сброса шины или Bulk-Only
        // Reset устройство ОБЯЗАНО ответить UNIT ATTENTION на первую команду,
        // а занятое внутренней работой — "становится готов". Раньше и то и
        // другое было для нас просто отказом записи. Эталон такие повторяет
        // (SCSI-слой Linux даёт команде несколько попыток), и мы теперь тоже:
        // до трёх попыток на кусок, и только по ВРЕМЕННОЙ причине.
        if (csw_status != 0) {
            ScsiSense sn = scsi_request_sense(g_console_ep, idx, dev.slot_id);
            if (scsi_sense_is_transient(sn) && rw_retries < 3) {
                rw_retries++;
                sys_puthex32(g_console_ep, "[USB] запись: временный отказ, повторяю кусок, попытка ", rw_retries);
                scsi_sense_report(g_console_ep, "WRITE(10)", sn);
                continue; // тот же кусок, done не двигаем
            }
            sys_puts(g_console_ep, "[USB] ОШИБКА: запись отвергнута устройством.\n");
            scsi_sense_report(g_console_ep, "WRITE(10)", sn);
            return false;
        }
        // issuse.txt №11: симметрично чтению — приняли меньше запрошенного,
        // значит запись не полноценная, даже если статус формально 0.
        ok = (actual == n * 512u);
        done += n;
    }
    // issuse.txt №66 — "занят, но жив" для watchdog'а, см. комментарий у
    // g_usb_liveness_ntfn выше.
    if (ok && g_usb_liveness_ntfn != 0) seL4_Signal(g_usb_liveness_ntfn);
    return ok;
}

// exfat.h фиксирует сигнатуру block_read_fn/block_write_fn без параметра
// контекста — N тонких обёрток, каждая жёстко зашивает СВОЙ индекс и
// делегирует общей hardware_usb_rw_generic_*(idx, ...) выше. Написаны
// явно (не через макрос) — USB_MAX_DEVICES мало (4), явный код читается
// проще, чем макрос+его раскрытие в диагностике компилятора.
static bool hardware_usb_read_0(uint32_t s, uint32_t c, void* b) { return hardware_usb_rw_generic_read(0, s, c, b); }
static bool hardware_usb_read_1(uint32_t s, uint32_t c, void* b) { return hardware_usb_rw_generic_read(1, s, c, b); }
static bool hardware_usb_read_2(uint32_t s, uint32_t c, void* b) { return hardware_usb_rw_generic_read(2, s, c, b); }
static bool hardware_usb_read_3(uint32_t s, uint32_t c, void* b) { return hardware_usb_rw_generic_read(3, s, c, b); }
static bool hardware_usb_read_4(uint32_t s, uint32_t c, void* b) { return hardware_usb_rw_generic_read(4, s, c, b); }
static bool hardware_usb_read_5(uint32_t s, uint32_t c, void* b) { return hardware_usb_rw_generic_read(5, s, c, b); }
static bool hardware_usb_read_6(uint32_t s, uint32_t c, void* b) { return hardware_usb_rw_generic_read(6, s, c, b); }
static bool hardware_usb_read_7(uint32_t s, uint32_t c, void* b) { return hardware_usb_rw_generic_read(7, s, c, b); }
static bool hardware_usb_write_0(uint32_t s, uint32_t c, const void* b) { return hardware_usb_rw_generic_write(0, s, c, b); }
static bool hardware_usb_write_1(uint32_t s, uint32_t c, const void* b) { return hardware_usb_rw_generic_write(1, s, c, b); }
static bool hardware_usb_write_2(uint32_t s, uint32_t c, const void* b) { return hardware_usb_rw_generic_write(2, s, c, b); }
static bool hardware_usb_write_3(uint32_t s, uint32_t c, const void* b) { return hardware_usb_rw_generic_write(3, s, c, b); }
static bool hardware_usb_write_4(uint32_t s, uint32_t c, const void* b) { return hardware_usb_rw_generic_write(4, s, c, b); }
static bool hardware_usb_write_5(uint32_t s, uint32_t c, const void* b) { return hardware_usb_rw_generic_write(5, s, c, b); }
static bool hardware_usb_write_6(uint32_t s, uint32_t c, const void* b) { return hardware_usb_rw_generic_write(6, s, c, b); }
static bool hardware_usb_write_7(uint32_t s, uint32_t c, const void* b) { return hardware_usb_rw_generic_write(7, s, c, b); }
static_assert(USB_MAX_DEVICES == 8, "добавьте ещё пару hardware_usb_read_N/write_N и строку в step15_mount_filesystem, если увеличили USB_MAX_DEVICES");

// GPT (GUID Partition Table) — найдено на живом железе: NVMe SSD через
// переходник, ранее стоявший системным диском в другом компьютере,
// размечен GPT, а не legacy MBR. Protective MBR (LBA 0) по спецификации
// UEFI ВСЕГДА содержит РОВНО ОДНУ запись — #0, типа 0xEE, на весь диск —
// это не "MBR без разделов", а гарантированный признак "настоящая таблица
// разделов — в GPT-заголовке на LBA1", отличимый от отсутствия разметки.
static bool gpt_type_is_basic_data(const uint8_t *entry) {
    // "Microsoft Basic Data" GUID EBD0A0A2-B9E5-4433-87C0-68B6B72699C7,
    // как записано на диске (mixed-endian, см. UEFI spec §5.3.3) — общий
    // тип для NTFS/exFAT/FAT32 в GPT (GPT не различает их отдельными GUID);
    // окончательную проверку "это точно exFAT" всё равно делает exfat_init()
    // по сигнатуре, как и для MBR-пути ниже.
    static const uint8_t kBasicData[16] = {
        0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44,
        0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7
    };
    for (int i = 0; i < 16; i++) if (entry[i] != kBasicData[i]) return false;
    return true;
}

static bool find_gpt_exfat_partition(seL4_CPtr console_ep, int idx) {
    driver_state_step(USB_STEP_PARTITION_SCAN); // пошаговый watchdog, см. common.h/UsbStep
    uint8_t hdr[512];
    if (!hardware_usb_rw_generic_read(idx, 1, 1, hdr)) return false;
    static const uint8_t kSig[8] = {'E','F','I',' ','P','A','R','T'};
    for (int i = 0; i < 8; i++) {
        if (hdr[i] != kSig[i]) {
            sys_puts(console_ep, "[USB]   ПРЕДУПРЕЖДЕНИЕ: protective MBR (0xEE) есть, но подписи GPT-заголовка (EFI PART) на LBA1 нет — пропускаю.\n");
            return false;
        }
    }
    uint64_t part_entry_lba = 0;
    for (int i = 0; i < 8; i++) part_entry_lba |= ((uint64_t)hdr[72 + i]) << (8 * i);
    uint32_t num_entries = (uint32_t)hdr[80] | ((uint32_t)hdr[81] << 8) | ((uint32_t)hdr[82] << 16) | ((uint32_t)hdr[83] << 24);
    uint32_t entry_size  = (uint32_t)hdr[84] | ((uint32_t)hdr[85] << 8) | ((uint32_t)hdr[86] << 16) | ((uint32_t)hdr[87] << 24);
    // Нижняя граница — 128, а не "не ноль" (аудит 2026-11-12). Ниже из
    // каждой записи читаются байты 0..15 (тип) и 32..39 (начальный LBA),
    // то есть запись обязана быть не короче 40 байт. При заявленном
    // размере 32 в четыре сектора помещается 64 записи, тип последней
    // (смещение 2016) ещё лежит в entry_buf, а её LBA читался бы со
    // смещения 2048 — уже ЗА буфером, из соседних статических данных
    // драйвера, и эти четыре байта тут же уходили бы устройству номером
    // сектора в READ(10). Размер приходит с диска, то есть от того, кто
    // вставил накопитель. По UEFI (5.3.2) допустимы только 128 * 2^n.
    if (entry_size < 128 || entry_size > 512) {
        sys_puts(console_ep, "[USB]   ПРЕДУПРЕЖДЕНИЕ: GPT SizeOfPartitionEntry подозрительный — пропускаю.\n");
        return false;
    }
    // Номера секторов у нас 32-битные (READ(10)), а в GPT — 64-битные.
    // Усечённый адрес таблицы разделов указал бы на произвольное место
    // диска, и оно было бы разобрано как таблица.
    if (part_entry_lba > 0xFFFFFFFFull - 4ull) {
        sys_puts(console_ep, "[USB]   ПРЕДУПРЕЖДЕНИЕ: таблица разделов GPT лежит за пределом 32-битного LBA — пропускаю.\n");
        return false;
    }
    // Ограничиваемся первыми 4 секторами таблицы разделов (при типичном
    // entry_size=128 — до 16 записей) — с большим запасом хватает на
    // ESP+MSR+данные+recovery, которые реально встречаются на живых дисках;
    // не читаем всю (обычно 32-секторную) таблицу ради экономии bulk-транзакций.
    constexpr uint32_t kScanSectors = 4;
    static uint8_t entry_buf[512 * kScanSectors];
    if (!hardware_usb_rw_generic_read(idx, (uint32_t)part_entry_lba, kScanSectors, entry_buf)) return false;
    uint32_t entries_per_sector = 512 / entry_size;
    uint32_t max_entries = entries_per_sector * kScanSectors;
    if (max_entries > num_entries) max_entries = num_entries;
    for (uint32_t i = 0; i < max_entries; i++) {
        const uint8_t *entry = entry_buf + i * entry_size;
        bool all_zero = true;
        for (int b = 0; b < 16; b++) if (entry[b] != 0) { all_zero = false; break; }
        if (all_zero) continue;
        if (gpt_type_is_basic_data(entry)) {
            uint64_t start_lba = 0;
            for (int b = 0; b < 8; b++) start_lba |= ((uint64_t)entry[32 + b]) << (8 * b);
            // Раздел за пределом 32-битного LBA нам недоступен (см. выше);
            // усечение смонтировало бы совсем другое место диска.
            if (start_lba > 0xFFFFFFFFull) continue;
            g_usb_devices[idx].partition_start_sector = (uint32_t)start_lba;
            if (LOG_USB) sys_puthex32(console_ep, "[USB]   GPT: найден раздел Microsoft Basic Data, start LBA = ", (uint32_t)start_lba);
            return true;
        }
    }
    sys_puts(console_ep, "[USB]   GPT: раздела типа Microsoft Basic Data (NTFS/exFAT/FAT32) не нашлось.\n");
    return false;
}

// Milestone 7 — поиск начала exFAT-раздела на USB-накопителе, тот же приём,
// что find_exfat_partition() в blk_driver.cpp: ищем MBR-запись типа 0x07.
// В отличие от SD-карты (где ВСЕГДА двухпартиционная схема — первая FAT32
// для прошивки, вторая exFAT), флешка может быть отформатирована ОДНИМ
// разделом "суперфлоппи" (exFAT прямо с LBA 0, без MBR вообще) — если MBR
// не найден или нет записи типа 0x07, просто оставляем start_sector=0 и
// пробуем монтировать оттуда; настоящую проверку "это точно exFAT" всё
// равно делает exfat_init() по сигнатуре, а не эта функция. Если MBR есть,
// но все 4 записи пусты, кроме записи 0 типа 0xEE — это protective MBR,
// разбираем GPT (find_gpt_exfat_partition) вместо "разделов нет".
static void find_usb_exfat_partition(seL4_CPtr console_ep, int idx) {
    driver_state_step(USB_STEP_PARTITION_SCAN); // пошаговый watchdog, см. common.h/UsbStep
    uint8_t sector0[512];
    if (!hardware_usb_rw_generic_read(idx, 0, 1, sector0)) {
        sys_puts(console_ep, "[USB] ПРЕДУПРЕЖДЕНИЕ: не удалось прочитать сектор 0 для поиска раздела.\n");
        return;
    }
    uint16_t sig = (uint16_t)sector0[510] | ((uint16_t)sector0[511] << 8);
    if (sig != 0xAA55) {
        if (LOG_USB) sys_puts(console_ep, "[USB]   MBR-подписи нет — пробую монтировать как superfloppy (exFAT прямо с LBA 0).\n");
        return;
    }
    for (int i = 0; i < 4; i++) {
        const uint8_t *entry = &sector0[0x1BE + i * 16];
        if (entry[4] == 0x07) { // exFAT/NTFS — уточняется в exfat_init() по сигнатуре
            g_usb_devices[idx].partition_start_sector = (uint32_t)entry[8] | ((uint32_t)entry[9] << 8)
                                          | ((uint32_t)entry[10] << 16) | ((uint32_t)entry[11] << 24);
            if (LOG_USB) sys_puthex32(console_ep, "[USB]   Найден раздел-кандидат (тип 0x07), start LBA = ", g_usb_devices[idx].partition_start_sector);
            return;
        }
    }
    if (sector0[0x1BE + 4] == 0xEE) {
        if (find_gpt_exfat_partition(console_ep, idx)) return;
    }
    if (LOG_USB) sys_puts(console_ep, "[USB]   MBR есть, но раздела типа 0x07 (exFAT) не нашлось — пробую монтировать с LBA 0 как есть.\n");
}

// Шаг 15 — монтирование exFAT (только чтение в этой фазе, см.
// RPI4_USB_ALLOW_WRITE). slot_id сохраняется в g_usb_devices[idx].slot_id
// — hardware_usb_read_N/write_N вызываются exfat.cpp БЕЗ параметра idx
// (фиксированная сигнатура), берут его из того, КАКАЯ ИЗ N ОБЁРТОК была
// передана exfat_init() ниже.
// Одна строка на устройство, СОБРАННАЯ ЦЕЛИКОМ и напечатанная ОДНИМ
// вызовом консоли.
//
// Зачем именно так: sys_puthex32() печатает метку и число ДВУМЯ разными
// вызовами, и между ними в консоль успевает вклиниться другой драйвер —
// в живом логе "UAS: устройство ПОДДЕРЖИВАЕТ, интерфейс/alt = " и само
// число оказались в разных местах экрана, а между ними влез [MBOX]. Плюс
// сведения об устройстве были размазаны по трём строкам (поддержка UAS,
// скорость, точка монтирования), и при двух накопителях понять, что к
// чему относится, было нельзя. Здесь всё про одно устройство — одной
// неразрывной строкой.
static void usb_print_device_summary(seL4_CPtr console_ep, int idx) {
    UsbDeviceSlot &dev = g_usb_devices[idx];
    char line[224];
    int n = 0;
    auto put = [&](const char* t) { while (*t && n < (int)sizeof(line) - 1) line[n++] = *t++; };
    auto put_dec = [&](uint64_t v) {
        char tmp[24]; int k = 0;
        if (v == 0) tmp[k++] = '0';
        while (v > 0 && k < (int)sizeof(tmp)) { tmp[k++] = (char)('0' + (uint32_t)(v % 10)); v /= 10; }
        while (k > 0 && n < (int)sizeof(line) - 1) line[n++] = tmp[--k];
    };

    put("[USB] /mnt/");
    put(dev.volume_name);
    put("  ");
    switch (dev.link_speed) {
        case 4:  put("SuperSpeed"); break;
        case 3:  put("High-Speed"); break;
        case 2:  put("Low-Speed");  break;
        case 1:  put("Full-Speed"); break;
        default: put("скорость неизвестна"); break;
    }
    put(" | ");
    if (dev.uas_active) {
        put("UAS, потоков ");
        put_dec((uint64_t)1u << dev.uas.status_streams);
    } else if (dev.uas.found) {
        put("Bulk-Only (UAS объявлен, но не включён)");
    } else {
        put("Bulk-Only (UAS не поддерживается)");
    }
    if (dev.capacity.found && dev.capacity.block_size > 0) {
        uint64_t bytes = ((uint64_t)dev.capacity.last_lba + 1ull) * dev.capacity.block_size;
        put(" | ");
        put_dec(bytes / (1024ull * 1024ull * 1024ull));
        put(" ГиБ");
    }
    put(dev.behind_hub ? " | за хабом\n" : "\n");
    line[n] = '\0';
    sys_puts(console_ep, line);
}

static void step15_mount_filesystem(seL4_CPtr console_ep, int idx, uint8_t slot_id) {
    driver_state_step(USB_STEP_EXFAT_MOUNT); // пошаговый watchdog, см. common.h/UsbStep
    if (LOG_USB) sys_puts(console_ep, "[USB] Шаг 15: монтирование exFAT (только чтение).\n");
    UsbDeviceSlot &dev = g_usb_devices[idx];
    dev.slot_id = slot_id;
    dev.partition_start_sector = 0;
    find_usb_exfat_partition(console_ep, idx);
    // Объявляем свой потолок ДО монтирования: bounce-буфер устройства —
    // USB_BOUNCE_PAGES страниц, и без этого exFAT-слой продолжал бы просить
    // по 8 секторов (4 КБ), разбивая крупную запись на десятки SCSI-команд
    // (см. max_sectors_per_io в h/exfat.h). exfat_init() поля структуры не
    // обнуляет, только доставляет свои — значение переживёт вызов.
    dev.fs.max_sectors_per_io = USB_MAX_SECTORS_PER_IO;
    bool mounted;
    switch (idx) {
        case 0:  mounted = exfat_init(&dev.fs, hardware_usb_read_0, hardware_usb_write_0); break;
        case 1:  mounted = exfat_init(&dev.fs, hardware_usb_read_1, hardware_usb_write_1); break;
        case 2:  mounted = exfat_init(&dev.fs, hardware_usb_read_2, hardware_usb_write_2); break;
        case 3:  mounted = exfat_init(&dev.fs, hardware_usb_read_3, hardware_usb_write_3); break;
        case 4:  mounted = exfat_init(&dev.fs, hardware_usb_read_4, hardware_usb_write_4); break;
        case 5:  mounted = exfat_init(&dev.fs, hardware_usb_read_5, hardware_usb_write_5); break;
        case 6:  mounted = exfat_init(&dev.fs, hardware_usb_read_6, hardware_usb_write_6); break;
        default: mounted = exfat_init(&dev.fs, hardware_usb_read_7, hardware_usb_write_7); break;
    }
    if (mounted) {
        dev.storage_mounted = true;
        if (LOG_USB) sys_puts(console_ep, "[USB]   exFAT смонтирован (только чтение).\n");
    } else {
        dev.storage_mounted = false;
        sys_puts(console_ep, "[USB] ОШИБКА: exFAT не смонтировался (не exFAT / повреждён / не тот раздел?).\n");
    }
}

// Milestone 1 (закрытие Фазы 14, см. ROADMAP.md/план) — раньше единая
// run_bring_up() делала И контроллерную инициализацию (Шаги 0-4, разово
// нужную ОДИН РАЗ за всё время жизни процесса — повторный HCRST/пересоздание
// колец убил бы состояние уже смонтированного устройства), И перечисление
// конкретного устройства (Шаги 5-8, нужное на КАЖДОЕ подключение). Для
// hot-plug (Milestone 11) нужно уметь звать второе без первого — отсюда
// разделение на xhci_controller_init() (один раз) и
// enumerate_and_mount_device(port) (на каждое устройство/переподключение).
static bool xhci_controller_init(seL4_CPtr console_ep, uint32_t &max_ports) {
    driver_state_step(USB_STEP_CONTROLLER_INIT); // пошаговый watchdog, см. common.h/UsbStep
    // g_pcie_rc_base — фиксированный vaddr (PLAT_PCIE_RC_VADDR), реально
    // замаплен main.cpp безусловно вместе со всем остальным MMIO
    // is_driver==6 (см. spawn_process()) — отдельной проверки на nullptr
    // тут не нужно, тот же приём, что и у g_xhci_base ниже.
    step0_check_link(console_ep);

    uint8_t caplen; uint32_t hcsparams1, hcsparams2, hccparams1;
    if (!step1_read_capabilities(console_ep, caplen, hcsparams1, hcsparams2, hccparams1)) return false;

    // Версия прошивки VL805 — PCI config 0x50, как xhci_vl805_get_fw_version()
    // в ядре Raspberry Pi. От неё зависит обход ошибки TT встроенного хаба
    // (см. g_vl805_hub_tt_quirk). Индекс конфиг-окна на VL805 выставлен
    // root'ом (см. read_vl805_devstatus_direct); проверяем Vendor/Device,
    // чтобы не поверить чужому регистру.
    {
        uint32_t id = *(volatile uint32_t*)(PLAT_PCIE_CFG_DATA_USB_VADDR + 0x00);
        uint32_t fw = *(volatile uint32_t*)(PLAT_PCIE_CFG_DATA_USB_VADDR + 0x50);
        if (id == 0x34831106u) { // Device 0x3483, Vendor 0x1106 (VIA)
            // Обход включаем ВСЕГДА, а не только на прошивке старше
            // 0x0138C0, как в эталоне: стоит он меньше 200 мкс на
            // постановку запроса устройству, которое и так опрашивается
            // раз в 16 мс, а выключать единственную известную меру против
            // ошибок TT у этого контроллера смысла нет.
            //
            // ЧЕГО ЭТОТ ФЛАГ НЕ ДЕЛАЕТ (проверено разбором кода
            // 2026-09-12, чтобы не приписывать ему чужую заслугу):
            // сам обход применяется только к устройству на хабе ПЕРВОГО
            // яруса — см. vl805_hub_tt_quirk_wait(), условие hub_tier == 1,
            // оно повторяет эталонное route & 0xffff0 == 0. На RPi4 весь
            // USB2 идёт через встроенный хаб VIA (он и есть ярус 0),
            // значит ярус 1 — это устройство в порту самой платы, а
            // устройство во ВНЕШНЕМ хабе уже ярус 2, и обход к нему не
            // применяется. Зависание "SuperSpeed-накопитель за хабом плюс
            // Full Speed клавиатура" (issuse.txt №9) убрал НЕ этот флаг, а
            // ограничение опроса клавиатуры 16 мс в step_kbd_configure().
            g_vl805_hub_tt_quirk = true;
            // Подписи короткие не просто так: строка длиннее
            // USB_PUTS_MAX_CHUNK уезжает в консоль двумя сообщениями и
            // может перемешаться с чужой — см. sys_puts.
            sys_puthex32(console_ep, (fw < VL805_FW_VER_0138C0)
                ? "[USB] VL805: прошивка старая, обход TT включён, версия = "
                : "[USB] VL805: обход TT включён, версия прошивки = ", fw);
        } else {
            sys_puthex32(console_ep, "[USB] VL805: конфиг-окно указывает не на VL805, Vendor/Device = ", id);
        }
    }
    g_max_psa_size = (hccparams1 >> 12) & 0xFu;
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   Max Primary Stream Array Size (HCCPARAMS1[15:12]) = ", g_max_psa_size);

    g_op_base = g_xhci_base + caplen;
    if ((caplen % 8) != 0) {
        sys_puthex32(console_ep, "[USB] ВНИМАНИЕ: CAPLENGTH не кратен 8, регистры не выровнены: ", caplen);
    }
    uint32_t dboff = *reg32(g_xhci_base, XHCI_DBOFF) & ~0x3u;
    uint32_t rtsoff = *reg32(g_xhci_base, XHCI_RTSOFF) & ~0x1Fu;
    g_db_base = g_xhci_base + dboff;
    g_rt_base = g_xhci_base + rtsoff;
    g_ctx_size = (hccparams1 & (1u << 2)) ? 64 : 32; // CSZ

    max_ports = (hcsparams1 >> 24) & 0xFF;
    uint32_t max_slots = hcsparams1 & 0xFF;
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   MaxPorts = ", max_ports);
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   MaxSlots = ", max_slots);
    if (LOG_USB) sys_puthex32(console_ep, "[USB]   Context size = ", (uint32_t)g_ctx_size);

    if (!step2_reset(console_ep)) return false;
    if (!step3_setup_rings(console_ep, hcsparams2)) return false;
    if (!step4_run(console_ep)) return false;
    return true;
}

// Фаза 15 (несколько накопителей, см. ROADMAP.md/план) — находит первый
// НЕ занятый слот в g_usb_devices[]/слот ТЕКУЩЕГО смонтированного
// устройства на данном root-порту. -1 = не найдено.
static int find_free_device_slot() {
    for (int i = 0; i < USB_MAX_DEVICES; i++) if (!g_usb_devices[i].in_use) return i;
    return -1;
}
static int find_device_by_port(int port) {
    for (int i = 0; i < USB_MAX_DEVICES; i++) if (g_usb_devices[i].in_use && g_usb_devices[i].port == port) return i;
    return -1;
}
// Milestone A1 (Фаза 15, см. ROADMAP.md/план) — ВРЕМЕННО: VFS-диспетчер и
// USB_CMD_LIST/USB_CMD_GET_VOLUME_NAME (см. main() ниже) пока обслуживают
// только ПЕРВОЕ найденное/смонтированное устройство — честный,
// промежуточный шаг перед Milestone A3 (реальная многоустройственная
// маршрутизация по имени тома в самом пути, требует изменений в
// shell.cpp/h/sys_client.h/sbin/ls.cpp/sbin/mv.cpp — отдельный milestone).
// -1, если ни одного нет — вызывающий код обязан проверять.
static int first_found_device_idx() {
    for (int i = 0; i < USB_MAX_DEVICES; i++) if (g_usb_devices[i].found.found) return i;
    return -1;
}
static int first_mounted_device_idx() {
    for (int i = 0; i < USB_MAX_DEVICES; i++) if (g_usb_devices[i].storage_mounted) return i;
    return -1;
}

// Milestone A3 (Фаза 15) — путь приходит от клиента уже БЕЗ "/mnt" (см.
// route_vfs_path() в shell.cpp/h/sys_client.h — клиент срезает только сам
// "/mnt" целиком, без лишнего IPC на каждый путь), ведущий компонент
// остатка — имя тома (volume_name СМОНТИРОВАННОГО устройства), не
// хардкоженное "usb0". Срезает совпавшее "/<имя>" ПРЯМО В БУФЕРЕ (тот же
// приём, что раньше делал клиент) — пустой остаток -> "/", иначе
// возвращает индекс устройства; -1, если ведущий компонент не совпал ни
// с одним смонтированным устройством (честная ошибка выше по стеку).
static int resolve_device_by_path(char *path) {
    if (path[0] != '/') return -1;
    int end = 1;
    // issuse.txt №17: раньше без верхней границы — если SHM-страница
    // заполнена край в край без нулевого байта (баг/неисправный клиент),
    // сканирование уходило за пределы замапленной страницы в
    // немаппированную память. 512 — с большим запасом относительно
    // реальных путей (том + подпуть), хорошо укладывается в любую
    // реальную SHM-страницу этого проекта.
    while (path[end] != '\0' && path[end] != '/' && end < 511) end++;
    int name_len = end - 1;
    for (int i = 0; i < USB_MAX_DEVICES; i++) {
        if (!g_usb_devices[i].storage_mounted) continue;
        int vlen = (int)my_strlen(g_usb_devices[i].volume_name);
        if (vlen != name_len) continue;
        bool match = true;
        for (int k = 0; k < vlen; k++) {
            if (g_usb_devices[i].volume_name[k] != path[1 + k]) { match = false; break; }
        }
        if (!match) continue;
        const char *remainder = path + end;
        if (remainder[0] == '\0') { path[0] = '/'; path[1] = '\0'; }
        else {
            // Та же граница, что у разбора имени тома выше (issuse.txt
            // №17), — там её поставили, а здесь, на сдвиге остатка, нет:
            // цикл шёл до нулевого байта без предела. path — это сама
            // страница 0 общей памяти, которую пишет клиент; строка без
            // терминатора увела бы чтение и ЗАПИСЬ за конец пути, в
            // TX-область сети на той же странице (смещение 0x280) и
            // дальше за страницу. Остаток, не уместившийся в предел, —
            // это не путь: честный отказ маршрутизации.
            int j = 0;
            while (remainder[j] != '\0' && end + j < 511) { path[j] = remainder[j]; j++; }
            if (remainder[j] != '\0') return -1;
            path[j] = '\0';
        }
        return i;
    }
    return -1;
}

// Шаги 5-8 для КОНКРЕТНОГО порта — вызывается один раз на boot-пути (после
// сканирования, см. run_bring_up()) и один раз на каждое hot-plug
// подключение (Milestone 11), без пересоздания колец/повторного HCRST.
// idx — индекс в g_usb_devices[], выделенный вызывающим (см.
// try_enumerate_port ниже) ДО начала перечисления. out_slot_id — выводит
// выделенный Slot ID (0, если Enable Slot не дошёл до успеха) вызывающему,
// ЧТОБЫ ОН МОГ его освободить (см. step_disable_slot), если решит, что
// это не то устройство.
// Milestone B3 (Фаза 15) — общий хвост перечисления (Шаги 8-15), ПОСЛЕ
// Address Device (у каждого пути — корневой порт или за хабом — СВОЙ
// вызов Шага 7, разные поля Slot Context, см. step7_address_device()) —
// дальше всё идентично: GET_DESCRIPTOR/Configure Endpoint/
// SET_CONFIGURATION/SCSI/exFAT не зависят от того, корневой это порт или
// хаб. Вынесено из enumerate_and_mount_device(), чтобы
// enumerate_device_behind_hub() могла переиспользовать его же, а не
// дублировать 15 строк подряд идущих вызовов.
static void continue_enumeration_after_address(seL4_CPtr console_ep, int idx, uint8_t slot_id, int port, uint32_t port_speed) {
    // Транспорт выбирается заново на КАЖДОМ перечислении: слот
    // переиспользуется без обнуления (см. find_free_device_slot() —
    // освобождение это только in_use=false), и остатки от прежнего
    // накопителя в этом же слоте иначе поехали бы дальше.
    g_usb_devices[idx].link_speed = port_speed;
    g_usb_devices[idx].uas_active = false;
    g_usb_devices[idx].uas_eps_configured = false;
    g_usb_devices[idx].uas_use_streams = false;
    g_usb_devices[idx].uas = UsbUasPipes{};
    g_usb_devices[idx].kbd = false;
    g_usb_devices[idx].kbd_ep_addr = 0;
    g_usb_devices[idx].kbd_dci = 0;
    g_usb_devices[idx].kbd_pending_trb = 0;
    g_usb_devices[idx].kbd_repeat_key = 0;
    // NumLock включён — так клавиатура ведёт себя после подачи питания, и
    // так цифровой блок даёт цифры (прежнее поведение драйвера). Это не
    // предположение о железе: состояние тут же отправляется на индикаторы
    // (kbd_leds_dirty ниже), то есть наше становится истинным.
    g_usb_devices[idx].kbd_locks = KBD_LOCK_NUM;
    g_usb_devices[idx].kbd_leds_dirty = true;
    g_usb_devices[idx].kbd_errors = 0;
    g_usb_devices[idx].kbd_recover_at = 0;
    g_usb_devices[idx].hub_int_errors = 0;
    g_usb_devices[idx].hub_recover_at = 0;
    for (int k = 0; k < 8; k++) g_usb_devices[idx].kbd_old[k] = 0;
    step8_get_device_descriptor(console_ep, idx, slot_id);
    if (!g_usb_devices[idx].found.found) return;
    // Milestone 3 — bDeviceClass часто 0 (класс на уровне Interface, не
    // Device) — окончательно решаем по Configuration/Interface Descriptor,
    // не только по Device Descriptor (Шаг 8 сам по себе не различает
    // Mass Storage от чего угодно ещё с bDeviceClass=0). bDeviceClass=0x09
    // (хаб) — известен уже здесь, из Шага 8, и НАДЁЖЕН (в отличие от
    // Mass Storage хаб не прячет класс на уровне Interface).
    bool is_hub = (g_usb_devices[idx].found.device_class == USB_CLASS_HUB);
    step9_get_configuration_descriptor(console_ep, idx, slot_id, port_speed, is_hub);
    // Milestone B1 (Фаза 15) — хаб идёт ОТДЕЛЬНОЙ веткой: у него
    // ЗАКОНОМЕРНО нет Mass Storage bulk-эндпоинтов (см. is_hub выше),
    // вместо Шагов 10-15 — class-специфичный Hub Descriptor.
    // try_enumerate_port() решит, оставлять ли слот занятым хабом.
    if (is_hub) {
        step_hub_enumerate(console_ep, idx, slot_id);
        // Milestone B3 — Configure Endpoint (слот, см. step_hub_configure_slot())
        // ОБЯЗАТЕЛЕН до попытки адресовать любого ребёнка этого хаба —
        // если он не удался, честно НЕ сканируем downstream-порты (нет
        // смысла находить детей, которых всё равно не сможем адресовать).
        if (!step_hub_configure_slot(console_ep, idx, slot_id, port, port_speed)) return;
        // Milestone B4 — сразу "вооружаем" Interrupt-эндпоинт статуса
        // портов (одна слушающая TRB) — дальше poll_hub_interrupts()
        // подхватит её на heartbeat-тиках, обеспечивая динамический
        // hot-plug ЗА хабом без перезагрузки.
        hub_enqueue_interrupt_listen(idx);
        // Milestone B2 (Фаза 15) — статический скан downstream-портов
        // сразу после того, как узнали bNbrPorts; если Hub Descriptor не
        // прочитался, hub_num_ports==0 и цикл внутри просто не выполнится.
        step_hub_scan_downstream_ports(console_ep, idx, slot_id);
        return;
    }
    // HID boot-клавиатура — своя ветка, как у хаба: bulk-эндпоинтов у неё
    // законно нет, и путь накопителя ниже ей не подходит.
    if (g_usb_devices[idx].kbd) {
        if (!step_kbd_configure(console_ep, idx, slot_id, port, port_speed)) g_usb_devices[idx].kbd = false;
        return;
    }
    if (!g_usb_devices[idx].bulk_eps.found) return; // не Mass Storage/SCSI/BOT — try_enumerate_port сам решит, пробовать ли дальше
    // Milestone 4 — активируем bulk-эндпоинты и переводим устройство в
    // Configured-состояние. Без этого никакие данные передавать нельзя —
    // устройство остаётся в Addressed-состоянии (см. USB спецификацию,
    // диаграмма состояний устройства).
    if (!step10_configure_endpoints(console_ep, idx, slot_id, port, port_speed)) return;
    if (!step11_set_configuration(console_ep, idx, slot_id)) return;
    // UAS — переключаем транспорт ДО первой SCSI-команды, чтобы INQUIRY/
    // TEST UNIT READY/READ CAPACITY уже шли по нему и служили его первой
    // живой проверкой. Любая осечка — откат на Bulk-Only, устройство
    // остаётся рабочим.
    if (USB_UAS_ENABLE && g_usb_devices[idx].uas.found) {
        if (!step_uas_setup(console_ep, idx, slot_id, port, port_speed)) {
            uas_fallback_to_bot(console_ep, idx, slot_id, port, port_speed);
        } else if (!uas_probe_no_data(console_ep, idx, slot_id)) {
            // Транспорт не отвечает даже на команду без данных — дальше
            // INQUIRY/READ CAPACITY только испортят картину.
            uas_fallback_to_bot(console_ep, idx, slot_id, port, port_speed);
        }
    }
    // Milestone 5 — первая настоящая проверка данных через bulk-эндпоинты.
    step12_inquiry(console_ep, idx, slot_id);
    // Milestone 6 — готовность устройства + ёмкость (нужна для Milestone 7,
    // монтирования exFAT).
    if (!step13_test_unit_ready(console_ep, idx, slot_id)) {
        if (!g_usb_devices[idx].uas_active) return;
        // Первая же команда по UAS не прошла — это ровно тот случай, ради
        // которого держим откат: возвращаемся на BOT и пробуем ещё раз.
        sys_puts(console_ep, "[USB] UAS: первая SCSI-команда не прошла.\n");
        uas_fallback_to_bot(console_ep, idx, slot_id, port, port_speed);
        step12_inquiry(console_ep, idx, slot_id);
        if (!step13_test_unit_ready(console_ep, idx, slot_id)) return;
    }
    if (!step14_read_capacity(console_ep, idx, slot_id)) return;
    // Milestone 7 — монтируем exFAT (только чтение).
    step15_mount_filesystem(console_ep, idx, slot_id);
}

// Шаги 5-8 для КОНКРЕТНОГО порта — вызывается один раз на boot-пути (после
// сканирования, см. run_bring_up()) и один раз на каждое hot-plug
// подключение (Milestone 11), без пересоздания колец/повторного HCRST.
// idx — индекс в g_usb_devices[], выделенный вызывающим (см.
// try_enumerate_port ниже) ДО начала перечисления. out_slot_id — выводит
// выделенный Slot ID (0, если Enable Slot не дошёл до успеха) вызывающему,
// ЧТОБЫ ОН МОГ его освободить (см. step_disable_slot), если решит, что
// это не то устройство.
static void enumerate_and_mount_device(seL4_CPtr console_ep, int idx, int port, uint8_t &out_slot_id) {
    driver_state_step(USB_STEP_ENUMERATE); // пошаговый watchdog, см. common.h/UsbStep
    out_slot_id = 0;
    if (!step5_port_reset(console_ep, port)) return;

    uint32_t portsc = *reg32(g_op_base, XHCI_OP_PORTSC_BASE + (uintptr_t)(port - 1) * 0x10);
    uint32_t port_speed = (portsc >> 10) & 0xF;

    uint8_t slot_id = 0;
    if (!step6_enable_slot(console_ep, slot_id)) return;
    out_slot_id = slot_id;
    // Milestone B3 — НАЙДЕНО НА ЖИВОМ ЖЕЛЕЗЕ: раньше g_usb_devices[idx].slot_id/.port
    // выставлялись только СНАРУЖИ, в try_enumerate_port(), ПОСЛЕ того, как
    // весь этот вызов (включая вложенный, для хаба — step_hub_scan_downstream_ports()
    // -> enumerate_device_behind_hub()) уже вернул управление. Если ЭТО
    // устройство — хаб, его дети читают g_usb_devices[hub_idx].slot_id/.port
    // ИЗНУТРИ этого же вызова (см. enumerate_device_behind_hub()) — там
    // ещё лежали 0 (невалидные Slot ID/Root Hub Port Number, подтверждено
    // диагностическим дампом Input Context) — Parameter Error на Address
    // Device ребёнка. Выставляем здесь же, сразу после Enable Slot —
    // try_enumerate_port() и step15_mount_filesystem() пишут то же самое
    // значение позже повторно, безопасно.
    g_usb_devices[idx].slot_id = slot_id;
    g_usb_devices[idx].port = port;
    if (!step7_address_device(console_ep, idx, slot_id, port, port_speed)) return;
    continue_enumeration_after_address(console_ep, idx, slot_id, port, port_speed);
}

// Milestone B3 (Фаза 15) — устройство ЗА хабом (не на корневом порту).
// Отличия от enumerate_and_mount_device(): нет своего Port Reset (сброс
// СВОЕГО, downstream-порта хаба уже сделан вызывающим —
// step_hub_scan_downstream_ports()); Enable Slot — своя, отдельная
// команда (у каждого устройства в топологии свой Slot ID, даже за одним
// хабом), Address Device — с полями хаб-топологии (parent_* поля
// UsbDeviceSlot, выставляются здесь ДО step7_address_device(), которая
// их читает). Дальше — тот же общий хвост (Шаги 8-15), что и у
// корневых устройств.
static void enumerate_device_behind_hub(seL4_CPtr console_ep, int hub_idx, uint8_t hub_port, int idx, uint8_t &out_slot_id, uint32_t device_speed) {
    out_slot_id = 0;
    UsbDeviceSlot &hub = g_usb_devices[hub_idx];
    UsbDeviceSlot &self = g_usb_devices[idx];
    self.behind_hub = true;
    self.parent_hub_idx = hub_idx;
    self.parent_hub_slot_id = hub.slot_id;
    self.parent_port_number = hub_port;
    self.parent_multi_tt = (hub.found.device_protocol == 2); // см. USB 2.0 spec, Hub Class Device Descriptor bDeviceProtocol — для SS-хаба (protocol==3) остаётся false, MTT/TT не для SS
    self.parent_tt_think_time = hub.hub_tt_think_time;
    // Чей Transaction Translator — ровно по правилу Linux (hub_port_init):
    // если у родителя-хаба уже есть TT (он сам Full Speed и висит за High
    // Speed хабом), ребёнок наследует ТОТ ЖЕ TT и тот же порт; иначе, если
    // родитель High Speed, а ребёнок Full/Low — TT = родитель, порт = порт
    // родителя. Первый случай — Full Speed хаб за High Speed: у ближайшего
    // родителя TT нет вовсе, split-транзакции делает хаб уровнем выше.
    // Так устроены, например, клавиатуры со встроенным USB 1.1 хабом.
    if (hub.tt_hub_slot_id != 0) {
        self.tt_hub_slot_id = hub.tt_hub_slot_id;
        self.tt_port = hub.tt_port;
    } else if (hub.link_speed == 3 && (device_speed == 1 || device_speed == 2)) {
        self.tt_hub_slot_id = hub.slot_id;
        self.tt_port = hub_port;
    } else {
        self.tt_hub_slot_id = 0;
        self.tt_port = 0;
    }
    // issuse.txt №15 — НАЙДЕНО НА ЖИВОМ ЖЕЛЕЗЕ (первый раз, когда реально
    // дошли до 2 яруса вложенности — устройство за хабом пользователя,
    // который сам висит на встроенном root-hub'е VL805): hub.port у
    // РОДИТЕЛЯ равен 0, если родитель САМ не на корневом порту (см.
    // behind_hub) — наследуем настоящий корневой порт и полный Route
    // String от родителя, а не берём его "port"/parent_port_number
    // напрямую (это годится ТОЛЬКО для 1 яруса, ровно то, что было
    // проверено раньше). hub.hub_tier/route_string_full/root_port_full
    // для хаба НА корневом порту остаются 0 по умолчанию — формулы ниже
    // корректно сводятся к прежнему поведению для 1 яруса.
    self.hub_tier = (uint8_t)(hub.hub_tier + 1);
    self.route_string_full = hub.route_string_full | ((uint32_t)(hub_port & 0xFu) << (4 * (self.hub_tier - 1)));
    self.root_port_full = hub.behind_hub ? hub.root_port_full : hub.port;

    uint8_t slot_id = 0;
    if (!step6_enable_slot(console_ep, slot_id)) return;
    out_slot_id = slot_id;
    self.slot_id = slot_id; // см. тот же комментарий в enumerate_and_mount_device() — на будущее (вложенные хабы), сейчас не критично
    // Root Hub Port Number = НАСТОЯЩИЙ корневой порт xHC, на котором
    // висит вся цепочка (см. root_port_full выше), НЕ порт непосредственного
    // родителя — downstream-порт хаба идёт отдельным полем (Parent Port
    // Number, dword2, см. step7).
    // device_speed — Milestone B5 (доп.): 3 (High-Speed, за HS-хабом)
    // или 4 (SuperSpeed, за SS-хабом) — вызывающий (hub_handle_port_connect())
    // уже определил реальную скорость и отфильтровал остальные случаи.
    if (!step7_address_device(console_ep, idx, slot_id, self.root_port_full, device_speed)) return;
    continue_enumeration_after_address(console_ep, idx, slot_id, self.root_port_full, device_speed);
}

// Milestone 2 (находка на живом железе, см. ROADMAP.md) — на этой плате
// порт 1 ПОСТОЯННО занят внутренним root-hub'ом VL805 (0x2109:0x3431,
// bDeviceClass=0x09), независимо от того, что физически воткнуто в разъёмы
// — не связано с внешним хабом пользователя. "Первый порт с CCS=1" —
// НЕ обязательно искомое устройство. Полная попытка (Enable Slot/Address
// Device/GET_DESCRIPTOR) на этом порту + проверка класса результата;
// возвращает true, только если найдено НЕ-hub устройство (годится и для
// hot-plug — Milestone 11 сможет звать это же на новый порт из Port
// Status Change Event, не только на boot-скане).
//
// Фаза 15 — САМА находит свободный слот в g_usb_devices[] (было: работала
// с единственным устройством) — out_idx выводит его вызывающему на
// успехе (для сообщений в консоль), -1 при любой неудаче, включая "нет
// свободных слотов" (честная ошибка, не тихий отказ).
static bool try_enumerate_port(seL4_CPtr console_ep, int port, int &out_idx) {
    out_idx = -1;
    int idx = find_free_device_slot();
    if (idx < 0) {
        sys_puts(console_ep, "[USB]   ПРЕДУПРЕЖДЕНИЕ: нет свободных слотов под накопитель (USB_MAX_DEVICES исчерпан) — устройство проигнорировано.\n");
        return false;
    }
    g_usb_devices[idx].found = UsbFoundDevice{};
    g_usb_devices[idx].bulk_eps = UsbBulkEndpoints{};
    // Milestone B3 — НАЙДЕНО НА ЖИВОМ ЖЕЛЕЗЕ, серьёзный баг: раньше
    // in_use/port выставлялись ТОЛЬКО в конце, ПОСЛЕ успешного
    // enumerate_and_mount_device() — но если ЭТО устройство хаб, внутри
    // ТОГО ЖЕ вызова (continue_enumeration_after_address ->
    // step_hub_scan_downstream_ports -> enumerate_device_behind_hub)
    // find_free_device_slot() ищет слот для РЕБЁНКА, пока in_use ещё
    // false — может вернуть ТОТ ЖЕ idx, что уже используется для хаба!
    // Данные ребёнка затирают данные хаба в одной структуре, внешний код
    // потом частично восстанавливает хабовы slot_id/port поверх уже
    // смонтированного ребёнка — Frankenstein-состояние (found/bulk_eps/
    // fs/volume_name от ребёнка, slot_id/port от хаба), объясняющее
    // живую находку: бул-передача ls звонила в доорбелл с slot_id хаба
    // и DCI ребёнка ("Endpoint Not Enabled"). Резервируем idx СРАЗУ —
    // до enumerate_and_mount_device(), не после.
    g_usb_devices[idx].in_use = true;
    g_usb_devices[idx].port = port;
    // issuse.txt №15 — НАЙДЕНО НА ЖИВОМ ЖЕЛЕЗЕ (плавающий зависон Address
    // Device после многих циклов подключения/отключения в разные порты):
    // этот слот мог РАНЬШЕ принадлежать устройству ЗА хабом (behind_hub=
    // true, ненулевые hub_tier/route_string_full/root_port_full) —
    // find_free_device_slot() не различает роль ПРЕДЫДУЩЕГО обитателя.
    // Если тот же idx теперь достаётся устройству НА КОРНЕВОМ порту,
    // step7_address_device() читает self.behind_hub/route_string_full
    // как есть — сброс только found/bulk_eps их не трогал, в Address
    // Device уходил чужой, стухший Route String/MTT от предыдущего
    // обитателя. Сбрасываем явно, а не полагаемся на enumerate_device_
    // behind_hub() (для КОРНЕВОГО устройства она вообще не вызывается).
    g_usb_devices[idx].behind_hub = false;
    g_usb_devices[idx].parent_hub_idx = -1;
    g_usb_devices[idx].parent_hub_slot_id = 0;
    g_usb_devices[idx].parent_port_number = 0;
    g_usb_devices[idx].parent_multi_tt = false;
    g_usb_devices[idx].tt_hub_slot_id = 0;
    g_usb_devices[idx].tt_port = 0;
    g_usb_devices[idx].parent_tt_think_time = 0;
    g_usb_devices[idx].hub_tier = 0;
    g_usb_devices[idx].route_string_full = 0;
    g_usb_devices[idx].root_port_full = 0;
    uint8_t slot_id = 0;
    enumerate_and_mount_device(console_ep, idx, port, slot_id);
    // Milestone 3/B1 — "то самое" устройство теперь означает: ЛИБО хаб
    // (Шаг 8, class-специфичный Hub Descriptor прочитан — Milestone B1,
    // раньше отбрасывался ЗДЕСЬ), ЛИБО нашлась Mass Storage/SCSI/BOT-
    // интерфейс с обоими bulk-эндпоинтами (Шаг 9) — bDeviceClass=0 сам по
    // себе ничего не решает. НЕ проверяет факт монтирования exFAT — см.
    // поле storage_mounted отдельно (найдено на живом железе:
    // NVMe-переходник enumerated чисто, но exFAT не смонтировался — это
    // два разных исхода).
    bool is_hub = g_usb_devices[idx].found.found && g_usb_devices[idx].found.device_class == USB_CLASS_HUB;
    bool is_storage = g_usb_devices[idx].found.found && !is_hub && g_usb_devices[idx].bulk_eps.found;
    bool is_kbd = g_usb_devices[idx].found.found && g_usb_devices[idx].kbd && g_usb_devices[idx].kbd_dci != 0;
    bool keep = is_hub || is_storage || is_kbd;
    if (!keep) {
        // Освобождаем слот в ЛЮБОМ случае отказа (не-MSC интерфейс,
        // ИЛИ любая другая неудача после Enable Slot) — иначе следующая
        // попытка на другом порту упрётся в "No Slots Available" (см.
        // ROADMAP.md, живая находка).
        if (slot_id != 0) step_disable_slot(console_ep, slot_id);
        g_usb_devices[idx].found.found = false;
        g_usb_devices[idx].bulk_eps.found = false;
        g_usb_devices[idx].in_use = false; // резервировали заранее (см. выше) — освобождаем обратно на отказе
        g_usb_devices[idx].port = 0;
        return false;
    }
    // Milestone B1 — раньше slot_id выставлялся ТОЛЬКО в
    // step15_mount_filesystem() (только для накопителей); хаб до неё не
    // доходит (enumerate_and_mount_device возвращается сразу после
    // step_hub_enumerate()) — без этого unmount_usb_storage() не смог бы
    // на отключении освободить настоящий xHCI Slot ID хаба (её же
    // собственная guard-проверка `slot_id==0` посчитала бы, что нечего
    // освобождать). Присваивание здесь ИЗБЫТОЧНО, но безопасно для
    // накопителей (то же значение, что позже повторно запишет Шаг 15).
    g_usb_devices[idx].slot_id = slot_id;
    out_idx = idx;
    return true;
}

// Milestone 11 (закрытие Фазы 14, hot-plug) — размонтирует УКАЗАННОЕ
// устройство и освобождает его Slot ID (иначе следующий Enable Slot после
// переподключения упрётся в "No Slots Available", та же находка, что уже
// была на Milestone 2). Вызывается и при явном disconnect (Port Status
// Change Event / опрос, см. ниже), и — на всякий случай — перед попыткой
// смонтировать НОВОЕ устройство В ТОТ ЖЕ СЛОТ, если предыдущее почему-то
// осталось помеченным смонтированным.
static void unmount_usb_storage(seL4_CPtr console_ep, int idx, bool hardware_alive) {
    driver_state_step(USB_STEP_UNMOUNT); // пошаговый watchdog, см. common.h/UsbStep
    UsbDeviceSlot &dev = g_usb_devices[idx];
    if (!dev.in_use) return; // Milestone B1 — было storage_mounted||slot_id!=0, но хаб не смонтирован в exFAT-смысле; in_use покрывает и его, и накопитель единообразно
    if (LOG_USB && dev.found.device_class != USB_CLASS_HUB && !dev.kbd) { sys_puts(console_ep, "[USB] Hot-plug: размонтирую /mnt/"); sys_puts(console_ep, dev.volume_name); sys_puts(console_ep, "\n"); }
    // issuse.txt №74/в — см. комментарий у объявления: после fundamental
    // reset (usbreset) звонить Disable Slot НЕКУДА (Command Ring/Event
    // Ring контроллера ещё не переинициализированы) — это и вешало
    // систему (третья hw-попытка, "Освобождаю Slot ID" повисало
    // навсегда). Пропускаем хардварную команду, чистим только софтверный
    // учёт — run_bring_up() сразу следом делает настоящий HCRST и
    // честную переинициализацию колец.
    if (hardware_alive && dev.slot_id != 0) step_disable_slot(console_ep, dev.slot_id);
    // Поток записи, открытый на этом томе, уходит вместе с томом (см.
    // g_usb_stream_idx). Дописывать его некуда: номера кластеров в нём — от
    // файловой системы, которой больше нет. Файл при этом не теряется:
    // запись каталога с момента открытия несёт длину всего резерва (см.
    // exfat_stream_open), так что `rm` вернёт место целиком. Молча не
    // делаем: хвост последней записи мог не дойти до носителя.
    if (g_usb_stream.active && g_usb_stream_idx == idx) {
        g_usb_stream.active = false;
        g_usb_stream_idx = -1;
        g_usb_stream_owner = 0;
        sys_puts(console_ep, "[USB] ВНИМАНИЕ: том снят при открытом потоке записи — поток закрыт принудительно.\n");
    }
    dev.storage_mounted = false;
    dev.found.found = false;
    dev.bulk_eps.found = false;
    dev.slot_id = 0;
    dev.partition_start_sector = 0;
    dev.port = 0;
    dev.in_use = false;
    dev.hub_num_ports = 0;
    dev.hub_tt_think_time = 0; // иначе хаб в этом слоте, не прочитавший дескриптор, унаследовал бы чужой
    dev.hub_pwr_on_to_pwr_good = 0;
    // issuse.txt №12: раньше топология хаба НЕ сбрасывалась — если этот
    // слот раньше был устройством ЗА хабом (behind_hub=true), а потом
    // переиспользовался под НОВОЕ устройство в корневом порту,
    // step7_address_device()/step10_configure_endpoints() строили Route
    // String и multi-TT флаги из этих устаревших полей, ломая Address
    // Device для устройства, которое вообще не за хабом.
    dev.behind_hub = false;
    dev.parent_hub_idx = -1;
    dev.parent_hub_slot_id = 0;
    dev.parent_port_number = 0;
    dev.parent_multi_tt = false;
    dev.tt_hub_slot_id = 0;
    dev.tt_port = 0;
    dev.parent_tt_think_time = 0;
    // Хабовский Interrupt-эндпоинт: DCI и адрес "слушающей" TRB. Раньше
    // не сбрасывались — оставались от прошлой инкарнации слота. Пока
    // in_use=false, poll_hub_interrupts() их не смотрит, но слот
    // переиспользуется под новое устройство, и совпадение адреса TRB со
    // старым значением дало бы ложное срабатывание на чужое событие.
    // Событие, осевшее в кэше для этого слота, тоже выбрасываем: его TRB
    // больше ничей, а новое устройство в том же слоте начнёт кольцо с
    // того же адреса и приняло бы его за своё.
    {
        uint8_t ccc = 0; uint32_t cres = 0;
        if (dev.hub_int_pending_trb) uas_evt_cache_take(dev.hub_int_pending_trb, ccc, cres);
        if (dev.kbd_pending_trb) uas_evt_cache_take(dev.kbd_pending_trb, ccc, cres);
    }
    dev.hub_int_dci = 0;
    dev.hub_int_pending_trb = 0;
    dev.hub_int_errors = 0;
    dev.hub_recover_at = 0;
    // Клавиатура — по той же причине, что хаб выше: слот переиспользуется,
    // и зависший kbd_repeat_key продолжал бы "нажимать" клавишу уже после
    // отключения.
    dev.kbd = false;
    dev.kbd_dci = 0;
    dev.kbd_ep_addr = 0;
    dev.kbd_pending_trb = 0;
    dev.kbd_repeat_key = 0;
    dev.kbd_errors = 0;
    dev.kbd_recover_at = 0;
    // Состояние смонтированной ФС: в fs лежат кэш загрузочного сектора,
    // размеры кластеров и текущий каталог. Оставлять его от прошлого
    // накопителя нельзя — следующий exfat_init() частично перезапишет
    // поля, а остальные так и останутся чужими.
    { volatile uint8_t *fsp = (volatile uint8_t*)&dev.fs; for (int b = 0; b < (int)sizeof(dev.fs); b++) fsp[b] = 0; }
    dev.volume_name[0]='u'; dev.volume_name[1]='s'; dev.volume_name[2]='b'; dev.volume_name[3]=(char)('0'+idx); dev.volume_name[4]='\0';
}

// См. комментарий у forward-декларации выше. Сообщение печатается ВСЕГДА
// (не под LOG_USB): неудачное подключение — это то, что пользователь
// должен видеть и на что может отреагировать, переподключив устройство.
static void usb_slot_release_failed(seL4_CPtr console_ep, int idx, const char *reason) {
    sys_puts(console_ep, "[USB] Подключение не удалось (");
    sys_puts(console_ep, reason);
    sys_puts(console_ep, ") — слот полностью освобождён, устройство можно переподключить и попробовать снова.\n");
    unmount_usb_storage(console_ep, idx, /*hardware_alive=*/true);
}

// Подключение / отключение в корневом порту — общие для обоих путей
// обнаружения: Port Status Change Event (handle_port_status_change) и
// секундного опроса PORTSC (poll_ports_for_hotplug). Раньше тела жили
// только в опросе, а обработчик события перечислял и снимал устройство
// молча и без каскада — дети отключённого хаба оставались висеть.
// issuse.txt №39 — ЧТО ИМЕННО МЫ ПОДНЯЛИ, одной строкой, НА ЛЮБОМ ПУТИ.
// Раньше этот разбор жил только в root_port_connected() (горячее
// подключение), а run_bring_up() (ХОЛОДНАЯ ЗАГРУЗКА) и путь
// восстановления порта вызывали try_enumerate_port() напрямую и не
// печатали о результате ничего. Отсюда и наблюдение: том есть в df, а
// сводки "[USB] /mnt/<том> ..." в логе нет вовсе — то есть при обычной
// загрузке неизвестно, каким путём и с какими параметрами том поднялся.
static void usb_report_enumerated(seL4_CPtr console_ep, int idx) {
    if (idx < 0) return;
    if (g_usb_devices[idx].found.device_class == USB_CLASS_HUB) {
        // Хаб сам по себе не "смонтирован" в exFAT-смысле — отдельное
        // honest-сообщение, не путать с томом.
        sys_puthex32(console_ep, "[USB]   Хаб подключён и опрошен, портов = ", g_usb_devices[idx].hub_num_ports);
    } else if (g_usb_devices[idx].kbd) {
        // Клавиатура: сообщение уже напечатал step_kbd_configure().
    } else if (!g_usb_devices[idx].storage_mounted) {
        // НАЙДЕНО НА ЖИВОМ ЖЕЛЕЗЕ — try_enumerate_port() проверяет только
        // успех USB-перечисления (класс/bulk-эндпоинты), а НЕ факт
        // монтирования exFAT: реальный NVMe-переходник перечислялся чисто,
        // но exFAT не поднимался, а лог писал "смонтирована".
        sys_puts(console_ep, "[USB]   Устройство перечислено, но exFAT не смонтировался (не exFAT / повреждён / не тот раздел).\n");
    } else {
        usb_print_device_summary(console_ep, idx);
    }
}

static void root_port_connected(seL4_CPtr console_ep, uint32_t p) {
    sys_puthex32(console_ep, "[USB] Обнаружено подключение, порт = ", p);
    int idx = -1;
    if (!try_enumerate_port(console_ep, (int)p, idx)) {
        sys_puts(console_ep, "[USB]   Устройство на этом порту не подошло (не Mass Storage/не хаб) или свободных слотов не осталось.\n");
    } else if (g_usb_devices[idx].found.device_class == USB_CLASS_HUB) {
        // Milestone B1 (Фаза 15) — хаб теперь НЕ отбрасывается
        // (см. try_enumerate_port()), но сам по себе не
        // "смонтирован" в exFAT-смысле — отдельное honest-сообщение,
        // не путать с "Флешка автоматически смонтирована".
        sys_puthex32(console_ep, "[USB]   Хаб подключён и опрошен, портов = ", g_usb_devices[idx].hub_num_ports);
        if (LOG_USB) sys_puts(console_ep, "[USB]   (перечисление downstream-устройств — Фаза B, следующие milestone'ы).\n");
    } else if (g_usb_devices[idx].kbd) {
        // Клавиатура: сообщение уже напечатал step_kbd_configure().
    } else if (!g_usb_devices[idx].storage_mounted) {
        // НАЙДЕНО НА ЖИВОМ ЖЕЛЕЗЕ — try_enumerate_port() проверяет
        // только успех USB-перечисления (класс/bulk-эндпоинты), а
        // НЕ факт монтирования exFAT (step15 внутри
        // enumerate_and_mount_device вызывается без проверки
        // возврата) — реальный NVMe-переходник enumerated чисто,
        // но exFAT не смонтировался, а лог всё равно писал
        // "смонтирована". Разделяем эти два случая явно.
        sys_puts(console_ep, "[USB]   Устройство перечислено, но exFAT не смонтировался (не exFAT / повреждён / не тот раздел).\n");
    } else {
        usb_print_device_summary(console_ep, idx);
    }
}

static void root_port_disconnected(seL4_CPtr console_ep, uint32_t p) {
    int idx = find_device_by_port((int)p);
    if (idx >= 0) {
        bool was_hub = (g_usb_devices[idx].found.device_class == USB_CLASS_HUB);
        char old_name[32];
        my_strcpy(old_name, g_usb_devices[idx].volume_name);
        if (was_hub) {
            sys_puts(console_ep, "[USB] Обнаружено отключение хаба — размонтирую его детей...\n");
            // Milestone B4 — каскадное отключение: хаб уходит
            // ЦЕЛИКОМ (root-порт CCS погас), все его дети
            // (behind_hub && parent_hub_idx==idx) физически
            // отключились ВМЕСТЕ с ним — их downstream-порты
            // индивидуально ничего не заметят (сам хаб уже не
            // отвечает), unmount_usb_storage() ДО хаба, иначе
            // find_device_behind_hub() их не найдёт (in_use
            // уже сброшен у самого хаба).
            // Каскад — общей функцией, см. release_children_of(): тот же
            // код нужен и при отключении на порту хаба, а три расходящиеся
            // копии одного обхода дерева мы уже один раз получили.
            release_children_of(console_ep, idx);
        } else if (g_usb_devices[idx].kbd) {
            sys_puts(console_ep, "[USB] Обнаружено отключение клавиатуры.\n");
        } else {
            sys_puts(console_ep, "[USB] Обнаружено отключение — размонтирую /mnt/");
            sys_puts(console_ep, old_name);
            sys_puts(console_ep, "\n");
        }
        bool was_kbd = g_usb_devices[idx].kbd;
        unmount_usb_storage(console_ep, idx);
        sys_puts(console_ep, was_hub ? "[USB]   Слот хаба освобождён.\n"
                           : (was_kbd ? "[USB]   Слот клавиатуры освобождён.\n" : "[USB]   Точка монтирования удалена.\n"));
    }
}

// Маска CCS корневых портов, которую видел последний раз опрос
// poll_ports_for_hotplug() (комментарий — у него). Объявлена здесь, потому
// что handle_port_status_change() обязан её обновлять: иначе подключение,
// уже обработанное по событию, секундный опрос увидел бы как новое и
// перечислил бы то же устройство второй раз.
static uint32_t g_last_port_ccs_mask = 0;
static bool g_port_ccs_mask_initialized = false;

// Milestone 11 — реакция на Port Status Change Event (см. главный цикл):
// CCS всегда нужно перепроверить ЖИВЫМ чтением PORTSC — само событие
// сообщает только номер порта, не новое состояние (см. xHCI 6.4.2.3).
// Очистка CSC — тот же безопасный RW1C-паттерн, что step5_port_reset()
// (см. ROADMAP.md, "тридцатая попытка": запись PED=1 обратно ВЫКЛЮЧИЛА
// БЫ порт — PED не входит в PORTSC_RW1C_MASK, нулим его явно).
static void handle_port_status_change(seL4_CPtr console_ep, uint8_t port) {
    if (port < 1) return;
    uintptr_t off = XHCI_OP_PORTSC_BASE + (uintptr_t)(port - 1) * 0x10;
    uint32_t portsc = *reg32(g_op_base, off);
    bool connected = (portsc & PORTSC_CCS) != 0;
    bool csc = (portsc & PORTSC_CSC) != 0;
    *reg32(g_op_base, off) = (portsc & ~PORTSC_RW1C_MASK & ~PORTSC_PED) | (portsc & PORTSC_CSC);
    if (port <= 32) {
        uint32_t bit = 1u << (port - 1);
        if (connected) g_last_port_ccs_mask |= bit; else g_last_port_ccs_mask &= ~bit;
    }

    // Port Status Change Event приходит на ЛЮБОЙ бит изменения порта:
    // завершение сброса (PRC — его ставит и наша собственная энумерация,
    // step5_port_reset), смена состояния линка, включение порта… О
    // подключении говорит только CSC — эталон (hub_event в Linux) тоже
    // перечисляет устройство лишь по смене подключения. Раньше любое
    // такое событие при CCS = 1 заново перечисляло УЖЕ работающее
    // устройство: второй Address Device на том же порту (код 4) и сброс
    // порта — на порту 1 это встроенный хаб, и вместе с ним отваливалось
    // всё за ним. Живой отказ 2026-09-11; до этого почти не проявлялся,
    // потому что прерывание xHCI фактически не доходило (IMAN.IP).
    if (!csc) return;
    if (connected && find_device_by_port((int)port) >= 0) {
        // CSC при живом устройстве = его успели выдернуть и воткнуть между
        // нашими проверками. Старый слот уже ни к чему не относится:
        // снимаем его и перечисляем заново — так делает и hub_event() в
        // Linux (connect change при существующем udev -> disconnect +
        // новое подключение). Просто пропустить нельзя: слот остался бы
        // навсегда занятым мёртвым устройством.
        root_port_disconnected(console_ep, port);
    }

    if (connected) root_port_connected(console_ep, port);
    else root_port_disconnected(console_ep, port);
}

// Milestone 11 (доп., по запросу пользователя) — max_ports нужен и вне
// run_bring_up() (см. poll_ports_for_hotplug() ниже, вызывается из
// главного цикла на каждый heartbeat-тик) — кэшируем один раз здесь.
static uint32_t g_max_ports = 0;

// План "Сигналы драйверам" — SYS_DRIVER_SIGNAL(STOP) гейтит VFS-командную
// цепочку (cmd 110-120) в главном цикле ниже; хот-плаг/heartbeat-обработка
// продолжает идти как обычно (симметрично net_driver.cpp).
static bool g_usb_stopped = false;

// issuse.txt №74/в (см. situation.txt) — НАЙДЕНО НА ЖИВОМ ЖЕЛЕЗЕ:
// первая же проверка `usbreset` (main.cpp/SYS_PCIE_RESET) повесила ВСЮ
// систему (PM_WDOG сработал). Причина: g_usb_stopped ВЫШЕ намеренно НЕ
// гейтит heartbeat-driven hub_conn_async_tick()/poll_ports_for_hotplug()/
// poll_hub_interrupts() (см. комментарий выше) — они продолжают трогать
// xHCI MMIO КАЖДЫЙ heartbeat-тик, даже пока "остановлен". root, асинхронно
// (с ДРУГОГО процесса, но того же ядра 0) дёргающий PERST на живой,
// АКТИВНО используемой этим самым опросом PCIe-линк, гарантированно
// сталкивался с усб_driver'ом, читающим PORTSC ровно в момент, когда
// линк электрически лежал — тот самый класс "load зависает физически",
// что и вся история этого проекта с PCIe. root и usb_driver делят ядро
// 0 (часть "б" ещё не сделана) — зависший load usb_driver'а полностью
// останавливает и root тоже. НЕ трогаем общую семантику g_usb_stopped
// (используется/полагается на неё net_driver.cpp-симметрия, обычный
// `driver usb_driver stop`) — отдельный, более строгий флаг: НИКАКОГО
// обращения к железу вообще, единственный вызывающий —
// main.cpp/SYS_PCIE_RESET, ДО PERST-последовательности, синхронным
// round-trip (доказывает, что usb_driver реально дошёл до Recv и
// больше не тронет xHCI MMIO, пока явно не разрешат).
static bool g_usb_hw_frozen = false;

// Фаза 15 (Milestone A2) — раньше останавливался на ПЕРВОМ успехе (одно
// устройство архитектурно); теперь честно обходит ВСЕ CCS=1 порты, чтобы
// смонтировать НЕСКОЛЬКО накопителей одновременно при загрузке —
// try_enumerate_port() сам откажет, если свободных слотов не осталось.
// Возвращает число реально смонтированных-как-Mass-Storage устройств (не
// факт монтирования exFAT — см. комментарий у try_enumerate_port).
static int run_bring_up(seL4_CPtr console_ep) {
    uint32_t max_ports = 0;
    if (!xhci_controller_init(console_ep, max_ports)) return 0;
    g_max_ports = max_ports;

    if (LOG_USB) sys_puts(console_ep, "[USB] Шаг 5: опрос портов на подключённое устройство.\n");
    print_all_ports_ccs(console_ep, max_ports);

    int found_count = 0;
    for (uint32_t p = 1; p <= max_ports; p++) {
        uint32_t portsc = *reg32(g_op_base, XHCI_OP_PORTSC_BASE + (uintptr_t)(p - 1) * 0x10);
        if (!(portsc & PORTSC_CCS)) continue;
        if (LOG_USB) sys_puthex32(console_ep, "[USB]   Пробую порт: ", p);
        int idx = -1;
        if (try_enumerate_port(console_ep, (int)p, idx)) {
            found_count++;
            usb_report_enumerated(console_ep, idx); // issuse.txt №39 — холодная загрузка молчала
        }
    }
    if (found_count == 0) {
        // Milestone B1 (Фаза 15) — хабы больше не отбрасываются (см.
        // try_enumerate_port()), это сообщение честно означает "вообще
        // НИЧЕГО" — маловероятно на этой плате (порт 1 всегда занят
        // встроенным VL805), но формально возможно (например, при
        // полностью пустой шине без встроенного хаба).
        sys_puts(console_ep, "[USB]   Ни на одном порту не найдено ни накопителя, ни хаба.\n");
    }
    return found_count;
}

// Milestone 11 (доп., по запросу пользователя) — периодический опрос
// PORTSC.CCS на КАЖДОМ порту (вместо/вместе с Port Status Change Event,
// который на живом железе себя не показал надёжно — см. ROADMAP.md:
// после переподключения флешки bulk-передача провалилась на "старом"
// слоте, т.е. либо событие не пришло, либо обработка не успела). Сравнение
// со СНЯТЫМ НА ПРЕДЫДУЩЕМ тике состоянием — g_port_ccs_mask_initialized
// гасит ложное "подключение" на самом первом тике (когда устройство уже
// смонтировано с боевого bring-up). Сама маска объявлена выше, у
// handle_port_status_change(), — тот тоже её обновляет.

// Разбор очереди на программное переподключение (см.
// usb_request_reenumeration() выше — там же объяснено, почему пометка и
// починка разнесены).
//
// Вызывается ТОЛЬКО из главного цикла, между обработками сообщений, когда
// никакая операция с устройством не находится в полёте.
//
// СОСТОЯНИЕ ПРИВЯЗАНО К КОРНЕВОМУ ПОРТУ, а не к слоту устройства.
// НАЙДЕНО НА ЖИВОМ ЖЕЛЕЗЕ 2026-09-06: первая версия хранила счётчик
// попыток в слоте, а слот к моменту неудачи уже освобождён — вторая и
// третья попытки не наступали никогда, "до трёх раз" было фикцией.
// Порт же никуда не девается, поэтому очередь ведётся по нему.
constexpr int USB_MAX_ROOT_PORTS_TRACKED = 16;
static bool     g_port_recovery_pending[USB_MAX_ROOT_PORTS_TRACKED] = {};
static int      g_port_recovery_attempts[USB_MAX_ROOT_PORTS_TRACKED] = {};
static uint64_t g_port_recovery_not_before[USB_MAX_ROOT_PORTS_TRACKED] = {};
// Карантин после того, как три попытки не помогли. Без него получалось
// вечное колесо: сдались -> устройство по-прежнему не отвечает -> первый
// же неудачный control-запрос ставит новую заявку -> снова три попытки, и
// так до перезагрузки. Живой лог 2026-09-06 показал именно это: питание
// корневого порта дёргалось по кругу, консоль забита ошибками, плата
// ничем другим не занята.
static uint64_t g_port_recovery_quarantine_until[USB_MAX_ROOT_PORTS_TRACKED] = {};

static void usb_busy_wait_ms(uint32_t ms) {
    uint64_t deadline = read_cntvct() + (uint64_t)ms * g_cntfrq / 1000;
    while (read_cntvct() < deadline) { driver_state_progress(); seL4_Yield(); }
}

// Снять и подать питание на КОРНЕВОЙ порт (PORTSC.PP, xHCI 5.4.8).
//
// Зачем это отдельной ступенью. Сброс порта (step5_port_reset) дёргает
// линк, но питание с устройства не снимает — для устройства это не
// "вынули и вставили", а "моргнули линком". Живой прогон 2026-09-06
// показал случай, где этого мало: после ~54 переключений питания
// downstream-порта сам ХАБ перестал отвечать, и после сброса корневого
// порта Address Device вернул код 4 (USB Transaction Error) — то есть
// хаб молчал и на первой же транзакции. Единственное, что осталось не
// испробованным, — реально обесточить его.
//
// Пишем аккуратно: RW1C-биты маскируем (иначе случайно погасим чужие
// события), PED явно нулим — он не RW1C, и запись PED=1 ВЫКЛЮЧИЛА БЫ порт
// (та же ловушка, что уже описана у step5_port_reset()).
static void root_port_power_cycle(seL4_CPtr console_ep, int port) {
    uintptr_t off = XHCI_OP_PORTSC_BASE + (uintptr_t)(port - 1) * 0x10;
    uint32_t cur = *reg32(g_op_base, off);
    sys_puthex32(console_ep, "[USB]   Снимаю питание с корневого порта, PORTSC до = ", cur);
    *reg32(g_op_base, off) = (cur & ~PORTSC_RW1C_MASK & ~PORTSC_PED & ~PORTSC_PP);
    // 500мс — с запасом на разряд линии питания устройства; спецификация
    // требует минимум 100мс (USB 2.0, 7.2.3 TATTDB), но обесточиваем мы
    // не ради формальностей, а чтобы устройство ГАРАНТИРОВАННО потеряло
    // внутреннее состояние.
    usb_busy_wait_ms(500);
    cur = *reg32(g_op_base, off);
    *reg32(g_op_base, off) = (cur & ~PORTSC_RW1C_MASK & ~PORTSC_PED) | PORTSC_PP;
    sys_puts(console_ep, "[USB]   Питание подано обратно, жду появления устройства...\n");
    // Ждём CCS: у хаба после подачи питания уходит заметное время на
    // собственный старт, прежде чем он подтянет линию данных.
    uint64_t deadline = read_cntvct() + (uint64_t)1500 * g_cntfrq / 1000;
    while (read_cntvct() < deadline) {
        driver_state_progress();
        if (*reg32(g_op_base, off) & PORTSC_CCS) break;
        seL4_Yield();
    }
    uint32_t after = *reg32(g_op_base, off);
    sys_puthex32(console_ep, "[USB]   PORTSC после подачи питания = ", after);
    if (!(after & PORTSC_CCS)) sys_puts(console_ep, "[USB]   ПРЕДУПРЕЖДЕНИЕ: устройство так и не появилось на порту.\n");
}

// Порядок восстановления повторяет физическое переподключение, только
// инициируем его мы:
//   1. если это хаб — каскадно размонтировать его детей (они висят на
//      нём и уходят вместе с ним);
//   2. unmount_usb_storage() — Disable Slot и полная очистка состояния;
//   3. обесточить корневой порт и подать питание заново;
//   4. перечислить порт с нуля (try_enumerate_port начинается со сброса
//      порта).
// Устройство ЗА хабом чинится не само по себе, а через переподключение
// родительского хаба: сбросить downstream-порт хаба, который перестал
// отвечать на control-запросы, нечем — а вместе с хабом вернётся и
// ребёнок.
static void usb_service_reenum_requests(seL4_CPtr console_ep) {
    // Проход 1: заявки по устройствам -> заявки по корневым портам.
    for (int idx = 0; idx < USB_MAX_DEVICES; idx++) {
        if (!g_usb_reenum_request[idx]) continue;
        g_usb_reenum_request[idx] = false;
        UsbDeviceSlot &dev = g_usb_devices[idx];
        if (!dev.in_use) continue; // устройство уже ушло само — чинить нечего
        if (g_usb_reenum_slot_id[idx] != 0 && dev.slot_id != g_usb_reenum_slot_id[idx]) {
            // Слот успел достаться другому устройству — заявка не про него.
            continue;
        }

        if (dev.behind_hub) {
            int parent = dev.parent_hub_idx;
            if (parent >= 0 && parent < USB_MAX_DEVICES && g_usb_devices[parent].in_use) {
                sys_puts(console_ep, "[USB] Переподключение: устройство сидит за хабом — переподключаю сам хаб.\n");
                g_usb_reenum_request[parent] = true;
            }
            continue;
        }

        int port = dev.port;
        if (port <= 0 || port >= USB_MAX_ROOT_PORTS_TRACKED) {
            sys_puts(console_ep, "[USB]   Корневой порт неизвестен — перечислить заново нечего.\n");
            continue;
        }
        bool was_hub = (dev.found.device_class == USB_CLASS_HUB);
        if (was_hub) {
            for (int c = 0; c < USB_MAX_DEVICES; c++) {
                if (g_usb_devices[c].in_use && g_usb_devices[c].behind_hub && g_usb_devices[c].parent_hub_idx == idx) {
                    if (g_usb_devices[c].kbd) {
                        sys_puts(console_ep, "[USB]   Каскадно снимаю ребёнка хаба: клавиатура\n");
                    } else {
                        sys_puts(console_ep, "[USB]   Каскадно снимаю ребёнка хаба: /mnt/");
                        sys_puts(console_ep, g_usb_devices[c].volume_name);
                        sys_puts(console_ep, "\n");
                    }
                    unmount_usb_storage(console_ep, c);
                }
            }
        }
        unmount_usb_storage(console_ep, idx);
        if (read_cntvct() < g_port_recovery_quarantine_until[port]) {
            sys_puts(console_ep, "[USB]   Порт в карантине после неудачных попыток — не трогаю его.\n");
            continue;
        }
        if (!g_port_recovery_pending[port]) {
            g_port_recovery_pending[port] = true;
            g_port_recovery_attempts[port] = 0;
            g_port_recovery_not_before[port] = 0;
        }
    }

    // Проход 2: восстановление портов. Повтор не мгновенный — между
    // попытками пауза, иначе три попытки уложились бы в доли секунды и
    // устройство просто не успело бы стартовать.
    for (int port = 1; port < USB_MAX_ROOT_PORTS_TRACKED; port++) {
        if (!g_port_recovery_pending[port]) continue;
        if (read_cntvct() < g_port_recovery_not_before[port]) continue;

        g_port_recovery_attempts[port]++;
        int attempt = g_port_recovery_attempts[port];
        sys_puthex32(console_ep, "[USB] Восстанавливаю корневой порт, номер = ", (uint32_t)port);
        sys_puthex32(console_ep, "[USB]   попытка из трёх, номер = ", (uint32_t)attempt);

        root_port_power_cycle(console_ep, port);

        // Критерий успеха ЖЁСТКИЙ: мало того, что перечисление вернуло
        // устройство — за время перечисления не должно было появиться ни
        // одной НОВОЙ заявки на восстановление.
        //
        // НАЙДЕНО НА ЖИВОМ ЖЕЛЕЗЕ 2026-09-06: для ХАБА try_enumerate_port()
        // возвращает успех, как только сам хаб опознан, — даже если опрос
        // его downstream-портов тут же провалился. Мы печатали
        // "Восстановление удалось", обнуляли счётчик попыток, следующий же
        // неудачный control-запрос ставил новую заявку — и всё начиналось
        // сначала. Ограничение "три попытки" не срабатывало никогда,
        // потому что счётчик обнулялся на каждом круге. Плата уходила в
        // вечное дёрганье питания порта.
        uint32_t seq_before = g_usb_reenum_seq;
        int new_idx = -1;
        bool enumerated = try_enumerate_port(console_ep, port, new_idx) && new_idx >= 0;
        bool clean = enumerated && (g_usb_reenum_seq == seq_before);

        if (clean) {
            g_port_recovery_pending[port] = false;
            g_port_recovery_attempts[port] = 0;
            sys_puts(console_ep, "[USB]   Восстановление удалось, устройство снова доступно.\n");
            usb_report_enumerated(console_ep, new_idx); // issuse.txt №39 — чем именно оно вернулось
            continue;
        }
        if (enumerated) {
            sys_puts(console_ep, "[USB]   Устройство перечислилось, но тут же снова перестало отвечать — попытку не засчитываю.\n");
        }

        if (attempt >= USB_REENUM_MAX_ATTEMPTS) {
            g_port_recovery_pending[port] = false;
            g_port_recovery_attempts[port] = 0;
            g_port_recovery_quarantine_until[port] = read_cntvct() + (uint64_t)USB_PORT_QUARANTINE_MS * g_cntfrq / 1000;
            sys_puts(console_ep, "[USB]   Порт не отдал рабочего устройства после трёх попыток — ухожу в карантин.\n");
            sys_puts(console_ep, "[USB]   Дальше поможет `usbreset` или физическое переподключение.\n");
        } else {
            sys_puts(console_ep, "[USB]   Не помогло, повторю через секунду.\n");
            g_port_recovery_not_before[port] = read_cntvct() + (uint64_t)1000 * g_cntfrq / 1000;
        }
    }
}

static void poll_ports_for_hotplug(seL4_CPtr console_ep) {
    driver_state_step(USB_STEP_PORT_POLL); // пошаговый watchdog, см. common.h/UsbStep
    for (uint32_t p = 1; p <= g_max_ports && p <= 32; p++) {
        uint32_t portsc = *reg32(g_op_base, XHCI_OP_PORTSC_BASE + (uintptr_t)(p - 1) * 0x10);
        bool ccs = (portsc & PORTSC_CCS) != 0;
        uint32_t bit = 1u << (p - 1);
        bool was_ccs = (g_last_port_ccs_mask & bit) != 0;

        if (g_port_ccs_mask_initialized && ccs != was_ccs) {
            if (ccs && find_device_by_port((int)p) >= 0) {
                // Уже перечислено по Port Status Change Event
                // (handle_port_status_change) — второй раз нельзя.
            } else if (ccs) {
                root_port_connected(console_ep, p);
            } else {
                root_port_disconnected(console_ep, p);
            }
        }
        if (ccs) g_last_port_ccs_mask |= bit; else g_last_port_ccs_mask &= ~bit;
    }
    g_port_ccs_mask_initialized = true;
}

// issuse.txt №69 — тот же приём и то же обоснование, что blk_vfs_reply() в
// blk_driver.cpp: заменяет seL4_Reply() для настоящих VFS-команд (110-120,
// после резолва устройства/write-гейта), чей reply-капа уже отложена в
// VFS_PENDING_REPLY_SLOT (см. seL4_CNode_SaveCaller перед `if (cmd == 110)`
// ниже) — так root может забрать эту капу из нашего CNode и ответить
// клиенту сам, если usb_driver умрёт/зависнет посреди обработки (см.
// generic_recover_process() в main.cpp).
// Шаг 1 модели доступа — те же буферы, что у blk_driver (сама логика общая,
// h/fs_policy.h). Проверенная копия пути обязательна: общая страница одна на
// всех клиентов, и переписать её может любой.
static volatile seL4_Word *g_fs_policy = nullptr;
static char g_fs_path[256];
static char g_fs_path2[256];
static seL4_Word g_fs_stream_owner = 0;
// Субъект ТЕКУЩЕЙ команды. Нужен не только калитке: длинный листинг
// (`ls -l`) считает права на каждую запись для того же субъекта, а он
// вычисляется один раз в калитке — держать второе вычисление рядом значит
// однажды их разъехаться.
static seL4_Word g_fs_subject = 0;
// Шаг 5: была ли у ТЕКУЩЕЙ команды капа на секретные поддеревья. Нужна и
// калитке, и листингу (он прячет секретные записи), а вычисляется один
// раз — держать второе вычисление рядом значит однажды их разъехать.
static bool g_fs_has_secret = false;

// Код отказа для путей ЗАПИСИ: причину знает exfat (флаги взводятся в
// точке выделения), а назвать её обязан ответ клиенту — иначе человек
// видит "не удалось записать" и ищет заполненный диск.
// Флаги НЕ сбрасываем: их печатает начало следующей итерации главного
// цикла, и эта печать остаётся на месте.
static inline seL4_Word fs_write_fail_code() {
    if (g_exfat_log_quota_hit)   return (seL4_Word)VFS_ERR_QUOTA;
    if (g_exfat_log_reserve_hit) return (seL4_Word)VFS_ERR_RESERVE;
    return (seL4_Word)-1;
}
// Шаг 4: страница учёта предела на процесс (на ЗАПИСЬ, в отличие от
// политики — см. h/fs_policy.h, почему страниц две).
static volatile uint64_t *g_fs_quota = nullptr;

// Шаг 2 модели доступа: права на КАЖДУЮ запись листинга для того, кто
// спрашивает. Полный путь собираем здесь же: правило выбирается по
// префиксу, значит одно имя файла без каталога ничего не решает.
struct FsListCtx {
    volatile seL4_Word* page;
    seL4_Word           subject;
    const char*         dir;        // листаемый каталог (уже проверенная копия пути)
    bool                has_secret; // есть ли у звонящего капа на секретные поддеревья
};
// Возвращает false, если запись показывать нельзя вовсе (шаг 5).
static bool fs_list_rights_cb(void* ctx_v, const char* name, bool is_dir, char out[4]) {
    (void)is_dir;
    FsListCtx* ctx = (FsListCtx*)ctx_v;
    char full[320];
    int n = 0;
    for (const char* p = ctx->dir; *p && n < 250; p++) full[n++] = *p;
    if (n > 0 && full[n-1] != '/' && n < 250) full[n++] = '/';
    for (const char* p = name; *p && n < 318; p++) full[n++] = *p;
    full[n] = '\0';
    // ШАГ 5 ПЕРВЫМ: секретное не показываем никому без капы — ни в
    // правах, ни даже именем. Это проверка пути, а не субъекта, поэтому
    // она выше любых разговоров о политике и привилегиях.
    if (!ctx->has_secret && fs_path_is_secret(ctx->page, full)) return false;

    seL4_Word w = fs_policy_word(ctx->page, ctx->subject);
    if ((w & FS_POLICY_VALID) == 0) {
        // Процесс не под моделью — ему можно всё, и честнее показать "rwx",
        // чем прочерки.
        out[0]='r'; out[1]='w'; out[2]='x'; out[3]='\0';
        return true;
    }
    seL4_Word user = (w >> FS_POLICY_SHIFT_USER) & 0xFF;
    uint8_t rights = 0;
    if (!fs_policy_rights_for(ctx->page, ctx->subject, user, full, &rights)) rights = 0;
    fs_rights_print(rights, out);
    return true;
}

// pid клиента, чья отложенная капа лежит в VFS_PENDING_REPLY_SLOT.
// 0 = слот пуст либо звонил сам root (у него бейджа нет).
static seL4_Word g_vfs_client_pid = 0;

static inline void usb_vfs_reply(seL4_MessageInfo_t info) {
    // issuse.txt №82: клиент мог умереть, пока мы считали команду, и тогда
    // root УЖЕ снял капу из нашего слота и ответил за нас (main.cpp,
    // rescue_slot). Посылать в пустой слот нечего: ядро вызов отвергнет, но
    // напечатает "Attempted to invoke a null cap" от нашего имени, и при
    // разборе зависания эта строка уводит не туда.
    if (!driver_state_reply_still_held()) return;
    // Клиент умер, пока мы считали: ядро уже обнулило его отложенную капу.
    // Посылать нечего — иначе ядро напечатает от нашего имени про null cap
    // и разбор уйдёт искать дефект в драйвере (issuse.txt №82).
    if (g_vfs_client_pid != 0 && driver_state_dead_client() == g_vfs_client_pid) {
        driver_state_clear_dead_client();
        driver_state_reply_held(false);
        g_vfs_client_pid = 0;
        return;
    }
    seL4_Send(VFS_PENDING_REPLY_SLOT, info);
    seL4_CNode_Delete(SELF_CNODE_SLOT, VFS_PENDING_REPLY_SLOT, 8);
    g_vfs_client_pid = 0;
    driver_state_reply_held(false); // слот снова пуст — спасать некого (см. common.h/DRIVER_STATE_WORD_REPLY_HELD)
}

// --- Главный цикл ---

// Разбор кольца событий — общий для прерывания и для heartbeat-тика.
//
// Почему и на тике: живой тест клавиатуры 2026-09-11 — отчёты
// обрабатывались с задержкой около секунды (страховочный опрос), а зажатая
// тем временем клавиша повторялась десятки раз. Значит, событие xHCI
// доходило до нас не через прерывание. На тике это почти бесплатно: пока
// событий нет, всё сводится к чтению cycle-бита следующего TRB из ОЗУ,
// к контроллеру по PCIe не обращаемся вовсе (update_erdp — только если
// что-то вычитали). Так задержка ограничена тиком (~20 мс), даже если
// прерывание потеряно.
static void usb_service_event_ring(seL4_CPtr console_ep, bool from_irq) {
    // Порядок исторический и важен: стейт-машина подключения за хабом и
    // опрос хабов/клавиатуры забирают свои Transfer Event'ы ДО общего
    // дренажа ниже (иначе он бы их выбросил, см. issuse.txt №15).
    hub_conn_async_tick(console_ep);
    poll_hub_interrupts(console_ep);
    driver_state_step(USB_STEP_EVT_DRAIN); // пошаговый watchdog, см. common.h/UsbStep
    Trb ev;
    int drained = 0;
    while (dequeue_event_trb(ev)) {
        uint32_t ev_type = (ev.control & TRB_TYPE_MASK) >> TRB_TYPE_SHIFT;
        if (ev_type == TRB_TYPE_PORT_STATUS_CHANGE_EVENT) {
            note_port_status_change(ev);
        } else if (ev_type == TRB_TYPE_TRANSFER_EVENT && is_async_listener_trb(ev.parameter)) {
            // Событие слушающей TRB, пришедшее уже после poll_hub_interrupts()
            // выше, — в кэш; заберёт следующий разбор.
            uas_evt_cache_put(ev.parameter, (uint8_t)(ev.status >> 24), ev.status & 0xFFFFFFu);
        }
        // Command Completion / чужие Transfer Event'ы — их синхронные
        // ожидающие уже сдались по таймауту; молча дренируем, как и раньше.
        if (++drained >= EVT_RING_DRAIN_SANITY_CAP) {
            sys_puts(console_ep, "[USB]   ОШИБКА: дренаж event ring превысил защитный потолок — обрываю.\n");
            break;
        }
    }
    // ERDP (со сбросом Event Handler Busy) — если что-то вычитали, и всегда
    // после прерывания: пока EHB = 1, контроллер новых прерываний не
    // поднимает (xHCI 4.17.2), так же всегда пишет его и xhci_irq().
    if (drained > 0 || from_irq) update_erdp();
    // Port Status Change корневых портов — и собранные здесь, и отложенные
    // любым другим дренажем (note_port_status_change). Обработка сама может
    // вычитать новые — поэтому несколько кругов, но не бесконечно.
    //
    // ТОЛЬКО НЕ ИЗ ПРЕРЫВАНИЯ. handle_port_status_change() может снести
    // слот и перечислить устройство заново — это секунды синхронной
    // работы с ожиданиями по 500 мс. В обработчике прерывания такому
    // места нет: маска никуда не денется, и heartbeat-тик (~20 мс)
    // разберёт её тем же кодом. Цена — до одного тика задержки на
    // подключение, выигрыш — прерывание снова стоит микросекунды.
    if (from_irq) return;
    for (int round = 0; round < 4 && g_psc_pending_mask != 0; round++) {
        uint32_t m = g_psc_pending_mask;
        g_psc_pending_mask = 0;
        for (uint32_t port = 1; port <= 32; port++) {
            if (m & (1u << (port - 1))) handle_port_status_change(console_ep, (uint8_t)port);
        }
    }
}

int main(int argc, char *argv[]) {
    seL4_IPCBuffer *ipc = get_local_ipc();
    seL4_SetIPCBuffer(ipc);

    seL4_CPtr root_ep = ipc->msg[BOOT_ROOT_EP];
    // issuse.txt №74, часть "б" (адаптивный перенос драйверов между
    // ядрами) — общая страница состояния PARKED/BUSY, см.
    // h/driver_state.h. Инициализируем как можно раньше: до первого
    // seL4_Recv драйвер занят своим bring-up'ом, и root обязан это
    // видеть, иначе может счесть безопасным суспендить его посреди
    // инициализации железа.
    driver_state_init(PLAT_DRIVER_STATE_USB_VADDR, 6, ipc->msg[BOOT_DRIVER_STATE_PRESENT]);
    if (ipc->msg[BOOT_FS_POLICY_PRESENT]) {
        g_fs_policy = (volatile seL4_Word *)PLAT_FS_POLICY_USB_VADDR; // только чтение, см. main.cpp
        g_fs_quota  = (volatile uint64_t *)PLAT_FS_QUOTA_USB_VADDR; // шаг 4: учёт предела, НА ЗАПИСЬ
    }
    seL4_CPtr console_ep = ipc->msg[BOOT_CONSOLE_EP];
    g_console_ep = console_ep; // Milestone 7 — hardware_usb_read/write берут его отсюда (сигнатура block_read_fn фиксирована)
    fault_inject_init(console_ep, sys_puts); // см. тот же вызов в blk_driver про порядок
    // Источником клавиатурного ввода консоли usb_driver назначает ROOT
    // (SYS_KBD_SET_SOURCE после каждого спавна/респавна) — сам он не
    // регистрируется. Почему — см. SYS_KBD_SET_SOURCE в common.h.
    seL4_CPtr usb_cmd_ep = ipc->msg[BOOT_USB_EP];
    seL4_CPtr liveness_ntfn = ipc->msg[BOOT_USB_LIVENESS_NTFN_CAP]; // Фаза 3b плана "Сигналы драйверам", см. main.cpp
    g_usb_liveness_ntfn = liveness_ntfn; // issuse.txt №66 — hardware_usb_rw_generic_read/write() берут его отсюда, см. комментарий у объявления
    g_cntfrq = read_cntfrq();

    g_dcbaa_paddr          = ipc->msg[BOOT_USB_DCBAA_PADDR];
    g_cmdring_paddr        = ipc->msg[BOOT_USB_CMDRING_PADDR];
    g_erst_paddr           = ipc->msg[BOOT_USB_ERST_PADDR];
    g_evtring_paddr        = ipc->msg[BOOT_USB_EVTRING_PADDR];
    g_devctx_paddr_base    = ipc->msg[BOOT_USB_DEVCTX_PADDR];
    g_inputctx_paddr       = ipc->msg[BOOT_USB_INPUTCTX_PADDR];
    g_scratchpad_arr_paddr = ipc->msg[BOOT_USB_SCRATCHPAD_ARR_PADDR];
    g_scratchpad_supplied  = (int)ipc->msg[BOOT_USB_SCRATCHPAD_COUNT];
    for (int i = 0; i < g_scratchpad_supplied && i < USB_MAX_SCRATCHPAD_PAGES; i++) {
        g_scratchpad_buf_paddr[i] = ipc->msg[BOOT_USB_SCRATCHPAD_BUF0_PADDR + i];
    }
    g_ep0_trring_paddr_base     = ipc->msg[BOOT_USB_EP0_TRRING_PADDR];
    g_ctrl_buf_paddr_base       = ipc->msg[BOOT_USB_CTRL_BUF_PADDR];
    g_bulkout_trring_paddr_base = ipc->msg[BOOT_USB_BULKOUT_TRRING_PADDR];
    g_bulkin_trring_paddr_base  = ipc->msg[BOOT_USB_BULKIN_TRRING_PADDR];
    g_cbw_csw_paddr_base        = ipc->msg[BOOT_USB_CBW_CSW_PADDR];
    g_uas_cmdring_paddr_base    = ipc->msg[BOOT_USB_UAS_CMDRING_PADDR];
    g_uas_statring_paddr_base   = ipc->msg[BOOT_USB_UAS_STATRING_PADDR];
    g_uas_streams_paddr_base    = ipc->msg[BOOT_USB_UAS_STREAMS_PADDR];
    g_bounce_paddr_base         = ipc->msg[BOOT_USB_BOUNCE_PADDR];
    // Диагностика внесения отказов — ПОСЛЕ всей зоны чтения boot-параметров
    // (их тут двадцать пять, индексы 100+). В рабочей сборке вызов пустой.
    fault_inject_report("usb_driver");

    // Фаза 15 — раскладываем базы на per-device paddr'ы, один раз, до
    // bring-up (см. struct UsbDeviceSlot/h/platform.h — страницы подряд,
    // idx-е по 4096 байт).
    for (int i = 0; i < USB_MAX_DEVICES; i++) {
        g_usb_devices[i].ep0_trring_paddr     = g_ep0_trring_paddr_base     + (seL4_Word)i * PLAT_XHCI_RING_STRIDE;
        g_usb_devices[i].ctrl_buf_paddr       = g_ctrl_buf_paddr_base       + (seL4_Word)i * 4096;
        g_usb_devices[i].uas_cmdring_paddr    = g_uas_cmdring_paddr_base    + (seL4_Word)i * PLAT_XHCI_RING_STRIDE;
        g_usb_devices[i].uas_statring_paddr   = g_uas_statring_paddr_base   + (seL4_Word)i * PLAT_XHCI_RING_STRIDE;
        g_usb_devices[i].uas_streams_paddr    = g_uas_streams_paddr_base    + (seL4_Word)i * 4096;
        g_usb_devices[i].bulkout_trring_paddr = g_bulkout_trring_paddr_base + (seL4_Word)i * PLAT_XHCI_RING_STRIDE;
        g_usb_devices[i].bulkin_trring_paddr  = g_bulkin_trring_paddr_base  + (seL4_Word)i * PLAT_XHCI_RING_STRIDE;
        g_usb_devices[i].cbw_csw_paddr        = g_cbw_csw_paddr_base        + (seL4_Word)i * 4096;
        // Шаг — USB_BOUNCE_PAGES страниц: буфер расширен 2026-09-06,
        // при прежнем шаге 4096 устройства с idx>0 адресовали чужую
        // память (hw: READ CAPACITY вернул мусор).
        g_usb_devices[i].bounce_paddr         = g_bounce_paddr_base         + (seL4_Word)i * USB_BOUNCE_PAGES * 4096;
    }

    g_xhci_base = (volatile uint8_t*)PLAT_XHCI_VADDR;
    g_pcie_rc_base = (volatile uint8_t*)PLAT_PCIE_RC_VADDR;

    if (LOG_USB) sys_puts(console_ep, "[USB] usb_driver: начинаю bring-up xHCI (Фаза 14).\n");

    // Milestone 8 (см. ROADMAP.md/план) — просим динамический SHM тем же
    // протоколом, что blk_driver.cpp (107=SYS_SHM_GET). case 6 в
    // shm_pages_mask_for_role() (main.cpp) выдаёт VFS(0)+staging(8). USB —
    // опциональный модуль (см. комментарий у SYS_DRIVER_READY в main.cpp)
    // — отказ здесь НЕ паркует процесс (в отличие от blk_driver): bring-up
    // ниже всё равно отработает, просто VFS-команды честно ответят ошибкой
    // (см. проверку g_shm_vaddr==nullptr в диспетчере ниже).
    seL4_SetMR(0, 107); // SYS_SHM_GET
    seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 1));
    g_shm_vaddr = (char*)seL4_GetMR(0);
    g_shm_paddr = (uint64_t)seL4_GetMR(1);
    if (!g_shm_vaddr) {
        sys_puts(console_ep, "[USB]   WARNING: SHM недоступен — VFS-команды (ls/cat/... на /mnt/usb0) работать не будут.\n");
    }

    // Двадцать первая попытка (см. ROADMAP.md) — Шаг 6 не получал Command
    // Completion Event: /soc/pcie dma-ranges в bcm2711-rpi-4-b.dts
    // ограничивает ВХОДЯЩИЙ DMA VL805 диапазоном CPU-адресов [0x0,
    // 0xC0000000) (3GiB) — normal_untyped (main.cpp) начинается с
    // 0x40000000 и растёт монотонно, к моменту выделения DMA-страниц
    // usb_driver'а (после uart/timer/blk/net/wifi) МОГ уйти выше 3GiB.
    // Печатаем реальные физические адреса колец ДО bring-up — если
    // окажутся >= 0xC0000000, это и есть причина: устройство не может
    // физически записать событие в нашу память.
#ifdef PSYCH_FAULT_INJECT
    // ФИЗИЧЕСКИЕ АДРЕСА КОЛЕЦ — БЕЗУСЛОВНО в сборке с внесением отказов.
    // VL805 по dma-ranges видит только CPU-адреса ниже 0xC0000000 (см.
    // длинный комментарий выше). normal_untyped в root'е растёт монотонно,
    // поэтому ЛЮБОЙ рост образа сдвигает эти адреса вверх — а сборка с
    // врезками больше рабочей на ~15 КБ. Если кольца окажутся за 3 ГиБ,
    // устройство физически не сможет записать в них событие, и драйвер
    // встанет на bring-up'е, что и наблюдается 3 раза из 3.
    sys_puthex64(console_ep, "[FAULT] dcbaa_paddr   = ", g_dcbaa_paddr);
    sys_puthex64(console_ep, "[FAULT] cmdring_paddr = ", g_cmdring_paddr);
    sys_puthex64(console_ep, "[FAULT] evtring_paddr = ", g_evtring_paddr);
#endif
    if (LOG_USB) sys_puthex64(console_ep, "[USB]   DIAG dcbaa_paddr   = ", g_dcbaa_paddr);
    if (LOG_USB) sys_puthex64(console_ep, "[USB]   DIAG cmdring_paddr = ", g_cmdring_paddr);
    if (LOG_USB) sys_puthex64(console_ep, "[USB]   DIAG evtring_paddr = ", g_evtring_paddr);
    // Фаза 15 (Milestone A1) — та же проверка раньше покрывала ТОЛЬКО
    // контроллерные Command/Event Ring — per-device DMA-регионы
    // (USB_MAX_DEVICES страниц каждый — ep0/ctrl/bulkout/bulkin/cbw-csw/
    // bounce) и Device Context (USB_MAX_SLOTS_ENABLED страниц) появились
    // позже (A1) и никогда не проверялись на этот же класс проблемы.
    // Найдено на живом железе — воспроизводимое зависание ИМЕННО на
    // первой bulk-передаче ВТОРОГО устройства (idx=1): base+idx*4096
    // монотонно растёт, поэтому ПОСЛЕДНИЙ idx/slot — заведомо наихудший
    // (не ниже остальных) случай, проверять остальные избыточно.
    UsbDeviceSlot &worst = g_usb_devices[USB_MAX_DEVICES - 1];
    seL4_Word worst_devctx = devctx_paddr_for((uint8_t)USB_MAX_SLOTS_ENABLED); // последний Slot ID = последняя страница, см. devctx_page_index
    if (LOG_USB) sys_puthex64(console_ep, "[USB]   DIAG bounce_paddr(idx=последний)         = ", worst.bounce_paddr);
    if (LOG_USB) sys_puthex64(console_ep, "[USB]   DIAG cbw_csw_paddr(idx=последний)        = ", worst.cbw_csw_paddr);
    if (LOG_USB) sys_puthex64(console_ep, "[USB]   DIAG bulkin_trring_paddr(idx=последний)  = ", worst.bulkin_trring_paddr);
    if (LOG_USB) sys_puthex64(console_ep, "[USB]   DIAG uas_cmdring_paddr(idx=последний)    = ", worst.uas_cmdring_paddr);
    if (LOG_USB) sys_puthex64(console_ep, "[USB]   DIAG uas_statring_paddr(idx=последний)   = ", worst.uas_statring_paddr);
    if (LOG_USB) sys_puthex64(console_ep, "[USB]   DIAG devctx_paddr(slot=последний)        = ", worst_devctx);
    bool dma_range_bad = (g_cmdring_paddr >= 0xC0000000ULL || g_evtring_paddr >= 0xC0000000ULL ||
                           worst.ep0_trring_paddr >= 0xC0000000ULL || worst.ctrl_buf_paddr >= 0xC0000000ULL ||
                           worst.bulkout_trring_paddr >= 0xC0000000ULL || worst.bulkin_trring_paddr >= 0xC0000000ULL ||
                           worst.cbw_csw_paddr >= 0xC0000000ULL || worst.bounce_paddr >= 0xC0000000ULL ||
                           worst.uas_cmdring_paddr >= 0xC0000000ULL || worst.uas_statring_paddr >= 0xC0000000ULL ||
                           worst_devctx >= 0xC0000000ULL);
    if (dma_range_bad) {
        if (LOG_USB) sys_puts(console_ep, "[USB]   DIAG ПРЕДУПРЕЖДЕНИЕ: кольцо(а)/per-device DMA-регион(ы) >= 0xC0000000 — ВНЕ dma-ranges PCIe-моста (3GiB), устройство не сможет туда писать/читать.\n");
    }

    int found_count = run_bring_up(console_ep);
    if (found_count > 0) {
        if (LOG_USB) sys_puthex32(console_ep, "[USB] Bring-up завершён: перечислено устройств = ", (uint32_t)found_count);
    } else {
        if (LOG_USB) sys_puts(console_ep, "[USB] Bring-up завершён без перечисленного устройства (см. лог выше).\n");
    }

    // Сигналим готовность ВСЕГДА (успех или нет) — иначе rootserver навечно
    // ждал бы (если бы USB вообще входил в driver_ready[], чего нет — но
    // сама SYS_DRIVER_READY нужна, чтобы usb_driver появился в логе и
    // g_usb_driver_ready выставился, см. main.cpp).
    // МЕТКА СБОРКИ. Нужна не для красоты: образ приходит на плату двумя
    // путями (с SD-карты и заливкой в ОЗУ по JTAG), и 2026-11-12 я потерял
    // время, разбирая отказ по коду, которого в запущенном драйвере могло
    // не быть. Строка в журнале отвечает на этот вопрос сразу.
    sys_puts(console_ep, "[USB] сборка драйвера: " __DATE__ " " __TIME__ "\n");

    seL4_SetMR(0, SYS_DRIVER_READY);
    seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 1));

    // Milestone 11 (доп., по запросу пользователя) — считаем тики
    // heartbeat'а, реально опрашиваем PORTSC раз в ~10 тиков. Общий
    // heartbeat в этом проекте тикает раз в 20мс (см. blk_driver.cpp,
    // SYS_TIMER_HEARTBEAT_SUBSCRIBE) — период ОБЩИЙ на весь процесс
    // timer_driver (см. common.h/timer_driver.cpp), usb_driver его не
    // трогает (не зовёт SYS_TIMER_HEARTBEAT_SUBSCRIBE сам, просто
    // получает уже идущие тики), поэтому 10×20мс≈200мс — как просил
    // пользователь, без изменения каданса для net/wifi/blk.
    // ~1с при 20мс-тике. Было 10 (~200мс) и это был ОСНОВНОЙ путь
    // обнаружения hot-plug; теперь основной путь — прерывание, а это
    // только страховка от потерянного события.
    constexpr int USB_HOTPLUG_FALLBACK_POLL_EVERY_N_TICKS = 50;
    int heartbeat_tick_count = 0;

    // Сообщение "root сбросил шину" печатается НЕ там, где заморозка
    // замечена, а в начале следующего витка — см. разбор у самой проверки.
    bool freeze_notice_due = false;

    while (1) {
        seL4_Word badge = 0;
        if (freeze_notice_due) {
            freeze_notice_due = false;
            sys_puts(console_ep, "[USB] Root сбросил шину, пока драйвер не отвечал — не трогаю железо до переэнумерации.\n");
        }
        // ОТЛОЖЕННЫЕ СООБЩЕНИЯ ПРЕДЫДУЩЕЙ КОМАНДЫ — ДО seL4_Recv(), как и
        // уведомление о сбросе шины выше. Печать это IPC-вызов, он затирает
        // MR0..MR3 ответом и байтами своей строки; пока блок стоял ПОСЛЕ
        // приёма команды, он портил регистры ТЕКУЩЕГО запроса, и всё, что
        // читается из них позже (субъект прокси в MR3, смещения), получало
        // байт печатаемой строки. То же место исправлено в blk_driver.cpp —
        // там это и было hw-поймано 2026-11-21, подробности в его
        // комментарии. Срабатывало только при взведённом признаке, потому
        // дефект и прожил с issuse.txt №61 незамеченным.
        // Молчаливой потери данных быть не должно (см. g_exfat_log_write_lost).
        if (g_exfat_log_write_lost) {
            g_exfat_log_write_lost = false;
            sys_puts(console_ep, "[USB] ВНИМАНИЕ: запись на носитель не дошла (длина файла или хвостовой\n");
            sys_puts(console_ep, "[USB]   сектор) — часть записанных данных осталась НЕДОСТУПНОЙ. Занятые\n");
            sys_puts(console_ep, "[USB]   ими кластеры НЕ освобождены: целостность ФС важнее. Проверьте носитель.\n");
        }
        // Шаг 4: предел процесса исчерпан — это НЕ заполненный диск.
        if (g_exfat_log_quota_hit) {
            g_exfat_log_quota_hit = false;
            sys_puts(console_ep, "[USB] отказ в выделении места: процесс исчерпал свой предел (см. `access`/`users`).\n");
        }
        // Шаг 1: резерв под root — тоже отдельная причина, не "диск полон".
        // Удаление прошло, а место не вернулось (см. exfat_delete_file).
        // Молчать нельзя: снаружи это "файл удалён, диск не освободился".
        if (g_exfat_log_space_leak) {
            g_exfat_log_space_leak = false;
            sys_puts(console_ep, "[USB] файл удалён, но место вернуть не удалось — кластеры остались занятыми.\n");
            sys_puts(console_ep, "[USB]   Вернёт `fsck -f` (см. MD/COMMANDS.md).\n");
        }
        if (g_exfat_log_reserve_hit) {
            g_exfat_log_reserve_hit = false;
            sys_puts(console_ep, "[USB] отказ в выделении места: свободно меньше резерва под root (20% тома).\n");
        }
        if (g_exfat_log_dir_grow) {
            g_exfat_log_dir_grow = false;
            sys_puthex32(console_ep, "[USB] каталог вырос, кластеров стало = ", g_exfat_log_dir_grow_clusters);
            if (g_exfat_log_dir_grow_chain) sys_puts(console_ep, "[USB]   каталог переведён на FAT-цепочку (вплотную было занято).\n");
        }
        driver_state_step(USB_STEP_IDLE); // в логе watchdog'а видно, что драйвер именно простаивает
        driver_state_parked(); // см. h/driver_state.h — с этой точки root вправе нас суспендить/переносить
        seL4_MessageInfo_t info = seL4_Recv(usb_cmd_ep, &badge);
        fault_refresh(); // взвод отказов читаем ЗДЕСЬ: в горячем пути ожидания железа обращаться к общей странице нельзя (см. h/fault_inject.h)
        driver_state_busy();   // ДО любых ветвлений/continue ниже
        // Root мог сбросить шину, пока мы не отвечали на IPC, и не сумел
        // предупредить нас штатным способом. Предупреждение ждёт нас в
        // общей странице состояния — забираем его здесь, ДО любой работы
        // с железом (см. common.h/DRIVER_STATE_WORD_FREEZE).
        //
        // ПЕЧАТАТЬ ПРЯМО ЗДЕСЬ НЕЛЬЗЯ (аудит 2026-11-12). sys_puts — это
        // seL4_Call к консоли, а он перезаписывает регистры сообщения: MR0
        // только что принятого вызова превращался в 8 (SYS_PUTS), и
        // диспетчер ниже разбирал уже не команду клиента, а остаток
        // собственной печати — клиент получал пустой ответ "неизвестная
        // команда" вместо отказа в формате своей команды. Чаще всего
        // первым после заморозки приходит heartbeat-тик (у него регистров
        // нет, и порча незаметна), поэтому на железе это не всплывало; но
        // вызов клиента, оказавшийся первым, терялся. Здесь только ставим
        // признак, печать — в начале следующего витка, до Recv.
        if (driver_state_freeze_requested() && !g_usb_hw_frozen) {
            g_usb_hw_frozen = true;
            freeze_notice_due = true;
        }

        if (badge & USB_EVENT_HEARTBEAT) {
            // Фаза 3b плана "Сигналы драйверам" — "я жив", БЕЗУСЛОВНО (даже
            // если g_usb_stopped — см. тот же принцип в blk_driver.cpp).
            if (liveness_ntfn != 0) seL4_Signal(liveness_ntfn);
            // issuse.txt №15 — асинхронная последовательность подключения
            // за хабом (см. hub_conn_async_tick() выше) продвигается на
            // КАЖДОМ heartbeat-тике (~20мс), а не только раз в
            // USB_HOTPLUG_POLL_EVERY_N_TICKS (~200мс, см. ниже) — иначе
            // сама "асинхронность" искусственно тормозила бы уже начатое
            // подключение лишней гранулярностью поверх и так небыстрого
            // xHCI-обмена.
            // issuse.txt №74/в — g_usb_hw_frozen (НЕ g_usb_stopped, см.
            // её комментарий выше) полностью выключает ЛЮБОЕ обращение к
            // xHCI MMIO на время root'овского PERST-сброса.
            if (!g_usb_hw_frozen) {
                // Разбираем очередь на переподключение ПЕРВЫМ делом и
                // именно здесь: это единственная точка цикла, где ни одна
                // операция с устройством не в полёте.
                usb_service_reenum_requests(console_ep);
                // Кольцо событий — на каждом тике, см. usb_service_event_ring:
                // пока событий нет, это одно чтение ОЗУ, без обращения к xHCI.
                usb_service_event_ring(console_ep, false);
                // Автоповтор зажатой клавиши — на каждом тике: он к железу
                // не обращается, только часы и память (см. kbd_repeat_tick).
                kbd_repeat_tick();
                // Восстановление Interrupt-эндпоинтов клавиатуры и хабов после
                // ошибки — уже с командами xHCI, см. usb_int_recover_tick.
                usb_int_recover_tick(console_ep);
                // Корневые порты: страховочный опрос PORTSC раз в секунду.
                // Основной путь — Port Status Change Event (прерывание или
                // разбор кольца на тике выше).
                //
                // Почему не чаще: каждое чтение PORTSC — обращение к xHCI по
                // PCIe, а стопор шины, как выяснено JTAG'ом 2026-09-06,
                // убивает не USB, а всю плату (см. usb_bus_stalled_suspect()
                // в main.cpp). Опрашивать порты пять раз в секунду, когда
                // НИЧЕГО не происходит, — чистый расход этих шансов. Разбор
                // кольца на тике этим не страдает: без событий он к
                // контроллеру не обращается.
                if (++heartbeat_tick_count >= USB_HOTPLUG_FALLBACK_POLL_EVERY_N_TICKS) {
                    heartbeat_tick_count = 0;
                    poll_ports_for_hotplug(console_ep);
                }
            }
            if (!(badge & (USB_EVENT_XHCI_IRQ))) continue; // чистый heartbeat-тик, не реальный IRQ
        }

        if (badge & USB_EVENT_XHCI_IRQ) {
            // НАЙДЕНО НЕЗАВИСИМЫМ РАЗБОРОМ (issuse.txt №74/в, десятая+
            // hw-попытка): в отличие от heartbeat-пути (см. g_usb_hw_frozen
            // выше), этот блок НЕ проверял заморозку вообще — реальное
            // прерывание IRQ208 (в т.ч. паразитное/наведённое самим PERST
            // на живом контроллере — известный источник ложного Port
            // Status Change/Host System Error) могло проскочить и тронуть
            // MMIO (USBSTS/ERDP) ПРЯМО ПОСРЕДИ root'овского сброса моста —
            // это способно повредить внутреннее состояние отслеживания
            // транзакций Root Complex, НЕ отражаясь ни в одном из уже
            // проверенных статических регистров (RC_BAR2/MISC_CTRL/WIN0/
            // PCIE_INTR2_STATUS — все подтверждены корректными, а SError
            // на первом же следующем чтении всё равно происходил). IRQ
            // всё равно Ack'аем всегда — иначе застрянет сам GIC.
            if (!g_usb_hw_frozen) {
                // Снять признак прерывания ДО разбора событий — порядок
                // xhci_irq() в ядре Raspberry Pi: EINT в USBSTS, затем
                // IMAN.IP. Событие, пришедшее уже во время разбора, тогда
                // поднимет прерывание заново, а не потеряется.
                //
                // IMAN.IP раньше не сбрасывался вообще. Эталон делает это
                // при любом прерывании не через MSI ("if (!hcd->msi_enabled)
                // ... irq_pending |= IMAN_IP"), а у нас именно так: MSI моста
                // замаскированы (main.cpp), VL805 сигналит ножкой INTx. По
                // xHCI 5.5.2.1 при pin-прерываниях IP сам не гаснет — только
                // записью 1. Живой симптом 2026-09-11: клавиатура отвечала с
                // задержкой около секунды, то есть события доходили только
                // страховочным опросом.
                uint32_t sts = *reg32(g_op_base, XHCI_OP_USBSTS);
                if (sts & USBSTS_EINT) *reg32(g_op_base, XHCI_OP_USBSTS) = USBSTS_EINT; // RW1C
                uint32_t iman = *reg32(g_rt_base, XHCI_RT_IR0 + XHCI_IR_IMAN);
                *reg32(g_rt_base, XHCI_RT_IR0 + XHCI_IR_IMAN) = iman | IMAN_IP; // RW1C, IE остаётся 1
                // Стейт-машина подключения за хабом, опрос хабов/клавиатуры
                // и Port Status Change — см. usb_service_event_ring (там же
                // объяснено, почему именно в таком порядке).
                usb_service_event_ring(console_ep, true);
            }
            seL4_IRQHandler_Ack(ipc->msg[BOOT_IRQ_EP]);
            continue;
        }

        // План "Сигналы драйверам" — проверяется БЕЗУСЛОВНО, до какого-либо
        // g_usb_stopped гейта ниже: сигнал обязан доходить, даже если
        // драйвер уже остановлен (иначе STOP необратим без full respawn).
        //
        // ТОЛЬКО ОТ ROOT'А (аудит 2026-11-12). Комментарии здесь и ниже
        // всегда называли root единственным отправителем, но проверки не
        // было: этот эндпоинт — тот же самый, на который шлют файловые
        // команды шелл и все утилиты /sbin, и любой из них мог сам послать
        // STOP/RESTART или снять заморозку железа посреди root'овского
        // PERST (а ради того, чтобы драйвер не тронул MMIO в этом окне,
        // заморозка и существует). Отличить просто: клиентам капа
        // минтится с бейджем = PID >= 1 (main.cpp, "Mint usb storage ep"),
        // у root'а она исходная, без бейджа, то есть badge == 0 — тот же
        // приём, что SYS_KBD_SET_SOURCE у uart_driver. Сообщение не от
        // root'а проваливается в диспетчер ниже и получает ответ
        // "неизвестная команда".
        if (badge == 0 && seL4_MessageInfo_get_length(info) >= 1 && seL4_GetMR(0) == SYS_DRIVER_SIGNAL) {
            seL4_Word sig = seL4_GetMR(1);
            if (sig == DRIVER_SIGNAL_STOP) {
                g_usb_stopped = true;
            } else if (sig == DRIVER_SIGNAL_START) {
                g_usb_stopped = false;
                // issuse.txt №74/в — belt-and-suspenders: START/RESTART
                // всегда означает "полностью жив", независимо от того,
                // был ли до этого выставлен g_usb_hw_frozen (см. её
                // комментарий у объявления) — не оставляем застрявший
                // frozen-флаг единственным способом снять который был бы
                // ещё один ручной вызов SYS_PCIE_RESET(0).
                g_usb_hw_frozen = false;
            } else if (sig == DRIVER_SIGNAL_RESTART) {
                // Найдено на живом железе (первая hw-проверка Фазы 2):
                // гипотеза "xhci_controller_init()+enumerate идемпотентны"
                // была НЕВЕРНА — g_usb_devices[]-слоты, оставшиеся
                // in_use/storage_mounted от ДО-restart сессии, не
                // освобождались. HCRST внутри run_bring_up() убивает ВСЕ
                // xHCI Slot ID на контроллере, но find_free_device_slot()
                // всё равно считал старый слот занятым и монтировал то же
                // физическое устройство в ДРУГОЙ слот с НОВЫМ slot_id —
                // resolve_device_by_path() по имени тома находил ПЕРВЫЙ
                // (старый, с невалидным после HCRST slot_id) слот, и
                // bulk_transfer() дальше слал доорбелл несуществующему
                // слоту — timeout, а последующее Reset Endpoint/Set TR
                // Dequeue Pointer падали с Context State Error (0x13),
                // потому что сам Slot Context был Disabled. Фикс: тем же
                // путём, что и hot-unplug (unmount_usb_storage(), уже
                // hw-проверенная функция) освобождаем ВСЕ занятые слоты
                // ДО run_bring_up() — накопители И хабы (in_use покрывает
                // оба, см. её же комментарий), пока контроллер ещё в
                // ДО-restart состоянии и Disable Slot имеет шанс дойти
                // штатно (после HCRST это уже не нужно — слоты и так мертвы).
                //
                // issuse.txt №74/в — НАЙДЕНО НА ЖИВОМ ЖЕЛЕЗЕ (третья
                // hw-попытка usbreset): та же логика "контроллер ещё в
                // ДО-restart состоянии" ЛОМАЕТСЯ, если ДО-restart
                // состояние — это fundamental reset (`usbreset`), а не
                // обычный живой контроллер. PERST стирает Command Ring
                // Control Register/Event Ring НАСТОЛЬКО же, насколько и
                // HCRST (даже сильнее) — Disable Slot просто некуда
                // слать, доорбелл повисает, ждать Command Completion
                // Event неоткуда — реальный full-board hang (PM_WDOG),
                // не safe timeout. g_usb_hw_frozen (см. её объявление) —
                // ИМЕННО тот сигнал "hardware только что стёрта
                // usbreset'ом" — используем его же, чтобы решить, жив ли
                // ещё контроллер для градации Disable Slot.
                // issuse.txt №74/в — 35-я hw-попытка: 34-я показала, что
                // даже с НУЛЕВОЙ задержкой (usbreset форвардит RESTART
                // немедленно) устройство УЖЕ мертво (0xffffffff) к
                // моменту нашего пробника ПОСЛЕ unmount_usb_storage()+
                // Step 0 — то есть дело не во времени вообще, а в самой
                // последовательности действий. Проверяем ДВЕ вещи ПРЯМО
                // ЗДЕСЬ, ДО unmount_usb_storage(): (1) реальное значение
                // g_usb_hw_frozen (гипотеза — если оно почему-то УЖЕ
                // false, unmount_usb_storage() пошлёт настоящий Disable
                // Slot на mёртвый контроллер); (2) живо ли устройство
                // ВООБЩЕ в этот самый первый момент (если УЖЕ 0xffffffff
                // здесь — умерло ДО unmount_usb_storage, между checkpoint
                // F и этой точкой, то есть буквально во время самой
                // IPC-доставки сигнала — тогда unmount_usb_storage()
                // невиновна).
                sys_puts(console_ep, g_usb_hw_frozen ? "[USB]   DIAG g_usb_hw_frozen = true (unmount НЕ должен слать Disable Slot)\n"
                                                       : "[USB]   DIAG g_usb_hw_frozen = FALSE (!) — unmount МОЖЕТ послать Disable Slot на мёртвое железо\n");
                if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG Device Status VL805 ДО unmount_usb_storage (самое начало RESTART, прямое чтение) = ", read_vl805_devstatus_direct());
                bool hw_alive_for_unmount = !g_usb_hw_frozen;
                for (int i = 0; i < USB_MAX_DEVICES; i++) {
                    if (g_usb_devices[i].in_use) unmount_usb_storage(console_ep, i, hw_alive_for_unmount);
                }
                if (LOG_USB) sys_puthex32(console_ep, "[USB]   DIAG Device Status VL805 ПОСЛЕ unmount_usb_storage (до run_bring_up, прямое чтение) = ", read_vl805_devstatus_direct());
                int found_count = run_bring_up(console_ep);
                if (LOG_USB) sys_puthex32(console_ep, "[USB] Bring-up (signal RESTART) завершён: перечислено устройств = ", (uint32_t)found_count);
                g_usb_stopped = false;
                g_usb_hw_frozen = false; // см. комментарий у DRIVER_SIGNAL_START выше
            }
            seL4_SetMR(0, 0);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 1));
            continue;
        }

        // issuse.txt №74/в (см. situation.txt) — единственный вызывающий:
        // main.cpp/SYS_PCIE_RESET, ДО своей PERST-последовательности.
        // Проверяется БЕЗУСЛОВНО (тот же принцип, что SYS_DRIVER_SIGNAL
        // выше) — синхронный ответ ДОКАЗЫВАЕТ вызывающему, что
        // usb_driver реально дошёл до этого Recv (т.е. не в середине
        // hub_conn_async_tick()/poll_*, см. g_usb_hw_frozen выше) прежде
        // чем root тронет регистры моста.
        // badge == 0 — только root, см. разбор у SYS_DRIVER_SIGNAL выше.
        if (badge == 0 && seL4_MessageInfo_get_length(info) >= 1 && seL4_GetMR(0) == SYS_PCIE_RESET) {
            g_usb_hw_frozen = (seL4_GetMR(1) != 0);
            seL4_SetMR(0, 0);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 1));
            continue;
        }

        // ГЕЙТ ФАЙЛОВЫХ КОМАНД: и по STOP, и по ЗАМОРОЗКЕ ЖЕЛЕЗА (аудит
        // 2026-11-12).
        //
        // Раньше здесь проверялся только g_usb_stopped, а g_usb_hw_frozen
        // гейтил лишь heartbeat-тик и прерывание выше. Между тем у флага
        // заморозки в его же комментарии записано "НИКАКОГО обращения к
        // железу вообще", и ради этого root шлёт заморозку перед PERST. На
        // деле клиент, чей вызов пришёл в это окно (фоновое чтение на другом
        // ядре, команда шелла), проходил до SCSI-обмена: доорбелл в
        // контроллер посреди сброса моста, через секунду таймаут и чтение
        // USBSTS по MMIO, затем три команды восстановления эндпоинта. При
        // лежащем линке чтение MMIO на этой плате кончается SError и
        // остановом ядра (см. platform.h, PLAT_PCIE_RC_TYPE1_PADDR); при
        // поднятом — каждая такая команда стоит секунд ожидания, драйвер
        // всё это время не PARKED, и root откладывает переэнумерацию. То же
        // после сброса без IPC (драйвер не отвечал, предупреждение лежит в
        // общей странице): очнувшись, драйвер брал из очереди эндпоинта
        // накопившиеся файловые вызовы и исполнял их на контроллере, у
        // которого после PERST нет ни колец, ни слотов.
        //
        // Список команд здесь обязан совпадать со списком диспетчера ниже
        // (см. "dispatch_idx"): раньше в нём не было 121-124 и 128, которые
        // добавились позже, — `driver usb_driver stop` не останавливал ни
        // дописывание, ни потоковую запись.
        //
        // USB_CMD_LIST/LIST_VOLUMES/GET_ALL_SPACE (1/3/4) железо не трогают
        // (место на томе кэшируется при монтировании) и отвечают как обычно.
        // Формат отказа — тот же, что у каждой команды в диспетчере: 119
        // отдаёт два слова, 128 три, потоковые — свой код (-1 открытие,
        // -2 запись, -3 закрытие).
        {
            seL4_Word gate_cmd = (seL4_MessageInfo_get_length(info) >= 1) ? seL4_GetMR(0) : (seL4_Word)-1;
            bool gate_is_vfs = (gate_cmd == 110 || gate_cmd == 112 || gate_cmd == 113 || gate_cmd == 114 ||
                                gate_cmd == 116 || gate_cmd == 117 || gate_cmd == 118 || gate_cmd == 119 ||
                                gate_cmd == 120 || gate_cmd == 121 || gate_cmd == 122 || gate_cmd == 123 ||
                                gate_cmd == 124 || gate_cmd == 128 || gate_cmd == 129 || gate_cmd == 130);
            if ((g_usb_stopped || g_usb_hw_frozen) && gate_is_vfs) {
                if (gate_cmd == 119) {
                    seL4_SetMR(0, (seL4_Word)-1); seL4_SetMR(1, 0);
                    seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 2));
                } else if (gate_cmd == 128) {
                    seL4_SetMR(0, (seL4_Word)-1); seL4_SetMR(1, 0); seL4_SetMR(2, 0);
                    seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 3));
                } else if (gate_cmd == 122 || gate_cmd == 123 || gate_cmd == 124) {
                    seL4_SetMR(0, (seL4_Word)(gate_cmd == 122 ? -1 : (gate_cmd == 123 ? -2 : -3)));
                    seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 1));
                } else {
                    seL4_SetMR(0, (seL4_Word)-1);
                    seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 1));
                }
                continue;
            }
        }

        if (seL4_MessageInfo_get_length(info) >= 1 && seL4_GetMR(0) == 1 /* USB_CMD_LIST */) {
            int list_idx = first_found_device_idx(); // Milestone A1 — временно первое найденное, см. комментарий выше
            if (list_idx < 0) {
                seL4_SetMR(0, 0);
                seL4_SetMR(1, 0); seL4_SetMR(2, 0); seL4_SetMR(3, 0); seL4_SetMR(4, 0); seL4_SetMR(5, 0);
            } else {
                UsbFoundDevice &f = g_usb_devices[list_idx].found;
                seL4_SetMR(0, 1);
                seL4_SetMR(1, f.vendor_id);
                seL4_SetMR(2, f.product_id);
                seL4_SetMR(3, f.device_class);
                seL4_SetMR(4, f.device_subclass);
                seL4_SetMR(5, f.device_protocol);
            }
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 6));
            continue;
        }

        // USB_CMD_PORT_POWER_CYCLE (5) — снять и снова подать питание на
        // downstream-порт хаба, за которым сидит накопитель. Для
        // устройства это ЭЛЕКТРИЧЕСКИ то же самое, что вынуть и вставить
        // флешку рукой: пропадает VBUS, хаб рапортует disconnect, потом
        // connect, и дальше работает ровно тот же путь перечисления и
        // монтирования. Нужно для автотеста (src/tests/hotplugtest.cpp):
        // проверка "переживает ли монтирование N циклов" стоила
        // пользователю N физических дёрганий и давала невоспроизводимый
        // результат — теперь это секунды и одинаковый прогон.
        // MR1 — сколько миллисекунд держать питание снятым (0 = 800).
        // Ответ: MR0 0=ок / -1=нет накопителя за хабом / -2=не сняли
        // питание / -3=не подали обратно; MR1=индекс хаба, MR2=порт.
        if (seL4_MessageInfo_get_length(info) >= 1 && seL4_GetMR(0) == 5 /* USB_CMD_PORT_POWER_CYCLE */) {
            driver_state_step(USB_STEP_HUB_PORT_RESET);
            uint32_t off_ms = (seL4_MessageInfo_get_length(info) >= 2 && seL4_GetMR(1) != 0)
                              ? (uint32_t)seL4_GetMR(1) : 800u;
            // issuse.txt №49/б — MR2 != 0: ТОЛЬКО РАЗВЕДКА, питание не
            // трогать. Тест (hotplugtest) обязан знать ЗАРАНЕЕ, есть ли
            // накопитель именно ЗА ХАБОМ: раньше он выяснял это по коду
            // -1 уже посреди прогона и врал причиной ("предыдущий цикл
            // его потерял"), хотя за хабом накопителя не было изначально.
            bool probe_only = (seL4_MessageInfo_get_length(info) >= 3) && (seL4_GetMR(2) != 0);
            int target = -1;
            int storage_total = 0, storage_behind_hub = 0;
            for (int i = 0; i < USB_MAX_DEVICES; i++) {
                UsbDeviceSlot &d = g_usb_devices[i];
                if (!d.in_use || d.found.device_class == USB_CLASS_HUB) continue;
                if (!d.storage_mounted) continue;
                storage_total++;
                if (d.behind_hub && d.parent_hub_idx >= 0) storage_behind_hub++;
            }
            for (int i = 0; i < USB_MAX_DEVICES; i++) {
                UsbDeviceSlot &d = g_usb_devices[i];
                if (d.in_use && d.behind_hub && d.parent_hub_idx >= 0 &&
                    d.found.device_class != USB_CLASS_HUB) { target = i; break; }
            }
            if (probe_only) {
                driver_state_step(USB_STEP_IDLE);
                seL4_SetMR(0, (seL4_Word)(target >= 0 ? 0 : -1));
                seL4_SetMR(1, (seL4_Word)storage_total);
                seL4_SetMR(2, (seL4_Word)storage_behind_hub);
                seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 3));
                continue;
            }
            // Заморозка железа (см. g_usb_hw_frozen и гейт файловых команд
            // выше): цикл питания — это control-запросы к хабу, то есть
            // обращение к контроллеру, которого сейчас быть не должно.
            // Разведка выше железо не трогает и отвечает в любом состоянии.
            if (g_usb_hw_frozen) {
                driver_state_step(USB_STEP_IDLE);
                seL4_SetMR(0, (seL4_Word)-2); seL4_SetMR(1, 0); seL4_SetMR(2, 0);
                seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 3));
                continue;
            }
            seL4_Word cyc_status = (seL4_Word)-1, cyc_hub = 0, cyc_port = 0;
            if (target >= 0) {
                int hub_idx = g_usb_devices[target].parent_hub_idx;
                uint8_t hub_slot = g_usb_devices[target].parent_hub_slot_id;
                uint8_t hub_port = g_usb_devices[target].parent_port_number;
                cyc_hub = (seL4_Word)hub_idx; cyc_port = (seL4_Word)hub_port;
                sys_puthex32(console_ep, "[USB] ТЕСТ hotplug: снимаю питание с порта хаба = ", hub_port);
                if (!hub_clear_port_feature(console_ep, hub_idx, hub_slot, hub_port, USB_PORT_FEAT_POWER)) {
                    cyc_status = (seL4_Word)-2;
                    // Снять питание не удалось — но НЕ факт, что хаб его не
                    // снял: пропасть мог и ответ, а не сама команда. Порт,
                    // оставшийся без питания, выглядит как "флешка сдохла"
                    // и чинится только физическим переподключением, чего
                    // на автотесте никто делать не будет. Пробуем вернуть
                    // питание вслепую — если оно и не снималось, SET просто
                    // ничего не изменит.
                    sys_puts(console_ep, "[USB] ТЕСТ hotplug: команда снятия питания не подтверждена — возвращаю питание вслепую, чтобы не оставить порт обесточенным.\n");
                    hub_set_port_feature(console_ep, hub_idx, hub_slot, hub_port, USB_PORT_FEAT_POWER);
                } else {
                    // Ждать по wall-clock, а не seL4-сном: сон вернул бы
                    // нас в Recv, и обработка disconnect'а пошла бы
                    // вперемешку с этой же командой.
                    uint64_t deadline = read_cntvct() + (uint64_t)off_ms * g_cntfrq / 1000;
                    while (read_cntvct() < deadline) { driver_state_progress(); seL4_Yield(); }
                    sys_puts(console_ep, "[USB] ТЕСТ hotplug: подаю питание обратно.\n");
                    cyc_status = hub_set_port_feature(console_ep, hub_idx, hub_slot, hub_port, USB_PORT_FEAT_POWER)
                                 ? 0 : (seL4_Word)-3;
                }
            } else {
                sys_puts(console_ep, "[USB] ТЕСТ hotplug: за хабом нет накопителя — цикл питания делать не на чем.\n");
            }
            driver_state_step(USB_STEP_IDLE);
            seL4_SetMR(0, cyc_status); seL4_SetMR(1, cyc_hub); seL4_SetMR(2, cyc_port);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 3));
            continue;
        }

        // USB_CMD_SIMULATE_STALL (6) — ИСКУССТВЕННОЕ зависание для проверки
        // самого watchdog'а (часть "а" плана issuse.txt №74, которую так и
        // не сделали: стенд, на котором срабатывание сторожа можно вызвать
        // ПО ТРЕБОВАНИЮ, а не ждать редкого совпадения).
        //
        // Имитируется именно НАСТОЯЩЕЕ зависание, а не занятость: драйвер
        // объявляет шаг, а дальше крутится указанное время, НЕ трогая
        // счётчик прогресса и не возвращаясь в свой Recv. Для root'а это
        // неотличимо от ядра, замершего на аппаратной транзакции, — то
        // есть проверяется ровно тот детектор, который должен ловить
        // реальный отказ (см. main.cpp, "прогресс замер на шаге").
        //
        // MR1 — сколько миллисекунд висеть (0 = USB_STEP_STUCK_TIMEOUT_MS
        // + 5с, то есть заведомо дольше порога срабатывания).
        // Ответ приходит уже ПОСЛЕ окончания зависания — вызывающий всё
        // это время ждёт в своём seL4_Call, как и любой реальный клиент
        // зависшего драйвера.
        if (seL4_MessageInfo_get_length(info) >= 1 && seL4_GetMR(0) == 6 /* USB_CMD_SIMULATE_STALL */) {
            uint32_t stall_ms = (seL4_MessageInfo_get_length(info) >= 2 && seL4_GetMR(1) != 0)
                                ? (uint32_t)seL4_GetMR(1) : (USB_STEP_STUCK_TIMEOUT_MS + 5000u);
            sys_puthex32(console_ep, "[USB] ТЕСТ: имитирую ЗАВИСАНИЕ на монтировании exFAT, мс = ", stall_ms);
            // Шаг объявляем, прогресс НЕ двигаем — в этом весь смысл.
            driver_state_step(USB_STEP_EXFAT_MOUNT);
            uint64_t deadline = read_cntvct() + (uint64_t)stall_ms * g_cntfrq / 1000;
            while (read_cntvct() < deadline) {
                seL4_Yield(); // отдаём ядро, но НЕ отчитываемся о прогрессе
            }
            sys_puts(console_ep, "[USB] ТЕСТ: имитация зависания закончена, возвращаюсь в обычный режим.\n");
            driver_state_step(USB_STEP_IDLE);
            seL4_SetMR(0, 0);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 1));
            continue;
        }

        // Milestone A3 (Фаза 15) — заменяет USB_CMD_GET_VOLUME_NAME
        // (Milestone 10, возвращал имя только ПЕРВОГО смонтированного
        // устройства) — теперь битовая маска смонтированных устройств
        // (бит i = g_usb_devices[i].storage_mounted) + имя КАЖДОГО слота
        // (4 регистра на слот, тот же приём упаковки строки в регистры,
        // что уже использует SYS_EXEC для имени/cwd), даже для
        // несмонтированных — клиент смотрит только на выставленные в
        // маске биты, не обязан отдельно фильтровать пустые имена.
        // ls.cpp вызывает это ОДИН раз при листинге "/mnt", печатает
        // "[DIR] <имя>" на каждый установленный бит.
        if (seL4_MessageInfo_get_length(info) >= 1 && seL4_GetMR(0) == 3 /* USB_CMD_LIST_VOLUMES */) {
            seL4_Word mask = 0;
            for (int i = 0; i < USB_MAX_DEVICES; i++) if (g_usb_devices[i].storage_mounted) mask |= (1u << i);
            seL4_SetMR(0, mask);
            for (int i = 0; i < USB_MAX_DEVICES; i++) {
                seL4_Word *words = (seL4_Word*)g_usb_devices[i].volume_name;
                for (int w = 0; w < 4; w++) seL4_SetMR(1 + i * 4 + w, words[w]);
            }
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 1 + 4 * USB_MAX_DEVICES));
            continue;
        }

        // Фаза 8 (мониторинг ресурсов, `df`) — та же маска смонтированных
        // слотов, что USB_CMD_LIST_VOLUMES, но на слот вместо одной строки
        // имени пакуем имя(4 слова)+total_bytes(1)+free_bytes(1) — ОДИН
        // атомарный вызов вместо двух round-trip'ов (имя отдельно,
        // занятость отдельно), чтобы root не пришлось сопоставлять два
        // снимка состояния, которое может измениться между вызовами
        // (устройство отмонтировалось между первым и вторым запросом).
        if (seL4_MessageInfo_get_length(info) >= 1 && seL4_GetMR(0) == 4 /* USB_CMD_GET_ALL_SPACE */) {
            seL4_Word mask = 0;
            for (int i = 0; i < USB_MAX_DEVICES; i++) if (g_usb_devices[i].storage_mounted) mask |= (1u << i);
            seL4_SetMR(0, mask);
            for (int i = 0; i < USB_MAX_DEVICES; i++) {
                seL4_Word *words = (seL4_Word*)g_usb_devices[i].volume_name;
                int base = 1 + i * 6;
                for (int w = 0; w < 4; w++) seL4_SetMR(base + w, words[w]);
                uint64_t total = 0, free_bytes = 0;
                if (g_usb_devices[i].storage_mounted) exfat_free_space(&g_usb_devices[i].fs, &total, &free_bytes);
                seL4_SetMR(base + 4, (seL4_Word)total);
                seL4_SetMR(base + 5, (seL4_Word)free_bytes);
            }
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 1 + 6 * USB_MAX_DEVICES));
            continue;
        }

        // Milestone 8 (Фаза 14, закрытие) — собственный VFS-диспетчер,
        // зеркалит числовые команды и wire-формат blk_driver.cpp один-в-
        // один (110/112/113/114/116/117/118/119/120), чтобы Milestone 9
        // (маршрутизация /mnt/usb0 в shell/sys_client.h) могла просто
        // переслать вызов на usb_storage_ep без переписывания ответа —
        // ls.cpp/cat.cpp/touch.cpp/... не будут знать, с каким драйвером
        // говорят. g_shm_vaddr==nullptr (SHM недоступен) или
        // !g_usb_storage_mounted (не смонтировано/флешки нет) — честная
        // ошибка вместо зависания/null-деref.
        seL4_Word cmd = (seL4_MessageInfo_get_length(info) >= 1) ? seL4_GetMR(0) : (seL4_Word)-1;
        // Milestone A3 (Фаза 15) — путь(и) приходят с ведущим компонентом =
        // имя тома (см. route_vfs_path() в shell.cpp/h/sys_client.h —
        // клиент срезает только "/mnt"), resolve_device_by_path() сам
        // находит нужное устройство и срезает "/<имя>" прямо в буфере.
        // 125/126 — сброс и чтение статистики по фазам SCSI (см. счётчики
        // g_scsi_* выше). Обрабатываются ДО маршрутизации по пути: статистика
        // общая на драйвер, а не на том, и пути в SHM для них нет.
        if (cmd == 125) {
            g_scsi_us_cbw = g_scsi_us_data = g_scsi_us_csw = 0;
            g_scsi_cmds = g_scsi_bytes = 0;
            g_scsi_reads = g_scsi_read_bytes = g_scsi_writes = g_scsi_write_bytes = 0;
            g_scsi_wmax = g_scsi_rmax = 0;
            g_scsi_us_data_rd = g_scsi_us_data_wr = 0;
            g_scsi_big_rd_us = g_scsi_big_rd_bytes = 0;
            for (int t = 0; t < EXFAT_IO_TAG_MAX; t++) { g_tag_cmds[t] = 0; g_tag_bytes[t] = 0; g_tag_us[t] = 0; }
            g_append_us = 0; g_append_n = 0; g_cmd121_us = 0;
            g_exfat_copy_extent_calls = g_exfat_append_slow_calls = 0;
            g_exfat_append_calls = g_exfat_stream_write_calls = 0;
            seL4_SetMR(0, 0);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 1));
            continue;
        }
        if (cmd == 127) { // разбивка блочных операций по вызывающему
            for (int t = 0; t < EXFAT_IO_TAG_MAX; t++) {
                seL4_SetMR(2 * t,     (seL4_Word)g_tag_cmds[t]);
                seL4_SetMR(2 * t + 1, (seL4_Word)g_tag_bytes[t]);
            }
            seL4_SetMR(2 * EXFAT_IO_TAG_MAX + 0, (seL4_Word)g_exfat_copy_extent_calls);
            seL4_SetMR(2 * EXFAT_IO_TAG_MAX + 1, (seL4_Word)g_exfat_append_slow_calls);
            seL4_SetMR(2 * EXFAT_IO_TAG_MAX + 2, (seL4_Word)g_exfat_append_calls);
            seL4_SetMR(2 * EXFAT_IO_TAG_MAX + 3, (seL4_Word)g_exfat_stream_write_calls);
            for (int t = 0; t < EXFAT_IO_TAG_MAX; t++) seL4_SetMR(2 * EXFAT_IO_TAG_MAX + 4 + t, (seL4_Word)g_tag_us[t]);
            seL4_SetMR(3 * EXFAT_IO_TAG_MAX + 4, (seL4_Word)g_append_us);
            seL4_SetMR(3 * EXFAT_IO_TAG_MAX + 5, (seL4_Word)g_append_n);
            seL4_SetMR(3 * EXFAT_IO_TAG_MAX + 6, (seL4_Word)g_cmd121_us);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 3 * EXFAT_IO_TAG_MAX + 7));
            continue;
        }
        if (cmd == 126) {
            seL4_SetMR(0, (seL4_Word)g_scsi_cmds);
            seL4_SetMR(1, (seL4_Word)g_scsi_us_cbw);
            seL4_SetMR(2, (seL4_Word)g_scsi_us_data);
            seL4_SetMR(3, (seL4_Word)g_scsi_us_csw);
            seL4_SetMR(4, (seL4_Word)g_scsi_bytes);
            seL4_SetMR(5, (seL4_Word)g_scsi_reads);
            seL4_SetMR(6, (seL4_Word)g_scsi_read_bytes);
            seL4_SetMR(7, (seL4_Word)g_scsi_writes);
            seL4_SetMR(8, (seL4_Word)g_scsi_write_bytes);
            seL4_SetMR(9, (seL4_Word)g_scsi_rmax);
            seL4_SetMR(10, (seL4_Word)g_scsi_wmax);
            // Статистика тома бралась ЖЁСТКО с индекса 0, а нулевой слот
            // обычно занят ХАБОМ, а не накопителем — отсюда "лимит тома 8,
            // битмап 0, корень 0, всего кластеров 0" во всех прошлых логах.
            // Это врало о настоящем пределе тома и уводило в сторону при
            // разборе числа команд. Берём первый СМОНТИРОВАННЫЙ том.
            {
                int st_idx = first_mounted_device_idx();
                if (st_idx < 0) st_idx = 0;
                UsbDeviceSlot &st = g_usb_devices[st_idx];
                seL4_SetMR(11, (seL4_Word)st.fs.max_sectors_per_io);
                seL4_SetMR(12, (seL4_Word)g_stream_first_cluster);
                seL4_SetMR(13, (seL4_Word)st.fs.bitmap_cluster);
                seL4_SetMR(14, (seL4_Word)st.fs.root_cluster);
                seL4_SetMR(15, (seL4_Word)st.fs.cluster_count);
            }
            seL4_SetMR(16, (seL4_Word)g_scsi_us_data_rd);
            seL4_SetMR(17, (seL4_Word)g_scsi_us_data_wr);
            seL4_SetMR(18, (seL4_Word)g_scsi_big_rd_us);
            seL4_SetMR(19, (seL4_Word)g_scsi_big_rd_bytes);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 20));
            continue;
        }

        int dispatch_idx = -1;

        g_vfs_t0 = read_cntvct(); // см. g_cmd121_us
        if (cmd == 110 || cmd == 112 || cmd == 113 || cmd == 114 || cmd == 121 ||
            cmd == 122 || cmd == 123 || cmd == 124 || cmd == 128 || cmd == 129 || cmd == 130 ||
            cmd == 116 || cmd == 117 || cmd == 118 || cmd == 119 || cmd == 120) {
            if (!g_shm_vaddr) {
                seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0)); // нет SHM вообще — как неизвестная команда
                continue;
            }
            if (cmd == 116) {
                // SYS_RENAME — ДВА пути (offset 0 и 128, см. ниже), оба
                // ОБЯЗАНЫ резолвиться в ОДНО и то же устройство —
                // authoritative-проверка (sbin/mv.cpp уже подсказывает то
                // же самое сравнением имён томов ДО этого вызова, но
                // финальное слово за сервером, не за клиентом).
                int idx_old = resolve_device_by_path(g_shm_vaddr);
                int idx_new = resolve_device_by_path(g_shm_vaddr + 128);
                dispatch_idx = (idx_old >= 0 && idx_old == idx_new) ? idx_old : -1;
            } else {
                dispatch_idx = resolve_device_by_path(g_shm_vaddr);
            }
            if (dispatch_idx < 0) {
                if (cmd == 119) { seL4_SetMR(0, (seL4_Word)-1); seL4_SetMR(1, 0); seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 2)); }
                else if (cmd == 110) { my_strcpy(g_shm_vaddr, "ls: no such USB volume (not mounted?)\n"); seL4_SetMR(0, 0); seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 1)); }
                else { seL4_SetMR(0, (seL4_Word)-1); seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 1)); }
                continue;
            }
            // Милстоун 7 монтирует /mnt/usb0 ЯВНО только для чтения (см. лог
            // "exFAT смонтирован (только чтение)"), но диспетчер (Milestone 8)
            // был скопирован с blk_driver.cpp буквально, включая мутирующие
            // команды — RPI4_USB_ALLOW_WRITE проверялась только ВНУТРИ
            // hardware_usb_write(), уже ПОСЛЕ того, как exfat.cpp успевал
            // пройти bitmap/directory-курсорную часть записи. У blk_driver'а
            // этот код-путь (запись, гарантированно проваливающаяся с самого
            // начала) НИКОГДА не исполнялся на живом железе — там запись
            // всегда разрешена (RPI4_EMMC_ALLOW_WRITE=true). На реальном
            // железе `touch` на /mnt/usb0 зависал (см. ROADMAP.md/лог) —
            // подозрение на непротестированный код-путь внутри exfat.cpp.
            // Перехватываем мутирующие команды ЗДЕСЬ, ДО exfat.cpp, пока флаг
            // выключен — честная быстрая ошибка вместо входа в код, который
            // никогда не проверялся на этом железе. Реальная запись —
            // Milestone 10, тестируется отдельно вместе с этим кодом-путём.
            if (!RPI4_USB_ALLOW_WRITE && (cmd == 112 || cmd == 113 || cmd == 116 || cmd == 117 || cmd == 120 || cmd == 121 || cmd == 122 || cmd == 123 || cmd == 124)) {
                seL4_SetMR(0, (seL4_Word)-1);
                seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 1));
                continue;
            }
        }
        // dispatch_idx гарантированно >= 0 здесь для ЛЮБОГО cmd из набора
        // VFS-команд (иначе уже сделали continue выше) — индекс 0 в
        // остальных случаях никогда не читается (cmd не совпадёт ни с
        // одной веткой ниже, см. финальный else).
        EXFAT_Instance &fs = g_usb_devices[dispatch_idx >= 0 ? dispatch_idx : 0].fs;

        // issuse.txt №69 — reply-капа текущего клиента откладывается в
        // фиксированный слот СВОЕГО CNode на всё время обработки этой
        // команды (см. usb_vfs_reply()/VFS_PENDING_REPLY_SLOT выше) — та же
        // защита, что у blk_driver.cpp. Каждая ветка ниже отвечает через
        // usb_vfs_reply(), а не напрямую seL4_Reply().
        // Признак ставим ДО SaveCaller, а не после. Между двумя строками
        // окно в одну инструкцию, и перекос выбран сознательно: "признак
        // есть, капы ещё нет" стоит одной лишней строки в логе, а
        // обратный порядок ("капа есть, признака нет") стоил бы
        // НЕСПАСЁННОГО клиента, то есть вечного зависания шелла. Для
        // механизма спасения быть чуть ретивее — безопасная сторона.
        // Запоминаем, КОГО обслуживаем: при его смерти ядро обнулит
        // отложенную капу, и ответ посылать будет некуда (issuse.txt №82,
        // см. common.h/DRIVER_STATE_WORD_DEAD_CLIENT).
        g_vfs_client_pid = badge;   // в usb_driver бейдж называется badge
        // Живой звонящий с этим номером доказывает, что метка смерти
        // относилась к прошлому владельцу номера — снимаем.
        if (driver_state_dead_client() == badge) driver_state_clear_dead_client();
        driver_state_reply_held(true); // с этой точки root вправе забрать капу и ответить за нас
        seL4_CNode_SaveCaller(SELF_CNODE_SLOT, VFS_PENDING_REPLY_SLOT, 8);


        // ===== ШАГ 1 МОДЕЛИ ДОСТУПА: КАЛИТКА ПРАВ =====
        // Один в один как у blk_driver, логика общая (h/fs_policy.h). Стоит
        // ПОСЛЕ выбора устройства по пути (dispatch_idx выше) и ДО любого
        // обработчика: путь в общей странице к этому моменту ещё цел.
        {
            // Субъект проверки: обычно бейдж (pid), но у прокси-вызовов
            // root'а — тот, от чьего имени он идёт (см. fs_policy_subject).
            seL4_Word claimed_pid = 0;
            if (badge == 0 && (cmd == 113 || cmd == 119) && seL4_MessageInfo_get_length(info) >= 4) {
                // Ровно два пути прокси (SYS_PROXY_WRITE_FILE -> 113,
                // SYS_PROXY_READ_FILE -> 119). Субъект в MR3: MR2 у команды
                // 119 занят признаком "область загрузчика", и общий регистр
                // на две разные вещи означал бы, что загрузчик root'а
                // выглядит как клиент pid 1 (см. main.cpp, тот же
                // комментарий). Длина 4 же отличает прокси от загрузчика:
                // тот присылает три слова.
                claimed_pid = seL4_GetMR(3);
            }
            // Шаг 5: право на секретные поддеревья — см. fs_has_secret_right.
            // ВАЖНО, что проверка идёт ПОСЛЕ разбора claimed_pid: для
            // прокси-вызовов бейдж всегда 0, и по нему не отличить "сам
            // root" от "root за ограниченного клиента". Первая версия
            // отличала именно по бейджу и открывала секретное поддерево
            // любому exec-процессу — поймано своим же ТЕСТОМ 7.
            g_fs_has_secret = fs_has_secret_right(g_fs_policy, badge, claimed_pid);
            g_fs_subject = fs_policy_subject(badge, claimed_pid);
            const seL4_Word fs_subject = g_fs_subject;
            FsCmdNeed need = fs_cmd_need(cmd);
            if (need.has_path)  my_strlcpy(g_fs_path,  g_shm_vaddr,       sizeof(g_fs_path));
            if (need.has_path2) my_strlcpy(g_fs_path2, g_shm_vaddr + 128, sizeof(g_fs_path2));
            bool privileged = true;
            FsPolicyVerdict v = fs_gate_check(g_fs_policy, fs_subject, cmd, need,
                                              g_fs_path, g_fs_path2, g_fs_stream_owner, &privileged,
                                              g_fs_has_secret);
            if (v != FS_POLICY_OK) {
                sys_puthex32(console_ep, "[USB] ОТКАЗАНО В ДОСТУПЕ: pid = ", (uint32_t)fs_subject);
                sys_puts(console_ep, fs_policy_deny_text(v));
                sys_puts(console_ep, need.has_path ? g_fs_path : "(команда без пути)");
                sys_puts(console_ep, "\n");
                seL4_SetMR(0, (seL4_Word)VFS_ERR_ACCESS);
                usb_vfs_reply(seL4_MessageInfo_new(0, 0, 0, 1));
                continue;
            }
            // ШАГ 5, СЛЕД В ОБЩЕЙ ПАМЯТИ (аудит 2026-11-21) — то же, что в
            // blk_driver.cpp, подробное объяснение там и в h/fs_policy.h:
            // доступ разрешён, байты пойдут в ОБЩУЮ область нагрузки, а её
            // читают прямо из памяти, минуя калитку. Метку снимает и чистит
            // root при отдаче замка.
            if (need.has_path && g_fs_policy != nullptr && fs_path_is_secret(g_fs_policy, g_fs_path))
                fs_mark_secret_payload(g_fs_quota);
            exfat_set_request_privileged(privileged);
            // Предел того, кто прислал команду; привилегированному — нет.
            exfat_set_request_quota(privileged ? nullptr : fs_quota_slot(g_fs_quota, fs_subject));
            if (cmd == 122) g_fs_stream_owner = fs_subject;
        }

        if (cmd == 110) { // SYS_LS
            char path[256]; // issuse.txt №42: exFAT-имя до 255 символов, был 64
            my_strlcpy(path, g_fs_path, sizeof(path));

            uint32_t dir_cluster;
            if (path[0] == '\0') {
                dir_cluster = fs.current_dir_cluster;
                if (dir_cluster == 0) dir_cluster = fs.root_cluster;
            } else {
                char basename[256]; // issuse.txt №42
                uint32_t parent_clus = exfat_resolve_parent(&fs, path, basename);
                if (parent_clus == 0xFFFFFFFF) {
                    my_strcpy(g_shm_vaddr, "ls: path not found\n");
                    seL4_SetMR(0, 0);
                    usb_vfs_reply(seL4_MessageInfo_new(0, 0, 0, 1));
                    continue;
                }
                if (basename[0] == '\0') {
                    dir_cluster = parent_clus;
                } else {
                    bool is_dir = false;
                    dir_cluster = exfat_find_in_dir(&fs, parent_clus, basename, &is_dir);
                    // issuse.txt №36: раньше ls на обычном файле обходил его
                    // содержимое как таблицу каталога вместо явной ошибки.
                    if (dir_cluster != 0xFFFFFFFF && !is_dir) {
                        my_strcpy(g_shm_vaddr, "ls: not a directory\n");
                        seL4_SetMR(0, 0);
                        usb_vfs_reply(seL4_MessageInfo_new(0, 0, 0, 1));
                        continue;
                    }
                }
            }

            if (dir_cluster == 0xFFFFFFFF) {
                my_strcpy(g_shm_vaddr, "ls: directory not found\n");
                seL4_SetMR(0, 0);
                usb_vfs_reply(seL4_MessageInfo_new(0, 0, 0, 1));
                continue;
            }
            if (dir_cluster == 0) dir_cluster = fs.root_cluster;

            {
                // Шаг 2: длинный формат по флагу из MR1 (бит 0 — -l, бит 1 — -h).
                // Права на каждую запись считает сам драйвер: только у него
                // есть страница политики, и только он знает звонящего.
                seL4_Word ls_flags = (seL4_MessageInfo_get_length(info) >= 2) ? seL4_GetMR(1) : 0;
                FsListCtx lctx = { g_fs_policy, g_fs_subject, g_fs_path, g_fs_has_secret };
                ExfatListOpts lopts = { (ls_flags & 1u) != 0, (ls_flags & 2u) != 0, &lctx, fs_list_rights_cb };
                // Опции передаём ВСЕГДА: короткий формат ими не меняется,
                // но колбэк нужен и ему — иначе `ls` без флагов показывал
                // бы имена секретных записей.
                exfat_format_dir_listing(&fs, dir_cluster, g_shm_vaddr, 0x1000 - 8, &lopts);
            }
            seL4_SetMR(0, 0);
            usb_vfs_reply(seL4_MessageInfo_new(0, 0, 0, 1));
        }
        else if (cmd == 119) { // SYS_READ_FILE
            uint32_t offset = seL4_GetMR(1);
            uint32_t bytes_read = 0;

            // issuse.txt №60 — то же, что в blk_driver: MR2 != 0 означает
            // "работай с областью загрузчика ELF". /sbin сейчас живёт на SD,
            // но exec с USB-тома обязан идти тем же путём, иначе второй
            // источник затирания никуда не денется.
            // badge == 0 — ТОЛЬКО ROOT (аудит 2026-11-12). Область
            // загрузчика отдана root'у и двум файловым драйверам именно
            // затем, чтобы клиенты VFS не могли затереть ELF, который root
            // читает прямо сейчас (issuse.txt №60). Но флаг MR2 принимался
            // от кого угодно: клиент, у которого этих страниц нет вовсе,
            // одним вызовом заставлял драйвер писать в них содержимое файла
            // с USB-тома — тот самый затор, только чужими руками. Сам root
            // сюда пока не ходит (ELF грузится с SD через blk_driver), так
            // что для штатной работы ветка остаётся закрытой целиком.
            bool loader_area = (badge == 0) && (seL4_MessageInfo_get_length(info) >= 3) && (seL4_GetMR(2) != 0);
            char*    path_at  = loader_area ? (g_shm_vaddr + LOADER_PATH_OFFSET)    : g_fs_path; // шаг 1 модели доступа: проверенная копия
            char*    data_at  = loader_area ? (g_shm_vaddr + LOADER_PAYLOAD_OFFSET) : (g_shm_vaddr + VFS_PAYLOAD_OFFSET);
            uint32_t data_max = loader_area ? LOADER_PAYLOAD_MAX : VFS_PAYLOAD_MAX;

            char filename[256]; // issuse.txt №42
            my_strlcpy(filename, path_at, sizeof(filename));

            bool success = exfat_read_file(&fs, filename, data_at, offset, &bytes_read, data_max);

            if (success) {
                seL4_SetMR(0, 0);
                seL4_SetMR(1, bytes_read);
            } else {
                seL4_SetMR(0, (seL4_Word)-1);
                seL4_SetMR(1, 0);
            }
            usb_vfs_reply(seL4_MessageInfo_new(0, 0, 0, 2));
        }
        else if (cmd == 112) { // SYS_TOUCH
            char path[256]; // issuse.txt №42: exFAT-имя до 255 символов, был 64
            my_strlcpy(path, g_fs_path, sizeof(path));
            bool existed = false;
            if (exfat_create_file(&fs, path, &existed)) seL4_SetMR(0, existed ? 1 : 0);
            else seL4_SetMR(0, (seL4_Word)-1);
            usb_vfs_reply(seL4_MessageInfo_new(0, 0, 0, 1));
        }
        else if (cmd == 113) { // SYS_WRITE_FILE (echo > file) — RPI4_USB_ALLOW_WRITE=false, см. hardware_usb_write()
            char path[256]; // issuse.txt №42: exFAT-имя до 255 символов, был 64
            my_strlcpy(path, g_fs_path, sizeof(path));
            uint32_t len = seL4_GetMR(1);
            if (len > VFS_PAYLOAD_MAX) len = VFS_PAYLOAD_MAX;

            // ЛИШНЕЙ КОПИИ БОЛЬШЕ НЕТ. Раньше текст перекладывался в
            // приватный staging-буфер драйвера, потому что лежал в странице 0
            // общей памяти — а она же служит TX-скретчем GENET, и DMA сети
            // могла затереть его прямо во время записи на диск. С переездом
            // полезной нагрузки в собственную область (VFS_PAYLOAD_OFFSET,
            // см. platform.h) её не касается никакой DMA: GENET работает со
            // страницами 0/2/3, блочный DMA и bounce USB лежат вообще вне SHM.
            //
            // Зачем убрали: копия стоила ещё один проход в 64 КБ по
            // НЕкэшируемой памяти — столько же, сколько сама запись на диск
            // (см. разбор у my_memcpy выше). Клиент в это время заблокирован
            // в seL4_Call и изменить данные не может, другие клиенты
            // сериализованы vfs_lock.
            if (exfat_write_file(&fs, path, g_shm_vaddr + VFS_PAYLOAD_OFFSET, len)) seL4_SetMR(0, 0);
            else seL4_SetMR(0, fs_write_fail_code());
            usb_vfs_reply(seL4_MessageInfo_new(0, 0, 0, 1));
        }
        else if (cmd == 121) { // SYS_APPEND_FILE — дописывание в конец
            char path[256]; // issuse.txt №42
            my_strlcpy(path, g_fs_path, sizeof(path));
            uint32_t len = seL4_GetMR(1);
            if (len > VFS_PAYLOAD_MAX) len = VFS_PAYLOAD_MAX;

            // ЛИШНЕЙ КОПИИ БОЛЬШЕ НЕТ. Раньше текст перекладывался в
            // приватный staging-буфер драйвера, потому что лежал в странице 0
            // общей памяти — а она же служит TX-скретчем GENET, и DMA сети
            // могла затереть его прямо во время записи на диск. С переездом
            // полезной нагрузки в собственную область (VFS_PAYLOAD_OFFSET,
            // см. platform.h) её не касается никакой DMA: GENET работает со
            // страницами 0/2/3, блочный DMA и bounce USB лежат вообще вне SHM.
            //
            // Зачем убрали: копия стоила ещё один проход в 64 КБ по
            // НЕкэшируемой памяти — столько же, сколько сама запись на диск
            // (см. разбор у my_memcpy выше). Клиент в это время заблокирован
            // в seL4_Call и изменить данные не может, другие клиенты
            // сериализованы vfs_lock.
            uint64_t t_ap = read_cntvct();
            bool ap_ok = exfat_append_file(&fs, path, g_shm_vaddr + VFS_PAYLOAD_OFFSET, len);
            g_append_us += scsi_us_since(t_ap); g_append_n++;
            if (ap_ok) seL4_SetMR(0, 0);
            else seL4_SetMR(0, fs_write_fail_code());
            g_cmd121_us += scsi_us_since(g_vfs_t0);
            usb_vfs_reply(seL4_MessageInfo_new(0, 0, 0, 1));
        }

        else if (cmd == 122 || cmd == 123 || cmd == 124) { // ПОТОКОВАЯ ЗАПИСЬ, см. h/exfat.h
            // Один активный поток на драйвер: характерная нагрузка — один
            // журнал. Второй open поверх открытого честно отказывает, а не
            // молча подменяет цель под первым писателем.
            // Коды различимы, чтобы отказ не приходилось разгадывать по
            // косвенным признакам: -1 открытие, -2 запись, -3 закрытие,
            // -4 поток не открыт / уже открыт.
            int rc = -4;
            // Поток принадлежит ОДНОМУ тому и ОДНОМУ клиенту (см.
            // g_usb_stream_idx). Вызов с путём на другой том или от
            // другого клиента получает тот же -4, что и вызов без
            // открытого потока: для него этого потока нет.
            bool stream_mine = g_usb_stream.active && g_usb_stream_idx == dispatch_idx
                               && g_usb_stream_owner == badge;
            if (cmd == 122) {
                char path[256]; my_strlcpy(path, g_fs_path, sizeof(path));
                if (!g_usb_stream.active) {
                    rc = exfat_stream_open(&fs, path, (uint64_t)seL4_GetMR(1), &g_usb_stream) ? 0 : -1;
                    g_usb_stream_idx   = (rc == 0) ? dispatch_idx : -1;
                    g_usb_stream_owner = (rc == 0) ? badge : 0;
                    g_stream_first_cluster = g_usb_stream.first_cluster;
                }
            } else if (cmd == 123) {
                uint32_t len = seL4_GetMR(1);
                if (len > VFS_PAYLOAD_MAX) len = VFS_PAYLOAD_MAX;
                if (stream_mine) rc = exfat_stream_write(&fs, &g_usb_stream, g_shm_vaddr + VFS_PAYLOAD_OFFSET, len) ? 0 : -2;
            } else {
                if (stream_mine) {
                    rc = exfat_stream_close(&fs, &g_usb_stream) ? 0 : -3;
                    g_usb_stream_idx = -1; g_usb_stream_owner = 0; // закрыт в любом случае, см. exfat_stream_close
                }
            }
            seL4_SetMR(0, rc);
            usb_vfs_reply(seL4_MessageInfo_new(0, 0, 0, 1));
        }

        else if (cmd == 130) { // issuse.txt №76 — SYS_SYNC: зафиксировать на носитель
            // Клиент просит довести до диска то, что уже записано: хвостовой
            // сектор данных и отложенную длину файла. Без этого вызова длина
            // доходит до носителя лишь на границе резерва кластеров (4-64 МБ),
            // и при сбросе платы хвост лога пропадает из файла.
            // ПОТОК НАДО СБРАСЫВАТЬ ОТДЕЛЬНО. Найдено сразу после первой
            // версии этой команды: exfat_sync() работает с кэшем ОБЫЧНОГО
            // пути дописывания и об активном потоке ничего не знает — то
            // есть для логгера, который пишет потоком (а это и есть главный
            // сценарий), команда была бы пустышкой. Порядок тот же: сначала
            // данные потока, потом общий сброс.
            bool ok = true;
            if (g_usb_stream.active) ok = exfat_stream_flush(&fs, &g_usb_stream);
            if (!exfat_sync(&fs)) ok = false;
            seL4_SetMR(0, ok ? 0 : (seL4_Word)-1);
            usb_vfs_reply(seL4_MessageInfo_new(0, 0, 0, 1));
        }
        else if (cmd == 129) { // issuse.txt №76 — проход возврата висящих кластеров
            // MR1: 0 — только посчитать, 1 — ещё и освободить. Освобождение
            // ТОЛЬКО если обход полный (см. правило безопасности в exfat.cpp):
            // ошибка здесь не теряет место, а уничтожает данные.
            bool do_free = (seL4_MessageInfo_get_length(info) >= 2 && seL4_GetMR(1) != 0);
            ExfatFsckReport rep;
            bool ok = exfat_fsck(&fs, do_free, &rep);
            seL4_SetMR(0, ok ? 0 : (seL4_Word)-1);
            seL4_SetMR(1, (seL4_Word)rep.orphan_clusters);
            seL4_SetMR(2, (seL4_Word)rep.freed_clusters);
            seL4_SetMR(3, (seL4_Word)rep.bytes_per_cluster);
            seL4_SetMR(4, (seL4_Word)(rep.complete ? 1u : 0u));
            // Проверки целостности (2026-11-26): три числа, каждое из
            // которых означает порчу, а не утечку места.
            seL4_SetMR(5, (seL4_Word)rep.cross_links);
            seL4_SetMR(6, (seL4_Word)rep.free_refs);
            seL4_SetMR(7, (seL4_Word)rep.chain_mismatch);
            // Строгая проверка метаданных: разобранные-но-негодные записи и
            // наборы, не разобранные вовсе.
            seL4_SetMR(8, (seL4_Word)rep.bad_entries);
            seL4_SetMR(9, (seL4_Word)rep.bad_entry_sets);
            usb_vfs_reply(seL4_MessageInfo_new(0, 0, 0, 10));
        }
        else if (cmd == 128) { // SYS_STAT — размер/каталог/существование
            char filename[256]; // issuse.txt №42
            my_strlcpy(filename, g_fs_path, sizeof(filename));
            uint64_t fsize = 0; bool is_dir = false;
            if (exfat_stat(&fs, filename, &fsize, &is_dir)) {
                seL4_SetMR(0, 0);
                seL4_SetMR(1, (seL4_Word)fsize);
                seL4_SetMR(2, is_dir ? 1u : 0u);
            } else {
                seL4_SetMR(0, (seL4_Word)-1); seL4_SetMR(1, 0); seL4_SetMR(2, 0);
            }
            usb_vfs_reply(seL4_MessageInfo_new(0, 0, 0, 3));
        }
        else if (cmd == 114) { // SYS_READ_TEXT_FILE (cat)
            char path[256]; // issuse.txt №42: exFAT-имя до 255 символов, был 64
            my_strlcpy(path, g_fs_path, sizeof(path));

            uint32_t copied = 0;
            bool truncated = false;
            if (exfat_read_text_file(&fs, path, g_shm_vaddr + VFS_PAYLOAD_OFFSET, &copied, VFS_PAYLOAD_MAX, &truncated)) {
                seL4_SetMR(0, 0);
                seL4_SetMR(1, copied); // issuse.txt №56: реальный размер, cat сверяет со strlen()
                seL4_SetMR(2, truncated ? 1u : 0u); // файл не поместился целиком
                usb_vfs_reply(seL4_MessageInfo_new(0, 0, 0, 3));
            } else {
                seL4_SetMR(0, (seL4_Word)-1);
                usb_vfs_reply(seL4_MessageInfo_new(0, 0, 0, 1));
            }
        }
        else if (cmd == 120) { // SYS_RM
            char path[256]; // issuse.txt №42: exFAT-имя до 255 символов, был 64
            my_strlcpy(path, g_fs_path, sizeof(path));
            if (exfat_delete_file(&fs, path)) seL4_SetMR(0, 0);
            else seL4_SetMR(0, (seL4_Word)-1);
            usb_vfs_reply(seL4_MessageInfo_new(0, 0, 0, 1));
        }
        else if (cmd == 116) { // SYS_RENAME (mv)
            char old_p[256], new_p[256]; // issuse.txt №35/№42: было 32, обрезало длинные имена
            my_strlcpy(old_p, g_fs_path, sizeof(old_p));
            my_strlcpy(new_p, g_fs_path2, sizeof(new_p));
            if (exfat_rename_file(&fs, old_p, new_p)) seL4_SetMR(0, 0);
            else seL4_SetMR(0, (seL4_Word)-1);
            usb_vfs_reply(seL4_MessageInfo_new(0, 0, 0, 1));
        }
        else if (cmd == 117) { // SYS_MKDIR
            char path[256]; // issuse.txt №42: exFAT-имя до 255 символов, был 64
            my_strlcpy(path, g_fs_path, sizeof(path));
            bool existed = false;
            if (exfat_mkdir(&fs, path, &existed)) seL4_SetMR(0, 0);
            else seL4_SetMR(0, existed ? 1 : (seL4_Word)-1);
            usb_vfs_reply(seL4_MessageInfo_new(0, 0, 0, 1));
        }
        else if (cmd == 118) { // SYS_CD
            char path[256]; // issuse.txt №42: exFAT-имя до 255 символов, был 64
            my_strlcpy(path, g_fs_path, sizeof(path));
            if (exfat_cd(&fs, path)) seL4_SetMR(0, 0);
            else seL4_SetMR(0, (seL4_Word)-1);
            usb_vfs_reply(seL4_MessageInfo_new(0, 0, 0, 1));
        }
        else {
            usb_vfs_reply(seL4_MessageInfo_new(0, 0, 0, 0)); // неизвестная команда — не подвешиваем вызывающего
        }
    }

    return 0;
}
