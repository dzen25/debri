#pragma once
#include <stdio.h>
#include <stdint.h>

extern "C" {
#include <sel4/sel4.h>
}

void __assert_fail(const char *assertion, const char *file, int line, const char *function);

enum BootIPCSlot {
    BOOT_CONSOLE_EP = 100,
    BOOT_TIMER_EP   = 101,
    BOOT_NET_EP     = 102,
    BOOT_ROOT_EP    = 103,
    BOOT_IRQ_EP     = 104,
    BOOT_WIFI_EP    = 105, // wifi_driver слушает команды шелла (см. ROADMAP.md Фаза 4)
    BOOT_MBOX_BUF_PADDR = 106, // физический адрес приватного буфера timer_driver под VideoCore mailbox (Фаза 4.6, см. ROADMAP.md/main.cpp)
    BOOT_HEARTBEAT_NTFN_CAP = 107, // капа, которой timer_driver сигналит net_driver'у периодический будильник (Фаза 4.5, см. NET_EVENT_HEARTBEAT ниже)
    BOOT_BLK_DMA_PADDR = 108, // физический адрес приватного некэшируемого DMA bounce-буфера blk_driver (Фаза 4.5/ADMA2, см. PLAT_BLK_DMA_VADDR/main.cpp)
    // Фаза 4.5 (Wi-Fi data-plane, см. ROADMAP.md/situation.txt) — три новых
    // слота под тот же принцип, что и BOOT_HEARTBEAT_NTFN_CAP выше, только
    // для новых межпроцессных нотификаций net_driver<->wifi_driver:
    BOOT_WIFI_HEARTBEAT_NTFN_CAP = 111, // капа, которой timer_driver сигналит wifi_driver'у периодический опрос SDIO data-канала (читает ТОЛЬКО wifi_driver, см. WIFI_EVENT_HEARTBEAT ниже)
    BOOT_WIFI_NET_RX_SIGNAL_CAP  = 112, // капа (badge NET_EVENT_WIFI_RX, минтится из net_event_ntfn), которой wifi_driver сигналит net_driver'у "кадр в RX-mailbox" — читает ТОЛЬКО wifi_driver, передаётся заново при каждом "wifi start" (см. wifi_cmd_recv_ep)
    BOOT_WIFI_TX_WAKE_CAP        = 113, // капа (badge WIFI_EVENT_TX_READY, минтится из wifi_wake_ntfn), которой net_driver сигналит wifi_driver'у "кадр в TX-mailbox" — читает ТОЛЬКО net_driver
    // Фикс живого зависания blk_driver (см. situation.txt): blk_driver
    // блокировался на seL4_Wait без таймаута, ожидая EMMC-прерывание — если
    // карта его пропустит, зависает навсегда, а вместе с ним и root (см.
    // load_elf_from_disk() — синхронный вызов из обработчика root'а). Тот
    // же принцип, что и BOOT_WIFI_HEARTBEAT_NTFN_CAP выше — timer_driver
    // периодически сигналит доп. badged-копию ТОГО ЖЕ notification-объекта,
    // на котором blk_driver уже блокируется (g_emmc_irq_ntfn), так что
    // seL4_Wait гарантированно просыпается каждые ~100мс независимо от
    // реального железного IRQ.
    BOOT_BLK_HEARTBEAT_NTFN_CAP  = 114,
    // Фикс дедлока (см. situation.txt): notify_root_irq_handled() раньше
    // звал root СИНХРОННЫМ seL4_Call (SYS_MMC_IRQ_ACK), чтобы root вызвал
    // seL4_IRQHandler_Ack() — но если ИМЕННО root является текущим
    // синхронным вызывающим blk_driver (SYS_EXEC -> load_elf_from_disk()),
    // root уже заблокирован в ожидании ЭТОГО САМОГО ответа, и обратный
    // вызов к нему мертво блокируется (root ждёт blk_driver, blk_driver
    // ждёт root). blk_driver получает СОБСТВЕННУЮ копию capability на
    // IRQHandler и вызывает Ack() сам, без какого-либо IPC к root —
    // безопасно, т.к. к этому моменту девайсный статус-бит уже снят (см.
    // emmc_wait_irpt_bit).
    BOOT_MMC_IRQ_HANDLER_CAP     = 115,
    // Фикс задержки (см. situation.txt): переход read/write на multi-block
    // (CMD18/25) — физический адрес ВТОРОЙ приватной страницы blk_driver'а
    // (только под ADMA2-дескриптор; данные больше не помещаются рядом с ним
    // в одной странице, см. main.cpp/blk_dma_frame2_param).
    BOOT_BLK_DMA2_PADDR          = 116,
    // Фаза 6 (SMP, см. ROADMAP.md): общий межпроцессный мьютекс на
    // нотификации для VFS-прокси staging области в SHM (офсет 4096) —
    // заменяет старые non-atomic busy-spin локи (vfs_lock/net_vfs_lock/
    // wifi_vfs_lock), которые были безопасны только на одном ядре. Капа
    // читается shell/net_driver/wifi_driver — тот же самый объект у всех
    // троих, без бейджа (чистый mutex, различать источник не нужно).
    BOOT_VFS_MUTEX_NTFN_CAP      = 117,
    // Фаза 6.1 (продолжение, см. ROADMAP.md): собственная копия TCB-капы
    // процесса на самого себя — нужна uart/blk/net/wifi (is_driver
    // 1/3/4/5), чтобы при просьбе root'а "финализируй бенчмарк и отдай
    // свой total/idle" вызвать seL4_BenchmarkGetThreadUtilisation(себя) —
    // единственный способ получить ЧЕСТНЫЙ total/idle СВОЕГО ядра (это поле
    // в ядре всегда берётся от ВЫЗЫВАЮЩЕГО, не от того, чей TCB спрашивают
    // — root, вызывая с ядра 0, иначе всегда получал бы период ядра 0).
    BOOT_SELF_TCB_CAP            = 118,
    // Фаза 14 (USB, xHCI) — usb_driver слушает команды шелла (тот же
    // принцип, что BOOT_WIFI_EP/BOOT_NET_EP выше), плюс физические адреса
    // приватных DMA-страниц (см. PLAT_XHCI_*_VADDR в platform.h — виртуальные
    // адреса фиксированы на этапе компиляции, физические решает root при
    // Retype в spawn_process() и передаёт здесь, та же схема, что
    // BOOT_BLK_DMA_PADDR).
    BOOT_USB_EP                       = 119,
    // issuse.txt №59: 120..126 сюда специально НЕ ставим. seL4_IPCBuffer —
    // это `tag; msg[120]; userData; caps_or_badges[3]; receiveCNode;
    // receiveIndex; receiveDepth;` (см. kernel/libsel4/include/sel4/
    // shared_types.h) — 128 слов ровно. msg[N] физически лежит по смещению
    // (N+1) слов от начала структуры, поэтому msg[120..126] — это не
    // "продолжение сообщения", а буквально userData/caps_or_badges[0..2]/
    // receiveCNode/receiveIndex/receiveDepth САМОГО ядра. Раньше 7
    // констант ниже (DCBAA..SCRATCHPAD_ARR) стояли на 120..126 и писали
    // прямо в эти поля — молча "работало" только потому, что usb_driver.cpp
    // никогда не читает caps_or_badges[]/не зовёт seL4_SetCapReceivePath.
    // msg[127] и дальше — уже настоящая свободная память СРАЗУ ПОСЛЕ конца
    // структуры (структура ровно 1024 байта = 2×512, ipc-буфер сидит на
    // 1024-выровненном адресе внутри 4КиБ-страницы — см. main.cpp,
    // child_ipc_ptr = ipc_temp_vaddr+2048), поэтому 127..167 ниже — НЕ
    // трогаем, они безопасны и так. Сами 7 констант переехали ниже, после
    // BOOT_USB_HEARTBEAT_NTFN_CAP (168..174) — свободная зона с тем же
    // запасом.
    BOOT_USB_SCRATCHPAD_COUNT         = 127, // не капа — просто seL4_Word N (см. USB_MAX_SCRATCHPAD_PAGES)
    BOOT_USB_SCRATCHPAD_BUF0_PADDR    = 128, // первый из N (<= USB_MAX_SCRATCHPAD_PAGES) подряд идущих слотов 128..(128+N-1)
    // Фаза 14 (закрытие, Mass Storage) — Milestone 1: настоящий EP0 Transfer
    // Ring (было: заглушка на Device Context, см. platform.h
    // PLAT_XHCI_EP0_TRRING_VADDR). Первый свободный слот после
    // scratchpad-диапазона (128..159).
    BOOT_USB_EP0_TRRING_PADDR         = 160,
    // Milestone 2 — буфер данных control-transfer'ов на EP0 (см.
    // PLAT_XHCI_CTRL_BUF_VADDR/platform.h).
    BOOT_USB_CTRL_BUF_PADDR           = 161,
    // Milestone 4 — Transfer Ring'и bulk OUT/IN эндпоинтов (см.
    // PLAT_XHCI_BULKOUT_TRRING_VADDR/PLAT_XHCI_BULKIN_TRRING_VADDR).
    BOOT_USB_BULKOUT_TRRING_PADDR     = 162,
    BOOT_USB_BULKIN_TRRING_PADDR      = 163,
    // Milestone 5 — CBW/CSW-страница и SCSI-данные bounce-буфер (см.
    // PLAT_XHCI_CBW_CSW_VADDR/PLAT_XHCI_BOUNCE_VADDR).
    BOOT_USB_CBW_CSW_PADDR            = 164,
    BOOT_USB_BOUNCE_PADDR             = 165,
    // Milestone 9 — клиентский Call-капа на usb_driver'ов командный
    // endpoint (та же send-капа, что root держит как usb_cmd_ep,
    // см. main.cpp), для VFS-команд (110/112/.../120, Milestone 8) на
    // /mnt/usb0. НЕ то же самое, что BOOT_USB_EP=119 — тот usb_driver сам
    // слушает (CanRead-только копия). Выдаётся только shell(0) и
    // доверенным /sbin(253), тот же принцип, что BOOT_BLK_EP.
    BOOT_USB_STORAGE_EP               = 166,
    // Milestone 11 (доп., по запросу пользователя) — badged-копия
    // usb_irq_ntfn (badge USB_EVENT_HEARTBEAT, см. выше) — читает ТОЛЬКО
    // timer_driver (is_driver==2), тот же принцип, что
    // BOOT_BLK_HEARTBEAT_NTFN_CAP.
    BOOT_USB_HEARTBEAT_NTFN_CAP        = 167,
    // issuse.txt №59 — см. комментарий у BOOT_USB_EP выше: эти 7 констант
    // раньше стояли на 120..126 и алиасили userData/caps_or_badges[]/
    // receive* самого seL4_IPCBuffer. Перенесены сюда, в свободную зону
    // сразу после конца используемого диапазона (168..174 — тот же
    // страничный запас, что уже безопасно использует 127..167).
    BOOT_USB_DCBAA_PADDR              = 168,
    BOOT_USB_CMDRING_PADDR            = 169,
    BOOT_USB_ERST_PADDR               = 170,
    BOOT_USB_EVTRING_PADDR            = 171,
    BOOT_USB_DEVCTX_PADDR             = 172,
    BOOT_USB_INPUTCTX_PADDR           = 173,
    BOOT_USB_SCRATCHPAD_ARR_PADDR     = 174,
    // Фаза 3b плана "Сигналы драйверам" — badged-копия root'ового
    // mmc_shared_irq_ntfn (см. DRIVER_LIVENESS_*_BADGE выше), которой сам
    // драйвер сигналит root'у "я жив" — ОБЫЧНОЕ копирование capability (не
    // TCB-bind, читает СВОЙ local-слот и зовёт seL4_Signal() сам, тот же
    // принцип, что и остальные *_NTFN_CAP выше, только направление сигнала
    // обратное — драйвер -> root). Продолжение той же свободной зоны 168-174.
    BOOT_BLK_LIVENESS_NTFN_CAP        = 175,
    BOOT_NET_LIVENESS_NTFN_CAP        = 176,
    BOOT_WIFI_LIVENESS_NTFN_CAP       = 177,
    BOOT_USB_LIVENESS_NTFN_CAP        = 178,
    // Фаза 3b — badged-копия blk_liveness_tick_ntfn (badge
    // BLK_LIVENESS_TICK_BADGE, см. выше) — читает ТОЛЬКО timer_driver
    // (is_driver==2), тот же принцип, что BOOT_BLK_HEARTBEAT_NTFN_CAP, но на
    // отдельном, не разделяемом ни с чем объекте (см. константу выше).
    BOOT_BLK_LIVENESS_TICK_NTFN_CAP   = 179,
    // issuse.txt №74, часть "б" (адаптивный перенос драйверов между
    // ядрами) — НЕ капа, просто seL4_Word 1/0: "root замапил тебе общую
    // страницу состояния драйверов" (PLAT_DRIVER_STATE_VADDR /
    // PLAT_DRIVER_STATE_USB_VADDR, см. platform.h и h/driver_state.h).
    // Отдельный флаг, а не проверка "прочитаем и посмотрим" — читать
    // незамапленный адрес значит поймать VM fault и уйти в респавн.
    // 180, а НЕ "свободные на вид" 120..126: те физически совпадают с
    // userData/caps_or_badges[0..2]/receiveCNode/receiveIndex/receiveDepth
    // самой структуры seL4_IPCBuffer (см. issuse.txt №59 и подробный
    // разбор у BOOT_USB_EP выше) — caps_or_badges[0..2] здесь реально
    // заняты дескрипторами stdin/stdout/stderr (см. spawn_process()).
    // 180 продолжает уже освоенную зону после конца структуры.
    BOOT_DRIVER_STATE_PRESENT         = 180,
    // Тик heartbeat-watchdog'а root'а (badge ROOT_WATCHDOG_TICK_BADGE) —
    // читает ТОЛЬКО timer_driver (is_driver==2), сигналит им root'у на
    // каждом своём тике. См. развёрнутое "зачем" у самой константы.
    BOOT_ROOT_WATCHDOG_TICK_NTFN_CAP  = 181,
    // UAS — базовые физические адреса двух новых per-device наборов
    // страниц (кольцо команд и кольцо статуса), тот же приём "база +
    // idx*4096", что у BOOT_USB_BULKOUT_TRRING_PADDR выше.
    BOOT_USB_UAS_CMDRING_PADDR        = 182,
    BOOT_USB_UAS_STATRING_PADDR       = 183,
    BOOT_USB_UAS_STREAMS_PADDR        = 184,

    // Драйвер GPIO/I2C (is_driver == 7). Как и у wifi/usb, это ОДИН EP, на
    // котором драйвер слушает команды шелла; root раздаёт капу желающим.
    //
    // ГДЕ ЗДЕСЬ ПОТОЛОК (посчитано, чтобы следующий, кто добавляет слот,
    // не выяснял это на железе). Boot-сообщение пишется в msg[] IPC-буфера
    // ребёнка, а сам буфер лежит по child_ipc + 2048 в странице на 4096
    // байт (см. spawn_process в main.cpp), то есть msg[N] приходится на
    // байт 2056 + N*8. Страница кончается на 4096 — значит последний
    // физически допустимый слот это 254. Объявленный массив msg[] короче
    // (seL4_MsgMaxLength = 120 слов), и слоты от 128 заходят за него, в
    // том числе за TLS-базу по child_ipc + 3072 — но так уже работают все
    // слоты 128..184 (scratchpad'ы USB), подтверждённые на живом железе,
    // так что это установившаяся практика проекта, а не новый риск.
    BOOT_GPIO_EP                      = 185,
    // Шаг 1 модели доступа: признак "страница политики ФС отображена"
    // (сама страница — по PLAT_FS_POLICY_VADDR/_USB_VADDR, раскладка в
    // h/fs_policy.h). Ноль означает "политики нет", и драйвер тогда
    // никого не ограничивает — ровно прежнее поведение.
    BOOT_FS_POLICY_PRESENT            = 186,
};

// Фаза 9.A (см. ROADMAP.md): индекс msg[]-слова (НЕ капа, НЕ CNode-слот —
// отдельная нумерация), куда root кладёт cwd вызывающего шелла для
// доверенной /sbin-утилиты (is_driver==253) при SYS_EXEC. Раньше это
// передавалось через общую VFS SHM-страницу — оказалось, что
// load_elf_from_disk() (main.cpp) читает файл ЧЕРЕЗ ТУ ЖЕ физическую
// страницу (rootserver_shm_base) ПОСЛЕ того, как шелл туда написал cwd, но
// ДО того, как ребёнок успевает его прочитать — затирает содержимое
// байтами .elf-файла (найдено по факту на живом железе: "ls: directory not
// found" — cwd оказался мусором). msg[0..7] заняты именем+аргументами
// exec (см. args_payload/strcpy в spawn_process), msg[100+] — boot-капы;
// 8 слов (64 байта) начиная с 16 — safe zone между ними.
constexpr int EXEC_CWD_MSG_SLOT = 16;

// --- ФЛАГИ SYS_EXEC: СВОЙ ПРИЗНАК, А НЕ ДЛИНА СООБЩЕНИЯ (аудит 2026-11-21) ---
// ЧТО БЫЛО. Просьба "выдай ребёнку капу на секретные поддеревья" лежала в
// MR25 и читалась при длине >= 26. Но у ВТОРОГО отправителя exec (запуск
// /sbin-утилиты по имени, см. shell.cpp) MR25..32 заняты строкой cwd, а
// длина там 33 — то есть первые восемь байт пути превращались в "да, выдай
// капу". Живой дыры не случилось только потому, что утилит /sbin в системе
// пока нет вовсе (в /sbin лежит один каталог tests) — то есть это ловушка,
// которая сработала бы на первой же такой утилите. Третий раз один класс
// ошибки: общий регистр на две разные вещи (см. MR2/MR3 у прокси и
// коллизию бейджей SYS_CLONE).
// КАК СТАЛО. Признак — не длина, а МАГИЯ в своём регистре: читать флаги
// можно только если она на месте. Нет магии — значит отправитель про флаги
// не знает, и всё считается по самому строгому умолчанию (ни капы, ни
// уровня).
constexpr int       EXEC_MR_FLAGS_MAGIC = 39;
constexpr seL4_Word EXEC_FLAGS_MAGIC    = 0xE4EC0001ull;
constexpr int       EXEC_MR_FLAGS       = 40; // бит 0 — просьба о капе на секретные поддеревья
constexpr int       EXEC_MR_LEVEL       = 41; // запрашиваемый уровень полномочий (root выдаёт min(это, свой))
constexpr int       EXEC_MSG_LEN_FLAGS  = 42; // длина сообщения, когда флаги переданы
constexpr seL4_Word EXEC_FLAG_SECRET    = 1u << 0;

// Аргументы exec'а. НАЙДЕНО НА ЖИВОМ ЖЕЛЕЗЕ 2026-09-06: раньше они лежали с
// msg[0], и комментарий у spawn_process обещал 127 символов — а реальный
// предел был 55. Причина: msg[7] (BOOT_BLK_EP, он же байты 56..63 строки)
// записывается СВОИМ значением ПОЗЖЕ копирования аргументов и молча рвёт
// строку посередине. Прежний комментарий это даже упоминал, но рассуждал
// только о том, что значение msg[7] не пострадает — про саму строку речи
// не было. Симптом: `logtest <том> 1500 256 append random stream keep`
// терял хвост и жаловался на аргумент 'k'.
// Зона выбрана между cwd (16..23, 64 байта) и boot-капами (100+) — 16 слов
// = 128 байт, ничем не занятых.
constexpr int EXEC_ARGS_MSG_SLOT = 24;
constexpr int EXEC_ARGS_MAX_LEN  = 127; // + завершающий ноль = 128 байт зоны

// Общий IRQ 158 (EMMC2 + Wi-Fi SDIO — одна физическая GIC-линия на обоих
// контроллерах, см. platform.h/ROADMAP.md 4.5) слушает САМ root, а не
// какой-то конкретный драйвер — только один процесс вообще может держать
// IRQHandler-капу на этот номер. ПРОБОВАЛИ (см. situation.txt) TCB-bind
// напрямую к blk_driver, чтобы обойти задержку root-инициированных чтений
// (root не крутит свой Recv-цикл, пока сам синхронно ждёт ответа от
// blk_driver, и не может вовремя отрелеить реальное прерывание) — ОТКАЧЕНО:
// вызвало катастрофический регресс (чтение WiFi-прошивки: 800мс -> 27с),
// т.к. blk_driver копит пендинг-сигналы от каждого реального завершения
// EMMC-команды, пока сам занят обработкой (не в Recv/Wait), и следующий
// seL4_Recv в его главном цикле перехватывается этим накопленным сигналом
// вместо реального клиентского запроса. Схема снова: root релеит ОБОИМ
// процессам (blk_irq_ntfn/wifi_irq_ntfn), каждый сам проверяет свой
// статусный регистр. Badge заведомо вне диапазонов PID (1-255) и пайпов
// (1000-1015), чтобы не путаться с обычными сообщениями в главном цикле root'а.
constexpr seL4_Word IRQ_MMC_SHARED_BADGE = 2000;

// Бейдж badged-копии blk_irq_ntfn, которую держит timer_driver (см.
// BOOT_BLK_HEARTBEAT_NTFN_CAP выше) — конкретное значение некритично,
// blk_driver не различает бейджи на этой нотификации (перечитывает
// статусный регистр на любое пробуждение независимо от причины), но
// именованная константа лучше магического числа в main.cpp.
constexpr seL4_Word BLK_HEARTBEAT_BADGE = 0x8000;

// Фаза 4.5 (событийный GENET RX + периодический будильник для net_driver,
// см. ROADMAP.md) — биты нотификации net_driver'а. Оба минтятся из ОДНОГО
// net_event_ntfn (см. main.cpp) разными источниками (GENET IRQHandler и
// timer_driver соответственно) — seL4 при накоплении неснятых сигналов на
// одном объекте OR'ит бейджи, поэтому оба бита должны быть непересекающимися
// степенями двойки и заведомо вне диапазона обычных PID (1-255) и пайпов
// (1000-1015, см. PIPE_BASE_BADGE в main.cpp), чтобы не спутать событие с
// настоящим клиентским сообщением на net_cmd_ep.
constexpr seL4_Word NET_EVENT_GENET_RX  = 0x1000; // пришёл кадр (см. RPI4_GENET_IRQ_A/UMAC_IRQ_RXDMA_DONE)
constexpr seL4_Word NET_EVENT_HEARTBEAT = 0x2000; // периодическая проверка DHCP/ARP/ping/link-таймаутов (см. timer_driver.cpp)
// Фаза 4.5 (Wi-Fi data-plane) — третий бейдж того же net_event_ntfn: пришёл
// кадр от wifi_driver (см. WIFI_SHM_RX_LEN_OFFSET в net_driver.cpp), сигналит
// сам wifi_driver через badge NET_EVENT_WIFI_RX (BOOT_WIFI_NET_RX_SIGNAL_CAP).
constexpr seL4_Word NET_EVENT_WIFI_RX   = 0x4000;

// Фаза 4.5 (Wi-Fi data-plane) — биты СОБСТВЕННОЙ нотификации wifi_driver'а
// (wifi_wake_ntfn в main.cpp), тот же принцип OR'а бейджей одного объекта,
// что и у NET_EVENT_* выше, но в отдельном (не пересекающемся с net_driver)
// пространстве — эти два badge'а сравниваются только между собой и с
// PID/пайп-бейджами my_ep САМОГО wifi_driver, никогда не с NET_EVENT_*.
constexpr seL4_Word WIFI_EVENT_HEARTBEAT = 0x1000; // периодический опрос SDIO data-канала на входящие 802.11-кадры (см. BOOT_WIFI_HEARTBEAT_NTFN_CAP)
constexpr seL4_Word WIFI_EVENT_TX_READY  = 0x2000; // net_driver положил кадр в TX-mailbox — разбудить сразу, не ждать heartbeat (см. BOOT_WIFI_TX_WAKE_CAP)

// Фаза 14 (USB, xHCI) — собственный badge usb_driver'а (своё, не
// пересекающееся с NET_EVENT_*/WIFI_EVENT_* пространство, тот же принцип).
// Один источник (собственная, не шаренная SPI-линия — см. RPI4_XHCI_IRQ),
// поэтому один бит, без OR нескольких источников, как у net_driver/
// wifi_driver.
constexpr seL4_Word USB_EVENT_XHCI_IRQ = 0x1000;
// Milestone 11 (доп., по запросу пользователя) — периодический опрос
// PORTSC на подключение/отключение (Port Status Change Event на живом
// железе не подтвердился, см. ROADMAP.md — bulk-передача на "старом"
// слоте после переподключения провалилась, т.е. асинхронная доставка
// либо не пришла, либо обработка не успела до следующей команды).
// Опрос — та же badged-нотификация usb_irq_ntfn, что и XHCI IRQ выше
// (см. main.cpp), просто другой бит; timer_driver сигналит его на общем
// heartbeat-тике (см. BOOT_USB_HEARTBEAT_NTFN_CAP).
constexpr seL4_Word USB_EVENT_HEARTBEAT = 0x2000;

// НАЙДЕНО НА ЖИВОМ ЖЕЛЕЗЕ (см. ROADMAP.md, зависание после `kill 1`):
// клавиатурная нотификация uart_driver'а (badged-копия uart_ntfn,
// см. main.cpp) минтилась с бейджем 1 — буквально валидным PID. Пока
// uart_driver жив с самого старта, слот PID=1 навсегда занят им самим,
// коллизии не было. Но после watchdog-респавна uart_driver (PID=1
// освобождается, новый инстанс получает уже другой, больший PID) слот 1
// снова становится свободным и рано или поздно достаётся ОБЫЧНОМУ
// клиентскому процессу — его собственный badged console_ep (минтится с
// badge=PID) оказывается РАВЕН 1, и `if (badge == 1)` в uart_driver.cpp
// принимает его настоящий IPC-вызов (SYS_PUTS и т.п.) за клавиатурное
// прерывание: молча "обрабатывает" (тихо ничего не делает, ACK'ает IRQ) и
// НЕ отвечает — вызывающий процесс навсегда виснет в `seL4_Call`, а вместе
// с ним и шелл, ждущий его через `sys_wait`. Тот же принцип, что уже
// применён для IRQ_MMC_SHARED_BADGE/NET_EVENT_*/WIFI_EVENT_* выше — бейдж
// заведомо вне диапазона PID (1-255) и пайпов (1000-1015).
constexpr seL4_Word UART_KBD_IRQ_BADGE = 0x8001;

// Тот же баг, вторая жертва: timer_driver слушает клиентские SYS_SLEEP-
// вызовы (badge=PID) И собственную нотификацию физического таймера на ОДНОМ
// и том же timer_ep — нотификация тоже минтилась с бейджем 1. uart_driver
// (is_driver==1) — единственный процесс, чей исходный PID может освободиться
// и достаться обычному клиенту после watchdog-респавна; как только это
// происходит, следующий клиент с PID==1, позвавший sys_sleep, попадал бы в
// ту же ловушку. См. UART_KBD_IRQ_BADGE выше.
constexpr seL4_Word TIMER_IRQ_BADGE = 0x8002;

// Фаза 3b плана "Сигналы драйверам" (heartbeat-watchdog) — blk_driver
// единственный из мониторимых драйверов БЕЗ уже существующего периодического
// тика в своём главном диспетчер-цикле (net/usb/wifi уже потребляют
// HEARTBEAT-биты на СВОИХ TCB-bound нотификациях). Раньше у blk_driver ТОЖЕ
// был heartbeat-driven seL4_Wait (см. BLK_HEARTBEAT_BADGE выше), но его
// убрали — 20мс-гранулярность добавляла задержку поверх реальных multi-block
// EMMC-передач (см. emmc_wait_irpt_bit() в blk_driver.cpp). BLK_HEARTBEAT_BADGE
// и объект, на котором он живёт (blk_irq_ntfn/g_emmc_irq_ntfn), НАМЕРЕННО не
// переиспользуются здесь — тот же объект ещё и разделяет общую линию
// EMMC2/Wi-Fi SDIO (см. IRQ_MMC_SHARED_BADGE), а blk_driver сейчас держит на
// него только СЫРУЮ (небейджированную) капу без TCB-bind; связывать с ним
// новый тик рисковало бы смешать в один pending-бейдж настоящий IRQ (badge=0
// при сигнале от root) и тик (после OR'а неотличимо от "просто тик") — тот
// же класс проблемы, что уже документирован у IRQ_MMC_SHARED_BADGE. Вместо
// этого — полностью ОТДЕЛЬНЫЙ, выделенный notification-объект
// (blk_liveness_tick_ntfn, см. main.cpp), TCB-bind на blk_driver (пустовавший
// irq_ntfn-параметр его spawn_process()), сигналится ТОЛЬКО timer_driver'ом
// на общем heartbeat-тике — единственный источник, единственный бейдж,
// никакого разделения с чем-либо ещё.
constexpr seL4_Word BLK_LIVENESS_TICK_BADGE = 0x8003;

// Фаза 3b — "обратное" направление: badged-копии СОБСТВЕННОГО
// mmc_shared_irq_ntfn root'а (см. main.cpp), которыми КАЖДЫЙ из 4
// мониторимых драйверов (blk/net/wifi/usb) сам сигналит root'у "я жив" на
// каждом обработанном heartbeat-тике — root обновляет last_seen и по
// таймауту (WATCHDOG_TIMEOUT_MS) вызывает generic_recover_process(). ≥0x10000
// — заведомо выше диапазонов PID (1-255), пайпов (1000-1015) И битового
// паттерна IRQ_MMC_SHARED_BADGE=2000=0x7D0 (биты 4,6,7,8,9,10, максимум
// 0x7FF) — непересекающиеся одиночные биты, безопасны для битового OR друг с
// другом и с IRQ_MMC_SHARED_BADGE на одном объекте (см. main.cpp, тот же
// приём проверки "sender_badge >= порог && (sender_badge & бит)", что уже
// применён в Фазе 3a). uart_driver/timer_driver сюда намеренно не входят
// (см. план — uart без heartbeat-тика, timer не может обнаружить собственное
// зависание через тик, который сам же производит).
constexpr seL4_Word DRIVER_LIVENESS_BLK_BADGE  = 0x10000;
constexpr seL4_Word DRIVER_LIVENESS_NET_BADGE  = 0x20000;
constexpr seL4_Word DRIVER_LIVENESS_WIFI_BADGE = 0x40000;
constexpr seL4_Word DRIVER_LIVENESS_USB_BADGE  = 0x80000;
// gpio_driver (is_driver == 7). Бейдж заведён для единообразия и
// диагностики; автоперезапуск по таймауту для него СОЗНАТЕЛЬНО выключен
// (WATCHDOG_TIMEOUT_MS[7] = 0, см. main.cpp): это пассивный сервер без
// собственной аппаратной стейт-машины — он не "работает", пока его не
// спросят, и молчание для него нормально, а не признак зависания.
// Зависнуть он может только внутри одной операции I2C, и от этого есть
// собственный программный предел ожидания (см. gpio_driver.cpp).
constexpr seL4_Word DRIVER_LIVENESS_GPIO_BADGE = 0x200000;

// Собственный тик heartbeat-watchdog'а: timer_driver -> root, на каждом
// своём тике, БЕЗУСЛОВНО.
//
// НАЙДЕНО НА ЖИВОМ ЖЕЛЕЗЕ 2026-09-05. До этого скан таймаутов у root'а
// запускался ТОЛЬКО при получении liveness-сигнала от одного из
// наблюдаемых драйверов — то есть сторож питался пульсом тех, кого сам же
// и сторожил. Пока хоть один из четырёх жив, это работает; но стоит им
// замолчать одновременно (или замолчать тому единственному, кто в этот
// момент ещё тикал) — скан не запускается ровно тогда, когда он нужен, и
// зависание остаётся незамеченным навсегда. Пробел был честно записан в
// комментарии на месте и признан приемлемым; живой прогон показал, что
// он не приемлемый. Теперь тик приходит от timer_driver — процесса,
// который сам ни от кого не зависит и не мониторится (обнаружить
// собственное зависание тиком, который сам же производишь, нельзя — для
// timer_driver последний рубеж это аппаратный PM_WDOG).
constexpr seL4_Word ROOT_WATCHDOG_TICK_BADGE   = 0x100000;

// --- Раскладка 64-байтового слота драйвера в общей странице состояния
// (см. PLAT_DRIVER_STATE_* в platform.h и h/driver_state.h). Индексы
// СЛОВ (seL4_Word), не байт. ---
constexpr int DRIVER_STATE_WORD_STATE    = 0; // DRIVER_STATE_BUSY / DRIVER_STATE_PARKED
constexpr int DRIVER_STATE_WORD_PROGRESS = 1; // монотонный счётчик: "я всё ещё двигаюсь"
constexpr int DRIVER_STATE_WORD_STEP     = 2; // на каком шаге драйвер находится (см. UsbStep ниже)
// Единственное слово, которое пишет ROOT, а читает драйвер: "не трогай
// железо". Нужно потому, что штатная заморозка (SYS_PCIE_RESET/freeze)
// идёт по IPC, а зависший драйвер на IPC не отвечает — и тогда root
// сбрасывает шину, НЕ сумев его предупредить. Драйвер, очнувшись,
// продолжил бы работать с контроллером, который только что прошёл PERST и
// перезаливку прошивки: кольца и слоты недействительны, а обращение к
// такому железу — ровно тот путь, что заканчивается стопором шины.
// Через общую страницу предупреждение доходит без IPC и ждёт сколько
// нужно: драйвер увидит его на первой же итерации своего цикла.
constexpr int DRIVER_STATE_WORD_FREEZE   = 3; // 1 = root просит не трогать железо до переэнумерации
// "Я прямо сейчас держу отложенную reply-капу клиента в
// VFS_PENDING_REPLY_SLOT своего CNode". Ставится СРАЗУ после
// seL4_CNode_SaveCaller(), снимается в blk_vfs_reply()/usb_vfs_reply().
//
// Зачем понадобилось (issuse.txt №41, найдено на железе 2026-11-08).
// root, отказавшись от попыток оживить драйвер, пытается забрать эту капу
// и ответить клиенту ошибкой, чтобы шелл не остался занят навсегда.
// Гейтом служило "драйвер не припаркован" — и этого НЕ ХВАТАЕТ: при
// настоящем клине драйвер действительно не припаркован, но капы у него
// нет, если он встал НЕ на VFS-команде (SaveCaller делается только для
// команд 110-120). Результат — ядро печатало "CNode Copy/Mint/Move/
// Mutate: Source slot invalid or empty" от имени ROOT, то есть шум ровно
// в тот момент, когда читать лог важнее всего, и он маскировал бы
// настоящую проблему с капами, случись она.
// Признак явный: "не PARKED" — условие необходимое, но не достаточное,
// а это — достаточное.
constexpr int DRIVER_STATE_WORD_REPLY_HELD = 4; // 1 = в VFS_PENDING_REPLY_SLOT лежит капа клиента
// Счётчик РЕАЛЬНЫХ операций с носителем (не "драйвер жив", а "сейчас идёт
// обмен с устройством"). Нужен для DVFS: см. issuse.txt №59.
//
// ЗАЧЕМ ОТДЕЛЬНОЕ СЛОВО, А НЕ PROGRESS. Губернатор частоты (Фаза 7,
// SYS_CPUFREQ_GOVERNOR_TICK в timer_driver.cpp) решает по активности ВВОДА
// В ШЕЛЛЕ с порогом простоя 8 с — а при работе с накопителем процессор как
// раз ПРОСТАИВАЕТ, драйвер ждёт устройство. Поэтому длинное копирование
// шло на 600 МГц, минимуме диапазона. PROGRESS для этого не годится: он
// бьётся на КАЖДОЙ итерации главного цикла драйвера (см.
// driver_state_step(USB_STEP_IDLE)), то есть и на холостом ходу.
//
// Цена на горячем пути — ровно одна запись в кэшируемую память на блочную
// операцию (страница кэшируемая с 2026-11-08, см. issuse.txt №41), то есть
// пренебрежимо мало на фоне самой передачи. Мейлбокс VideoCore (он дорогой)
// root трогает ТОЛЬКО на переходе низкая<->высокая, не на каждом тике.
constexpr int DRIVER_STATE_WORD_IO = 5; // монотонный счётчик блочных операций
// pid КЛИЕНТА, который только что умер (root пишет перед разрушением его
// потока; 0 = никого). Нужен драйверам файловой системы, и вот почему:
// отложенная reply-капа клиента (seL4_CNode_SaveCaller, issuse.txt №69)
// ОБНУЛЯЕТСЯ САМИМ ЯДРОМ, когда поток клиента уничтожается. Драйвер об этом
// узнать не может — он досчитывает команду и посылает ответ в пустой слот, а
// ядро печатает от его имени
//   "Attempted to invoke a null cap #27"
// Строка выглядит как дефект драйвера и уводит разбор в сторону (issuse.txt
// №82: на ней потерялось время в этой же сессии). Сравнив это слово с pid
// того, кого он обслуживает, драйвер молча пропускает отправку.
// ПРО ПОВТОРНОЕ ИСПОЛЬЗОВАНИЕ pid: драйвер обнуляет слово, когда получает
// команду ОТ ЭТОГО ЖЕ pid — живой звонящий доказывает, что метка устарела.
constexpr int DRIVER_STATE_WORD_DEAD_CLIENT = 6;

// Слово 7 — ВНЕСЕНИЕ ОТКАЗОВ (см. h/fault_inject.h). Оно существует в
// раскладке ВСЕГДА, а работает только в сборке с -DPSYCH_FAULT_INJECT:
// номер слова держим здесь, чтобы никто не занял его второй раз, а весь
// код, который его читает и пишет, из рабочего образа исчезает.
// ПОЧЕМУ ВООБЩЕ ЧЕРЕЗ ЭТУ СТРАНИЦУ: взвод приходит от root'а, а сработать
// отказ обязан ВНУТРИ драйвера, в точке ожидания железа. Страница — уже
// существующий канал root->драйвер, не требующий ни нового endpoint'а, ни
// разбора IPC в горячем цикле.
// ПОЧЕМУ ЭТОГО НЕТ В РАБОЧЕМ ОБРАЗЕ: страница отображена всем драйверам с
// seL4_AllRights, то есть один скомпрометированный драйвер смог бы взвести
// отказ в ЧУЖОМ. При сборке без флага такого пути не существует вовсе.
constexpr int DRIVER_STATE_WORD_FAULT = 7;
// Раскладка слова: [24]=сработало (залипает), [23:16]=номер точки,
// [15:0]=сколько вызовов осталось до отказа.
constexpr seL4_Word FAULT_W_COUNT_MASK = 0xFFFFu;
constexpr int       FAULT_W_SITE_SHIFT = 16;
constexpr seL4_Word FAULT_W_SITE_MASK  = 0xFFu;
constexpr seL4_Word FAULT_W_FIRED      = (seL4_Word)1 << 24;
// МАГИЯ В СТАРШИХ БИТАХ. Управляющее слово живёт в РАЗДЕЛЯЕМОЙ памяти, и оно
// обязано само отличать "взведено" от "тут мусор". Без магии любое ненулевое
// значение (не обнулённая страница, чужая запись, недоинициализированный
// warm boot) выглядит как взведённый отказ — то есть отказы начинают
// срабатывать сами, в произвольный момент, что неотличимо от дефекта
// железа. Проверяется ПЕРЕД всем остальным.
constexpr seL4_Word FAULT_W_MAGIC      = (seL4_Word)0x5A17 << 32;
constexpr seL4_Word FAULT_W_MAGIC_MASK = (seL4_Word)0xFFFF << 32;

// Шаги usb_driver для пошагового watchdog-мониторинга (по прямой просьбе
// пользователя 2026-09-05: "добавить мониторинг watchdog'ом на каждый шаг
// загрузки"). Драйвер объявляет шаг ПЕРЕД тем, как в него войти, и
// подкручивает счётчик прогресса внутри всех длинных циклов ожидания.
// Root тогда различает три разных состояния, которые раньше сливались в
// одно "молчит": (1) драйвер стоит в Recv — всё хорошо; (2) драйвер долго
// занят, но счётчик растёт — легитимная долгая операция, не трогать;
// (3) счётчик замер на конкретном шаге — вот это настоящее зависание, и
// в логе сразу видно, на каком именно шаге.
enum UsbStep : seL4_Word {
    USB_STEP_IDLE = 0,
    USB_STEP_CONTROLLER_INIT,
    USB_STEP_PORT_POLL,
    USB_STEP_PORT_RESET,
    USB_STEP_ENUMERATE,
    USB_STEP_ADDRESS_DEVICE,
    USB_STEP_GET_DESCRIPTOR,
    USB_STEP_SET_CONFIG,
    USB_STEP_HUB_POLL,
    USB_STEP_HUB_PORT_RESET,
    USB_STEP_HUB_ENUMERATE,
    USB_STEP_SCSI_COMMAND,
    USB_STEP_READ_SECTORS,
    USB_STEP_PARTITION_SCAN,
    USB_STEP_EXFAT_MOUNT,
    USB_STEP_UNMOUNT,
    USB_STEP_BUS_RESET,
    // Мелкая разметка горячих мест: по ней watchdog называет, на КАКОЙ
    // операции драйвер перестал двигаться. Заведена 2026-09-12, когда
    // JTAG показал вечное ожидание внутри опроса хаба, а по шагу
    // "опрос interrupt-эндпоинта хаба" нельзя было понять, какое именно
    // обращение к xHCI повисло.
    USB_STEP_EVT_DRAIN,
    USB_STEP_KBD_REPORT,
    USB_STEP_KBD_LISTEN,
    USB_STEP_HUB_LISTEN,
    USB_STEP_HUB_PORT_STATUS,
    USB_STEP_EP0_DOORBELL,
    USB_STEP_EP0_WAIT,
    USB_STEP_COUNT
};

// --- issuse.txt №74, часть "б": состояние драйвера в общей странице
// PLAT_DRIVER_STATE_* (см. platform.h, h/driver_state.h). ОДНО слово на
// драйвер, индекс слота = is_driver. Пишет только сам драйвер, читает
// только root. Ничего, кроме этих двух значений, в слоте не бывает. ---
constexpr seL4_Word DRIVER_STATE_BUSY   = 0; // где-то в середине операции (или ещё не инициализировался)
constexpr seL4_Word DRIVER_STATE_PARKED = 1; // стоит в главном seL4_Recv, аппаратуру не трогает — безопасная точка для Suspend/переноса
// 64 байта на слот: с запасом под будущие поля и, главное, гарантированное
// 8-байтовое выравнивание слова состояния — страница Device-памяти иначе
// ловит Alignment Fault (см. project_psych_ward_os_shm_alignment в памяти).
constexpr seL4_Word DRIVER_STATE_SLOT_STRIDE = 64;

// --- issuse.txt №55: ПРИЗНАК ЖИВОСТИ САМОГО ROOT'А ---
// У PM_WDOG есть слепая зона. Он кормится только в ветке TIMER_IRQ_BADGE
// главного цикла timer_driver, то есть ловит ровно один класс отказа —
// "ядро перестало исполнять код timer_driver" (заклиненный большой замок).
// НАБЛЮДЕНО 2026-11-08 16:48-17:35: плата замолчала целиком при полном
// простое, timer_driver при этом исполнялся и аккуратно кормил сторож все
// 44 минуты — то есть зависание, которое timer_driver не задевает, для
// сторожа невидимо, и плата остаётся мертва без автоматического
// восстановления. Эхо при наборе печатает шелл, значит шелл был жив за
// секунды до смерти; кто именно заблокировался, установить не удалось.
// Лечение: timer_driver должен видеть не только себя, но и root'а.
// Слот 0 страницы состояния не принадлежит ни одному драйверу
// (driver_state_init() отвергает is_driver == 0), и отдан под счётчик,
// который root увеличивает в своём обработчике watchdog-тика. Если
// счётчик не менялся дольше ROOT_ALIVE_GIVEUP_MS — цепочка выше
// timer_driver встала, и кормить сторож больше нельзя.
// ПОЧЕМУ НЕ IPC: зависший root на IPC не ответит, а seL4_Call к нему
// повесил бы и timer_driver — ровно та же причина, по которой появилась
// сама эта страница.
constexpr int DRIVER_STATE_ROOT_SLOT       = 0;
constexpr int DRIVER_STATE_WORD_ROOT_ALIVE = 0; // монотонный счётчик тиков watchdog'а root'а
// ПОСЛЕДНИЙ ШАГ ROOT'А. Нужен из-за живого наблюдения 2026-11-09 (см.
// issuse.txt №9, вторая улика): плата ушла в цикл, и root переставал
// обрабатывать тики РАНЬШЕ, чем успевал напечатать хоть одну свою строку,
// — по логу не было видно вообще ничего. Печатать из root'а в такой
// ситуации нельзя (он уже заблокирован), поэтому он оставляет метку в той
// же странице состояния, а печатает её timer_driver — тот жив по условию,
// раз именно он решает прекратить кормить сторож.
constexpr int DRIVER_STATE_WORD_ROOT_STEP  = 1;
enum RootStep : seL4_Word {
    ROOT_STEP_RECV            = 0,  // стоит в главном seL4_Recv, работы нет
    ROOT_STEP_WD_TICK         = 1,  // обрабатывает watchdog-тик
    ROOT_STEP_TIMER_CALL      = 2,  // синхронный вызов к timer_driver
    ROOT_STEP_LOAD_FILE       = 3,  // читает файл с диска через blk_driver
    ROOT_STEP_SPAWN           = 4,  // спавн процесса
    ROOT_STEP_RECOVER         = 5,  // восстановление драйвера
    ROOT_STEP_USB_RESET       = 6,  // сброс USB/PCIe-шины
    ROOT_STEP_WAIT_PARKED     = 7,  // ждёт PARKED у драйвера
    ROOT_STEP_SYSCALL         = 8,  // обрабатывает syscall клиента (номер — в младших битах выше 8)
    // Подшаги балансировки. Заведены 2026-11-09: метка показала, что root
    // стабильно встаёт в SYS_BALANCE (141), но этого мало — внутри него
    // шесть разных блокирующих вызовов. В старших битах едет уточнение:
    // для вызовов к представителю ядра — его is_driver, для переноса — pid.
    ROOT_STEP_BAL_RESET_REP   = 9,  // seL4_Call к представителю ядра (сброс счётчика)
    ROOT_STEP_BAL_SLEEP       = 10, // SYS_SLEEP_MS на окно измерения
    ROOT_STEP_BAL_FINAL_REP   = 11, // seL4_Call к представителю ядра (финализация)
    ROOT_STEP_BAL_GOVERNOR    = 12, // тик губернатора частоты к timer_driver
    ROOT_STEP_BAL_MIGRATE     = 13, // перенос процесса на другое ядро
};
// Номер syscall'а кладём в старшие биты, чтобы одна метка несла и фазу, и
// что именно обрабатывается: ROOT_STEP_SYSCALL | (num << 8).
constexpr seL4_Word ROOT_STEP_SYSCALL_SHIFT = 8;
// Порог взят С БОЛЬШИМ ЗАПАСОМ: это НОВЫЙ триггер перезагрузки, и ложное
// срабатывание хуже самого зависания — оно рвёт длинные легитимные
// операции. Root обрабатывает тик каждые ROOT_WATCHDOG_TICK_PERIOD_MS
// (50 мс), то есть 30 секунд это 600 пропущенных тиков подряд. Самая
// длинная легитимная занятость root'а — полный сброс шины PCIe с
// переэнумерацией, единицы секунд.
constexpr seL4_Word ROOT_ALIVE_GIVEUP_MS = 30000;

// Слот CSpace процесса, в который ядро минтит capability активного пайпа
// (см. SYS_PIPE/SYS_PIPE_CLOSE в main.cpp и запрос пайпа в shell.cpp).
// Должен отличаться от зарезервированных local_* слотов в main.cpp::spawn_process
// (console=1, timer=2, net_send=3, irq=4, net_recv=5, wifi_send=6, blk=7,
// wifi_recv=8, self_cnode=11, syscall=10) — раньше здесь был захардкожен слот 3,
// что уничтожало net_send_ep при закрытии пайпа.
constexpr seL4_Word PIPE_FD_SLOT = 20;

// Слот CSpace процесса, в который main.cpp минтит capability на СОБСТВЕННЫЙ
// (child) CNode процесса — не капа на какой-то endpoint внутри него, а на сам
// CNode целиком. Нужна для seL4_CNode_SaveCaller()/seL4_CNode_Delete() ВНУТРИ
// самого процесса, когда он хочет отложить IPC-reply вместо немедленного
// ответа (см. uart_driver.cpp SYS_READ — Фаза 4.5, ROADMAP.md; тот же приём,
// что main.cpp уже использует для СЕБЯ через seL4_CapInitThreadCNode).
constexpr seL4_Word SELF_CNODE_SLOT = 11;

// issuse.txt №69 — тот же приём, что UART_PENDING_REPLY_SLOT в
// uart_driver.cpp, но для СИНХРОННЫХ VFS-команд blk_driver.cpp/
// usb_driver.cpp: SaveCaller ПЕРЕД обработкой КАЖДОЙ VFS-команды (не только
// когда реально нечего ответить сразу, как у SYS_READ) кладёт reply-капу
// текущего клиента в этот фиксированный слот СВОЕГО CNode на всё время
// обработки. Если driver умирает/зависает посреди обработки, root (см.
// generic_recover_process() в main.cpp) успевает вытащить эту капу из
// CNode жертвы ДО его уничтожения и ответить клиенту сам, с ошибкой —
// вместо того чтобы клиент завис навсегда (обычный seL4_Call не даёт
// root'у такой возможности). 27 — следующий свободный слот после старших
// local_*-констант spawn_process() (см. main.cpp, up to local_blk_
// liveness_tick=26) — сознательно НЕ 12 (как у UART_PENDING_REPLY_SLOT),
// хотя коллизии не было бы (CNode каждого процесса свой, приватный) —
// просто чтобы не наводить на мысль о связи с uart-конкретной логикой.
constexpr seL4_Word VFS_PENDING_REPLY_SLOT = 27;

// Сисколл rootserver'у: "моя синхронная инициализация завершена, я готов
// обслуживать запросы". Каждый драйвер шлет его один раз перед входом в
// свой главный while(1); rootserver ждет этот сигнал между spawn_process()
// соседних драйверов (см. main.cpp), поэтому порядок готовности определяется
// самим порядком вызовов spawn_process(), а не отдельным списком где-то еще.
// Специально НЕ используется для "лучше-стараться" фоновых задач (например,
// первого NTP-синка в net_driver) — иначе загрузка могла бы зависнуть
// навсегда при недоступной сети.
constexpr seL4_Word SYS_DRIVER_READY = 109;

// Сисколл шелла: "заблокируй меня, пока не готовы ВСЕ драйверы (см.
// SYS_DRIVER_READY выше)". Шелл шлет его один раз при старте, до печати
// собственного баннера/приглашения — так его "sandbox[N] />" оказывается
// в логе строго после логов инициализации остальных модулей, без ручной
// синхронизации порядка где-либо еще.
constexpr seL4_Word SYS_WAIT_ALL_DRIVERS_READY = 110;

// wifi_driver больше не запускается при загрузке (см. ROADMAP.md/main.cpp —
// подозрение на гонку мапинга/таймингов при одновременном спавне с
// остальными драйверами, из-за которой изредка не успевал возникать
// готовый sdpcm-канал). Теперь его жизненным циклом управляет шелл через
// команду "wifi start/stop/restart" — три новых сисколла ниже, по образцу
// SYS_EXEC/SYS_KILL/SYS_RECOVER, но специфичные для wifi_driver (не требуют
// передачи имени процесса, рутсервер и так знает, кого спавнить/убивать).
constexpr seL4_Word SYS_START_WIFI  = 130; // спавнит wifi_driver, если ещё не запущен
constexpr seL4_Word SYS_STOP_WIFI   = 131; // убивает wifi_driver БЕЗ автореспавна
constexpr seL4_Word SYS_WIFI_STATUS = 132; // MR0: 0=не запущен, 1=запущен но не готов, 2=готов принимать команды

// Фаза 4.5 (см. ROADMAP.md): blk_driver зовёт это ПОСЛЕ того, как реально
// сбросил статусный бит в EMMC_INTERRUPT (device-level), а НЕ root сразу по
// получении сигнала. Общий IRQ 158 (EMMC2/Wi-Fi SDIO) level-triggered — GIC
// не доставит его ЗАНОВО, пока не будет явный seL4_IRQHandler_Ack; если бы
// root Ack'ал сразу (как раньше), а девайсный бит ещё не сброшен (blk_driver
// просто ещё не успел выполниться), GIC увидел бы линию всё ещё asserted и
// мгновенно повторил бы доставку — root (priority 255, выше любого ребёнка)
// зацикливался бы на "разбудили -> Ack -> тут же снова разбудили", ни разу
// не дав планировщику дойти до blk_driver (priority 254), который единственный
// может реально снять бит. Поэтому Ack откладывается до этого явного вызова.
constexpr seL4_Word SYS_MMC_IRQ_ACK = 133;

// Фаза 4.5 (см. ROADMAP.md) — тот же приём, что SYS_MMC_IRQ_ACK выше, но со
// стороны wifi_driver: общий IRQ 158 (EMMC2/Wi-Fi SDIO) теперь будит ОБА
// процесса на каждое срабатывание (root не знает заранее, чей это статус-
// бит — см. main.cpp), и root не Ack'ает GIC, пока КАЖДАЯ сторона, у которой
// реально был выставлен свой бит, не подтвердит, что сняла его. wifi_driver
// зовёт это ПОСЛЕ того, как реально сбросил I_HMB_FRAME_IND/I_HMB_HOST_INT в
// SDPCMD_INTSTATUS чипа (см. sdpcm_wait_and_read_ctrl в wifi_driver.cpp) —
// если у него самого бит не был выставлен (проснулся по чужому, EMMC2-
// событию), звонить сюда не нужно вообще, blk_driver сам вызовет
// SYS_MMC_IRQ_ACK для своей части.
constexpr seL4_Word SYS_WIFI_IRQ_ACK = 134;

// Фаза 5.4 (least-privilege, см. situation.txt/ROADMAP.md Фаза 5): узкий
// файловый доступ для exec-процессов (is_driver=254), которые с Фазы 5.2
// не получают ни одной страницы SHM — root выполняет операцию от их имени
// (тем же приёмом, что уже использует load_elf_from_disk(): собственный
// scratch в rootserver_shm_base + seL4_Call к blk_driver), путь и данные
// приходят прямо в MR, никакого SHM у вызывающего не требуется.
// MR1.. = путь (до 63 байт, нуль-терминированный, упакован по байту на слово
// — простота важнее плотности, это редкий/маленький вызов).
// Шаг 1 модели доступа: прокси ходит к драйверу КАПОЙ ROOT'А, поэтому
// драйвер видит бейдж 0 и сам проверить звонящего не может. Root передаёт
// pid того, ОТ ЧЬЕГО ИМЕНИ идёт, дополнительным регистром: у SYS_WRITE_FILE
// (113) это MR2, у SYS_READ_TEXT_FILE (114) — MR1. Драйвер принимает это
// заявление ТОЛЬКО от бейджа 0 (небейджированная капа есть лишь у root).
constexpr seL4_Word SYS_PROXY_READ_FILE  = 135; // MR1..=путь; ответ: MR0=статус(0=ok), MR1=длина, MR2..=данные (до ~100 байт за вызов)
constexpr seL4_Word SYS_PROXY_WRITE_FILE = 136; // MR1=длина данных, MR2..=путь+данные упакованы см. main.cpp; ответ: MR0=статус

// Фаза 6.1 (SMP, см. ROADMAP.md): ручной перенос уже запущенного процесса на
// другое ядро в рантайме (команда шелла `taskset <pid> <ядро>`). MR1=pid,
// MR2=целевое ядро (0..3). Ответ: MR0=статус (0=ok, иначе код отказа — см.
// таблицу в main.cpp: root/timer_driver нельзя переносить никогда, см.
// найденную PPI-опасность в ROADMAP Фазы 6.1).
constexpr seL4_Word SYS_SET_AFFINITY = 137;
// Разовый снимок нагрузки (команда шелла `top`) — без параметров. Ответ:
// MR0=статус; текстовая таблица (общая нагрузка по ядрам + PID/NAME/CORE/%CPU)
// пишется в rootserver_shm_base, тем же путём, что SYS_PS.
constexpr seL4_Word SYS_TOP_STATS = 138;

// Фаза 6.1 (продолжение): "вызови у себя seL4_BenchmarkResetLog() и ответь" —
// root не может включить учёт benchmark utilisation НА ДРУГОМ ядре сам
// (per-core состояние в ядре seL4), поэтому просит представителя (любой
// активный uart/blk/net/wifi процесс на этом ядре) сделать это самому.
// Общая для uart_driver/blk_driver (разбирают этот SYS_*-неймспейс
// напрямую по числу) — net_driver/wifi_driver используют собственные
// NetCommand/WIFI_CMD_* и получают свою локальную константу того же
// назначения (см. net_driver.cpp/wifi_driver.cpp). Без параметров, ответ:
// MR0=0.
constexpr seL4_Word SYS_BENCHMARK_RESET_LOCAL = 139;

// Фаза 6.1 (продолжение): "вызови у себя seL4_BenchmarkFinalizeLog(), затем
// seL4_BenchmarkGetThreadUtilisation(себя) и отдай МОЙ idle/total" —
// вызывается ПОСЛЕ сна (300мс), парой к SYS_BENCHMARK_RESET_LOCAL выше.
// Без этого root, читая total/idle через СВОЙ (ядро 0) вызов
// GetThreadUtilisation, получал бы total С ЯДРА 0 (это поле в ядре всегда
// от вызывающего, не от того, чей TCB спрашивают) — а не честный период
// того ядра, где реально исполняется представитель (найдено по факту:
// агрегат по ядру 1 совсем не сходился с суммой процессов на нём). Нужна
// собственная TCB-капа (см. BOOT_SELF_TCB_CAP) — без параметров, ответ:
// MR0=idle (BENCHMARK_IDLE_LOCALCPU_UTILISATION), MR1=total
// (BENCHMARK_TOTAL_UTILISATION), оба — 4 и 9 в
// benchmark_track_util_ipc_index.
constexpr seL4_Word SYS_BENCHMARK_FINALIZE_LOCAL = 140;

// Фаза 6.1 (продолжение): команда шелла `balance` — без параметров. Снимает
// ту же нагрузку, что и `top` (collect_load_snapshot()), находит САМОЕ
// занятое ядро с >=2 резидентами, оставляет на нём "тяжёлый" (максимальный
// %CPU) процесс, а всех остальных резидентов (кроме root/timer_driver —
// те же две защиты, что у SYS_SET_AFFINITY) раскидывает по наименее
// загруженным другим ядрам. Ответ: MR0=0, текстовый отчёт — в
// rootserver_shm_base, тем же путём, что SYS_TOP_STATS/SYS_PS.
// MR1 (необязательный) = 1 -> "тихий" режим: балансировка выполняется, но
// человекочитаемый отчёт НЕ пишется в rootserver_shm_base. Нужен
// автотестам, которые гоняют balance ПАРАЛЛЕЛЬНО с длинной VFS-операцией:
// страница SHM в этот момент занята данными файла, и отчёт затёр бы их
// (именно ради этого shell берёт vfs_lock вокруг balance — но тогда
// никакой параллельности и не остаётся). Ответ: MR0 = 0/-1 как обычно,
// MR1 = сколько процессов реально перенесено.
constexpr seL4_Word SYS_BALANCE = 141;

// issuse.txt: убитый/восстанавливаемый watchdog'ом процесс мог оставить
// ОТЛОЖЕННЫЙ reply-cap в другом драйвере (uart_driver — SYS_READ ждёт
// ввода, timer_driver — SYS_SLEEP_MS ждёт дедлайна) — когда тот реально
// срабатывает, драйвер пытается ответить по капе, указывающей на уже
// не существующий TCB, и ловит "Attempted to invoke a null cap" (безвредный
// debug-принт ядра, но грязный и маскирующий реальные проблемы). root шлёт
// эту команду в generic_recover_process() ДО того, как убирает саму жертву
// — MR1=pid жертвы; драйвер молча отбрасывает свой отложенный слот (без
// seL4_Send — отвечать уже некому), если он принадлежал именно этому pid.
// Отправляется КАЖДОМУ драйверу, у которого есть такой механизм (сейчас:
// uart_driver, timer_driver) — если слот жертве не принадлежал, драйвер
// просто отвечает 0 и ничего не делает. Ответ: MR0=0 всегда.
constexpr seL4_Word SYS_CANCEL_PENDING_FOR_PID = 142;

// Фаза 7 (DVFS) — shell шлёт это ПРИ КАЖДОЙ новой введённой команде (MR1 =
// текущий аптайм в мс, см. sys_get_uptime()); root просто запоминает момент
// последней активности (g_last_shell_activity_ms) и использует его в
// SYS_BALANCE, чтобы понять "система реально простаивает" НЕ через
// seL4_BenchmarkGetThreadUtilisation (который считает busy-poll драйверов
// как занятость, см. issuse.txt) — а через честный признак "давно не было
// нового пользовательского ввода". Ответ: MR0=0 всегда.
constexpr seL4_Word SYS_MARK_SHELL_ACTIVITY = 143;

// Фаза 14 (USB, xHCI) — root-опосредованный запрос (тот же принцип, что
// SYS_WIFI_STATUS/SYS_TOP_STATS: любой процесс зовёт это на своём обычном
// syscall endpoint, root сам внутри синхронно вызывает usb_driver и
// пересылает результат — см. collect_load_snapshot() для точно такого же
// приёма). Данные (нашли ли устройство, vendor/product ID, класс) —
// единственный слот этой фазы, умещаются прямо в message registers,
// отдельная SHM-передача не нужна. Ответ: MR0=found(0/1), MR1=vendor_id,
// MR2=product_id, MR3=device_class, MR4=device_subclass, MR5=device_protocol.
constexpr seL4_Word SYS_USB_LIST = 144;

// Фаза 8 (мониторинг ресурсов) — `free`. Root-обслуживаемый, БЕЗ похода к
// драйверам (счётчик g_ram_bytes_used/g_ram_bytes_total уже живёт в
// main.cpp) — тот же SHM-текстовый приём, что SYS_TOP_STATS. Ответ:
// MR0=0, текст в rootserver_shm_base.
constexpr seL4_Word SYS_FREE_STATS = 145;

// Фаза 8 — `df`, ОДИН SD-накопитель (blk_driver.cpp), добавлена в тот же
// каскад cmd==110/112/.../120. Ответ: MR0=total_bytes, MR1=free_bytes
// (seL4_Word 64-битный на AArch64 — uint64_t умещается в одно слово).
constexpr seL4_Word SYS_GET_FS_SPACE = 146;

// Фаза 8 — `df`, root-опосредованный агрегатор (тот же приём, что
// SYS_USB_LIST): зовёт blk_ep с SYS_GET_FS_SPACE и (если включён)
// usb_cmd_ep с локальной командой USB_CMD_GET_ALL_SPACE (см.
// usb_driver.cpp), собирает текстовую таблицу в rootserver_shm_base.
// Ответ: MR0=0, текст в SHM.
constexpr seL4_Word SYS_DF_STATS = 147;

// Концепция сигналов драйверам (см. план — "Сигналы драйверам") —
// лёгкая альтернатива kill+full-respawn для случая "драйвер жив,
// просто нужно переинициализировать железо". MR1-4 = имя драйвера
// (32 байта, та же упаковка, что SYS_RECOVER), MR5 = тип сигнала
// (0=STOP, 1=START, 2=RESTART). Ответ MR0: 0=ok, -1=не найден,
// -2=admin-check не прошёл, -3=не поддержано для этого драйвера сейчас.
// Root форвардит РОВНО ТОТ ЖЕ номер и MR1=тип сигнала на командный
// endpoint целевого драйвера (см. main.cpp) — драйвер сам решает, что
// значит каждый сигнал для его железа.
constexpr seL4_Word SYS_DRIVER_SIGNAL = 148;

// USB-клавиатура -> консоль (uart_driver). Нажатия с USB HID-клавиатуры
// кладутся в ТОТ ЖЕ кольцевой буфер g_kbd_buffer, куда попадают байты с
// UART RX, — шелл и любая программа, читающая stdin, не отличают
// клавиатуру от набора в minicom.
//
// SYS_KBD_INJECT — байты в MR1..MRn. console_ep есть у каждого процесса
// (для SYS_PUTS), поэтому без проверки любая утилита из /sbin могла бы
// "напечатать" в админский шелл команду от имени пользователя. uart_driver
// принимает INJECT только от PID, назначенного источником клавиатуры.
//
// SYS_KBD_SET_SOURCE (MR1 = PID) — назначить этот источник. ТОЛЬКО ОТ
// ROOT: uart_driver принимает команду лишь с badge 0, а badge 0 есть
// только у неминченой копии console_ep, которую держит root; всем
// остальным процессам копия минтится с badge = их PID >= 1. Подделать
// это нельзя.
//
// Почему не "usb_driver регистрируется сам, кто первый — тот и источник"
// (так было в первой версии): PID выдаётся НАИМЕНЬШИЙ СВОБОДНЫЙ и при
// респавне меняется ("New PID" в логе watchdog'а), а у usb_driver включён
// auto_restart. После первого же респавна новый usb_driver был бы
// отвергнут — клавиатура мертва до перезагрузки, — а его прежний PID мог
// достаться пользовательской программе вместе с правом печатать в шелл.
// Теперь root назначает источник после каждого (ре)спавна usb_driver, а
// при смерти процесса-источника uart_driver снимает назначение сам (по
// SYS_CANCEL_PENDING_FOR_PID, который root и так шлёт ему до уборки).
// Спросить у timer_driver частоту произвольного клока через VideoCore
// mailbox. MR1 = id клока (см. MBOX_CLOCK_ID_* в platform.h); ответ:
// MR0 = 1/0 (удалось), MR1 = Гц.
//
// Зачем отдельный вызов, а не прямой mailbox у вызывающего: регистры
// mailbox'а — ОДИН аппаратный ресурс с единственной парой
// запрос/ответ, и два процесса, пишущих в него одновременно, перепутают
// свои ответы. Владелец mailbox-фрейма — timer_driver, поэтому спрашивают
// через него. Первый потребитель — gpio_driver: без настоящей частоты
// core clock делитель I2C задать нельзя, а угадывать её нельзя тем более.
constexpr seL4_Word SYS_GET_CLOCK_RATE = 157;

// Шаг 1 модели доступа (см. h/fs_policy.h). Задать политику доступа к ФС
// для процесса: MR1=pid, MR2=слово политики (fs_policy_make_word; поле
// индекса префикса в нём ИГНОРИРУЕТСЯ), MR3=1 если префикс поддерева лежит
// в нулевой странице общей памяти как обычный путь, 0 если ограничения по
// поддереву нет. Слот под префикс выбирает root — см. обработчик.
// Ответ MR0: 0 успех, -1 отказ (звонящий сам ограничен политикой, то есть
// не вправе её менять), -2 неверные параметры, -3 слоты под префиксы
// заняты.
// ПОЧЕМУ ЧЕРЕЗ ROOT, А НЕ ПРЯМО В СТРАНИЦУ: страница отдана драйверам
// только для чтения, а писать в неё вправе лишь тот, кто владеет
// таблицей процессов — иначе любой процесс выдал бы права себе сам.
// Отказ по правам доступа к ФС. Отдельный код, а не общий -1: "нет такого
// файла" и "не разрешено" это разные вещи, и путать их в диагностике —
// гарантированный лишний час поиска. -13 выбран по образцу EACCES.
constexpr int VFS_ERR_ACCESS = -13;
// Отказ в МЕСТЕ с названной причиной. "Диск полон", "съеден предел
// процесса" и "задет резерв под root" — три разных причины и три разных
// действия, а общее "не удалось записать" отправляет человека искать
// заполненный диск при 20% свободного места.
constexpr int VFS_ERR_QUOTA   = -14; // процесс исчерпал свой предел
constexpr int VFS_ERR_RESERVE = -15; // свободного места меньше резерва под root

constexpr seL4_Word SYS_SET_FS_POLICY = 158;
// Прочитать политику процесса: MR1=pid. Ответ: MR0=слово политики,
// MR1=0/1 "есть ли запись"; префикс пишется в нулевую страницу SHM.
constexpr seL4_Word SYS_GET_FS_POLICY = 159;
// Шаг 2 модели доступа. Перечитать /etc/users и /etc/acl и опубликовать
// правила в странице политики. ИСТИНА — ФАЙЛ, страница лишь его
// производная: инструмент правит файл и просит перечитать, поэтому
// изменения и действуют сразу, и переживают перезагрузку. Без параметров.
// Ответ MR0: число загруженных правил, либо отрицательный код (-1 нет
// прав, -2 страницы политики нет, -3 файл не прочитался).
constexpr seL4_Word SYS_RELOAD_ACL = 160;
// Добавить/убрать ОДНО правило, не трогая /etc/acl. Нужно для правил на
// конкретный ПРОЦЕСС: pid живёт меньше файла, и писать его в файл значит
// оставить правило следующему, кто займёт тот же номер.
// MR1=вид субъекта (FS_SUBJ_USER/FS_SUBJ_PID, FS_SUBJ_NONE = убрать все
// правила субъекта из MR2), MR2=id субъекта, MR3=права (FS_RIGHT_*),
// MR4=1 если префикс лежит в нулевой странице SHM.
// Ответ MR0: 0 успех, -1 нет прав, -2 неверные параметры, -3 нет места.
constexpr seL4_Word SYS_SET_FS_RULE = 161;

// Шаг 2: файл правил доступа. Формат — одна строка на правило:
//   <субъект>|<путь>|<права>
// субъект: имя пользователя из PATH_USERS либо "pid:<число>";
// права: буквы rwx либо "-" (ничего). Строки с '#' в начале — комментарии.
// Пример из постановки: admin|/root|r ; admin|/root/secrets|- ;
// admin|/home/admin|rwx
constexpr const char* PATH_ACL = "/etc/acl";
// Шаг 3: пользователи. <имя>|<номер>|<уровень>|<итерации>|<соль hex>|<хеш hex>
constexpr const char* PATH_USERS = "/etc/users";

// --- ШАГ 3 модели доступа: пользователи. Пароли считает и проверяет ТОЛЬКО
// root: шелл не должен видеть /etc/users вовсе, иначе ограниченный
// пользователь унесёт хеши и будет перебирать их офлайн. ---
// Список пользователей: ответ MR0=сколько их, текст "имя уровень" строками
// пишется в нулевую страницу SHM. Хешей и солей в ответе НЕТ.
constexpr seL4_Word SYS_USER_LIST   = 162;
// Создать пользователя: MR1=уровень, MR2=длина имени, MR3=длина пароля,
// далее байты имени, затем байты пароля. Ответ MR0: присвоенный номер
// (>=0) либо -1 нет прав, -2 неверные параметры, -3 такое имя есть,
// -4 места нет, -5 файл не записался.
constexpr seL4_Word SYS_USER_ADD    = 163;
// Войти под пользователем: MR1=длина имени, MR2=длина пароля, далее байты.
// Проверяет пароль и ПЕРЕНАЗНАЧАЕТ ПОЛИТИКУ ЗВОНЯЩЕГО процесса.
// ПОЧЕМУ НА МЕСТЕ, А НЕ НОВЫМ ШЕЛЛОМ (отступление от замысла, сознательное):
// в замысле переключение требовало запустить новый шелл и погасить старый,
// потому что "права это содержимое CNode, сбросить их на месте нельзя". Это
// верно для капабилити, но наши права по путям — НЕ капа: они лежат в
// странице политики и ищутся драйвером по pid звонящего. Значит смена
// записи действует немедленно и ничего пересоздавать не нужно. Это дешевле
// и не ломает ни владение консолью, ни историю команд.
// Ответ MR0: 0 успех, -1 нет такого пользователя, -2 неверный пароль,
// -3 у записи нет пароля (вход невозможен); MR1=уровень, MR2=номер.
constexpr seL4_Word SYS_USER_SWITCH = 164;

constexpr seL4_Word SYS_KBD_SET_SOURCE = 155;
constexpr seL4_Word SYS_KBD_INJECT     = 156;

// issuse.txt №1 — СКОЛЬКО БАЙТ ЖДЁТ ВО ВХОДНОМ БУФЕРЕ (к console_ep,
// uart_driver). Ответ: MR0 = число байт, НИЧЕГО НЕ ПОТРЕБЛЯЕТСЯ.
// ЗАЧЕМ ОТДЕЛЬНАЯ КОМАНДА, А НЕ ЧТЕНИЕ С ТАЙМАУТОМ. Живому `top` нужно
// "подождать интервал, но прерваться на клавишу". Чтение с таймаутом
// означало бы будить uart_driver по таймеру и гасить отложенный reply на
// полпути — то есть править самый ответственный путь в системе (ввод с
// консоли), где отложенный reply уже дважды стоил зависаний. Запрос
// "есть ли байт" не меняет ни одного состояния драйвера: ждать интервал
// умеет timer_driver, а решение принимает вызывающий.
constexpr seL4_Word SYS_RX_PENDING     = 165;

// --- Управление пользователями (по просьбе пользователя 2026-11-22) ---
// Оба требуют уровня администратора И ПОВТОРНОГО ВВОДА СВОЕГО пароля:
// удаление пользователя и смена чужого пароля — действия, которые нельзя
// сделать "случайно оставленной без присмотра консолью".
// SYS_USER_DEL:    MR1=длина имени, MR2=длина СВОЕГО пароля, далее имя, затем пароль.
// SYS_USER_PASSWD: MR1=длина имени, MR2=длина СВОЕГО пароля, MR3=длина нового,
//                  далее имя, свой пароль, новый пароль.
// Ответ у обоих: MR0 = 0 успех, -1 нет прав/неверный пароль, -2 плохие
// аргументы, -3 такого пользователя нет, -4 запрещено по смыслу
// (удалить себя или последнего администратора).
constexpr seL4_Word SYS_USER_DEL       = 166;
constexpr seL4_Word SYS_USER_PASSWD    = 167;

// Взвод/опрос/разоружение внесения отказов. Номер ЗАНЯТ навсегда (чтобы его
// не переиспользовали), но ОБРАБОТЧИКА в рабочем образе нет: он под
// -DPSYCH_FAULT_INJECT. В рабочей сборке этот вызов попадает в ветку
// "неизвестный системный вызов" — то есть механизм не просто закрыт
// калиткой, а физически отсутствует. Обоснование выбора: калитка защищала
// бы примитив ("заставить драйвер соврать root'у"), который сильнее самой
// калитки, а дыры именно в таких калитках аудит цепочки полномочий уже
// находил. MR1 = действие (FaultAction), MR2 = pid драйвера, MR3 = номер
// точки, MR4 = на каком вызове сорвать.
constexpr seL4_Word SYS_FAULT = 168;
enum FaultAction : seL4_Word { FAULT_ACT_STATUS = 0, FAULT_ACT_ARM = 1, FAULT_ACT_DISARM = 2 };

// --- Команды gpio_driver (MR0 при вызове на BOOT_GPIO_EP) ---
//
// Нумерация своя, не из пространства SYS_*: это не системный вызов к
// root'у, а протокол одного драйвера, как USB_CMD_* у usb_driver.
// Во всех ответах MR0 — статус: 0 = успех, иначе код ошибки GPIO_ERR_*.
constexpr seL4_Word GPIO_CMD_SET_FUNC   = 1;  // MR1=пин, MR2=значение поля FSEL (GPIO_FSEL_*)
constexpr seL4_Word GPIO_CMD_WRITE      = 2;  // MR1=пин, MR2=0|1
constexpr seL4_Word GPIO_CMD_READ       = 3;  // MR1=пин            -> MR1=уровень 0|1
constexpr seL4_Word GPIO_CMD_SET_PULL   = 4;  // MR1=пин, MR2=GPIO_PULL_*
constexpr seL4_Word GPIO_CMD_INFO       = 5;  // MR1=пин            -> MR1=FSEL, MR2=уровень, MR3=подтяжка
constexpr seL4_Word GPIO_CMD_I2C_SPEED  = 10; // MR1=Гц             -> MR1=фактические Гц, MR2=делитель
constexpr seL4_Word GPIO_CMD_I2C_SCAN   = 11; //                    -> MR1..MR4: битовая карта адресов 0..127
constexpr seL4_Word GPIO_CMD_I2C_WRITE  = 12; // MR1=адрес, MR2=длина, MR3.. = байты (по одному в слове)
constexpr seL4_Word GPIO_CMD_I2C_READ   = 13; // MR1=адрес, MR2=длина -> MR1=прочитано, MR2.. = байты
// Запись-затем-чтение БЕЗ отпускания шины между ними — основной способ
// прочитать регистр устройства ("напиши номер регистра, потом читай").
// MR1=адрес, MR2=сколько писать, MR3=сколько читать, MR4.. = байты записи.
// Ответ: MR1=прочитано, MR2.. = байты.
constexpr seL4_Word GPIO_CMD_I2C_RDWR   = 14;
constexpr seL4_Word GPIO_CMD_STATUS     = 20; // -> MR1=core clock Гц, MR2=делитель, MR3=Гц шины, MR4=1 если частота от прошивки

// Сколько байт за одну операцию I2C. Предел — IPC: один байт на слово
// сообщения, а в msg[] их seL4_MsgMaxLength (120) минус служебные.
constexpr int GPIO_I2C_MAX_LEN = 64;

constexpr seL4_Word GPIO_ERR_BAD_PIN   = 1; // пин вне 0..RPI4_GPIO_PIN_COUNT-1
constexpr seL4_Word GPIO_ERR_BAD_ARG   = 2;
constexpr seL4_Word GPIO_ERR_NO_DEV    = 3; // адрес не подтвердил приём (NACK) — устройства нет
constexpr seL4_Word GPIO_ERR_TIMEOUT   = 4; // контроллер не поднял DONE за отведённое время
constexpr seL4_Word GPIO_ERR_CLKT      = 5; // слейв растянул такт дольше таймаута
constexpr seL4_Word GPIO_ERR_NOT_READY = 6; // окно регистров не замаплено

// Шаги gpio_driver для пошагового watchdog'а. Нумерация общая с UsbStep
// (одно поле DRIVER_STATE_WORD_STEP на все драйверы), поэтому начинаем
// заведомо выше USB_STEP_COUNT, чтобы имена шагов не перепутались.
enum GpioStep : seL4_Word {
    GPIO_STEP_IDLE = 200,
    GPIO_STEP_PIN_OP,
    GPIO_STEP_I2C_WRITE,
    GPIO_STEP_I2C_READ,
    GPIO_STEP_I2C_SCAN,
    GPIO_STEP_COUNT
};
constexpr int DRIVER_SIGNAL_STOP = 0;
constexpr int DRIVER_SIGNAL_START = 1;
constexpr int DRIVER_SIGNAL_RESTART = 2;

// issuse.txt №69 (регрессионный тест, см. sbin/tests/killwindow.cpp) —
// сентинел-offset для SYS_READ_FILE (119), которого НИКОГДА не бывает в
// реальном chunked-протоколе (шелл/cat/timedread всегда идут от 0 вверх
// кратно 4096, а реальные файлы столько не весят) — blk_driver.cpp/
// usb_driver.cpp узнают его и делают искусственную паузу ПОСЛЕ
// SaveCaller(VFS_PENDING_REPLY_SLOT), ДО реальной работы, вместо честного
// чтения — даёт гарантированное окно в несколько секунд, чтобы вручную (или
// скриптом) поймать `kill <pid>` driver'а РОВНО посреди обработки
// VFS-команды. Без этого сентинела момент "именно посреди обработки" (а не
// "пока driver простаивал на seL4_Recv") — не воспроизводимая на глаз гонка
// (окно — миллисекунды на реальный 4КБ chunk).
constexpr uint32_t KILL_WINDOW_TEST_OFFSET = 0xFFFFFFF0;
constexpr int KILL_WINDOW_TEST_DELAY_MS = 5000;

// issuse.txt №70 — vfs_lock()/vfs_unlock() (shell.cpp/h/sys_client.h) сами
// сообщают root'у, кто СЕЙЧАС держит глобальный vfs_mutex_ep (MR1: 1=взял,
// 0=отдал) — обычный fire-and-forget seL4_Send, БЕЗ reply (root просто
// обновляет g_vfs_lock_holder_pid и не отвечает, тот же приём, что уже есть
// у heartbeat-тиков/badge-нотификаций). Если владелец умирает/убивается
// (см. generic_recover_process() в main.cpp) ДО того, как успел сам
// вызвать vfs_unlock() (обычный seL4_Signal тут бессилен — убитый
// процесс никогда до него не дойдёт), root форсирует seL4_Signal сам —
// иначе мьютекс, будучи голым notification-семафором без владельца/
// таймаута/robust-семантики, остаётся захваченным НАВСЕГДА, вешая
// абсолютно ЛЮБУЮ будущую VFS-команду от ЛЮБОГО процесса в системе.
constexpr seL4_Word SYS_VFS_LOCK_NOTIFY = 149;

// issuse.txt №75 (доп.) — жёсткий reboot через тот же PM_WDOG/PM_RSTC,
// что уже "кормит" timer_driver (см. platform.h/PLAT_PM_*,
// timer_driver.cpp/pm_watchdog_kick_ticks()). Shell -> root (admin-check,
// как SYS_BALANCE/SYS_KILL) -> forward на timer_ep — единственный
// процесс, у которого вообще замаплены эти регистры. Взводит watchdog
// на минимальный таймаут (10 тиков, ~150мкс — тот же приём, что
// bcm2835_wdt_expire_now() в /home/nikita/u-boot/drivers/watchdog/
// bcm2835_wdt.c) вместо обычных 12с — чип перезагружает всю плату
// аппаратно, почти мгновенно.
constexpr seL4_Word SYS_REBOOT = 150;

// issuse.txt №74/в (см. situation.txt) — точечный, локальный сброс
// именно PCIe/VL805-шины (в отличие от SYS_REBOOT выше — тот сбрасывает
// ВСЮ плату). Два разных syscall'а:
//   SYS_MBOX_XHCI_RESET — ВНУТРЕННИЙ тег форварда root -> timer_driver
//   (единственный процесс с замапленным mailbox), тот же приём, что
//   SYS_REBOOT форвардит на timer_ep. Не вызывается напрямую из shell.
//   SYS_PCIE_RESET — публичный, admin-gated (как SYS_REBOOT/SYS_BALANCE)
//   syscall шелла (`usbreset`): root САМ (main.cpp, root_usb_full_reset()
//   -> root_pcie_fundamental_reset()) делает PERST-последовательность
//   через СОБСТВЕННЫЙ прямой маппинг PCIe RC-регистров (не через
//   usb_driver — тот может быть как раз тем, кто завис), восстанавливает
//   всё, что стирает bridge software init (включая Command САМОГО моста —
//   ту единственную причину SError, что пряталась 37 hw-попыток), затем
//   форвардит SYS_MBOX_XHCI_RESET (перезаливка прошивки VL805) и, наконец,
//   DRIVER_SIGNAL_RESTART на usb_driver — перечисление устройств ВХОДИТ в
//   команду, ручной `driver usb_driver restart` больше не нужен.
//   Тот же root_usb_full_reset() вызывает и heartbeat-watchdog, когда
//   usb_driver перестаёт подавать признаки жизни: обычный kill+respawn
//   ему бесполезен (зависает не процесс сам по себе, а PCIe-шина под
//   ним), лечить надо железо.
// Ответ MR0 (SYS_PCIE_RESET): 0=ok (линк поднялся, mailbox принял тег,
// устройства перечислены заново),
// -1=admin-check не прошёл, -2=USB выключен в этой сборке (RPI4_ENABLE_USB),
// -3=линк НЕ поднялся за таймаут после PERST (mailbox тег НЕ вызывался —
// намеренно, см. предупреждение у MBOX_TAG_NOTIFY_XHCI_RESET/platform.h),
// -4=линк поднялся, но mailbox-тег не подтверждён (VC не ответил
// успехом) — прошивка VL805 могла не перезалиться,
// -5=шина поднята, но сам usb_driver не отвечал (не встал в PARKED, см.
// issuse.txt №74/б) — переэнумерацию делать было некому, root пересоздал
// процесс целиком.
constexpr seL4_Word SYS_MBOX_XHCI_RESET = 151;
constexpr seL4_Word SYS_PCIE_RESET = 152;

// issuse.txt №74/в — 31-я hw-попытка, по наводке внешней консультации
// (агент "VL805/xHCI"): usb_driver не имеет своего маппинга indirect-
// ECAM окна (оно только у root, PLAT_PCIE_CFG_DATA_ROOT_VADDR) — этот
// syscall позволяет usb_driver'у безопасно прочитать (и очистить)
// Device Status VL805 через root, БЕЗ выдачи usb_driver собственного
// доступа к config-space/RGR1 (принцип наименьших привилегий). Только
// для usb_driver (is_driver==6) или admin — драйверам вообще эти
// операции не нужны (см. is_admin_caller()), но здесь ИМЕННО usb_driver
// и есть легитимный вызывающий. Ответ MR0=0 (ok)/-1(нет прав), MR1=
// Device Status (верхние 16 бит регистра по offset 0xC4+0x08).
constexpr seL4_Word SYS_PCIE_VL805_DEVSTATUS_PROBE = 153;

// Интроспекция процесса по имени — для автотестов (см. src/tests/
// coretest.cpp). Раньше единственным способом узнать PID/ядро процесса
// был разбор человекочитаемой таблицы `ps`/`top` из SHM — хрупко и
// непригодно для теста, который должен давать одинаковый ответ каждый
// раз. Запрос: MR1-4 = имя (32 байта, та же упаковка, что SYS_RECOVER).
// Ответ: MR0 = pid (или -1, если не найден), MR1 = ядро, MR2 = is_driver,
// MR3 = состояние из общей страницы драйверов (DRIVER_STATE_BUSY/
// DRIVER_STATE_PARKED, или DRIVER_STATE_UNKNOWN, если процесс не драйвер
// либо страницы нет — см. issuse.txt №74/б). Только чтение, ничего не
// меняет, поэтому admin-гейта нет (как и у `ps`).
constexpr seL4_Word SYS_PROC_INFO = 154;
constexpr seL4_Word DRIVER_STATE_UNKNOWN = 2;

const char* sel4_err_str(seL4_Error err);
void check_err(seL4_Error err, const char *msg);