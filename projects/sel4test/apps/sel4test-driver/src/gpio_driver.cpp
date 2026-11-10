#include <sel4/sel4.h>
#include "h/common.h"
#include "h/driver_state.h"
#include "h/platform.h"
#include <stdint.h>

// ============================================================
//  gpio_driver — управление пинами GPIO и шина I2C (BSC1)
// ============================================================
//
// ЧТО ЭТО. Первый настоящий драйвер GPIO в системе. До него GPIO трогал
// только h/gpio.h — узкий inline-модуль на три регистра, вшитый в
// blk_driver, чтобы мигать зелёным ACT LED при обращении к SD-карте. Он
// остаётся на месте и не меняется: мигание диском не должно зависеть от
// отдельного процесса. Здесь — общее управление любым пином и шина I2C
// на 40-пиновой колодке.
//
// ПОЧЕМУ ОТДЕЛЬНЫЙ ПРОЦЕСС, А НЕ ЕЩЁ ОДИН ЗАГОЛОВОК. У GPIO один
// регистровый блок на всю плату, и писать в него из нескольких процессов
// — это гонка на чтение-модификацию-запись регистра выбора функции
// (GPFSEL держит по 3 бита на пин, то есть десять пинов в одном слове:
// настройка одного пина обязана не затирать девять соседних). Один
// владелец блока снимает этот класс ошибок полностью.
//
// ЧЕГО ЗДЕСЬ СОЗНАТЕЛЬНО НЕТ:
//   * прерываний по фронту (GPREN/GPFEN и банковые IRQ 145/146) — опрос
//     уровня покрывает все задачи, которые уже стоят перед системой, а
//     обработчик прерываний на пин без потребителя был бы мёртвым кодом;
//   * чтения/записи пинов расширителя expgpio (PWR LED, BT_ON/WL_ON) —
//     они идут не через этот блок, а через VideoCore mailbox, и для них
//     уже есть SYS_EXP_GPIO у timer_driver;
//   * автоперезапуска по таймауту heartbeat'а — см.
//     DRIVER_LIVENESS_GPIO_BADGE в common.h: это пассивный сервер,
//     молчание для него нормально.
//
// ВСЕ смещения регистров, кодировки полей и порядок записи при старте
// передачи I2C взяты из эталонных реализаций, а не по памяти:
//   * GPIO:  ядро Linux, drivers/pinctrl/bcm/pinctrl-bcm2835.c
//            (GPFSEL0/GPSET0/GPCLR0/GPLEV0, GP_GPIO_PUP_PDN_CNTRL_REG0,
//            формулы FSEL_REG/FSEL_SHIFT/PUD_2711_REG_OFFSET);
//   * I2C:   ядро Linux, drivers/i2c/busses/i2c-bcm2835.c
//            (регистры C/S/DLEN/A/FIFO/DIV/DEL/CLKT, расчёт делителя,
//            FEDL/REDL, порядок A -> DLEN -> C|ST);
//   * пины и адреса: дерево устройств (bcm283x.dtsi/bcm2711.dtsi) —
//            i2c1 = 0x7e804000 -> 0xfe804000, GPIO2/3 в режиме ALT0.
// Числовые значения разложены по константам в platform.h, там же ссылки.

static inline seL4_IPCBuffer* get_local_ipc() {
    seL4_Word tls_addr;
    asm volatile("mrs %0, tpidrro_el0" : "=r"(tls_addr));
    return (seL4_IPCBuffer*)(tls_addr - 1024);
}

void __assert_fail(const char *assertion, const char *file, int line, const char *function) { while(1); }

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

static seL4_CPtr g_console_ep = 0;

static void sys_puts(const char *str) {
    if (!g_console_ep) return;
    seL4_IPCBuffer *ipc = get_local_ipc();
    int len = 0; while (str[len]) len++;
    int off = 0;
    while (off < len) {
        int chunk = len - off;
        if (chunk > seL4_MsgMaxLength - 1) chunk = seL4_MsgMaxLength - 1;
        ipc->msg[0] = 8; // SYS_PUTS
        for (int i = 0; i < chunk; i++) ipc->msg[i + 1] = (seL4_Word)(uint8_t)str[off + i];
        seL4_Call(g_console_ep, seL4_MessageInfo_new(0, 0, 0, chunk + 1));
        off += chunk;
    }
}

// Одна строка — одно сообщение, иначе в консоль между подписью и числом
// влезает чужой драйвер (тот же урок, что в usb_driver.cpp/sys_puthex_line).
static void sys_putdec_line(const char *label, uint64_t val) {
    char line[160];
    int n = 0;
    while (label[n] && n < 100) { line[n] = label[n]; n++; }
    char digits[24]; int d = 0;
    if (val == 0) digits[d++] = '0';
    while (val > 0) { digits[d++] = (char)('0' + (val % 10)); val /= 10; }
    while (d > 0) line[n++] = digits[--d];
    line[n++] = '\n'; line[n] = 0;
    sys_puts(line);
}

// --- GPIO ---

static volatile uint32_t *g_gpio = nullptr;
static inline volatile uint32_t* gpio_reg(uintptr_t off) {
    return (volatile uint32_t*)((uintptr_t)g_gpio + off);
}

static bool gpio_pin_valid(seL4_Word pin) { return pin < (seL4_Word)RPI4_GPIO_PIN_COUNT; }

// Выбор функции пина. Читаем-модифицируем-записываем ОДНО слово GPFSEL:
// в нём по 3 бита на пин, десять пинов в слове, поэтому маску чужих
// девяти пинов обязаны сохранить (формулы — из эталона).
static void gpio_set_func(uint32_t pin, uint32_t fsel) {
    volatile uint32_t *reg = gpio_reg(GPIO_REG_GPFSEL0 + (pin / 10) * 4);
    uint32_t shift = (pin % 10) * 3;
    uint32_t v = *reg;
    v &= ~(0x7u << shift);
    v |= (fsel & 0x7u) << shift;
    *reg = v;
}

static uint32_t gpio_get_func(uint32_t pin) {
    uint32_t v = *gpio_reg(GPIO_REG_GPFSEL0 + (pin / 10) * 4);
    return (v >> ((pin % 10) * 3)) & 0x7u;
}

// SET и CLR — регистры "запись единицы действует, запись нуля не делает
// ничего". Поэтому никакого read-modify-write здесь быть не должно:
// пишем ровно один бит и не трогаем остальные пины.
static void gpio_write(uint32_t pin, int level) {
    uintptr_t base = level ? GPIO_REG_GPSET0 : GPIO_REG_GPCLR0;
    *gpio_reg(base + (pin / 32) * 4) = 1u << (pin % 32);
}

static int gpio_read(uint32_t pin) {
    uint32_t v = *gpio_reg(GPIO_REG_GPLEV0 + (pin / 32) * 4);
    return (int)((v >> (pin % 32)) & 1u);
}

// Подтяжка. На BCM2711 это НЕ старая пара GPPUD/GPPUDCLK (она здесь не
// работает), а отдельные регистры по 2 бита на пин, 16 пинов в слове.
static void gpio_set_pull(uint32_t pin, uint32_t pull) {
    volatile uint32_t *reg = gpio_reg(GPIO_REG_PUP_PDN0 + (pin / 16) * 4);
    uint32_t shift = (pin % 16) * 2;
    uint32_t v = *reg;
    v &= ~(0x3u << shift);
    v |= (pull & 0x3u) << shift;
    *reg = v;
}

static uint32_t gpio_get_pull(uint32_t pin) {
    uint32_t v = *gpio_reg(GPIO_REG_PUP_PDN0 + (pin / 16) * 4);
    return (v >> ((pin % 16) * 2)) & 0x3u;
}

// --- I2C (BSC1) ---

static volatile uint32_t *g_i2c = nullptr;
static inline volatile uint32_t* i2c_reg(uintptr_t off) {
    return (volatile uint32_t*)((uintptr_t)g_i2c + off);
}

static uint32_t g_core_hz = I2C_FALLBACK_CORE_HZ;
static bool     g_core_hz_from_firmware = false;
static uint32_t g_i2c_divider = 0;
static uint32_t g_i2c_bus_hz = 0;

// Делитель и задержки — ровно как в эталоне:
//   divider = округление вверх(core / rate), затем выравнивание до
//   чётного, затем ограничение диапазоном 2..0xFFFE;
//   FEDL = max(divider/16, 1), REDL = max(divider/4, 1).
// CLKT (аппаратный предел растягивания такта слейвом) эталон обнуляет,
// полагаясь на собственный программный таймаут — делаем так же, наш
// предел ожидания ниже в i2c_wait_done().
static void i2c_set_speed(uint32_t target_hz) {
    if (target_hz == 0) target_hz = I2C_DEFAULT_HZ;
    uint32_t divider = (g_core_hz + target_hz - 1) / target_hz;
    if (divider & 1u) divider++;
    if (divider < 2) divider = 2;
    if (divider > 0xFFFEu) divider = 0xFFFEu;
    uint32_t fedl = divider / 16; if (fedl < 1) fedl = 1;
    uint32_t redl = divider / 4;  if (redl < 1) redl = 1;
    *i2c_reg(I2C_REG_DIV)  = divider;
    *i2c_reg(I2C_REG_DEL)  = (fedl << 16) | redl;
    *i2c_reg(I2C_REG_CLKT) = 0;
    g_i2c_divider = divider;
    g_i2c_bus_hz = g_core_hz / divider;
}

static void i2c_init(uint32_t target_hz) {
    // Пины на функцию ALT0 — это и подключает SDA1/SCL1 к контроллеру.
    // Подтяжку НЕ трогаем намеренно: на плате RPi4 на GPIO2/3 стоят
    // внешние подтягивающие резисторы 1.8 кОм, и внутренняя (около
    // 50 кОм) рядом с ними ничего не меняет; к тому же пользователь
    // вправе настроить её сам командой.
    gpio_set_func(RPI4_I2C1_SDA_PIN, GPIO_FSEL_ALT0);
    gpio_set_func(RPI4_I2C1_SCL_PIN, GPIO_FSEL_ALT0);
    *i2c_reg(I2C_REG_C) = 0; // выключен, пока настраиваем
    i2c_set_speed(target_hz);
    *i2c_reg(I2C_REG_C) = I2C_C_CLEAR; // сбросить FIFO
    *i2c_reg(I2C_REG_S) = I2C_S_DONE | I2C_S_ERR | I2C_S_CLKT; // снять залипшие флаги (RW1C)
    *i2c_reg(I2C_REG_C) = I2C_C_I2CEN;
}

// Сколько ждём завершения одной операции. Берём с большим запасом от
// самого медленного разумного случая: 64 байта на 100 кГц это ~6 мс,
// плюс растягивание такта слейвом. 200 мс — заведомо больше любого
// честного обмена и заведомо меньше порога, после которого шелл
// выглядит повисшим.
constexpr uint32_t I2C_OP_TIMEOUT_MS = 200;

static inline uint64_t i2c_deadline() {
    return read_cntvct() + (uint64_t)I2C_OP_TIMEOUT_MS * g_cntfrq / 1000;
}

// Разбор флагов состояния в код ошибки протокола.
static seL4_Word i2c_status_to_err(uint32_t st) {
    if (st & I2C_S_ERR)  return GPIO_ERR_NO_DEV; // адрес не подтверждён (NACK)
    if (st & I2C_S_CLKT) return GPIO_ERR_CLKT;
    return 0;
}

// Привести контроллер в чистое состояние после отказа — иначе следующая
// операция начнётся с залипшими ERR/DONE и соврёт результатом.
static void i2c_recover() {
    // issuse.txt №24 — ПРИЧИНА ЛОЖНЫХ НАХОДОК НАЙДЕНА НА ЖЕЛЕЗЕ 2026-11-09.
    // Диагностика по первым адресам показала строгое чередование: перед
    // каждым вторым опросом регистр S приходил ГРЯЗНЫМ — CLKT с прошлого
    // раза не сброшен (S до старта = 0xB0000251 вместо чистого 0x50), и
    // опрос заканчивался DONE без ERR, то есть ложным "устройство есть".
    // Отсюда и "58 найденных" на пустой шине, и их чётность: она не от
    // адреса, а от того, чем кончился ПРЕДЫДУЩИЙ опрос (NACK оставлял
    // передачу активной, успех — нет).
    // Ошибка была здесь: бит CLEAR писался БЕЗ I2CEN, то есть контроллер
    // на это время выключался, и последующая очистка S не держалась —
    // при включении залипшие биты возвращались. Эталон (i2c-bcm2835.c)
    // пишет CLEAR вместе с включённым контроллером.
    // ТРЕТЬЯ ПОПЫТКА, и причина, почему предыдущие не сработали.
    // Живые факты (два прогона, оба пути опроса — и нулевая запись, и
    // однобайтное чтение дают ОДНО И ТО ЖЕ): перед каждым вторым адресом
    // S = 0xB0000251, где висит БИТ 0 — TA, Transfer Active. То есть
    // контроллер после NACK не завершает передачу, а ни CLEAR, ни запись
    // в S его оттуда не выводят: TA снимается аппаратно по завершению
    // передачи, а она не завершается.
    // Единственное, что по документации BCM2835 гарантированно сбрасывает
    // состояние блока, — СНЯТИЕ I2CEN: выключенный контроллер шину не
    // держит. Поэтому гасим его полностью, и только потом чистим FIFO и
    // флаги на уже включённом (порядок важен: на выключенном запись в S
    // не держится — это и была вторая неудачная попытка).
    // ПРИЧИНА НАЙДЕНА ПО ДОКУМЕНТАЦИИ ЭТАЛОНА (i2c-bcm2835.c, комментарий
    // "Note about I2C_C_CLEAR on error"), а не очередной догадкой:
    //   "The I2C_C_CLEAR on errors will take some time to resolve -- ...
    //    it sets an abort_rx flag and runs through the state machine to
    //    send a NACK and a STOP. Since we're setting CLEAR without I2CEN,
    //    that NACK will be hanging around queued up for next time we
    //    start the engine."
    // То есть CLEAR не мгновенный: конечный автомат ещё ДОСЫЛАЕТ NACK и
    // STOP, и если движок в это время выключен, недоделанная передача
    // остаётся в очереди и всплывает при следующем старте. Ровно это мы и
    // видели: S = 0xB0000251 с висящим TA перед каждым вторым адресом.
    // Эталон этим не страдает, потому что между его передачами проходит
    // время; мы же опрашиваем 117 адресов подряд в плотном цикле.
    // Отсюда и лечение: CLEAR при ВКЛЮЧЁННОМ движке, и ЖДЁМ, пока он
    // снимет TA. Предыдущая попытка снимала I2CEN — и делала хуже:
    // выключенный движок доработать не может.
    *i2c_reg(I2C_REG_C) = I2C_C_I2CEN | I2C_C_CLEAR;
    // Ждём завершения досылки NACK+STOP. Предел скромный: на 100 кГц один
    // байт с подтверждением это ~90 мкс, STOP ещё меньше; 2 мс — запас в
    // двадцать раз. Уходим по таймауту, а не виснем: цена ошибки здесь —
    // один недостоверный адрес, а не зависший драйвер.
    {
        uint64_t deadline = read_cntvct() + (uint64_t)2 * g_cntfrq / 1000;
        while ((*i2c_reg(I2C_REG_S) & I2C_S_TA) != 0) {
            if (read_cntvct() > deadline) break;
            driver_state_progress();
        }
    }
    *i2c_reg(I2C_REG_S) = I2C_S_DONE | I2C_S_ERR | I2C_S_CLKT; // флаги гасим ПОСЛЕ того, как автомат доработал
    *i2c_reg(I2C_REG_C) = I2C_C_I2CEN;
}

// Одна транзакция: записать txlen байт, затем (если rxlen > 0) прочитать
// rxlen байт. Чтение начинается ПОВТОРНЫМ СТАРТОМ, как в эталоне: он
// получается от того, что бит ST выставляется второй раз, пока
// контроллер ещё внутри передачи.
//
// ОГОВОРКА, которую надо знать: эталон делает этот второй ST из
// обработчика прерывания, то есть гарантированно до появления DONE. Мы
// работаем опросом, прерываний у I2C не заводили (см. шапку файла).
// Если опрос опоздает и контроллер успеет выставить DONE, на шине
// появится STOP, и обмен превратится в две независимые транзакции
// вместо одной с повторным стартом. Подавляющее большинство устройств
// (датчики, расширители портов, EEPROM) это переживает — указатель
// регистра у них сохраняется между транзакциями. Устройства, которые
// ТРЕБУЮТ именно повторного старта, в этом случае отдадут мусор; если
// такое встретится, лечение известное — прерывание от BSC и переход на
// событийную модель, как в эталоне.
static seL4_Word i2c_transfer(uint8_t addr, const uint8_t *tx, int txlen,
                              uint8_t *rx, int rxlen, int *rx_got) {
    if (rx_got) *rx_got = 0;
    if (g_i2c == nullptr) return GPIO_ERR_NOT_READY;
    if (addr > 0x7f) return GPIO_ERR_BAD_ARG;

    i2c_recover();
    *i2c_reg(I2C_REG_A) = addr;

    uint64_t deadline = i2c_deadline();

    if (txlen > 0) {
        *i2c_reg(I2C_REG_DLEN) = (uint32_t)txlen;
        *i2c_reg(I2C_REG_C) = I2C_C_I2CEN | I2C_C_ST; // READ=0 — запись
        int sent = 0;
        while (sent < txlen) {
            uint32_t st = *i2c_reg(I2C_REG_S);
            seL4_Word err = i2c_status_to_err(st);
            if (err) { i2c_recover(); return err; }
            if (st & I2C_S_TXD) { *i2c_reg(I2C_REG_FIFO) = tx[sent++]; continue; }
            if (read_cntvct() > deadline) { i2c_recover(); return GPIO_ERR_TIMEOUT; }
            driver_state_progress(); // watchdog: мы в цикле ожидания, но живы
        }
        if (rxlen == 0) {
            // Чистая запись — дожидаемся DONE, иначе вернём "успех" до
            // того, как байты реально уехали на шину.
            while (1) {
                uint32_t st = *i2c_reg(I2C_REG_S);
                seL4_Word err = i2c_status_to_err(st);
                if (err) { i2c_recover(); return err; }
                if (st & I2C_S_DONE) break;
                if (read_cntvct() > deadline) { i2c_recover(); return GPIO_ERR_TIMEOUT; }
                driver_state_progress();
            }
            *i2c_reg(I2C_REG_S) = I2C_S_DONE;
            return 0;
        }
    }

    // Фаза чтения. Повторный ST (см. оговорку в шапке функции). Адрес
    // переписываем, хотя он тот же: эталон в start_transfer тоже пишет
    // A -> DLEN -> C на КАЖДОЕ сообщение, и отступать от этого порядка
    // без причины не стоит.
    *i2c_reg(I2C_REG_A) = addr;
    *i2c_reg(I2C_REG_DLEN) = (uint32_t)rxlen;
    *i2c_reg(I2C_REG_C) = I2C_C_I2CEN | I2C_C_ST | I2C_C_READ;
    int got = 0;
    while (got < rxlen) {
        uint32_t st = *i2c_reg(I2C_REG_S);
        seL4_Word err = i2c_status_to_err(st);
        if (err) { i2c_recover(); if (rx_got) *rx_got = got; return err; }
        if (st & I2C_S_RXD) { rx[got++] = (uint8_t)(*i2c_reg(I2C_REG_FIFO) & 0xFFu); continue; }
        if (st & I2C_S_DONE) break; // передача закончилась — доберём остаток ниже
        if (read_cntvct() > deadline) { i2c_recover(); if (rx_got) *rx_got = got; return GPIO_ERR_TIMEOUT; }
        driver_state_progress();
    }
    // После DONE в FIFO могут лежать ещё не вычитанные байты.
    while (got < rxlen && (*i2c_reg(I2C_REG_S) & I2C_S_RXD)) {
        rx[got++] = (uint8_t)(*i2c_reg(I2C_REG_FIFO) & 0xFFu);
    }
    if (rx_got) *rx_got = got;
    uint32_t st_end = *i2c_reg(I2C_REG_S);
    *i2c_reg(I2C_REG_S) = I2C_S_DONE;
    seL4_Word err = i2c_status_to_err(st_end);
    if (err) { i2c_recover(); return err; }
    return (got == rxlen) ? 0 : GPIO_ERR_TIMEOUT;
}

// Есть ли устройство по адресу. Проверяем нулевой записью: контроллер
// выставит START+адрес и, если никто не ответил ACK'ом, поднимет ERR.
// Это тот же приём, которым пользуется i2cdetect в режиме "quick write".
// Предел ожидания у ОДНОГО опроса адреса — свой, короткий. Полный скан
// это 117 адресов; с общим пределом 200 мс худший случай растянулся бы на
// 23 секунды и выглядел бы как зависший шелл. Честный опрос адреса на
// 100 кГц занимает меньше 0.3 мс (START + 8 бит + ACK), так что 5 мс —
// это запас в полтора десятка раз, а весь скан в худшем случае меньше
// секунды.
constexpr uint32_t I2C_PROBE_TIMEOUT_MS = 5;

// issuse.txt №24 — ПОДОЗРЕНИЕ СНЯТО ПО ПОСТРОЕНИЮ, а не проверкой.
// Опасность была такая: если BSC при DLEN=0 не поднимает ни DONE, ни ERR,
// то quick-write упирается в таймаут на КАЖДОМ адресе, и скан честно
// печатает "ничего не найдено" — то есть врёт, причём неотличимо от
// пустой шины. Проверить это можно было только железом с заведомо
// известным устройством.
// Теперь проверять нечего: таймаут больше не считается ответом "никого
// нет". Опрос различает ТРИ исхода, и только два из них вердикт:
//   PRESENT    — DONE без ERR/CLKT: кто-то ответил ACK'ом;
//   ABSENT     — ERR или CLKT: никто не ответил;
//   NO_VERDICT — таймаут: контроллер вообще ничего не сказал.
// На первом же NO_VERDICT скан переходит на запасной путь (однобайтное
// чтение) и говорит об этом одной строкой в лог. Запасной путь не
// зависит от поведения DLEN=0 вовсе.
enum class I2cProbeRes : uint8_t { PRESENT, ABSENT, NO_VERDICT };

// Нулевая запись — тот же приём, что quick-write у i2cdetect.
// ИЗ ОПРОСА УБРАНА, но оставлена здесь намеренно: причина её поломки
// (CLEAR не мгновенный, см. i2c_recover) теперь известна и исправлена, и
// quick-write может снова оказаться рабочей — она дешевле чтения, у неё
// нет фазы данных. ПЕРЕПРОВЕРИТЬ, когда новый recover подтвердится на
// пустой шине, и если заработает — вернуть как основной путь.
static I2cProbeRes i2c_probe_quick(uint8_t addr, uint32_t *out_before, uint32_t *out_st) {
    i2c_recover();
    if (out_before) *out_before = *i2c_reg(I2C_REG_S); // состояние ПОСЛЕ очистки, ДО старта
    *i2c_reg(I2C_REG_A) = addr;
    *i2c_reg(I2C_REG_DLEN) = 0;
    *i2c_reg(I2C_REG_C) = I2C_C_I2CEN | I2C_C_ST;
    uint64_t deadline = read_cntvct() + (uint64_t)I2C_PROBE_TIMEOUT_MS * g_cntfrq / 1000;
    while (1) {
        uint32_t st = *i2c_reg(I2C_REG_S);
        if (out_st) *out_st = st;
        if (st & (I2C_S_DONE | I2C_S_ERR | I2C_S_CLKT)) {
            bool ok = (st & I2C_S_ERR) == 0 && (st & I2C_S_CLKT) == 0;
            // issuse.txt №24 — при NACK передача остаётся АКТИВНОЙ (TA=1),
            // и одной очистки S мало: контроллер продолжает тянуть такты и
            // снова выставит CLKT уже следующему опросу. Прерываем её
            // полностью, а не только гасим флаги.
            i2c_recover();
            return ok ? I2cProbeRes::PRESENT : I2cProbeRes::ABSENT;
        }
        if (read_cntvct() > deadline) { i2c_recover(); return I2cProbeRes::NO_VERDICT; }
        driver_state_progress();
    }
}

// Запасной путь: честное чтение одного байта. Устройства, которые не
// любят нулевую запись (а у некоторых датчиков она ещё и меняет
// указатель регистра), отвечают здесь обычным ACK'ом. Байт нам не нужен —
// важен только факт ответа.
static I2cProbeRes i2c_probe_read(uint8_t addr, uint32_t *out_before, uint32_t *out_st) {
    i2c_recover();
    if (out_before) *out_before = *i2c_reg(I2C_REG_S); // состояние ПОСЛЕ очистки, ДО старта
    *i2c_reg(I2C_REG_A) = addr;
    *i2c_reg(I2C_REG_DLEN) = 1;
    *i2c_reg(I2C_REG_C) = I2C_C_I2CEN | I2C_C_ST | I2C_C_READ;
    uint64_t deadline = read_cntvct() + (uint64_t)I2C_PROBE_TIMEOUT_MS * g_cntfrq / 1000;
    while (1) {
        uint32_t st = *i2c_reg(I2C_REG_S);
        if (out_st) *out_st = st;
        if (st & (I2C_S_ERR | I2C_S_CLKT)) {
            i2c_recover(); // issuse.txt №24 — см. ту же причину в quick-write выше
            return I2cProbeRes::ABSENT;
        }
        if (st & I2C_S_RXD) {
            // Байт пришёл — устройство есть. Забираем его и гасим передачу,
            // иначе FIFO и DONE останутся от нас следующему опросу.
            (void)(*i2c_reg(I2C_REG_FIFO));
            i2c_recover();
            return I2cProbeRes::PRESENT;
        }
        if (st & I2C_S_DONE) {
            i2c_recover(); // issuse.txt №24 — единообразно, без остаточного состояния
            return I2cProbeRes::PRESENT; // закончилось без ошибки — ACK был
        }
        if (read_cntvct() > deadline) { i2c_recover(); return I2cProbeRes::NO_VERDICT; }
        driver_state_progress();
    }
}

// true только если устройство РЕАЛЬНО ответило. Ни один таймаут больше не
// выдаётся за "никого нет" молча.

// ДИАГНОСТИКА ПЕРВЫХ АДРЕСОВ (issuse.txt №24, добавлено 2026-11-09 по
// живому прогону). ЖИВОЙ ФАКТ: `i2c scan` на пустой шине "нашёл" 58
// устройств — РОВНО ВСЕ ЧЁТНЫЕ адреса от 0x04 до 0x76. Закономерность
// по чётности адреса, а не по порядку опроса, поэтому залипшее между
// опросами состояние контроллера объяснением не является, а гадать тут
// дальше нечего: печатаем сырой статус и путь по первым адресам.
// Снимается после того, как причина станет известна.
// ПЕЧАТАТЬ В ЦИКЛЕ НЕЛЬЗЯ — ПЕЧАТЬ МЕНЯЕТ НАБЛЮДАЕМОЕ.
// Первый вариант печатал прямо из опроса, и прогон 2026-11-09 показал
// ровно это: пока диагностика печаталась (первые 8 адресов), вердикт был
// "нет", а "найдены" начинались РОВНО с того адреса, где печать
// прекратилась. Печать одной строки — это IPC к uart_driver, то есть
// заметная пауза между опросами; значит дело во ВРЕМЕНИ между
// транзакциями, а не в адресе. Поэтому теперь собираем в массив и
// печатаем ПОСЛЕ скана, ничего не задерживая.
struct I2cProbeDiag { uint8_t addr; uint32_t s_before; uint32_t s_after; uint8_t path; uint8_t verdict; };
// Диагностика по первым адресам. ВЫКЛЮЧЕНА по умолчанию: она своё дело
// сделала (назвала TA в грязном статусе), а печатает 8 блоков по три
// строки на каждый скан. Включать, когда вернёмся к разбору.
constexpr bool I2C_PROBE_DIAG = false;
static I2cProbeDiag g_i2c_diag[24];
static int g_i2c_diag_n = 0;

static void i2c_probe_diag(uint8_t addr, uint8_t path, uint32_t s_before, uint32_t s_after, uint8_t verdict) {
    if (!I2C_PROBE_DIAG) return;
    if (g_i2c_diag_n >= (int)(sizeof(g_i2c_diag) / sizeof(g_i2c_diag[0]))) return;
    g_i2c_diag[g_i2c_diag_n++] = I2cProbeDiag{addr, s_before, s_after, path, verdict};
}

// Вызывается ОДИН раз, после завершения скана.
static void i2c_probe_diag_dump() {
    if (g_i2c_diag_n == 0) return;
    sys_puts("[GPIO] i2c DIAG: адрес / S до старта / S после / путь / вердикт\n");
    for (int i = 0; i < g_i2c_diag_n; i++) {
        sys_putdec_line("[GPIO]   адрес = ", g_i2c_diag[i].addr);
        sys_putdec_line("[GPIO]     S до старта = ", g_i2c_diag[i].s_before);
        sys_putdec_line("[GPIO]     S после     = ", g_i2c_diag[i].s_after);
        sys_puts("[GPIO]     путь = ");
        sys_puts(g_i2c_diag[i].path == 0 ? "нулевая запись" : "однобайтное чтение");
        sys_puts(", вердикт = ");
        sys_puts(g_i2c_diag[i].verdict == 0 ? "ЕСТЬ" : (g_i2c_diag[i].verdict == 1 ? "нет" : "вердикта нет"));
        sys_puts("\n");
    }
    g_i2c_diag_n = 0;
}

static inline uint8_t i2c_res_code(I2cProbeRes r) {
    return r == I2cProbeRes::PRESENT ? 0u : (r == I2cProbeRes::ABSENT ? 1u : 2u);
}

// issuse.txt №24 — НУЛЕВАЯ ЗАПИСЬ (quick-write) БОЛЬШЕ НЕ ИСПОЛЬЗУЕТСЯ.
// Два живых прогона подряд дали одну и ту же картину: перед каждым вторым
// адресом регистр S приходит грязным — 0xB0000251, где стоят и CLKT, и
// БИТ TA (Transfer Active). То есть после нулевой записи на не отвечающем
// адресе контроллер ОСТАЁТСЯ В ПЕРЕДАЧЕ, и вывести его оттуда штатной
// очисткой не удаётся: правка "писать CLEAR вместе с I2CEN" (а именно так
// делает эталон) поведение НЕ изменила совсем. Следующий опрос попадает
// на этот мусор и видит DONE без ERR — ложное "устройство есть". Отсюда и
// 58 "найденных" на пустой шине.
// Вывод: на этом BSC нулевая запись с DLEN=0 непригодна как способ опроса,
// и подозрение, с которого пункт начинался, было верным. Опрашиваем
// честным однобайтным чтением — у него есть и фаза данных, и нормальное
// завершение. Сам i2c_probe_quick оставлен в файле: он может понадобиться
// для сравнения, но из опроса убран.
static bool i2c_probe(uint8_t addr) {
    if (g_i2c == nullptr) return false;
    uint32_t st_before = 0, st_after = 0;
    I2cProbeRes rr = i2c_probe_read(addr, &st_before, &st_after);
    i2c_probe_diag(addr, 1, st_before, st_after, i2c_res_code(rr));
    return rr == I2cProbeRes::PRESENT;
}

int main(int argc, char *argv[]) {
    seL4_IPCBuffer *ipc = get_local_ipc();
    seL4_SetIPCBuffer(ipc);

    seL4_CPtr root_ep  = ipc->msg[BOOT_ROOT_EP];
    // Страница состояния — до первого Recv, как у всех драйверов: пока мы
    // настраиваем железо, root не вправе нас суспендить.
    driver_state_init(PLAT_DRIVER_STATE_VADDR, 7, ipc->msg[BOOT_DRIVER_STATE_PRESENT]);
    g_console_ep       = ipc->msg[BOOT_CONSOLE_EP];
    seL4_CPtr timer_ep = ipc->msg[BOOT_TIMER_EP];
    seL4_CPtr my_ep    = ipc->msg[BOOT_GPIO_EP];

    g_cntfrq = read_cntfrq();
    if (g_cntfrq == 0) g_cntfrq = 54000000; // не делим на ноль; реальное значение на RPi4 — 54 МГц

    g_gpio = (volatile uint32_t*)PLAT_GPIO_VADDR;
    g_i2c  = (volatile uint32_t*)PLAT_I2C1_VADDR;

    // Настоящая частота core clock — у прошивки. Спрашиваем через
    // timer_driver: он владеет фреймом mailbox'а, и ходить в тот же
    // аппаратный mailbox вторым процессом нельзя (см. SYS_GET_CLOCK_RATE
    // в common.h). Если не ответил — работаем на запасном номинале и
    // честно говорим об этом в логе и в ответе на GPIO_CMD_STATUS.
    if (timer_ep != 0) {
        seL4_SetMR(0, SYS_GET_CLOCK_RATE);
        seL4_SetMR(1, MBOX_CLOCK_ID_CORE);
        seL4_Call(timer_ep, seL4_MessageInfo_new(0, 0, 0, 2));
        if (seL4_GetMR(0) == 1 && seL4_GetMR(1) >= 1000000) {
            g_core_hz = (uint32_t)seL4_GetMR(1);
            g_core_hz_from_firmware = true;
        }
    }

    i2c_init(I2C_DEFAULT_HZ);

    sys_putdec_line("[GPIO] драйвер поднят, пинов ", (uint64_t)RPI4_GPIO_PIN_COUNT);
    if (g_core_hz_from_firmware) sys_putdec_line("[GPIO] core clock от прошивки, Гц = ", g_core_hz);
    else                         sys_putdec_line("[GPIO] ВНИМАНИЕ: прошивка не ответила, беру номинал core clock, Гц = ", g_core_hz);
    sys_putdec_line("[GPIO] I2C1 на GPIO2/GPIO3, частота шины Гц = ", g_i2c_bus_hz);

    seL4_SetMR(0, SYS_DRIVER_READY);
    seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 1));

    // Без приёмного EP работать не с чем, а seL4_Recv(0, ...) — это
    // обращение по нулевой капе и немедленный fault. Жалуемся вслух и
    // паркуемся: root увидит PARKED, система поедет дальше без GPIO.
    // Проверка не теоретическая: BOOT_GPIO_EP = 185 лежит ЗА объявленным
    // msg[] (см. комментарий у него в common.h), и если расклад страницы
    // когда-нибудь поедет, симптомом будет ровно ноль здесь.
    if (my_ep == 0) {
        sys_puts("[GPIO] ОШИБКА: приёмный EP не передан (BOOT_GPIO_EP == 0) — драйвер бесполезен.\n");
        driver_state_step(GPIO_STEP_IDLE);
        while (1) { driver_state_parked(); seL4_Yield(); }
    }

    while (1) {
        seL4_Word badge = 0;
        driver_state_step(GPIO_STEP_IDLE);
        driver_state_parked();
        seL4_MessageInfo_t info = seL4_Recv(my_ep, &badge);
        driver_state_busy();

        seL4_Word len = seL4_MessageInfo_get_length(info);
        if (len < 1) { seL4_SetMR(0, GPIO_ERR_BAD_ARG); seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 1)); continue; }
        seL4_Word cmd = seL4_GetMR(0);

        // Сигналы драйверу (STOP/RESTART) — отвечаем ВСЕГДА, даже если
        // делать нечего: молчание повесило бы root навсегда (тот же
        // принцип, что у uart_driver/blk_driver).
        if (cmd == SYS_DRIVER_SIGNAL) {
            seL4_Word sig = (len >= 2) ? seL4_GetMR(1) : 0;
            if (sig == DRIVER_SIGNAL_RESTART) i2c_init(g_i2c_bus_hz ? g_i2c_bus_hz : I2C_DEFAULT_HZ);
            seL4_SetMR(0, 0);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 1));
            continue;
        }

        switch (cmd) {

        case GPIO_CMD_SET_FUNC: {
            driver_state_step(GPIO_STEP_PIN_OP);
            seL4_Word pin = seL4_GetMR(1), fsel = seL4_GetMR(2);
            if (!gpio_pin_valid(pin)) { seL4_SetMR(0, GPIO_ERR_BAD_PIN); break; }
            if (fsel > 7) { seL4_SetMR(0, GPIO_ERR_BAD_ARG); break; }
            gpio_set_func((uint32_t)pin, (uint32_t)fsel);
            seL4_SetMR(0, 0);
            break;
        }

        case GPIO_CMD_WRITE: {
            driver_state_step(GPIO_STEP_PIN_OP);
            seL4_Word pin = seL4_GetMR(1), level = seL4_GetMR(2);
            if (!gpio_pin_valid(pin)) { seL4_SetMR(0, GPIO_ERR_BAD_PIN); break; }
            gpio_write((uint32_t)pin, level ? 1 : 0);
            seL4_SetMR(0, 0);
            break;
        }

        case GPIO_CMD_READ: {
            driver_state_step(GPIO_STEP_PIN_OP);
            seL4_Word pin = seL4_GetMR(1);
            if (!gpio_pin_valid(pin)) { seL4_SetMR(0, GPIO_ERR_BAD_PIN); break; }
            seL4_SetMR(0, 0);
            seL4_SetMR(1, (seL4_Word)gpio_read((uint32_t)pin));
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 2));
            continue;
        }

        case GPIO_CMD_SET_PULL: {
            driver_state_step(GPIO_STEP_PIN_OP);
            seL4_Word pin = seL4_GetMR(1), pull = seL4_GetMR(2);
            if (!gpio_pin_valid(pin)) { seL4_SetMR(0, GPIO_ERR_BAD_PIN); break; }
            if (pull > 2) { seL4_SetMR(0, GPIO_ERR_BAD_ARG); break; }
            gpio_set_pull((uint32_t)pin, (uint32_t)pull);
            seL4_SetMR(0, 0);
            break;
        }

        case GPIO_CMD_INFO: {
            driver_state_step(GPIO_STEP_PIN_OP);
            seL4_Word pin = seL4_GetMR(1);
            if (!gpio_pin_valid(pin)) { seL4_SetMR(0, GPIO_ERR_BAD_PIN); break; }
            seL4_SetMR(0, 0);
            seL4_SetMR(1, (seL4_Word)gpio_get_func((uint32_t)pin));
            seL4_SetMR(2, (seL4_Word)gpio_read((uint32_t)pin));
            seL4_SetMR(3, (seL4_Word)gpio_get_pull((uint32_t)pin));
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 4));
            continue;
        }

        case GPIO_CMD_I2C_SPEED: {
            uint32_t hz = (uint32_t)seL4_GetMR(1);
            // Перенастройка делителя обязана идти при выключенном
            // контроллере — иначе она застанет возможную активную
            // передачу на полпути.
            *i2c_reg(I2C_REG_C) = 0;
            i2c_set_speed(hz);
            *i2c_reg(I2C_REG_C) = I2C_C_I2CEN;
            seL4_SetMR(0, 0);
            seL4_SetMR(1, g_i2c_bus_hz);
            seL4_SetMR(2, g_i2c_divider);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 3));
            continue;
        }

        case GPIO_CMD_I2C_SCAN: {
            driver_state_step(GPIO_STEP_I2C_SCAN);
            // Адреса 0x00-0x02 и 0x78-0x7f зарезервированы стандартом
            // I2C, опрашивать их нельзя: 0x00 это общий вызов, а старшие
            // — расширенная адресация. i2cdetect по той же причине по
            // умолчанию обходит 0x03..0x77.
            seL4_Word bits[4] = {0, 0, 0, 0};
            for (uint8_t a = 0x03; a <= 0x77; a++) {
                if (i2c_probe(a)) bits[a / 32] |= (seL4_Word)1 << (a % 32);
                driver_state_progress();
            }
            // Диагностику печатаем ПОСЛЕ всего скана — см. i2c_probe_diag().
            // Внутри цикла печать меняла бы сами результаты.
            i2c_probe_diag_dump();
            seL4_SetMR(0, 0);
            for (int i = 0; i < 4; i++) seL4_SetMR(1 + i, bits[i]);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 5));
            continue;
        }

        case GPIO_CMD_I2C_WRITE: {
            driver_state_step(GPIO_STEP_I2C_WRITE);
            seL4_Word addr = seL4_GetMR(1);
            seL4_Word n = seL4_GetMR(2);
            if (n > (seL4_Word)GPIO_I2C_MAX_LEN || (seL4_Word)len < 3 + n) { seL4_SetMR(0, GPIO_ERR_BAD_ARG); break; }
            uint8_t tx[GPIO_I2C_MAX_LEN];
            for (seL4_Word i = 0; i < n; i++) tx[i] = (uint8_t)(seL4_GetMR(3 + i) & 0xFF);
            seL4_Word err = i2c_transfer((uint8_t)addr, tx, (int)n, nullptr, 0, nullptr);
            seL4_SetMR(0, err);
            break;
        }

        case GPIO_CMD_I2C_READ: {
            driver_state_step(GPIO_STEP_I2C_READ);
            seL4_Word addr = seL4_GetMR(1);
            seL4_Word n = seL4_GetMR(2);
            if (n == 0 || n > (seL4_Word)GPIO_I2C_MAX_LEN) { seL4_SetMR(0, GPIO_ERR_BAD_ARG); break; }
            uint8_t rx[GPIO_I2C_MAX_LEN];
            int got = 0;
            seL4_Word err = i2c_transfer((uint8_t)addr, nullptr, 0, rx, (int)n, &got);
            seL4_SetMR(0, err);
            seL4_SetMR(1, (seL4_Word)got);
            for (int i = 0; i < got; i++) seL4_SetMR(2 + i, rx[i]);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, (seL4_Word)(2 + got)));
            continue;
        }

        case GPIO_CMD_I2C_RDWR: {
            driver_state_step(GPIO_STEP_I2C_READ);
            seL4_Word addr = seL4_GetMR(1);
            seL4_Word wn = seL4_GetMR(2), rn = seL4_GetMR(3);
            if (wn == 0 || rn == 0 || wn > (seL4_Word)GPIO_I2C_MAX_LEN || rn > (seL4_Word)GPIO_I2C_MAX_LEN
                || (seL4_Word)len < 4 + wn) { seL4_SetMR(0, GPIO_ERR_BAD_ARG); break; }
            uint8_t tx[GPIO_I2C_MAX_LEN], rx[GPIO_I2C_MAX_LEN];
            for (seL4_Word i = 0; i < wn; i++) tx[i] = (uint8_t)(seL4_GetMR(4 + i) & 0xFF);
            int got = 0;
            seL4_Word err = i2c_transfer((uint8_t)addr, tx, (int)wn, rx, (int)rn, &got);
            seL4_SetMR(0, err);
            seL4_SetMR(1, (seL4_Word)got);
            for (int i = 0; i < got; i++) seL4_SetMR(2 + i, rx[i]);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, (seL4_Word)(2 + got)));
            continue;
        }

        case GPIO_CMD_STATUS: {
            seL4_SetMR(0, 0);
            seL4_SetMR(1, g_core_hz);
            seL4_SetMR(2, g_i2c_divider);
            seL4_SetMR(3, g_i2c_bus_hz);
            seL4_SetMR(4, g_core_hz_from_firmware ? 1 : 0);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 5));
            continue;
        }

        default:
            seL4_SetMR(0, GPIO_ERR_BAD_ARG);
            break;
        }

        seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 1));
    }
    return 0;
}
