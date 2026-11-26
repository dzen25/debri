#pragma once
// ============================================================================
// ВНЕСЕНИЕ ОТКАЗОВ (fault injection) — ТОЛЬКО В ОТДЕЛЬНОЙ СБОРКЕ
// ============================================================================
// ЗАЧЕМ. Пути восстановления в системе написаны (обрыв SDIO, переэнумерация
// USB, респавн драйвера, возврат памяти), но исполняются они редко и обычно
// лишь когда железо соизволит сломаться само. Непроверенный путь
// восстановления — это путь, которого, считай, нет.
//
// ПОЧЕМУ ЭТО НЕ ЖИВЁТ В РАБОЧЕМ ОБРАЗЕ, А НЕ "ЖИВЁТ ЗА КАЛИТКОЙ".
// Рассматривались оба варианта. Решающих довода два:
//   1. примитив сильнее своей охраны. "Сорвать ожидание железа" и
//      "подменить ответ драйвера" позволяют заставить драйвер соврать
//      root'у. Калитка уровня полномочий охраняла бы нечто более мощное,
//      чем она сама, а дыры ровно в таких калитках (бейдж, носитель,
//      прокси-путь) аудит цепочки полномочий в этом проекте уже находил;
//   2. канал взвода — общая страница состояния драйверов, отображённая
//      ВСЕМ драйверам с seL4_AllRights. Значит один скомпрометированный
//      драйвер смог бы взвести отказ в чужом. При сборке без флага такого
//      пути не существует: ни кода, ни строк, ни обработчика вызова.
//
// ЧЕМ ЗАЩИЩЕНО ОТ МОЕЙ ЖЕ ЗАБЫВЧИВОСТИ (это важнее, чем сам #ifdef):
//   * build_and_sign.sh ОТКАЗЫВАЕТСЯ подписывать образ, собранный с флагом,
//     и отдельно проверяет САМ АРТЕФАКТ на маркер ниже. Прецедент прямой:
//     WATCHDOG_AUTO_REBOOT_ENABLED остался false "на время JTAG" и забылся
//     на месяцы;
//   * сборка с отказами живёт в ОТДЕЛЬНОМ каталоге build-rpi4-fault и
//     заливается только в ОЗУ по JTAG. На карту она попасть не может:
//     U-Boot проверяет подпись FIT, а подписать её нечем;
//   * при загрузке такой образ печатает FAULT_BUILD_BANNER, и харнесс
//     ОБЯЗАН требовать этот баннер перед взводом, а регрессию на нём
//     запускать отказываться. Урок 2026-11-26: "режим writesd" полсотни
//     обрывов не включался, потому что никто не спросил систему, что она
//     на самом деле делает.
//
// ОДНОРАЗОВОСТЬ. Сработавший отказ взводится заново явной командой. Иначе
// взведённый и забытый отказ превратился бы в "плата иногда чудит" — самый
// дорогой вид дефекта.
#include <sel4/sel4.h>
#include "common.h"

// Точки врезки. Все они — УЖЕ СУЩЕСТВУЮЩИЕ функции ожидания железа,
// возвращающие bool; отказ выглядит для драйвера ровно как настоящий
// таймаут, то есть путь восстановления идёт не "по-особому".
enum FaultSite : seL4_Word {
    FAULT_SITE_NONE     = 0,
    FAULT_SITE_SD_CMD   = 1,  // blk_driver: emmc_wait_cmd_ready
    FAULT_SITE_SD_DAT   = 2,  // blk_driver: emmc_wait_dat_ready
    FAULT_SITE_SD_IRPT  = 3,  // blk_driver: emmc_wait_irpt_bit
    FAULT_SITE_USB_CMD  = 4,  // usb_driver: wait_command_completion
    FAULT_SITE_USB_XFER = 5,  // usb_driver: wait_transfer_completion
    FAULT_SITE_MAX      = 6
};

static inline const char *fault_site_name(seL4_Word site)
{
    switch (site) {
        case FAULT_SITE_SD_CMD:   return "sd-cmd";
        case FAULT_SITE_SD_DAT:   return "sd-dat";
        case FAULT_SITE_SD_IRPT:  return "sd-irpt";
        case FAULT_SITE_USB_CMD:  return "usb-cmd";
        case FAULT_SITE_USB_XFER: return "usb-xfer";
        default:                  return "нет";
    }
}

// РАЗДЕЛЕНИЕ НА ДВЕ ЧАСТИ. root'у нужны только имена точек и раскладка
// слова; драйверная часть ниже тянет driver_state.h и sys_client.h, а в
// root'е это лишние статики и риск столкновения имён. Поэтому main.cpp
// определяет PSYCH_FAULT_ROOT_ONLY перед включением.
#ifdef PSYCH_FAULT_INJECT

// Маркер сборки. Ищется машинно в подписываемом артефакте — именно он, а не
// флаг сборки, служит доказательством, что в рабочий образ ничего не
// просочилось (спрашиваем результат, а не свою же команду сборки).
#define FAULT_BUILD_BANNER "[FAULT] ОБРАЗ С ВНЕСЕНИЕМ ОТКАЗОВ — НЕ ДЛЯ КАРТЫ\n"
#define FAULT_FIRED_MARKER "[FAULT] сработало: "

#endif  // PSYCH_FAULT_INJECT (общая часть)

#if defined(PSYCH_FAULT_INJECT) && !defined(PSYCH_FAULT_ROOT_ONLY)

#include "driver_state.h"

// ПЕЧАТЬ ПРИХОДИТ СНАРУЖИ, функцией. Прямое включение sys_client.h здесь
// ломает сборку: он сам делает #include "h/common.h", что из каталога h/
// не разрешается, да и у blk_driver своя sys_puts, объявленная НИЖЕ места,
// где включается этот файл. Указатель снимает оба вопроса и заодно не
// навязывает драйверу чужой способ печати.
typedef void (*FaultPutsFn)(seL4_CPtr, const char *);
static seL4_CPtr   g_fault_console = 0;
static FaultPutsFn g_fault_puts    = nullptr;

// Вызывается один раз, ПОСЛЕ driver_state_init(): без слота механизм молча
// мёртв, и это правильно — взводить отказ в драйвере, которого root не
// видит, значило бы вносить отказ, о котором никто не узнает.
// Печать 64-битного значения своими силами: у blk_driver и usb_driver разные
// помощники печати, и тащить их сюда значило бы привязать заголовок к
// конкретному драйверу.
static inline void fault_put_hex(seL4_Word v)
{
    if (!g_fault_console || !g_fault_puts) return;
    char buf[19]; const char *hx = "0123456789ABCDEF";
    buf[0] = '0'; buf[1] = 'x';
    for (int i = 0; i < 16; i++) buf[2 + i] = hx[(v >> ((15 - i) * 4)) & 0xF];
    buf[18] = '\0';
    g_fault_puts(g_fault_console, buf);
}

// БАННЕР ЗДЕСЬ НЕ ПЕЧАТАЕТСЯ. Печать — это IPC-вызов, который пакует строку
// ПО БАЙТУ НА СЛОВО msg[], а драйвер читает boot-параметры из того же
// буфера ПОСЛЕ этой точки (в usb_driver — ещё двадцать пять штук). Индексы
// у них 100+, то есть 83-байтный баннер до них не доставал, но держать
// печать внутри зоны чтения boot-параметров — значит оставить мину на
// случай, когда строка станет длиннее или параметр переедет ниже. Баннер
// печатает шелл, у него это происходит заведомо после разбора параметров.
static inline void fault_inject_init(seL4_CPtr console_ep, FaultPutsFn puts_fn)
{
    g_fault_console = console_ep;
    g_fault_puts    = puts_fn;
}

// Диагностика состояния — ОТДЕЛЬНЫМ вызовом, который ставится ПОСЛЕ зоны
// чтения boot-параметров. Печатает сырое слово: мусор в нём виден глазом, а
// не выводится из поведения.
static inline void fault_inject_report(const char *who)
{
    if (!g_fault_console || !g_fault_puts) return;
    g_fault_puts(g_fault_console, FAULT_BUILD_BANNER);
    g_fault_puts(g_fault_console, "[FAULT] ");
    g_fault_puts(g_fault_console, who);
    g_fault_puts(g_fault_console, ": слово взвода = ");
    fault_put_hex(g_driver_state_slot ? g_driver_state_slot[DRIVER_STATE_WORD_FAULT] : 0);
    g_fault_puts(g_fault_console, g_driver_state_slot ? "\n" : " (слота нет)\n");
}

// СОСТОЯНИЕ ВЗВОДА КЭШИРУЕТСЯ, И ЭТО НЕ ОПТИМИЗАЦИЯ.
//
// Первая версия читала слово из общей страницы НА КАЖДЫЙ вызов, то есть
// внутри циклов ожидания xHCI. Образ с отказами после этого вставал на
// bring-up'е USB два раза из двух: uart/timer/net сообщали о готовности, а
// usb_driver — нет, и через 18 с сторож перезагружал плату; cpu0 при этом
// НЕ ОСТАНАВЛИВАЛСЯ по JTAG, то есть это ровно подпись стопора PCIe
// (issuse.txt №9). В самом коде этот капкан описан у создания страницы:
// доступ к ней "вставал за зависшей транзакцией xHCI, унося за собой
// большой замок ядра и всю плату". Горячий путь ожидания xHCI — последнее
// место, куда стоит добавлять обращение к памяти за пределами кэша.
//
// Поэтому: в горячем пути — только регистры. Страница читается в
// БЕЗОПАСНОЙ точке (главный цикл драйвера, сразу после seL4_Recv, где
// никакой транзакции железа в полёте нет) через fault_refresh().
// Следствие для оператора: взвод вступает в силу со следующей команды
// драйверу, а не мгновенно. Для кампании это ничего не меняет — отказ всё
// равно вносится в ту операцию, которую попросили.
static seL4_Word g_fault_site = 0;
static seL4_Word g_fault_left = 0;

// ЧТЕНИЕ страницы — только здесь (безопасная точка). ЗАПИСЬ признака
// "сработало" — сразу в fault_tick(), и вот почему: сначала я отложил и её
// до следующей итерации цикла, но итерация наступает только когда к
// драйверу придёт НОВАЯ команда. Проверка механизма это и поймала —
// `fault status` сразу после срабатывания показывал "взведено", хотя отказ
// уже отработал. Для записи опасности нет: blk_driver и так дёргает это же
// слово страницы на каждой реальной операции (DRIVER_STATE_WORD_IO).
static inline void fault_refresh(void)
{
    if (!g_driver_state_slot) return;
    seL4_Word w = g_driver_state_slot[DRIVER_STATE_WORD_FAULT];
    if ((w & FAULT_W_MAGIC_MASK) != FAULT_W_MAGIC || (w & FAULT_W_FIRED)) {
        g_fault_site = 0; g_fault_left = 0;
        return;
    }
    g_fault_site = (w >> FAULT_W_SITE_SHIFT) & FAULT_W_SITE_MASK;
    g_fault_left = w & FAULT_W_COUNT_MASK;
}

// true => изобразить отказ ПРЯМО СЕЙЧАС. Ни одного обращения к общей
// странице: только локальные переменные (см. длинный комментарий выше).
static inline bool fault_tick(seL4_Word site)
{
    if (g_fault_site != site || g_fault_left == 0) return false;
    g_fault_left--;
    if (g_fault_left > 0) return false;
    if (g_driver_state_slot) {
        g_driver_state_slot[DRIVER_STATE_WORD_FAULT] =
            FAULT_W_MAGIC | FAULT_W_FIRED | ((site & FAULT_W_SITE_MASK) << FAULT_W_SITE_SHIFT);
    }
    g_fault_site = 0;
    if (g_fault_console && g_fault_puts) {
        g_fault_puts(g_fault_console, FAULT_FIRED_MARKER);
        g_fault_puts(g_fault_console, fault_site_name(site));
        g_fault_puts(g_fault_console, " — дальше драйвер видит обычный таймаут\n");
    }
    return true;
}

#elif !defined(PSYCH_FAULT_ROOT_ONLY)
// Рабочая сборка: врезки превращаются в ничто. Вызовы в драйверах оставлены
// БЕЗ #ifdef сознательно — чтобы точку врезки нельзя было потерять при
// правке функции; компилятор убирает их целиком, а отсутствие в образе
// доказывается проверкой артефакта в build_and_sign.sh.
static inline void fault_inject_init(seL4_CPtr, void (*)(seL4_CPtr, const char *)) {}
static inline void fault_inject_report(const char *) {}
static inline void fault_refresh(void) {}
static inline bool fault_tick(seL4_Word) { return false; }

#endif
