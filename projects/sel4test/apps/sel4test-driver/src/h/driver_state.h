#pragma once
// h/driver_state.h — сторона ДРАЙВЕРА для общей страницы состояния
// (issuse.txt №74, часть "б" — адаптивный перенос драйверов между ядрами;
// полный проект механизма — в situation.txt).
//
// Зачем: seL4_TCB_Suspend() над потоком, который прямо сейчас реально
// исполняется на ДРУГОМ ядре, уходит в remoteTCBStall() -> ipi_wait() —
// синхронный барьер БЕЗ таймаута, вешающий root навсегда (hw-подтверждено
// JTAG'ом, issuse.txt №73). Пока драйверы были заперты на ядре 0, вопрос не
// вставал; теперь они переносятся, и root'у нужен способ УЗНАТЬ, что
// драйвер сейчас стоит в своём главном seL4_Recv (значит не исполняется
// нигде) — не спрашивая его по IPC, потому что зависший драйвер на IPC уже
// не ответит, а seL4_Call к нему повесит root ровно так же.
//
// Отсюда: одно слово в общей некэшируемой странице. Драйвер помечает
// PARKED непосредственно ПЕРЕД seL4_Recv и BUSY сразу ПОСЛЕ него — root
// читает обычной инструкцией загрузки, без единого syscall'а.
//
// Стоимость на драйвер — ровно две записи в MMIO-подобную память на каждую
// итерацию главного цикла; на фоне самого seL4_Recv (полноценный syscall с
// переключением контекста) не значима.
#include <sel4/sel4.h>
#include <stdint.h>
#include "common.h" // относительно ЭТОГО файла (h/), не относительно src/ — см. gcc "" -include

// Указатель на СВОЙ слот. nullptr, если root страницу не дал (старый
// вызывающий, не-драйвер, или сборка, где механизм выключен) — тогда все
// функции ниже молча ничего не делают, и root просто считает такой драйвер
// "состояние неизвестно" (см. driver_state_slot()/main.cpp).
static volatile seL4_Word *g_driver_state_slot = nullptr;

// Вызывается один раз при старте драйвера, ПОСЛЕ чтения boot-параметров.
// page_vaddr — PLAT_DRIVER_STATE_VADDR (драйверы 1-5) или
// PLAT_DRIVER_STATE_USB_VADDR (usb_driver); present — msg[
// BOOT_DRIVER_STATE_PRESENT] из своего же IPC-буфера.
static inline void driver_state_init(uintptr_t page_vaddr, seL4_Word is_driver, seL4_Word present)
{
    if (!present || is_driver == 0 || is_driver > 6) {
        g_driver_state_slot = nullptr;
        return;
    }
    g_driver_state_slot = (volatile seL4_Word *)(page_vaddr + (uintptr_t)is_driver * DRIVER_STATE_SLOT_STRIDE);
    g_driver_state_slot[DRIVER_STATE_WORD_PROGRESS] = 0;
    g_driver_state_slot[DRIVER_STATE_WORD_STEP] = 0;
    // Обязательно: после аварийного пересоздания драйвера в странице
    // осталось бы значение от прошлой жизни процесса, и root полез бы за
    // капой в пустой слот — ровно тот дефект, из-за которого слово и
    // появилось (см. common.h/DRIVER_STATE_WORD_REPLY_HELD).
    g_driver_state_slot[DRIVER_STATE_WORD_REPLY_HELD] = 0;
    // Стартуем как BUSY: bring-up драйвера — это как раз тот случай, когда
    // трогать его Suspend'ом нельзя, а до первого seL4_Recv может пройти
    // немало времени (xHCI/EMMC/SDIO инициализация).
    *g_driver_state_slot = DRIVER_STATE_BUSY;
}

// Ставится НЕПОСРЕДСТВЕННО перед главным seL4_Recv.
static inline void driver_state_parked(void)
{
    if (g_driver_state_slot) *g_driver_state_slot = DRIVER_STATE_PARKED;
}

// Ставится СРАЗУ после возврата из главного seL4_Recv, ДО любых ветвлений
// и `continue` — иначе быстрые пути (heartbeat-тик и т.п.) оставляли бы
// драйвер вечно "припаркованным" и в момент реальной работы тоже.
static inline void driver_state_busy(void)
{
    if (g_driver_state_slot) *g_driver_state_slot = DRIVER_STATE_BUSY;
}

// --- Пошаговый прогресс (см. common.h/UsbStep и "зачем" у
// ROOT_WATCHDOG_TICK_BADGE). Объявить шаг ПЕРЕД входом в него;
// driver_state_progress() дёргать внутри длинных циклов ожидания.
//
// ПРО АТРИБУТЫ ПАМЯТИ (важно, 2026-11-08). Эта страница мапится
// КЭШИРУЕМО с обеих сторон (см. g_driver_state_frame в main.cpp и
// issuse.txt №41). Раньше она была "некэшируемой", что в этом ядре seL4
// означает DEVICE_nGnRnE — строгий порядок относительно устройств; из-за
// этого запись счётчика прогресса вставала за зависшей транзакцией xHCI и
// уносила за собой большой замок ядра вместе со всей платой.
// Барьеры здесь по-прежнему НЕ нужны, и вот почему:
//   * согласованность кэшей между ядрами аппаратная (NORMAL +
//     inner-shareable при SMP), так что обычная запись становится видна
//     другому ядру сама, без обслуживания кэша;
//   * единственное место, где важен ПОРЯДОК, — driver_state_parked()
//     перед seL4_Recv: root не должен счесть драйвер припаркованным
//     раньше времени. Но между этой записью и Recv драйвер не трогает
//     железо вовсе, так что суспенд в этом промежутке безопасен — ровно
//     поэтому PARKED и ставится непосредственно перед Recv. При
//     DEVICE-отображении этот промежуток существовал точно так же;
//   * рассогласование STEP и PROGRESS (root увидел новый счётчик со
//     старым именем шага) стоит неверного ИМЕНИ шага в одной строке
//     лога — на решения watchdog'а не влияет, он смотрит на счётчик.
//
// Разница между "занят" и "завис" не выводится из одного лишь факта
// молчания: легитимная операция с железом может занимать секунды, а
// сигнал живости драйвер шлёт, только вернувшись в свой Recv. Растущий
// счётчик — это "я в цикле ожидания, но я жив и дойду до своего
// таймаута"; замерший счётчик — "ядро физически не исполняет мой код"
// (аппаратный стопор шины, тот самый класс, что не берёт даже JTAG). ---
static inline void driver_state_progress(void)
{
    if (g_driver_state_slot) g_driver_state_slot[DRIVER_STATE_WORD_PROGRESS]++;
}

// Отметить РЕАЛЬНУЮ операцию с носителем (см.
// common.h/DRIVER_STATE_WORD_IO). Ставить в единых точках, через которые
// проходят чтение и запись, — не в циклах ожидания и не в главном цикле.
static inline void driver_state_io_tick(void)
{
    if (g_driver_state_slot) g_driver_state_slot[DRIVER_STATE_WORD_IO]++;
}

// Просил ли root не трогать железо (см. common.h/DRIVER_STATE_WORD_FREEZE).
static inline bool driver_state_freeze_requested(void)
{
    if (!g_driver_state_slot) return false;
    return g_driver_state_slot[DRIVER_STATE_WORD_FREEZE] != 0;
}

// Признак "держу отложенную reply-капу клиента" (см.
// common.h/DRIVER_STATE_WORD_REPLY_HELD). Ставить сразу после
// seL4_CNode_SaveCaller(), снимать там же, где капа удаляется из слота —
// иначе root сочтёт, что спасать кого-то надо, когда спасать некого.
static inline void driver_state_reply_held(bool held)
{
    if (g_driver_state_slot) g_driver_state_slot[DRIVER_STATE_WORD_REPLY_HELD] = held ? 1 : 0;
}

// Признак СНЯТ не нами? Значит капу забрал root, спасая умершего клиента
// (см. main.cpp, rescue_slot), и ответить нам уже нечем.
//
// issuse.txt №82: до этой проверки драйвер досчитывал команду и всё равно
// звал seL4_Send на опустевший слот. Ядро вызов отвергало — данные целы,
// драйвер жив, — но печатало на консоль
//   "Attempted to invoke a null cap #27"
// от имени драйвера. Строка пугающая и легко принимается за дефект
// хранилища; при разборе зависания она сбивает с пути.
//
// Признак читаем, а не пробуем слот: "есть ли капа в слоте" отдельным
// вызовом в seL4 не спросить, а лишний Move/Delete ради проверки — это и
// есть то самое предупреждение ядра, только в другом месте.
static inline bool driver_state_reply_still_held(void)
{
    if (!g_driver_state_slot) return true; // страницы нет — ведём себя как раньше
    return g_driver_state_slot[DRIVER_STATE_WORD_REPLY_HELD] != 0;
}

// pid умершего клиента, о котором сообщил root (0 = никого).
static inline seL4_Word driver_state_dead_client(void)
{
    if (!g_driver_state_slot) return 0;
    return g_driver_state_slot[DRIVER_STATE_WORD_DEAD_CLIENT];
}
// Снять метку: звонящий с этим pid жив, значит метка относилась к прошлому
// владельцу номера (см. common.h/DRIVER_STATE_WORD_DEAD_CLIENT).
static inline void driver_state_clear_dead_client(void)
{
    if (g_driver_state_slot) g_driver_state_slot[DRIVER_STATE_WORD_DEAD_CLIENT] = 0;
}

static inline void driver_state_step(seL4_Word step)
{
    if (!g_driver_state_slot) return;
    g_driver_state_slot[DRIVER_STATE_WORD_STEP] = step;
    g_driver_state_slot[DRIVER_STATE_WORD_PROGRESS]++;
}

// Текущий шаг — чтобы вложенный помощник мог объявить СВОЙ шаг и вернуть
// шаг вызывающего. Без этого вызывающий, объявивший, скажем, "чтение
// дескриптора", после возврата из помощника оставался бы помечен шагом
// помощника, и watchdog в логе называл бы не ту операцию.
static inline seL4_Word driver_state_step_get(void)
{
    if (!g_driver_state_slot) return 0;
    return g_driver_state_slot[DRIVER_STATE_WORD_STEP];
}
