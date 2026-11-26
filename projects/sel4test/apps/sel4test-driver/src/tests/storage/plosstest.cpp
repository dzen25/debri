#include "h/sys_client.h"

// plosstest — внезапное отключение питания под записью (просьба
// пользователя 2026-11-26).
//
// ЧТО ИМЕННО ПРОВЕРЯЕТСЯ, И ПОЧЕМУ ИМЕННО ЭТО. exFAT журнала не имеет,
// поэтому «ничего не потерять» при обрыве невозможно в принципе, и обещать
// это бессмысленно. Проверяемый инвариант другой и он точный:
//
//     КАЖДЫЙ БЛОК ВНУТРИ ДЛИНЫ, ДОШЕДШЕЙ ДО ДИСКА, ОБЯЗАН БЫТЬ ЦЕЛЫМ.
//
// Данные за этой длиной невидимы по построению (длина в записи каталога
// обновляется ПОСЛЕ записи данных, см. порядок в exfat_append_file), и их
// потеря при обрыве — ожидаемая цена. А вот мусор ВНУТРИ длины означал бы,
// что через файл читается чужое содержимое — это отказ.
//
// ФОРМАТ БЛОКА (512 Б, равен сектору — чтобы «надорванный» блок был виден):
//   "PLOSS" + номер блока (8 цифр) + заполнитель из номера + сумма (8 цифр).
// Номер внутри блока ловит смещение/перестановку, сумма — порчу байтов.
//
// Запуск:
//   exec /sbin/tests/plosstest.elf /root/ploss.bin write    — писать до обрыва
//   exec /sbin/tests/plosstest.elf /root/ploss.bin writes   — то же, но блок
//        двумя кусками (300+212): разрыв ВНУТРИ сектора, из-за которого
//        хвост остаётся в ОЗУ — так проверяется барьер "данные перед длиной"
//   exec /sbin/tests/plosstest.elf /root/ploss.bin writesd  — дробно И С
//        ПАУЗОЙ 150 мс между кусками.
//        ЗАЧЕМ ОТДЕЛЬНЫЙ РЕЖИМ: за 26 обрывов в режиме writes проверка НИ
//        РАЗУ не увидела неполного хвоста, то есть окно барьера не
//        задевалось. Причина арифметическая: на полной скорости блок пишется
//        за доли миллисекунды, а фиксация идёт каждые 64 блока (~50 мс), и
//        попасть обрывом в состояние "длина сброшена посреди блока" почти
//        невозможно. С паузой файл проводит в этом состоянии БОЛЬШУЮ ЧАСТЬ
//        времени, и обрыв попадает в него, а не мимо.
//   exec /sbin/tests/plosstest.elf /root/ploss.bin check    — проверить после
//   exec /sbin/tests/plosstest.elf /root/ploss.bin reset    — начать заново
// Режим write печатает "ПОДТВЕРЖДЕНО <байт>" после каждой фиксации на
// носитель: это и есть граница, за которой потеря допустима.

static SysClientEnv env;

constexpr int PATH_OFFSET  = 0;
constexpr int DATA_OFFSET  = (int)VFS_PAYLOAD_OFFSET;
constexpr uint32_t BLK     = 512;          // равен сектору
constexpr uint32_t SYNC_EVERY = 64;        // блоков между фиксациями (32 КБ = кластер)

static char g_path[256];
static seL4_CPtr g_ep = 0;
// Читаем НЕ по одному блоку: 17601 чтение по 512 Б заняло на железе ~3
// минуты (прогон 2026-11-26, цикл 3) — проверка выбежала за бюджет
// харнесса, её вывод доехал к следующей попытке, а команды следующего цикла
// встали в очередь за ещё работающим тестом. Один вызов на 8 блоков снимает
// ровно это: стоимость здесь в ЧИСЛЕ вызовов (замок + IPC + сектор), а не в
// байтах.
constexpr uint32_t READ_BLOCKS = 8;
constexpr uint32_t READ_CHUNK  = BLK * READ_BLOCKS;   // 4096 Б, предел нагрузки SHM
static char g_blk[BLK];
static char g_got[READ_CHUNK];

// Пауза через timer_driver (SYS_SLEEP_MS = 8), как в coretest/hotplugtest.
static void sleep_ms(seL4_CPtr timer_ep, int ms) {
    if (!timer_ep) return;
    seL4_SetMR(0, 8);
    seL4_SetMR(1, (seL4_Word)ms);
    seL4_Call(timer_ep, seL4_MessageInfo_new(0, 0, 0, 2));
}

static void putdec(uint64_t v) {
    char b[24]; int i = 0;
    if (v == 0) b[i++] = '0';
    while (v > 0) { b[i++] = (char)('0' + (v % 10)); v /= 10; }
    while (i > 0) { char c[2] = { b[--i], 0 }; sys_puts(0, c); }
}
static void put8(uint32_t v, char *out) { // ровно 8 цифр, без переполнения
    for (int i = 7; i >= 0; i--) { out[i] = (char)('0' + (v % 10)); v /= 10; }
}
static uint32_t get8(const char *p) {
    uint32_t v = 0;
    for (int i = 0; i < 8; i++) {
        if (p[i] < '0' || p[i] > '9') return 0xFFFFFFFFu;
        v = v * 10 + (uint32_t)(p[i] - '0');
    }
    return v;
}

// Блок номера n: заголовок, номер, заполнитель, сумма. Сумма считается по
// всему блоку до её собственного поля — так порча любого байта заметна.
static void build_block(uint32_t n) {
    g_blk[0]='P'; g_blk[1]='L'; g_blk[2]='O'; g_blk[3]='S'; g_blk[4]='S'; g_blk[5]=' ';
    put8(n, g_blk + 6);
    g_blk[14] = ' ';
    for (uint32_t i = 15; i < BLK - 9; i++) g_blk[i] = (char)('a' + ((n + i) % 26));
    uint32_t sum = 0;
    for (uint32_t i = 0; i < BLK - 9; i++) sum = sum * 31u + (uint8_t)g_blk[i];
    g_blk[BLK - 9] = ' ';
    put8(sum % 100000000u, g_blk + BLK - 8);
}
// 0 = блок цел, иначе код беды
static int check_block(const char *p, uint32_t expect_n) {
    if (p[0]!='P'||p[1]!='L'||p[2]!='O'||p[3]!='S'||p[4]!='S') return 1; // не наш блок вовсе
    uint32_t n = get8(p + 6);
    if (n != expect_n) return 2;                                        // номер не на своём месте
    uint32_t sum = 0;
    for (uint32_t i = 0; i < BLK - 9; i++) sum = sum * 31u + (uint8_t)p[i];
    if (get8(p + BLK - 8) != sum % 100000000u) return 3;                // байты попорчены
    return 0;
}

// from/len — кусок уже собранного блока. Дробное дописывание нужно не для
// красоты: пока блок пишется ЦЕЛЫМИ секторами, последний сектор уходит на
// носитель сразу, и окно "длина впереди данных" не открывается вовсе.
// Разрыв внутри сектора оставляет его хвост в ОЗУ (TailSectorCache), и
// тогда любой обход каталога со стороны (ls, открытие соседнего файла)
// может отправить на диск длину, под которой данных ещё нет.
static int vfs_append_range(uint32_t from, uint32_t len) {
    vfs_lock_with_path(env.shm + PATH_OFFSET, g_path, 128);
    for (uint32_t i = 0; i < len; i++) env.shm[DATA_OFFSET + i] = g_blk[from + i];
    seL4_SetMR(0, 121); // SYS_APPEND_FILE
    seL4_SetMR(1, (seL4_Word)len);
    seL4_Call(g_ep, seL4_MessageInfo_new(0, 0, 0, 2));
    int rc = (int)seL4_GetMR(0);
    vfs_unlock();
    return rc;
}
static int vfs_append(uint32_t len) { return vfs_append_range(0, len); }
static int vfs_write_empty(void) { // создать/обнулить файл
    vfs_lock_with_path(env.shm + PATH_OFFSET, g_path, 128);
    env.shm[DATA_OFFSET] = '\0';
    seL4_SetMR(0, 113); // SYS_WRITE_FILE
    seL4_SetMR(1, 0);
    seL4_Call(g_ep, seL4_MessageInfo_new(0, 0, 0, 2));
    int rc = (int)seL4_GetMR(0);
    vfs_unlock();
    return rc;
}
static int vfs_sync(void) {
    vfs_lock_with_path(env.shm + PATH_OFFSET, g_path, 128);
    seL4_SetMR(0, 130); // SYS_SYNC
    seL4_Call(g_ep, seL4_MessageInfo_new(0, 0, 0, 1));
    int rc = (int)seL4_GetMR(0);
    vfs_unlock();
    return rc;
}
// Кусок по смещению: число прочитанных байт, 0 = конец, -1 = отказ.
static int vfs_read_at(uint64_t offset, uint32_t want) {
    vfs_lock_with_path(env.shm + PATH_OFFSET, g_path, 128);
    seL4_SetMR(0, 119); // SYS_READ_FILE
    seL4_SetMR(1, (seL4_Word)offset);
    seL4_Call(g_ep, seL4_MessageInfo_new(0, 0, 0, 2));
    int rc = (int)seL4_GetMR(0);
    int got = (int)seL4_GetMR(1);
    if (rc == 0 && got > 0) {
        if ((uint32_t)got > want) got = (int)want;
        for (int i = 0; i < got; i++) g_got[i] = env.shm[DATA_OFFSET + i];
    }
    vfs_unlock();
    return (rc == 0) ? got : -1;
}

int main(int argc, char *argv[]) {
    (void)argc; (void)argv;
    sys_client_init(env);
    if (!env.shm) { sys_puts(0, "plosstest: нет доступа к SHM — запускать через exec.\n"); sys_exit(env.root_ep); return 1; }
    if (!env.arg || !*env.arg) {
        sys_puts(0, "plosstest: нужны путь и режим.\n"
                    "  exec /sbin/tests/plosstest.elf /root/ploss.bin write|writes|writesd|check|reset\n");
        sys_exit(env.root_ep); return 1;
    }
    char raw[256]; my_strlcpy(raw, env.arg, sizeof(raw));
    char *mode = raw;
    while (*mode && *mode != ' ') mode++;
    if (*mode == ' ') { *mode = '\0'; mode++; while (*mode == ' ') mode++; }
    my_strlcpy(g_path, raw, sizeof(g_path));
    g_ep = route_vfs_path(g_path, env.blk_ep, env.usb_storage_ep);

    if (mode[0] == 'r') { // reset
        sys_puts(0, "\nТЕСТ 1: файл начат заново\n");
        if (vfs_write_empty() != 0) { sys_puts(0, "ТЕСТ 1 ОСТАНОВЛЕН — ОШИБКА: не удалось создать файл\n"); sys_exit(env.root_ep); return 1; }
        vfs_sync();
        sys_puts(0, "ТЕСТ 1 ЗАВЕРШЁН\n");
        sys_exit(env.root_ep); return 0;
    }

    if (mode[0] == 'w') { // write — до обрыва питания
        sys_puts(0, "\nplosstest: пишу "); sys_puts(0, g_path);
        sys_puts(0, " блоками по "); putdec(BLK); sys_puts(0, " Б.\n");
        sys_puts(0, "  Режьте питание в любой момент — проверка потом: режим check.\n");
        // Дописываем В КОНЕЦ существующего файла: номер блока считаем от
        // его текущей длины, иначе после перезапуска номера пошли бы с нуля
        // и проверка увидела бы «номер не на своём месте» там, где всё цело.
        uint64_t size = 0; bool is_dir = false;
        { // stat
            // НОМЕР ВЫЗОВА ЗДЕСЬ БЫЛ НЕВЕРНЫМ (117 вместо 128) — найдено
            // прогоном 2026-11-26, цикл 2. Последствие было не "не узнали
            // размер", а ЛОЖНАЯ ПОРЧА: размер молча оставался нулём, тест
            // начинал нумерацию блоков с нуля, а SYS_APPEND_FILE дописывал
            // их в КОНЕЦ уже непустого файла. Проверка честно сообщала
            // "номер блока не на своём месте" — и это была правда о тесте,
            // а не о файловой системе. Поэтому отказ stat теперь ОСТАНОВ:
            // продолжать, подставив ноль, значит печатать выдуманный отказ.
            vfs_lock_with_path(env.shm + PATH_OFFSET, g_path, 128);
            seL4_SetMR(0, 128); // SYS_STAT
            seL4_Call(g_ep, seL4_MessageInfo_new(0, 0, 0, 1));
            int rc = (int)seL4_GetMR(0);
            if (rc == 0) { size = seL4_GetMR(1); is_dir = seL4_GetMR(2) != 0; }
            vfs_unlock();
            if (rc != 0) {
                // ФАЙЛА МОЖЕТ ПРОСТО НЕ БЫТЬ, и это законное начало: stat
                // отвечает отказом и на "нет такого файла", и на настоящую
                // беду, различить их по коду нельзя. Поэтому пробуем создать
                // пустой — получилось, значит начинаем с нуля; не получилось,
                // значит беда настоящая, и тогда ОСТАНОВ.
                // Раньше здесь стоял безусловный ОСТАНОВ, и тест отказывался
                // работать с НОВЫМ файлом (поймано nullcaptest.sh 2026-11-26).
                if (vfs_write_empty() != 0) {
                    sys_puts(0, "ТЕСТ 1 ОСТАНОВЛЕН — ОШИБКА: ни длины файла, ни возможности"
                                " его создать\n");
                    sys_exit(env.root_ep); return 1;
                }
                sys_puts(0, "  файла не было — начинаю с нуля\n");
                size = 0; is_dir = false;
            }
            if (is_dir) { sys_puts(0, "plosstest: это каталог.\n"); sys_exit(env.root_ep); return 1; }
        }
        sys_puts(0, "  на диске уже "); putdec(size); sys_puts(0, " Б, продолжаю с блока ");
        putdec(size / BLK); sys_puts(0, "\n");
        uint32_t n = (uint32_t)(size / BLK);
        uint32_t part = (uint32_t)(size % BLK);
        uint32_t since = 0;
        // write  — блок одним дописыванием (сектор уходит на носитель сразу);
        // writes — блок ДВУМЯ кусками, 300+212: разрыв внутри сектора.
        // РЕЖИМ СРАВНИВАЕТСЯ ЦЕЛИКОМ, а не по отдельным буквам. Прежняя
        // проверка (mode[1]=='s') для слова "writes" смотрела на 'r' и
        // всегда давала ложь: дробная запись НЕ ВКЛЮЧАЛАСЬ НИ РАЗУ. При
        // этом харнесс печатал режим, который ПОПРОСИЛ, и расхождение
        // ничем не ловилось — отсюда взялся ложный вывод "окно барьера не
        // задевается по арифметической причине": его просто не пробовали.
        // Нашлось 2026-11-26 сверкой журнала платы с журналом харнесса:
        // 38 обрывов, и все 38 раз плата печатала "дописывание блоком".
        bool split = (my_strcmp(mode, "writes") == 0) || (my_strcmp(mode, "writesd") == 0);
        bool slow  = (my_strcmp(mode, "writesd") == 0);
        if (!split && my_strcmp(mode, "write") != 0) {
            // Неизвестный режим НЕ скатывается к обычной записи: молча
            // писать не тем способом, который попросили, — ровно та ошибка,
            // что уже раз стоила неверного вывода о надёжности ФС.
            sys_puts(0, "ТЕСТ 1 ОСТАНОВЛЕН — ОШИБКА: неизвестный режим записи, нужен write|writes|writesd\n");
            sys_exit(env.root_ep); return 1;
        }
        sys_puts(0, slow  ? "  дробное дописывание 300+212 Б с паузой 150 мс\n"
                 : split ? "  дробное дописывание 300+212 Б\n"
                         : "  дописывание блоком 512 Б\n");
        // В медленном режиме 64 блока между фиксациями — это ~10 с, и за
        // короткую фазу записи харнесс не увидел бы НИ ОДНОЙ фиксации и
        // решил бы, что писать не начали. Фиксируем чаще.
        uint32_t sync_every = slow ? 8u : SYNC_EVERY;
        sys_puts(0, "  фиксация каждые "); putdec(sync_every); sys_puts(0, " блоков\n");
        if (part) {
            // Прошлый обрыв застал блок недописанным. Это НЕ порча: длина
            // покрывает ровно то, что записано (проверяет check — хвост
            // обязан совпасть с началом своего блока). Дописываем остаток,
            // иначе нумерация дальше поехала бы на part байт.
            sys_puts(0, "  добираю неполный блок "); putdec(n);
            sys_puts(0, ", не хватает "); putdec(BLK - part); sys_puts(0, " Б\n");
            build_block(n);
            if (vfs_append_range(part, BLK - part) != 0) {
                sys_puts(0, "plosstest: не удалось добрать хвост блока\n");
                sys_exit(env.root_ep); return 1;
            }
            n++;
        }
        while (1) {
            build_block(n);
            int rc_app;
            if (split) {
                rc_app = vfs_append_range(0, 300);
                // Пауза ИМЕННО ЗДЕСЬ: между двумя кусками одного блока. В
                // этот промежуток на диске длина может оказаться посреди
                // блока, а хвостовой сектор — ещё в ОЗУ. Ровно это состояние
                // и обязан защищать барьер.
                if (rc_app == 0 && slow) sleep_ms(env.timer_ep, 150);
                if (rc_app == 0) rc_app = vfs_append_range(300, BLK - 300);
            } else {
                rc_app = vfs_append(BLK);
            }
            if (rc_app != 0) {
                sys_puts(0, "plosstest: дописывание отказало на блоке "); putdec(n); sys_puts(0, "\n");
                break;
            }
            n++; since++;
            if (since >= sync_every) {
                since = 0;
                if (vfs_sync() == 0) {
                    sys_puts(0, "ПОДТВЕРЖДЕНО "); putdec((uint64_t)n * BLK); sys_puts(0, " Б\n");
                }
            }
        }
        sys_exit(env.root_ep); return 0;
    }

    // check
    sys_puts(0, "\nТЕСТ 1: каждый блок внутри длины на диске цел\n");
    uint64_t off = 0; uint32_t n = 0; int bad = 0; uint32_t bad_n = 0; int bad_code = 0;
    uint32_t partial = 0;
    while (1) {
        int got = vfs_read_at(off, READ_CHUNK);
        if (got < 0) { sys_puts(0, "  чтение отказало на смещении "); putdec(off); sys_puts(0, "\n"); bad = 4; break; }
        if (got == 0) break;                       // конец файла
        // Внутри куска идём по блокам; остаток меньше блока — неполный хвост.
        uint32_t used = 0;
        bool stop = false;
        while (used + BLK <= (uint32_t)got) {
            int c = check_block(g_got + used, n);
            if (c != 0) { bad = c; bad_n = n; bad_code = c; stop = true; break; }
            n++; used += BLK; off += BLK;
        }
        if (stop) break;
        if (used < (uint32_t)got) {
            // Хвост короче блока. Копируем его в начало буфера — ниже его
            // сверяют с началом ожидаемого блока.
            uint32_t rest = (uint32_t)got - used;
            for (uint32_t i = 0; i < rest; i++) g_got[i] = g_got[used + i];
            partial = rest;
            break;
        }
        if ((uint32_t)got < READ_CHUNK) break;     // отдали меньше просимого — это конец файла
    }
    sys_puts(0, "  целых блоков: "); putdec(n);
    sys_puts(0, " ("); putdec((uint64_t)n * BLK); sys_puts(0, " Б)\n");
    if (partial) {
        // НЕПОЛНЫЙ ХВОСТ САМ ПО СЕБЕ НЕ ОТКАЗ: дописывание идёт кусками,
        // и обрыв внутри блока оставляет ровно столько байт, сколько успело
        // записаться. Отказ — если эти байты НЕ СОВПАДАЮТ с началом своего
        // блока: тогда на диск дошла длина, под которой лежат чужие данные
        // (например непрописанный хвостовой сектор). Это и есть та самая
        // проверка "длина никогда не впереди данных".
        sys_puts(0, "  неполный хвост: "); putdec(partial); sys_puts(0, " Б\n");
        build_block(n);
        bool prefix_ok = true;
        for (uint32_t i = 0; i < partial; i++) if (g_got[i] != g_blk[i]) { prefix_ok = false; break; }
        if (prefix_ok) {
            sys_puts(0, "  хвост совпал с началом блока "); putdec(n); sys_puts(0, " — данные свои\n");
            sys_puts(0, "ТЕСТ 1 ЗАВЕРШЁН\n");
        } else {
            sys_puts(0, "ТЕСТ 1 ОСТАНОВЛЕН — ОШИБКА: в видимой длине чужие байты (длина впереди данных)\n");
        }
    } else if (bad == 0) {
        sys_puts(0, "ТЕСТ 1 ЗАВЕРШЁН\n");
    } else {
        sys_puts(0, "  первый плохой блок "); putdec(bad_n);
        sys_puts(0, ", причина ");
        if (bad_code == 1) sys_puts(0, "не наш блок вовсе (чужие данные)");
        else if (bad_code == 2) sys_puts(0, "номер блока не на своём месте (сдвиг/перестановка)");
        else if (bad_code == 3) sys_puts(0, "байты попорчены (сумма не сошлась)");
        else sys_puts(0, "чтение отказало");
        sys_puts(0, "\nТЕСТ 1 ОСТАНОВЛЕН — ОШИБКА: порча ВНУТРИ длины, дошедшей до диска\n");
    }
    sys_exit(env.root_ep);
    return 0;
}
