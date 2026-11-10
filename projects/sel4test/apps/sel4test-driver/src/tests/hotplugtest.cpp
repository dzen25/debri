#include "h/sys_client.h"

// hotplugtest — автотест устойчивости монтирования/размонтирования
// USB-накопителя к многократному горячему переподключению.
//
// ЗАЧЕМ. Отказ, ради которого тест написан, воспроизводился так:
// пользователь физически вынимал и вставлял флешку, и на 4-10 цикле
// монтирование заклинивало, а вместе с ним умирала вся плата. Проверка
// стоила нескольких минут ручной работы и давала невоспроизводимый
// результат — "иногда на четвёртом, иногда на десятом". Отлаживать так
// нельзя: каждая гипотеза требует нового ритуала, и ни один прогон не
// сравним с другим.
//
// КАК. Хаб умеет снимать и подавать питание на свой downstream-порт
// (PORT_POWER, USB 2.0 spec 11.24.2). Для устройства это ЭЛЕКТРИЧЕСКИ
// то же самое, что вынуть и вставить: пропадает VBUS, хаб рапортует
// disconnect, потом connect, дальше работает ровно тот же путь
// перечисления и монтирования, что и при физическом переподключении.
// Драйвер делает это по команде USB_CMD_PORT_POWER_CYCLE (см.
// usb_driver.cpp), тест её дёргает N раз и после каждого цикла проверяет,
// вернулся ли том.
//
// ЧТО СЧИТАЕТСЯ УСПЕХОМ ЦИКЛА. Мало увидеть выставленный бит
// "смонтировано" — флаг мог остаться от прошлой инкарнации слота.
// Поэтому дополнительно запрашивается размер/свободное место
// (USB_CMD_GET_ALL_SPACE): это заставляет драйвер ответить про ФС.
//
// issuse.txt №49/а — И ЭТОГО МАЛО. В истории №45 тест отчитался 20/20, а
// том был нечитаем: имя разрешалось, размер отвечал, а данные с
// устройства не шли. Поэтому после возвращения тома цикл ЧИТАЕТ С НЕГО
// ПО-НАСТОЯЩЕМУ: сначала листинг корня тома (SYS_LS — драйвер обязан
// поднять каталог с устройства), затем первый найденный непустой файл
// читается с нулевого смещения (SYS_READ_FILE). Цикл засчитан только
// если пришёл хотя бы один байт. Если на томе нет ни одного непустого
// файла, тест говорит это прямо и засчитывает цикл по листингу — врать
// про "прочитано" он не станет.
//
// issuse.txt №49/б — ТЕСТ ТРЕБУЕТ НАКОПИТЕЛЬ ЗА ХАБОМ, потому что
// снимает питание с порта ХАБА, а не платы. Накопитель в корневом порту
// для него недосягаем. Раньше это выяснялось по коду -1 уже посреди
// прогона, и тест врал причиной ("предыдущий цикл его потерял"). Теперь
// условие проверяется ДО первого цикла отдельной неразрушающей
// разведкой (USB_CMD_PORT_POWER_CYCLE с MR2=1 — питание не трогается).
//
// Запуск:
//   exec /sbin/tests/hotplugtest.elf            — 20 циклов, пауза 800мс
//   exec /sbin/tests/hotplugtest.elf 50         — 50 циклов
//   exec /sbin/tests/hotplugtest.elf 50 1500    — 50 циклов, питание снято 1.5с

static void putdec(int val) {
    char buf[12]; int j = 0;
    if (val < 0) { sys_puts(0, "-"); val = -val; }
    if (val == 0) buf[j++] = '0';
    while (val > 0) { buf[j++] = '0' + (val % 10); val /= 10; }
    while (j > 0) { char c[2] = {buf[--j], 0}; sys_puts(0, c); }
}

static seL4_CPtr g_timer_ep = 0;

// Те же смещения, что у остальных тестов: путь — в странице 0, данные —
// в области нагрузки VFS.
constexpr int PATH_OFFSET = 0;
constexpr int DATA_OFFSET = (int)VFS_PAYLOAD_OFFSET;

static seL4_Word now_ms() {
    seL4_SetMR(0, 3); // SYS_GET_TIME
    seL4_Call(g_timer_ep, seL4_MessageInfo_new(0, 0, 0, 1));
    return seL4_GetMR(0);
}
static void sleep_ms(int ms) {
    seL4_SetMR(0, 8); // SYS_SLEEP_MS
    seL4_SetMR(1, (seL4_Word)ms);
    seL4_Call(g_timer_ep, seL4_MessageInfo_new(0, 0, 0, 2));
}

// Сколько слотов сейчас реально смонтировано И отвечает на запрос ФС.
// Именно "и": голый бит mounted мог пережить прошлое подключение.
static int mounted_and_alive(seL4_CPtr usb_ep, char *name_out) {
    if (usb_ep == 0) return 0;
    seL4_SetMR(0, 4); // USB_CMD_GET_ALL_SPACE — заставляет драйвер прочитать ФС
    seL4_MessageInfo_t r = seL4_Call(usb_ep, seL4_MessageInfo_new(0, 0, 0, 1));
    if (seL4_MessageInfo_get_length(r) < 1) return 0;
    seL4_Word mask = seL4_GetMR(0);
    int alive = 0;
    for (int i = 0; i < USB_MAX_DEVICES; i++) {
        if (!(mask & (1u << i))) continue;
        int base = 1 + i * 6;
        uint64_t total = seL4_GetMR(base + 4);
        if (total == 0) continue; // смонтирован, но ФС не отвечает — не считаем
        alive++;
        if (name_out && name_out[0] == '\0') {
            seL4_Word *words = (seL4_Word*)name_out;
            for (int w = 0; w < 4; w++) words[w] = seL4_GetMR(base + w);
            name_out[31] = '\0';
        }
    }
    return alive;
}

// issuse.txt №49/а — НАСТОЯЩЕЕ чтение с тома.
// Возвращает: 1 — прочитаны байты (самый сильный признак), 0 — каталог
// поднялся, но непустых файлов на томе нет, -1 — том НЕ читается.
// Имя прочитанного файла и число байт кладёт в out_* для печати.
static int volume_really_readable(SysClientEnv &env, const char *volname,
                                  char *out_file, int out_file_sz, int *out_bytes) {
    if (out_file && out_file_sz > 0) out_file[0] = '\0';
    if (out_bytes) *out_bytes = 0;
    if (env.shm == nullptr || env.usb_storage_ep == 0) return -1;

    // Путь к КОРНЮ ТОМА уже в том виде, в котором его ждёт драйвер тома:
    // без ведущего "/mnt" (его срезает route_vfs_path у остальных тестов,
    // здесь endpoint известен заранее и срезать нечего).
    char vol_root[64];
    vol_root[0] = '/';
    my_strlcpy(vol_root + 1, volname, (int)sizeof(vol_root) - 1);

    // --- листинг корня тома: драйвер обязан поднять каталог с устройства
    // issuse.txt №60 — путь пишется ТОЛЬКО под взятым мьютексом.
    vfs_lock_with_path(env.shm + PATH_OFFSET, vol_root, 128);
    seL4_SetMR(0, 110); // SYS_LS
    seL4_Call(env.usb_storage_ep, seL4_MessageInfo_new(0, 0, 0, 1));
    int rc = (int)seL4_GetMR(0);
    static char listing[4000];
    if (rc == 0) my_strlcpy(listing, env.shm + PATH_OFFSET, (int)sizeof(listing));
    vfs_unlock();
    if (rc != 0) return -1;

    // --- ищем первый непустой ФАЙЛ. Формат строки — " [FAT] имя \t(N bytes)"
    // (exfat_format_dir_listing), каталоги идут с " [DIR] ".
    char fname[256]; fname[0] = '\0';
    for (const char *ln = listing; *ln; ) {
        const char *eol = ln; while (*eol && *eol != '\n') eol++;
        bool is_file = (ln[0] == ' ' && ln[1] == '[' && ln[2] == 'F' && ln[3] == 'A' && ln[4] == 'T');
        if (is_file) {
            const char *nm = ln + 7;              // после " [FAT] "
            const char *tab = nm; while (tab < eol && *tab != '\t') tab++;
            // "(0 bytes)" — пустой файл, читать нечего, ищем дальше.
            bool empty = (tab + 2 < eol && tab[1] == '(' && tab[2] == '0' && tab[3] == ' ');
            int nlen = (int)(tab - nm);
            while (nlen > 0 && nm[nlen - 1] == ' ') nlen--; // имя отделено от размера пробелом
            if (!empty && nlen > 0 && nlen < (int)sizeof(fname) - 1) {
                for (int i = 0; i < nlen; i++) fname[i] = nm[i];
                fname[nlen] = '\0';
                break;
            }
        }
        ln = (*eol == '\n') ? eol + 1 : eol;
    }
    if (fname[0] == '\0') return 0; // каталог поднялся, но читать нечего

    char fpath[320];
    my_strlcpy(fpath, vol_root, (int)sizeof(fpath));
    int fl = my_strlen(fpath);
    if (fl + 1 < (int)sizeof(fpath)) { fpath[fl++] = '/'; fpath[fl] = '\0'; }
    my_strlcpy(fpath + fl, fname, (int)sizeof(fpath) - fl);

    // issuse.txt №60 — путь пишется ТОЛЬКО под взятым мьютексом.
    vfs_lock_with_path(env.shm + PATH_OFFSET, fpath, 128);
    seL4_SetMR(0, 119); // SYS_READ_FILE
    seL4_SetMR(1, 0);
    seL4_Call(env.usb_storage_ep, seL4_MessageInfo_new(0, 0, 0, 2));
    int rrc = (int)seL4_GetMR(0);
    int got  = (int)seL4_GetMR(1);
    vfs_unlock();
    if (rrc != 0 || got <= 0) return -1;
    if (out_file && out_file_sz > 0) my_strlcpy(out_file, fname, out_file_sz);
    if (out_bytes) *out_bytes = got;
    return 1;
}

int main(int argc, char *argv[]) {
    SysClientEnv env;
    sys_client_init(env);
    g_timer_ep = env.timer_ep;

    int cycles = 20;
    int off_ms = 800;
    if (env.arg && *env.arg) {
        char buf[128]; my_strlcpy(buf, env.arg, sizeof(buf));
        char *cur = buf;
        char *t1 = next_token(&cur);
        char *t2 = next_token(&cur);
        if (t1 && *t1 && is_all_digits(t1)) { int v = simple_atoi(t1); if (v > 0) cycles = v; }
        if (t2 && *t2 && is_all_digits(t2)) { int v = simple_atoi(t2); if (v > 0) off_ms = v; }
    }

    // Сколько ждать возвращения тома после подачи питания. С запасом:
    // перечисление за хабом (сброс порта, Address Device, дескрипторы,
    // SCSI INQUIRY/READ CAPACITY, поиск раздела, exFAT) на живом железе
    // укладывается в секунды, но выбирать порог "впритык" значит ловить
    // ложные провалы вместо настоящих.
    constexpr int REMOUNT_TIMEOUT_MS = 20000;
    constexpr int POLL_STEP_MS = 200;

    sys_puts(0, "==========================================================\n");
    sys_puts(0, "hotplugtest — устойчивость монтирования к переподключениям\n");
    sys_puts(0, "циклов: "); putdec(cycles);
    sys_puts(0, ", питание снято на "); putdec(off_ms); sys_puts(0, "мс\n");
    sys_puts(0, "==========================================================\n");

    if (env.usb_storage_ep == 0) {
        sys_puts(0, "ОСТАНОВЛЕН — ОШИБКА: нет доступа к usb_driver (запускайте полным путём /sbin/tests/hotplugtest.elf).\n");
        sys_exit(env.root_ep); return 1;
    }

    char name[32] = {0};
    if (mounted_and_alive(env.usb_storage_ep, name) == 0) {
        sys_puts(0, "ОСТАНОВЛЕН — ОШИБКА: сейчас не смонтировано ни одного тома. Воткните флешку в хаб и повторите.\n");
        sys_exit(env.root_ep); return 1;
    }
    sys_puts(0, "исходный том: /mnt/"); sys_puts(0, name); sys_puts(0, "\n");
    // Сколько томов видно ДО прогона. Нужно как эталон: issuse.txt №45 —
    // быстрый цикл питания создавал ВТОРОЙ слот для того же устройства, и
    // df показывал один том дважды и трижды. Снаружи это выглядело как
    // успех (имя тома разрешается), поэтому тест отчитывался 20/20 при
    // нечитаемом томе. Теперь число томов печатается каждый цикл, и рост
    // сам бросается в глаза.
    int base_volumes = mounted_and_alive(env.usb_storage_ep, nullptr);
    sys_puts(0, "томов до прогона: "); putdec(base_volumes); sys_puts(0, "\n");

    // issuse.txt №49/б — УСЛОВИЕ ПРОВЕРЯЕМ ЗАРАНЕЕ и говорим правду.
    // Неразрушающая разведка: MR2=1, питание не трогается.
    {
        seL4_SetMR(0, 5); seL4_SetMR(1, 0); seL4_SetMR(2, 1);
        seL4_MessageInfo_t r = seL4_Call(env.usb_storage_ep, seL4_MessageInfo_new(0, 0, 0, 3));
        int prc = (seL4_MessageInfo_get_length(r) >= 1) ? (int)seL4_GetMR(0) : -99;
        int total = (seL4_MessageInfo_get_length(r) >= 3) ? (int)seL4_GetMR(1) : 0;
        int behind = (seL4_MessageInfo_get_length(r) >= 3) ? (int)seL4_GetMR(2) : 0;
        if (prc == -99) {
            sys_puts(0, "ОСТАНОВЛЕН — ОШИБКА: драйвер не поддерживает разведку порта (старая сборка).\n");
            sys_exit(env.root_ep); return 1;
        }
        sys_puts(0, "накопителей смонтировано: "); putdec(total);
        sys_puts(0, ", из них за хабом: "); putdec(behind); sys_puts(0, "\n");
        if (prc != 0) {
            sys_puts(0, "ОСТАНОВЛЕН — ОШИБКА: за хабом нет накопителя, а тест снимает питание\n");
            sys_puts(0, "  с порта ХАБА, не с порта платы. Накопитель в корневом порту этому\n");
            sys_puts(0, "  тесту недосягаем — переставьте его в хаб и повторите.\n");
            sys_exit(env.root_ep); return 1;
        }
    }

    int ok_cycles = 0;
    for (int c = 1; c <= cycles; c++) {
        sys_puts(0, "\nЦИКЛ "); putdec(c); sys_puts(0, "/"); putdec(cycles); sys_puts(0, "\n");

        // Код -1 ("за хабом нет накопителя") НЕ ОТКАЗ, а гонка: после
        // предыдущего цикла драйвер мог как раз сносить устаревший слот и
        // перечислять устройство заново (см. issuse.txt №45 — обработка
        // защёлки C_PORT_CONNECTION). Перечисление за хабом занимает
        // сотни миллисекунд, а мы звали питание сразу. Раньше тест на
        // этом обрывался на 4-м цикле и выглядел регрессом системы,
        // которого не было: том возвращался сам через секунду после
        // аборта. Ждём и повторяем; настоящим отказом считаем только
        // стойкое отсутствие накопителя.
        constexpr int POWER_RETRY_MAX = 15; // 15 * 400мс = 6с
        int st = -99;
        for (int attempt = 0; attempt <= POWER_RETRY_MAX; attempt++) {
            seL4_SetMR(0, 5); // USB_CMD_PORT_POWER_CYCLE
            seL4_SetMR(1, (seL4_Word)off_ms);
            seL4_SetMR(2, 0);  // не разведка, а настоящий цикл питания
            seL4_MessageInfo_t r = seL4_Call(env.usb_storage_ep, seL4_MessageInfo_new(0, 0, 0, 3));
            st = (seL4_MessageInfo_get_length(r) >= 1) ? (int)seL4_GetMR(0) : -99;
            if (st != -1) break;
            if (attempt == 0) sys_puts(0, "  накопителя за хабом пока нет — перечисление ещё идёт, жду\n");
            sleep_ms(400);
        }
        if (st != 0) {
            sys_puts(0, "ЦИКЛ "); putdec(c); sys_puts(0, " ОСТАНОВЛЕН — ОШИБКА: снять/подать питание не удалось, код ");
            putdec(st);
            if (st == -1) sys_puts(0, " (за хабом нет накопителя — предыдущий цикл его потерял)");
            else if (st == -2) sys_puts(0, " (хаб не принял CLEAR_FEATURE PORT_POWER)");
            else if (st == -3) sys_puts(0, " (хаб не принял SET_FEATURE PORT_POWER — порт остался обесточен!)");
            sys_puts(0, "\n");
            break;
        }

        // Цикл ограничен И временем, И числом итераций. Только временем
        // — недостаточно: в прогоне 2026-09-06 он однажды крутился 71
        // секунду при лимите в 20 (часы вернули значение, из-за которого
        // разность ушла в отрицательные числа, и условие снова стало
        // истинным). Счётчик итераций такой сценарий закрывает наглухо.
        seL4_Word t0 = now_ms();
        int alive = 0;
        const int MAX_POLLS = REMOUNT_TIMEOUT_MS / POLL_STEP_MS + 2;
        for (int pollc = 0; pollc < MAX_POLLS; pollc++) {
            if ((int)(now_ms() - t0) >= REMOUNT_TIMEOUT_MS) break;
            sleep_ms(POLL_STEP_MS);
            alive = mounted_and_alive(env.usb_storage_ep, nullptr);
            if (alive > 0) break;
        }
        int took = (int)(now_ms() - t0);
        if (took < 0 || took > REMOUNT_TIMEOUT_MS * 4) took = REMOUNT_TIMEOUT_MS; // часы соврали — не печатать бессмыслицу

        if (alive > 0) {
            // issuse.txt №49/а — "имя разрешается" НЕ критерий. Читаем с
            // тома по-настоящему, и только после этого засчитываем цикл.
            char rdfile[64]; int rdbytes = 0;
            int readable = volume_really_readable(env, name, rdfile, sizeof(rdfile), &rdbytes);
            if (readable < 0) {
                sys_puts(0, "ЦИКЛ "); putdec(c);
                sys_puts(0, " ОСТАНОВЛЕН — ОШИБКА: том вернулся за "); putdec(took);
                sys_puts(0, "мс, но С НЕГО НЕ ЧИТАЕТСЯ. Ровно этот случай раньше\n");
                sys_puts(0, "  засчитывался как успех (issuse.txt №45): имя есть, данных нет.\n");
                break;
            }
            ok_cycles++;
            sys_puts(0, "ЦИКЛ "); putdec(c); sys_puts(0, " ЗАВЕРШЁН — том вернулся за "); putdec(took);
            sys_puts(0, "мс, томов "); putdec(alive);
            if (readable == 1) {
                sys_puts(0, ", прочитано "); putdec(rdbytes);
                sys_puts(0, " Б из "); sys_puts(0, rdfile);
            } else {
                sys_puts(0, ", каталог читается, непустых файлов на томе нет");
            }
            if (alive > base_volumes) {
                sys_puts(0, " — ФАНТОМЫ! было "); putdec(base_volumes);
                sys_puts(0, ", см. issuse.txt №45");
            }
            sys_puts(0, "\n");
        } else {
            sys_puts(0, "ЦИКЛ "); putdec(c);
            sys_puts(0, " ОСТАНОВЛЕН — ОШИБКА: том НЕ вернулся за "); putdec(took);
            sys_puts(0, "мс. Смотрите лог драйвера выше — на каком шаге перечисления встали.\n");
            break;
        }
    }

    sys_puts(0, "\n==========================================================\n");
    sys_puts(0, "ИТОГ: успешных циклов "); putdec(ok_cycles); sys_puts(0, " из "); putdec(cycles);
    if (ok_cycles == cycles) sys_puts(0, " — монтирование выдержало весь прогон.\n");
    else sys_puts(0, " — прогон прерван на первом же отказе (см. выше).\n");
    sys_puts(0, "==========================================================\n");

    sys_exit(env.root_ep);
    return 0;
}
