#pragma once
// h/fs_policy.h — ОБЩАЯ СТРАНИЦА ПОЛИТИКИ ДОСТУПА К ФАЙЛОВОЙ СИСТЕМЕ.
// Шаг 1 работ по модели доступа (полный замысел — situation.txt).
//
// ЗАЧЕМ ИМЕННО СТРАНИЦА, А НЕ IPC. Проверять права обязаны ДРАЙВЕРЫ ФС:
// они единственные видят каждый путь, и у них нельзя обойти проверку,
// имея ту же капу. Но спрашивать политику у root по IPC на каждую
// файловую операцию — это лишний round-trip на КАЖДОМ чтении файла, и
// хуже того: это звонок из драйвера в root, то есть новая зависимость
// там, где её сейчас нет. Поэтому root ПУБЛИКУЕТ политику в общей
// странице, а драйвер читает её обычной инструкцией загрузки. Тем же
// приёмом уже решены PARKED/BUSY драйверов и признак живости root'а
// (h/driver_state.h).
//
// ПРАВА НА САМУ СТРАНИЦУ: у root RW, у драйверов ФС — ТОЛЬКО ЧТЕНИЕ
// (seL4_CanRead при отображении, см. main.cpp). Остальным процессам она
// не отображается вовсе: им её не прочитать и не подделать.
//
// КЭШИРУЕМО, и это не произвольный выбор: ровно та же причина, что
// описана у PLAT_DRIVER_STATE_ROOT_VADDR в main.cpp. Отсутствие
// PageCacheable в этом ядре seL4 даёт DEVICE_nGnRnE, а не "normal
// non-cacheable" — зависшая транзакция к устройству останавливала бы
// следующий доступ к этой странице и за ним большой замок ядра. Атрибут
// обязан совпадать во ВСЕХ отображениях одной физической страницы.
//
// РАСКЛАДКА (4096 байт):
//   байты 0..2047      — по одному слову (8 байт) на pid, индекс = pid
//   байты 2048..3583   — 16 слотов префиксов по 96 байт
//   байты 3584..4095   — резерв (под учёт предела на процесс, шаг 4)
//
// ПОЧЕМУ СЛОВО, А НЕ СТРУКТУРА С ПУТЁМ: путей в системе немного и они
// повторяются (у всех процессов одного пользователя он один), а pid'ов
// до 256. Строка на каждый pid это 24 КБ и шесть страниц; слово плюс
// таблица префиксов укладываются в одну.
#include <sel4/sel4.h>
#include <stdint.h>
#include "common.h" // относительно ЭТОГО файла (h/), не относительно src/

constexpr int FS_POLICY_MAX_PIDS     = 256; // pcbs[] в main.cpp такой же
constexpr int FS_POLICY_PREFIX_SLOTS = 16;
constexpr int FS_POLICY_PREFIX_LEN   = 96;
constexpr int FS_POLICY_PREFIX_BASE  = FS_POLICY_MAX_PIDS * 8; // 2048
constexpr int FS_POLICY_PREFIX_NONE  = 0xFF; // правило без префикса = весь том

// --- ШАГ 2: ПРАВИЛА. Истина живёт в /etc/acl, страница — её производная
// (root разбирает файл и публикует здесь; см. SYS_RELOAD_ACL).
// Почему правила отдельной таблицей, а не полем у процесса: у одного
// пользователя их НЕСКОЛЬКО, и именно это требовалось с самого начала —
// "/root только чтение", "/root/secrets ничего", "/home/admin rwx".
// Одно правило на процесс этого выразить не может, а два механизма
// (поле у процесса И таблица) дали бы два источника правды, которые
// разъедутся — замысел прямо предупреждал об этом.
// Правило — 4 байта:
//   [0] вид субъекта: 0 пусто, FS_SUBJ_USER, FS_SUBJ_PID
//   [1] id субъекта: номер пользователя либо pid
//   [2] индекс префикса (FS_POLICY_PREFIX_NONE = весь том)
//   [3] права: FS_RIGHT_*
constexpr int FS_POLICY_RULE_BASE  = 3584;
constexpr int FS_POLICY_RULE_SLOTS = 128;   // 128*4 = 512 байт, ровно до конца страницы
constexpr uint8_t FS_SUBJ_NONE = 0;
constexpr uint8_t FS_SUBJ_USER = 1;
constexpr uint8_t FS_SUBJ_PID  = 2;
constexpr uint8_t FS_RIGHT_READ  = 1;
constexpr uint8_t FS_RIGHT_WRITE = 2;
constexpr uint8_t FS_RIGHT_EXEC  = 4;
// Шаг 5: ПРИЗНАК СЕКРЕТНОГО ПОДДЕРЕВА — не субъект, а свойство пути.
// Правило с этим видом не даёт никому ничего: оно лишь объявляет, что
// путь закрыт для ВСЕХ, у кого нет отдельной капы (см. FS_BADGE_SECRET).
constexpr uint8_t FS_SUBJ_SECRET = 3;

// --- ШАГ 5: СЕКРЕТНЫЕ ПОДДЕРЕВЬЯ — КАПОЙ, А НЕ ПРАВИЛОМ ---
// Замысел прямо говорит: в системе на капабилити правильный ответ на "эту
// папку не читать ВОВСЕ" — не проверять право, а НЕ ДАВАТЬ капу. Тогда
// проверять нечего и подделать нечего.
// Как это выглядит у нас: доступ к ФС процесс получает бейджированной
// копией эндпоинта драйвера (бейдж = pid, Mint в spawn_process). Бит ниже
// добавляется в бейдж ТОЛЬКО тем, кому root решил дать секретное
// поддерево. Подделать его клиент не может в принципе: бейдж доставляет
// ЯДРО из самой капы, а не клиент из сообщения. Поэтому даже пустая или
// испорченная таблица правил не откроет секретное поддерево — проверка
// сводится к "есть ли бит", и больше ни от чего не зависит.
// Значение выбрано вне занятых диапазонов бейджей (см. h/common.h:
// BLK_LIVENESS_TICK_BADGE 0x8003, DRIVER_LIVENESS_* 0x10000,
// ROOT_WATCHDOG_TICK_BADGE 0x100000) и выше любого pid (их 256).
constexpr seL4_Word FS_BADGE_SECRET   = 1u << 24;  // 0x1000000
constexpr seL4_Word FS_BADGE_PID_MASK = 0x00FFFFFFu;

// --- ШАГ 4: ПРЕДЕЛ НА ПРОЦЕСС. ОТДЕЛЬНАЯ СТРАНИЦА, и вот почему.
// Учёт обязан ПИСАТЬ драйвер (он единственный видит каждое выделение
// кластеров), а страницу политики мы сознательно отдали драйверам ТОЛЬКО
// ДЛЯ ЧТЕНИЯ — иначе драйвер мог бы расширить права звонящему. Смешивать
// неизменяемую политику и изменяемый счётчик в одной странице значит
// отдать и политику на запись. Поэтому страниц две, с разными правами.
// Раскладка: по 8 байт на pid — СКОЛЬКО БАЙТ ЕЩЁ МОЖНО ВЫДЕЛИТЬ.
// FS_QUOTA_UNLIMITED = предела нет (значение по умолчанию).
constexpr uint64_t FS_QUOTA_UNLIMITED = 0xFFFFFFFFFFFFFFFFull;
// Предел по умолчанию для уровня 1 — тот самый "порядка 10 МБ" из
// постановки. Это предел ПРОЦЕССА, не пользователя: доля пользователя в
// томе выражена резервом под root (см. EXFAT_ROOT_RESERVE_PERCENT).
constexpr uint64_t FS_QUOTA_LEVEL1_BYTES = 10ull * 1024 * 1024;

static inline volatile uint64_t *fs_quota_slot(volatile uint64_t *page, seL4_Word pid) {
    if (page == nullptr || pid == 0 || pid >= (seL4_Word)FS_POLICY_MAX_PIDS) return nullptr;
    return &page[pid];
}

// --- СЛЕД СЕКРЕТНОГО ФАЙЛА В ОБЩЕЙ ПАМЯТИ (аудит 2026-11-21) ---
// ЗАЧЕМ. Область полезной нагрузки VFS — ОДНА на всех, кому она положена
// (шелл, доверенные /sbin-утилиты, файловые драйверы), и читать её можно
// ПРЯМО ИЗ ПАМЯТИ, без всякого IPC и без всякой калитки. Значит файл из
// секретного поддерева, законно прочитанный процессом С капой, оставался
// лежать там для процесса БЕЗ капы: шаг 5 обходился одной командой. Правами
// это не закрыть — на ARM нет write-only страниц (см. Фазу 5.3).
// КТО ЧИСТИТ И ПОЧЕМУ ИМЕННО ТАК. Затереть обязан тот, у кого страница в
// руках, но знание расходится: "путь лежал в секретном поддереве" есть
// только у драйвера, а момент "владелец дочитал и отдал замок" виден
// только root'у (SYS_VFS_LOCK_NOTIFY). Поэтому драйвер СТАВИТ метку, а
// root по ней чистит. Цена нулевая на обычных операциях: нет метки — нет
// работы, а 256 КБ нагрузки затираются только после обращения к секретному.
// ПОЧЕМУ В СТРАНИЦЕ УЧЁТА. Это единственная общая страница, которую
// драйверам отдают НА ЗАПИСЬ; политика у них только для чтения, и это
// правильно (драйвер, умеющий писать политику, мог бы расширить права).
// Слоты за FS_POLICY_MAX_PIDS в странице свободны: 256 pid'ов по 8 байт
// занимают 2048 из 4096.
constexpr seL4_Word FS_QUOTA_SECRET_MARK_SLOT = (seL4_Word)FS_POLICY_MAX_PIDS;
constexpr uint64_t  FS_QUOTA_SECRET_MARK      = 0x5EC2E7ull; // не 1: так в дампе видно, что это метка

static inline void fs_mark_secret_payload(volatile uint64_t *quota_page) {
    if (quota_page != nullptr) quota_page[FS_QUOTA_SECRET_MARK_SLOT] = FS_QUOTA_SECRET_MARK;
}
// Забрать метку (снимая её). Снимаем ДО затирания, а не после: если root
// упадёт между двумя действиями, лучше лишняя чистка в следующий раз, чем
// метка, которую больше никто не заметит.
static inline bool fs_take_secret_payload_mark(volatile uint64_t *quota_page) {
    if (quota_page == nullptr) return false;
    if (quota_page[FS_QUOTA_SECRET_MARK_SLOT] != FS_QUOTA_SECRET_MARK) return false;
    quota_page[FS_QUOTA_SECRET_MARK_SLOT] = 0;
    return true;
}

// Биты слова политики.
constexpr seL4_Word FS_POLICY_VALID      = 1u << 0; // запись заполнена; без него процесс НЕ ограничен
constexpr seL4_Word FS_POLICY_READ       = 1u << 1;
constexpr seL4_Word FS_POLICY_WRITE      = 1u << 2;
constexpr seL4_Word FS_POLICY_EXEC       = 1u << 3;
// Привилегированный: на него не действует резерв места под root, и он
// вправе менять политику (SYS_SET_FS_POLICY). Процесс БЕЗ записи тоже
// считается привилегированным — см. fs_policy_eval() ниже.
constexpr seL4_Word FS_POLICY_PRIVILEGED = 1u << 4;
// Шаг 5, ВТОРОЙ носитель того же признака — и он обязателен. Бит в бейдже
// капы работает для процессов, которые ходят к ФС САМИ. Но exec-процессы
// без своей страницы общей памяти ходят через прокси root'а, и там бейдж
// всегда 0: по бейджу не отличить "сам root" от "root за ограниченного
// клиента". Поэтому при выдаче капы root ПОМЕЧАЕТ это и в слове процесса,
// а драйвер для прокси-вызовов смотрит сюда.
// Подделать клиент не может ни то, ни другое: бейдж доставляет ядро, а
// страница политики отдана драйверам только для чтения и пишется лишь
// root'ом.
// НАЙДЕНО СВОИМ ЖЕ ТЕСТОМ (accesstest, ТЕСТ 7): без этого бита секретное
// поддерево открывалось любому exec-процессу через прокси — ровно та дыра,
// что уже была закрыта для политики передачей субъекта, и воспроизведённая
// заново для секретов.
constexpr seL4_Word FS_POLICY_SECRET_GRANTED = 1u << 5;

// Биты 1..3 (READ/WRITE/EXEC) и индекс префикса в слове процесса остались
// от шага 1 и БОЛЬШЕ НЕ ИСТИНА: права берутся из правил. Слово процесса
// теперь отвечает только на три вопроса: под моделью ли этот процесс
// (VALID), привилегирован ли он, и от какого пользователя работает.
constexpr int FS_POLICY_SHIFT_PREFIX = 8;  // не используется с шага 2, оставлен ради совместимости раскладки
constexpr int FS_POLICY_SHIFT_USER   = 16; // биты 16..23 — номер пользователя
constexpr int FS_POLICY_SHIFT_LEVEL  = 24; // биты 24..31 — уровень (значение по умолчанию при создании, см. замысел)

// --- УРОВЕНЬ ПОЛНОМОЧИЙ (issuse.txt №79, решение пользователя 2026-11-21) ---
// ДВЕ РАЗНЫЕ ВЕЩИ В ОДНОМ СЛОВЕ, И ПУТАТЬ ИХ НЕЛЬЗЯ:
//   * FS_POLICY_VALID — процесс под ФАЙЛОВЫМ принуждением: нет правила =
//     нет доступа. Ставится ЯВНО, и это сознательно: иначе каждая команда
//     требовала бы правила на каждый путь, и система встала бы;
//   * биты 24..31 (уровень) — ПОЛНОМОЧИЯ: вправе ли процесс управлять
//     другими процессами (kill/reboot/сброс шины/перенос по ядрам), менять
//     саму модель доступа и выдавать капу на секретные поддеревья.
// Уровень читается НЕЗАВИСИМО от VALID — именно поэтому его можно записать
// каждому процессу, не ставя никого под файловые правила. Ключ к этому:
// fs_policy_eval() при снятом VALID выходит сразу, не глядя на остальное
// слово (см. его тело ниже).
// УМОЛЧАНИЕ — САМЫЙ НИЗКИЙ УРОВЕНЬ. Пустое слово (процесса нет в таблице)
// даёт 0, то есть никаких полномочий. Это обратное прежнему "не записан —
// значит всесилен", и обратное в ЗАПРЕЩАЮЩУЮ сторону: забытый процесс
// теперь бессилен, а не всемогущ.
// ПОДНЯТЬ УРОВЕНЬ ВЫШЕ СВОЕГО НЕЛЬЗЯ: порождающий просит уровень явно, а
// root выдаёт min(просьба, свой уровень). Подделать просьбу бессмысленно —
// ограничение считает root по СВОЕЙ таблице, которую клиент не пишет.
constexpr seL4_Word FS_LEVEL_MIN   = 0; // умолчание для любого exec без просьбы
constexpr seL4_Word FS_LEVEL_ADMIN = 3; // управление процессами, правка модели, exec -s

static inline seL4_Word fs_policy_authority_level(volatile seL4_Word *page, seL4_Word pid) {
    if (page == nullptr) return FS_LEVEL_ADMIN; // страницы нет — модель не работает, поведение как до неё
    // pid 0 — САМ ROOT: он владелец таблицы и записи в ней не имеет. Без
    // этой строки встроенный пол на /etc запретил бы root'у его же работу:
    // создание /etc/users при первом включении, перечитывание /etc/acl,
    // запись конфигов — всё это идёт от бейджа 0.
    if (pid == 0) return FS_LEVEL_ADMIN;
    if (pid >= (seL4_Word)FS_POLICY_MAX_PIDS) return FS_LEVEL_MIN;
    return (page[pid] >> FS_POLICY_SHIFT_LEVEL) & 0xFF;
}

// Записать ТОЛЬКО уровень, не тронув остального слова (VALID, права,
// пользователя, бит секретных поддеревьев). Нужно именно так: уровень
// выдаётся при порождении, а файловые правила — потом и отдельно.
static inline void fs_policy_set_authority_level(volatile seL4_Word *page, seL4_Word pid, seL4_Word level) {
    if (page == nullptr || pid == 0 || pid >= (seL4_Word)FS_POLICY_MAX_PIDS) return;
    seL4_Word w = page[pid] & ~((seL4_Word)0xFF << FS_POLICY_SHIFT_LEVEL);
    page[pid] = w | ((level & 0xFF) << FS_POLICY_SHIFT_LEVEL);
}


// Что процесс хочет сделать с путём. Передаётся в fs_policy_eval().
constexpr int FS_NEED_NONE  = 0;
constexpr int FS_NEED_READ  = 1;
constexpr int FS_NEED_WRITE = 2;

// Исход проверки.
enum FsPolicyVerdict {
    FS_POLICY_OK = 0,            // можно
    FS_POLICY_DENY_RIGHTS = 1,   // нет нужного бита (например запись при "только чтение")
    FS_POLICY_DENY_SUBTREE = 2,  // путь вне разрешённого поддерева
    FS_POLICY_DENY_DOTDOT = 3,   // в пути есть ".." — см. ниже, почему это отказ
    FS_POLICY_DENY_SECRET = 4,   // путь в секретном поддереве, а капы на него нет (шаг 5)
    FS_POLICY_DENY_ETC = 5,      // запись в /etc (или чтение /etc/users) без уровня администратора
};

static inline seL4_Word fs_policy_word(volatile seL4_Word *page, seL4_Word pid) {
    if (page == nullptr || pid >= (seL4_Word)FS_POLICY_MAX_PIDS) return 0;
    return page[pid];
}

static inline const char *fs_policy_prefix(volatile seL4_Word *page, int idx) {
    if (page == nullptr || idx < 0 || idx >= FS_POLICY_PREFIX_SLOTS) return nullptr;
    return (const char *)((volatile char *)page + FS_POLICY_PREFIX_BASE + idx * FS_POLICY_PREFIX_LEN);
}

// Сравнение пути с префиксом ПО ГРАНИЦЕ КОМПОНЕНТА, а не по символам:
// иначе префикс "/root" разрешил бы "/rootkit". Префикс "/" разрешает всё.
// ВАЖНО, ПРОВЕРЕНО НА ЖЕЛЕЗЕ: пустой префикс здесь НЕ значит "разрешено
// всё". Если в слове стоит индекс префикса, значит процесс ограничен
// поддеревом, и пустая строка в слоте — это НЕ "ограничения нет", а
// "ограничение есть, а какое — неизвестно". Разрешать в такой ситуации
// значит расширять права из-за собственной ошибки; 2026-11-20 именно так и
// вышло (root прочитал пустую строку из-за несброшенного кэша, и ls /etc
// прошёл при политике "только /root"). Поэтому — запрет.
// Явное "весь том" выражается префиксом "/" либо отсутствием индекса
// (FS_POLICY_PREFIX_NONE), а не пустой строкой.
static inline bool fs_policy_path_under(const char *path, const char *prefix) {
    if (prefix == nullptr || prefix[0] == '\0') return false;
    if (prefix[0] == '/' && prefix[1] == '\0') return true;
    int i = 0;
    while (prefix[i] != '\0') {
        if (path[i] != prefix[i]) return false;
        i++;
    }
    return path[i] == '\0' || path[i] == '/';
}

// Есть ли в пути компонент ".."? ПОЧЕМУ ЭТО ОТКАЗ, А НЕ РАЗБОР: проверка
// идёт по строке, и "/home/user/../root/secret" прошёл бы любой префиксный
// тест, попав при этом совсем не туда. Нормализовать путь в драйвере
// можно, но тогда правильность защиты зависит от правильности ещё одного
// разборщика. Клиенты и так присылают нормализованные пути (шелл это
// делает сам, normalize_absolute_path), поэтому дешевле и надёжнее
// отказывать: ограниченному процессу ".." просто запрещён.
static inline bool fs_policy_has_dotdot(const char *path) {
    for (int i = 0; path[i] != '\0'; i++) {
        if (path[i] != '.' || path[i + 1] != '.') continue;
        bool left_ok  = (i == 0) || (path[i - 1] == '/');
        char right    = path[i + 2];
        bool right_ok = (right == '\0') || (right == '/');
        if (left_ok && right_ok) return true;
    }
    return false;
}

// Длина префикса в символах (для выбора самого длинного совпавшего).
// Префикс "весь том" считается нулевой длины: он совпадает всегда и
// проигрывает любому более точному правилу.
static inline int fs_policy_prefix_len(volatile seL4_Word *page, int idx) {
    if (idx == FS_POLICY_PREFIX_NONE) return 0;
    const char *p = fs_policy_prefix(page, idx);
    if (p == nullptr) return -1;
    int n = 0; while (p[n]) n++;
    return n;
}

static inline const volatile uint8_t *fs_policy_rule(volatile seL4_Word *page, int i) {
    return (const volatile uint8_t *)((volatile char *)page + FS_POLICY_RULE_BASE + i * 4);
}

// Ищет ПРАВИЛО для (pid, пользователь pid'а) с самым длинным совпавшим
// префиксом. Правило на конкретный процесс при равной длине побеждает
// правило на пользователя: оно точнее.
// Возвращает права (FS_RIGHT_*) и true, если правило нашлось вообще.
static inline bool fs_policy_rights_for(volatile seL4_Word *page, seL4_Word pid, seL4_Word user,
                                        const char *path, uint8_t *out_rights) {
    if (page == nullptr) return false;
    int  best_len = -1;
    bool best_is_pid = false;
    bool found = false;
    uint8_t rights = 0;
    for (int i = 0; i < FS_POLICY_RULE_SLOTS; i++) {
        const volatile uint8_t *r = fs_policy_rule(page, i);
        uint8_t kind = r[0];
        if (kind == FS_SUBJ_NONE) continue;
        uint8_t id = r[1];
        bool is_pid = (kind == FS_SUBJ_PID);
        if (is_pid) { if ((seL4_Word)id != pid) continue; }
        else        { if ((seL4_Word)id != user) continue; }

        int idx = (int)r[2];
        if (idx != FS_POLICY_PREFIX_NONE) {
            const char *prefix = fs_policy_prefix(page, idx);
            if (prefix == nullptr || prefix[0] == '\0') continue; // мусорный слот — правило игнорируем, а не трактуем как "всё можно"
            if (!fs_policy_path_under(path, prefix)) continue;
        }
        int len = fs_policy_prefix_len(page, idx);
        if (len < 0) continue;
        // Строго длиннее — побеждает. Та же длина — побеждает правило на
        // процесс (точнее, чем на пользователя).
        if (len > best_len || (len == best_len && is_pid && !best_is_pid)) {
            best_len = len;
            best_is_pid = is_pid;
            rights = r[3];
            found = true;
        }
    }
    if (found && out_rights) *out_rights = rights;
    return found;
}

// Лежит ли путь в объявленном секретном поддереве? Отдельно от прав:
// секретность — свойство ПУТИ, а не субъекта, и действует на всех, включая
// процессы без политики вообще.
static inline bool fs_path_is_secret(volatile seL4_Word *page, const char *path) {
    if (page == nullptr || path == nullptr) return false;
    for (int i = 0; i < FS_POLICY_RULE_SLOTS; i++) {
        const volatile uint8_t *r = fs_policy_rule(page, i);
        if (r[0] != FS_SUBJ_SECRET) continue;
        int idx = (int)r[2];
        if (idx == FS_POLICY_PREFIX_NONE) continue; // "весь том секретный" не поддерживаем: это способ запереть систему целиком
        const char *prefix = fs_policy_prefix(page, idx);
        if (prefix == nullptr || prefix[0] == '\0') continue;
        if (fs_policy_path_under(path, prefix)) return true;
    }
    return false;
}

// ГЛАВНАЯ ФУНКЦИЯ. local_path обязан быть КОПИЕЙ пути в памяти драйвера,
// а не указателем в общую страницу: клиент перепишет её между проверкой и
// использованием (нас это уже кусало, бывший issuse.txt №60).
//
// Процесс БЕЗ записи в таблице не ограничен ничем — это сознательное
// значение по умолчанию. Механизм включается ровно там, где root записал
// политику; до этого поведение системы ровно прежнее, и включение модели
// доступа не ломает разом все нынешние утилиты и тесты.
//
// ЕСЛИ ПРОЦЕСС ПОД МОДЕЛЬЮ, А ПРАВИЛА НЕТ — ЗАПРЕТ. Это и есть смысл
// "часть папок становится для него недоступна совсем": доступ надо выдать
// явно, а не отобрать явно. Иначе каждая новая папка оказывалась бы
// открытой для всех, и список запретов пришлось бы вести вечно.
static inline FsPolicyVerdict fs_policy_eval(volatile seL4_Word *page, seL4_Word pid,
                                             const char *local_path, int need,
                                             bool *out_privileged) {
    seL4_Word w = fs_policy_word(page, pid);
    if ((w & FS_POLICY_VALID) == 0) {
        if (out_privileged) *out_privileged = true;
        return FS_POLICY_OK;
    }
    if (out_privileged) *out_privileged = (w & FS_POLICY_PRIVILEGED) != 0;
    if (need == FS_NEED_NONE) return FS_POLICY_OK; // команда без пути (df, sync тома и т.п.)
    if (local_path == nullptr) return FS_POLICY_OK;
    if (fs_policy_has_dotdot(local_path)) return FS_POLICY_DENY_DOTDOT;

    seL4_Word user = (w >> FS_POLICY_SHIFT_USER) & 0xFF;
    uint8_t rights = 0;
    if (!fs_policy_rights_for(page, pid, user, local_path, &rights)) return FS_POLICY_DENY_SUBTREE;
    if (need == FS_NEED_READ  && (rights & FS_RIGHT_READ)  == 0) return FS_POLICY_DENY_RIGHTS;
    if (need == FS_NEED_WRITE && (rights & FS_RIGHT_WRITE) == 0) return FS_POLICY_DENY_RIGHTS;
    return FS_POLICY_OK;
}

// Сборка слова ПРОЦЕССА — одна точка, чтобы root и шелл не разъехались в
// порядке битов. Права сюда больше не входят: они в правилах.
static inline seL4_Word fs_policy_make_word(bool privileged, int user_id, int level) {
    seL4_Word w = FS_POLICY_VALID;
    if (privileged) w |= FS_POLICY_PRIVILEGED;
    w |= ((seL4_Word)FS_POLICY_PREFIX_NONE) << FS_POLICY_SHIFT_PREFIX; // поле не используется с шага 2
    w |= ((seL4_Word)(user_id & 0xFF)) << FS_POLICY_SHIFT_USER;
    w |= ((seL4_Word)(level   & 0xFF)) << FS_POLICY_SHIFT_LEVEL;
    return w;
}

// Разбор строки прав "rwx" -> биты. Одна точка на шелл, root и /etc/acl:
// иначе "rw" в файле и "rw" в команде однажды означали бы разное.
// Прочерк ("-") и пустая строка — НИКАКИХ прав, и это осмысленное правило:
// именно им выражается "эту папку не читать вовсе".
static inline bool fs_rights_parse(const char *text, uint8_t *out) {
    uint8_t r = 0;
    if (text == nullptr) return false;
    for (int i = 0; text[i]; i++) {
        char c = text[i];
        if (c == 'r') r |= FS_RIGHT_READ;
        else if (c == 'w') r |= FS_RIGHT_WRITE;
        else if (c == 'x') r |= FS_RIGHT_EXEC;
        else if (c == '-') { /* явный "ничего" */ }
        else return false;
    }
    if (out) *out = r;
    return true;
}

// Обратно: биты -> "rwx"/"r--"/"---" (ровно три символа, как в unix).
static inline void fs_rights_print(uint8_t rights, char out[4]) {
    out[0] = (rights & FS_RIGHT_READ)  ? 'r' : '-';
    out[1] = (rights & FS_RIGHT_WRITE) ? 'w' : '-';
    out[2] = (rights & FS_RIGHT_EXEC)  ? 'x' : '-';
    out[3] = '\0';
}

// =====================================================================
// ТАБЛИЦА "ЧТО КОМАНДЕ НУЖНО" И ОБЩАЯ КАЛИТКА.
// Живут здесь, а не в драйверах: у blk_driver и usb_driver ОДИН набор
// VFS-команд, и две копии проверки неизбежно разъехались бы — причём
// проверять на железе стали бы только одну из них.
// =====================================================================
struct FsCmdNeed {
    int  need;       // FS_NEED_*
    bool has_path;   // путь в нулевой странице SHM по смещению 0
    bool has_path2;  // второй путь по смещению 128
    bool volume_op;  // операция над ТОМОМ целиком — только привилегированным
};

static inline FsCmdNeed fs_cmd_need(seL4_Word cmd) {
    switch (cmd) {
        case 110: return {FS_NEED_READ,  true,  false, false}; // SYS_LS
        case 114: return {FS_NEED_READ,  true,  false, false}; // SYS_READ_TEXT_FILE (cat)
        case 118: return {FS_NEED_READ,  true,  false, false}; // SYS_CD
        case 119: return {FS_NEED_READ,  true,  false, false}; // SYS_READ_FILE
        case 128: return {FS_NEED_READ,  true,  false, false}; // SYS_STAT
        case 112: return {FS_NEED_WRITE, true,  false, false}; // SYS_TOUCH
        case 113: return {FS_NEED_WRITE, true,  false, false}; // SYS_WRITE_FILE
        case 117: return {FS_NEED_WRITE, true,  false, false}; // SYS_MKDIR
        case 120: return {FS_NEED_WRITE, true,  false, false}; // SYS_RM
        case 121: return {FS_NEED_WRITE, true,  false, false}; // SYS_APPEND_FILE
        case 122: return {FS_NEED_WRITE, true,  false, false}; // открытие потока
        case 116: return {FS_NEED_WRITE, true,  true,  false}; // SYS_RENAME — ДВА пути, проверяются ОБА
        // Запись/закрытие потока пути не несут: он проверен при открытии
        // (122). Чужой поток ограниченному процессу всё равно закрыт — см.
        // проверку владельца в fs_gate_check().
        case 123: case 124: return {FS_NEED_WRITE, false, false, false};
        case 130: return {FS_NEED_WRITE, false, false, false}; // SYS_SYNC — фиксирует СВОЮ уже разрешённую запись
        case 129: return {FS_NEED_WRITE, false, false, true};  // fsck — трогает том целиком
        case 125: case 127: return {FS_NEED_NONE, false, false, false}; // счётчики диагностики
        case SYS_GET_FS_SPACE: return {FS_NEED_NONE, false, false, false};
        case SYS_BENCHMARK_RESET_LOCAL: case SYS_BENCHMARK_FINALIZE_LOCAL:
        case SYS_DRIVER_SIGNAL: case SYS_CANCEL_PENDING_FOR_PID:
            return {FS_NEED_NONE, false, false, false};
        default:
            // НЕИЗВЕСТНАЯ КОМАНДА — требуем права на запись. Если завтра
            // кто-то добавит команду и забудет строку в этой таблице, она
            // окажется строже, чем нужно (это заметят сразу), а не слабее
            // (это не заметят никогда).
            return {FS_NEED_WRITE, false, false, false};
    }
}

// КТО СУБЪЕКТ ПРОВЕРКИ. Обычно это бейдж капы ФС, то есть pid звонящего.
// Но exec-процессы без SHM ходят к файлам ЧЕРЕЗ ПРОКСИ В ROOT
// (SYS_PROXY_READ_FILE/SYS_PROXY_WRITE_FILE), и там драйвер видит бейдж 0,
// то есть самого root. Без этой функции модель доступа обходилась бы одним
// вызовом прокси, причём ровно теми процессами, ради которых она и
// заводится. Поэтому root дополнительным регистром сообщает, от чьего имени
// идёт. Подделать нельзя: небейджированная капа есть только у root.
// Есть ли у звонящего право на секретные поддеревья. Два пути, и оба
// неподделываемые клиентом (см. FS_POLICY_SECRET_GRANTED):
//   * свой вызов — решает БИТ В БЕЙДЖЕ капы;
//   * прокси root'а (бейдж 0, субъект назван отдельно) — решает пометка в
//     слове процесса, которую ставил root при выдаче капы;
//   * сам root, без субъекта — имеет право всегда: он эти капы и выдаёт.
static inline bool fs_has_secret_right(volatile seL4_Word *page, seL4_Word sender_badge,
                                       seL4_Word claimed_pid) {
    if ((sender_badge & FS_BADGE_SECRET) != 0) return true;
    if (sender_badge != 0) return false;
    if (claimed_pid == 0) return true; // root сам по себе (загрузчик образов и прочее)
    return (fs_policy_word(page, claimed_pid) & FS_POLICY_SECRET_GRANTED) != 0;
}

static inline seL4_Word fs_policy_subject(seL4_Word sender_badge, seL4_Word claimed_pid) {
    // Бит секретного поддерева в бейдже — НЕ часть pid, его обязательно
    // снять, иначе политика искалась бы по несуществующему номеру.
    sender_badge &= FS_BADGE_PID_MASK;
    if (sender_badge != 0) return sender_badge;
    if (claimed_pid > 0 && claimed_pid < FS_POLICY_MAX_PIDS) return claimed_pid;
    return 0;
}

// --- ВСТРОЕННЫЙ ПОЛ НА /etc (решение пользователя 2026-11-21) ---
// ПОЧЕМУ НЕ ПРАВИЛОМ В /etc/acl. Правила действуют только на процессы,
// поставленные под файловое принуждение, а по умолчанию под ним НИКТО —
// значит правило на /etc не защищало бы ровно от тех, кого мы опасаемся:
// от обычного процесса, которому модель не назначали. Поэтому это не
// правило, а ПОЛ: проверка, не зависящая от таблицы вовсе.
// ЧТО ИМЕННО ЗАКРЫВАЕТ. /etc/init.conf и /etc/auto_restart.conf
// сознательно не подписаны (их правят на устройстве) — значит запись в
// /etc равна выбору того, какая из НАШИХ подписанных программ поднимется
// при следующей загрузке и с каким уровнем. Это и есть остаток, который
// оставался после №79; теперь запись в /etc требует уровня администратора.
// ЧТЕНИЕ /etc ОСТАВЛЕНО ОТКРЫТЫМ — кроме /etc/users. Конфиги не секрет, а
// запрет их читать сломал бы `access list` ограниченному пользователю без
// всякой пользы. /etc/users — другое дело: там хеши паролей, и смысл схемы
// в том, что их не видит никто, кроме root (иначе их уносят и перебирают
// офлайн).
// ГРАНИЦА ПО КОМПОНЕНТЕ ПУТИ, а не по буквам: "/etcetera" под запрет не
// попадает (та же функция, что у префиксов правил).
static inline bool fs_path_is_etc(const char *path) {
    // Порядок аргументов именно такой: (путь, префикс). Перепутать здесь
    // значит вывернуть проверку наизнанку и не заметить.
    return fs_policy_path_under(path, "/etc");
}
static inline bool fs_path_is_users_file(const char *path) {
    if (path == nullptr) return false;
    int i = 0;
    const char *u = PATH_USERS;
    while (u[i] != '\0' && path[i] == u[i]) i++;
    return u[i] == '\0' && path[i] == '\0';
}

// Полный вердикт по команде. Пути ОБЯЗАНЫ быть копиями в памяти драйвера.
// stream_owner — pid, открывший потоковую запись (cmd 122), 0 если никто.
static inline FsPolicyVerdict fs_gate_check(volatile seL4_Word *page, seL4_Word pid, seL4_Word cmd,
                                            const FsCmdNeed &need,
                                            const char *path1, const char *path2,
                                            seL4_Word stream_owner, bool *out_privileged,
                                            bool has_secret_cap) {
    // ШАГ 5, И ЭТО ПЕРВАЯ ПРОВЕРКА ИЗ ВСЕХ. Секретное поддерево закрыто для
    // всех, у кого нет капы с нужным битом — включая процессы БЕЗ политики
    // вообще и привилегированных. В этом и смысл: запрет не опирается ни на
    // таблицу правил, ни на уровень, ни на то, что root кому-то назначил;
    // он опирается на то, что у клиента физически нет такой капы.
    if (!has_secret_cap) {
        if (need.has_path  && fs_path_is_secret(page, path1)) return FS_POLICY_DENY_SECRET;
        if (need.has_path2 && fs_path_is_secret(page, path2)) return FS_POLICY_DENY_SECRET;
    }
    // ПОЛ НА /etc — ДО разбора правил и НЕ ГЛЯДЯ на то, под моделью ли
    // процесс (см. fs_path_is_etc выше: в этом весь смысл пола).
    if (fs_policy_authority_level(page, pid) < FS_LEVEL_ADMIN) {
        if (need.need == FS_NEED_WRITE) {
            if (need.has_path  && fs_path_is_etc(path1)) return FS_POLICY_DENY_ETC;
            if (need.has_path2 && fs_path_is_etc(path2)) return FS_POLICY_DENY_ETC;
        }
        // Файл паролей не читает никто, кроме администратора.
        if (need.has_path  && fs_path_is_users_file(path1)) return FS_POLICY_DENY_ETC;
        if (need.has_path2 && fs_path_is_users_file(path2)) return FS_POLICY_DENY_ETC;
    }
    bool privileged = true;
    FsPolicyVerdict v = fs_policy_eval(page, pid, need.has_path ? path1 : nullptr, need.need, &privileged);
    // У переименования проверяются ОБА пути: иначе ограниченный процесс
    // вынес бы файл из своего поддерева в чужое одной командой.
    if (v == FS_POLICY_OK && need.has_path2) {
        bool p2 = true;
        v = fs_policy_eval(page, pid, path2, need.need, &p2);
    }
    // Операции над ТОМОМ целиком (fsck) — только привилегированным.
    if (v == FS_POLICY_OK && need.volume_op && !privileged) v = FS_POLICY_DENY_RIGHTS;
    // Писать в ЧУЖОЙ открытый поток ограниченному процессу нельзя: поток в
    // драйвере один, и без этой проверки он был бы дыркой мимо всех
    // префиксов. Решает НАЛИЧИЕ записи в таблице, то есть "этот процесс под
    // моделью доступа", а не привилегированность.
    if (v == FS_POLICY_OK && (cmd == 123 || cmd == 124) && stream_owner != pid) {
        if (fs_policy_word(page, pid) & FS_POLICY_VALID) v = FS_POLICY_DENY_RIGHTS;
    }
    if (out_privileged) *out_privileged = privileged;
    return v;
}

// Текст причины отказа — один на оба драйвера, чтобы в логе не было двух
// разных формулировок одного и того же.
static inline const char *fs_policy_deny_text(FsPolicyVerdict v) {
    if (v == FS_POLICY_DENY_SECRET) return ", секретное поддерево (нужна отдельная капа, см. exec -s): ";
    if (v == FS_POLICY_DENY_ETC) return ", /etc правят только с уровнем 3 (там выбор сервисов на следующую загрузку), а пароли читает только он: ";
    if (v == FS_POLICY_DENY_SUBTREE) return ", нет правила на этот путь (или путь вне разрешённого поддерева): ";
    if (v == FS_POLICY_DENY_DOTDOT)  return ", в пути есть \"..\" (ограниченному процессу запрещено): ";
    return ", нет права на эту операцию: ";
}
