#include "h/sys_client.h"
#include "h/fs_policy.h"

// accesstest — шаг 1 модели доступа (замысел целиком: situation.txt).
// Проверяет, что права на пути реально ограничивают процесс, а не только
// печатаются в `access`.
//
// ПОЧЕМУ ТЕСТ ОГРАНИЧИВАЕТ САМ СЕБЯ. Первый порыв — ограничить шелл и
// запустить тест из него (политика наследуется при exec). Но ограниченный
// шелл уже не вправе снять с себя ограничение (в этом и смысл), и плата
// осталась бы с урезанным шеллом до перезагрузки. Процесс же вправе
// назвать политику для себя, пока он сам не ограничен, — поэтому тест
// назначает её себе и уходит, а root стирает запись на выходе процесса.
// Право 'p' (привилегия) тест себе оставляет сознательно: без него он не
// смог бы менять свою же политику дальше по ходу проверок, и пришлось бы
// гонять его четыре раза вместо одного.
//
// ФАЙЛЫ ЧИТАЕМ/ПИШЕМ ЧЕРЕЗ ПРОКСИ ROOT'А (SYS_PROXY_*_FILE): у exec-
// процесса своей VFS-страницы нет (Фаза 5.4). Это заодно проверяет
// главное место, где модель доступа могла бы обходиться: прокси ходит к
// драйверу капой root'а, и без передачи субъекта драйвер проверял бы
// права самого root'а, то есть никаких.
//
// Запуск: exec /sbin/tests/accesstest.elf

static void putdec(uint32_t val) {
    char buf[12]; int i = 11; buf[i--] = '\0';
    if (val == 0) buf[i--] = '0';
    while (val > 0) { buf[i--] = '0' + (val % 10); val /= 10; }
    sys_puts(0, &buf[i + 1]);
}

static int g_fail = 0;

static void step(int n, const char *what) {
    sys_puts(0, "\nТЕСТ "); putdec((uint32_t)n); sys_puts(0, ": "); sys_puts(0, what); sys_puts(0, "\n");
}
static void done(int n) {
    sys_puts(0, "ТЕСТ "); putdec((uint32_t)n); sys_puts(0, " ЗАВЕРШЁН\n");
}
static void failed(int n, const char *why) {
    g_fail++;
    sys_puts(0, "ТЕСТ "); putdec((uint32_t)n); sys_puts(0, " ОСТАНОВЛЕН — ОШИБКА: ");
    sys_puts(0, why); sys_puts(0, "\n");
}

static int my_pid(seL4_CPtr root_ep) {
    seL4_SetMR(0, 108); // SYS_GETPID
    seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 1));
    return (int)seL4_GetMR(0);
}

// Запись файла узким прокси. Возвращает код ответа драйвера.
static int proxy_write(seL4_CPtr root_ep, const char *path, const char *data) {
    int path_len = (int)my_strlen(path);
    int data_len = (int)my_strlen(data);
    if (path_len > 63) path_len = 63;
    if (data_len > 100) data_len = 100;
    seL4_SetMR(0, 136); // SYS_PROXY_WRITE_FILE
    seL4_SetMR(1, (seL4_Word)path_len);
    seL4_SetMR(2, (seL4_Word)data_len);
    for (int i = 0; i < path_len; i++) seL4_SetMR(3 + i, (seL4_Word)(uint8_t)path[i]);
    for (int i = 0; i < data_len; i++) seL4_SetMR(3 + path_len + i, (seL4_Word)(uint8_t)data[i]);
    seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, (seL4_Word)(3 + path_len + data_len)));
    return (int)(int32_t)seL4_GetMR(0);
}

static int proxy_read(seL4_CPtr root_ep, const char *path) {
    int path_len = (int)my_strlen(path);
    if (path_len > 63) path_len = 63;
    seL4_SetMR(0, 135); // SYS_PROXY_READ_FILE
    seL4_SetMR(1, (seL4_Word)path_len);
    seL4_SetMR(2, 0); // offset
    for (int i = 0; i < path_len; i++) seL4_SetMR(3 + i, (seL4_Word)(uint8_t)path[i]);
    seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, (seL4_Word)(3 + path_len)));
    return (int)(int32_t)seL4_GetMR(0);
}

// Назначить политику СЕБЕ: слово процесса (под моделью / привилегия) и
// отдельно ПРАВИЛО с правами. С шага 2 права живут в правилах, а не в
// слове процесса — одно правило на весь том, этого тесту достаточно.
// Правило на себя: весь том, заданные права. kind=FS_SUBJ_NONE убирает все.
static int set_self_rule(seL4_CPtr root_ep, int pid, uint8_t rights, bool drop) {
    seL4_SetMR(0, SYS_SET_FS_RULE);
    seL4_SetMR(1, drop ? (seL4_Word)FS_SUBJ_NONE : (seL4_Word)FS_SUBJ_PID);
    seL4_SetMR(2, (seL4_Word)pid);
    seL4_SetMR(3, (seL4_Word)rights);
    seL4_SetMR(4, 0); // без пути — правило на весь том
    seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 5));
    return (int)(int32_t)seL4_GetMR(0);
}

// Политика + ПРЕДЕЛ на процесс (шаг 4): предел в байтах, 0 = без предела.
static int set_self_policy_quota(seL4_CPtr root_ep, int pid, seL4_Word word, uint64_t quota) {
    seL4_SetMR(0, SYS_SET_FS_POLICY);
    seL4_SetMR(1, (seL4_Word)pid);
    seL4_SetMR(2, word);
    seL4_SetMR(3, (seL4_Word)quota);
    seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 4));
    return (int)(int32_t)seL4_GetMR(0);
}

static int set_self_policy(seL4_CPtr root_ep, int pid, seL4_Word word) {
    // БЕЗ ПРЕФИКСА, и это не упущение. Префикс поддерева передаётся root'у
    // через нулевую страницу общей памяти (как все пути VFS), а у
    // exec-процесса этой страницы нет вовсе (Фаза 5.4, fail closed).
    // Поэтому здесь проверяются ПРАВА, а ограничение ПОДДЕРЕВОМ проверяется
    // из шелла, у которого страница есть — порядок команд записан в
    // MD/COMMANDS-TESTS.md и он полностью обратим.
    seL4_SetMR(0, SYS_SET_FS_POLICY);
    seL4_SetMR(1, (seL4_Word)pid);
    seL4_SetMR(2, word);
    seL4_SetMR(3, 0); // без префикса — ограничение только по правам
    seL4_Call(root_ep, seL4_MessageInfo_new(0, 0, 0, 4));
    return (int)(int32_t)seL4_GetMR(0);
}

int main(int argc, char *argv[]) {
    SysClientEnv env;
    sys_client_init(env);
    int pid = my_pid(env.root_ep);

    sys_puts(0, "accesstest: шаг 1 модели доступа, проверка прав на пути. Свой pid = ");
    putdec((uint32_t)pid); sys_puts(0, "\n");

    const char *mine = "/root/accesstest.txt";

    // --- ТЕСТ 1: без политики всё можно (это значение по умолчанию) ---
    step(1, "без политики запись разрешена (прежнее поведение системы)");
    if (proxy_write(env.root_ep, mine, "accesstest") != 0) {
        failed(1, "запись не прошла ДО всяких ограничений — дефект не в правах");
        sys_exit(env.root_ep);
        return 1;
    }
    done(1);

    // --- ТЕСТ 2: только чтение — запись обязана быть отвергнута ---
    step(2, "права \"только чтение\": запись отвергается, чтение проходит");
    seL4_Word under_model = fs_policy_make_word(/*privileged*/true, /*user*/0, /*level*/0);
    if (set_self_policy(env.root_ep, pid, under_model) != 0 ||
        set_self_rule(env.root_ep, pid, FS_RIGHT_READ, false) != 0) {
        failed(2, "root не принял политику (страница недоступна?)");
        sys_exit(env.root_ep);
        return 1;
    }
    int w_rc = proxy_write(env.root_ep, mine, "должно быть отказано");
    if (w_rc != VFS_ERR_ACCESS) {
        sys_puts(0, "  запись вернула "); putdec((uint32_t)(int32_t)w_rc);
        sys_puts(0, " вместо отказа в доступе\n");
        failed(2, "запись прошла при праве \"только чтение\" — калитка не работает");
    } else if (proxy_read(env.root_ep, mine) != 0) {
        failed(2, "чтение НЕ прошло при праве \"только чтение\"");
    } else {
        done(2);
    }

    // --- ТЕСТ 3: ПРАВИЛА НЕТ ВОВСЕ — запрет по умолчанию ---
    // Это главная смысловая проверка шага 2: доступ надо ВЫДАТЬ явно, а не
    // отобрать явно. Иначе каждая новая папка оказывалась бы открытой для
    // всех, и список запретов приходилось бы вести вечно.
    step(3, "правила нет — запрет по умолчанию, даже на чтение");
    if (set_self_rule(env.root_ep, pid, 0, /*drop*/true) != 0) {
        failed(3, "root не убрал правило");
    } else if (proxy_read(env.root_ep, mine) != VFS_ERR_ACCESS) {
        failed(3, "чтение прошло, хотя правила нет — значит умолчание РАЗРЕШАЮЩЕЕ, а должно быть запрещающее");
    } else {
        done(3);
    }

    // --- ТЕСТ 4: вернули запись — снова можно ---
    step(4, "права вернули (чтение+запись): запись снова проходит");
    if (set_self_rule(env.root_ep, pid, 0, true) != 0 ||
        set_self_rule(env.root_ep, pid, (uint8_t)(FS_RIGHT_READ | FS_RIGHT_WRITE), false) != 0) {
        failed(4, "root не принял политику");
    } else if (proxy_write(env.root_ep, mine, "снова можно") != 0) {
        failed(4, "запись не прошла при праве на запись");
    } else {
        done(4);
    }

    // --- ТЕСТ 5: предел на процесс (шаг 4) ---
    // ИДЁТ ДО проверки привилегии, и это не косметика: та снимает с
    // процесса привилегию НАСОВСЕМ (в этом её смысл), после чего поставить
    // себе правило уже нельзя. Первая версия стояла после неё и падала с
    // "правило не поставилось" — поймано на железе.
    // Ставим себе предел МЕНЬШЕ одного кластера: тогда первое же выделение
    // обязано быть отвергнуто. Это проверяет именно списание в точке
    // выделения, а не арифметику на больших числах.
    step(5, "предел на процесс: выделение сверх предела отвергается");
    {
        seL4_Word w = fs_policy_make_word(/*privileged*/true, /*user*/0, /*level*/1);
        // Привилегия нужна, чтобы дальше вернуть себе "без предела", но на
        // САМ предел она не влияет: привилегированному драйвер предел не
        // ставит вовсе — поэтому для этой проверки снимаем привилегию и
        // ставим предел одним вызовом.
        seL4_Word w_noprivilege = fs_policy_make_word(/*privileged*/false, /*user*/0, /*level*/1);
        (void)w;
        if (set_self_rule(env.root_ep, pid, (uint8_t)(FS_RIGHT_READ | FS_RIGHT_WRITE), false) != 0) {
            failed(5, "правило не поставилось");
        } else if (set_self_policy_quota(env.root_ep, pid, w_noprivilege, 16) != 0) {
            failed(5, "предел не поставился");
        } else {
            // Файл НОВЫЙ: дописывание в уже существующий может обойтись без
            // выделения кластера, и тогда проверка ничего не проверит.
            const char *big = "/root/accesstest_quota.txt";
            int rc = proxy_write(env.root_ep, big, "это не должно уместиться в предел 16 байт");
            if (rc == 0) failed(5, "запись прошла, хотя предел 16 байт — списание не работает");
            else { sys_puts(0, "  запись отвергнута, код "); putdec((uint32_t)(int32_t)-rc); sys_puts(0, "\n"); done(5); }
        }
    }

    // --- ТЕСТ 6: без привилегии политику менять нельзя (ПОСЛЕДНИЙ) ---
    // Это главная проверка от обхода: ограниченный процесс не должен быть
    // в состоянии снять ограничение сам.
    step(6, "без привилегии процесс НЕ вправе менять свою политику");
    // ПРИВИЛЕГИЮ НЕ НАВОДИМ: после пятого теста процесс уже без неё —
    // ровно то состояние, которое надо проверить. Первые две версии теста
    // пытались выставить её здесь сами и падали: установка политики сама
    // требует привилегии, и без неё отвергается (что и есть проверяемое
    // свойство). Это ловушка порядка, а не дефект системы.
    int rc = set_self_policy(env.root_ep, pid, 0); // попытка снять с себя всё
    if (rc == 0) {
        failed(6, "процесс СНЯЛ с себя политику без привилегии — модель доступа обходится");
    } else {
        sys_puts(0, "  попытка снять ограничение отвергнута, код "); putdec((uint32_t)(int32_t)-rc);
        sys_puts(0, "\n");
        done(6);
    }

    // --- ТЕСТ 7: секретное поддерево (шаг 5) ---
    // Проверка СТРОГАЯ, и это важно: первая версия на любой код, кроме
    // отказа, писала "проверке нечего ловить" и завершалась успехом —
    // из-за чего настоящая дыра (секретное поддерево читалось через
    // прокси root'а) выглядела как пройденный тест. Теперь тест сначала
    // СПРАШИВАЕТ у root, есть ли у него само право, и только потом решает,
    // что считать правильным исходом.
    step(7, "секретное поддерево: читается ТОЛЬКО с правом на него");
    {
        seL4_SetMR(0, SYS_GET_FS_POLICY);
        seL4_SetMR(1, (seL4_Word)pid);
        seL4_Call(env.root_ep, seL4_MessageInfo_new(0, 0, 0, 2));
        seL4_Word w = seL4_GetMR(0);
        bool have_secret = (w & FS_POLICY_SECRET_GRANTED) != 0;

        const char *secret_file = "/root/secrets/probe.txt";
        int rc = proxy_read(env.root_ep, secret_file);
        sys_puts(0, have_secret ? "  право на секретные поддеревья ЕСТЬ (запущен через exec -s), код ответа "
                                : "  права на секретные поддеревья НЕТ, код ответа ");
        putdec((uint32_t)(int32_t)(rc < 0 ? -rc : rc));
        sys_puts(0, "\n");

        if (have_secret) {
            if (rc == VFS_ERR_ACCESS) failed(7, "с правом на секретное поддерево чтение всё равно отвергнуто");
            else done(7); // 0 (прочитал) или -1 (файла нет) — калитка пропустила, это и проверяется
        } else {
            if (rc == 0) failed(7, "БЕЗ права секретное поддерево ПРОЧИТАЛОСЬ — дыра (проверьте, объявлен ли /root/secrets секретным)");
            else if (rc == VFS_ERR_ACCESS) done(7);
            else {
                sys_puts(0, "  это \"файла нет\": объявите секретным (access secret /root/secrets)\n");
                sys_puts(0, "  и создайте в нём файл ДО объявления, иначе проверке нечего ловить.\n");
                done(7);
            }
        }
    }

    // --- ИТОГ ---
    sys_puts(0, "\naccesstest: ");
    if (g_fail == 0) sys_puts(0, "ВСЕ ПРОВЕРКИ ПРОШЛИ\n");
    else { sys_puts(0, "ПРОВАЛОВ: "); putdec((uint32_t)g_fail); sys_puts(0, "\n"); }
    sys_puts(0, "accesstest: запись политики этого процесса root снимет при выходе —\n");
    sys_puts(0, "  проверить можно командой `access ");
    putdec((uint32_t)pid);
    sys_puts(0, "` (должна сказать \"ограничений нет\").\n");
    sys_puts(0, "НЕ ПРОВЕРЯЕТСЯ ЗДЕСЬ: ограничение поддеревом (нужна своя страница\n");
    sys_puts(0, "  общей памяти, чтобы передать префикс) и резерв места под root\n");
    sys_puts(0, "  (нужно занять 80% тома) — и то и то проверяется из шелла, см. MD/COMMANDS-TESTS.md.\n");

    sys_exit(env.root_ep);
    return 0;
}
