// Проверка ЛОГИКИ замера питания прямо в прошивке шилда. ЖЕЛЕЗО НЕ НУЖНО.
//
// ЗАЧЕМ. powersense_parse.sh проверяет разбор строки на стороне хоста, то
// есть читателя. А кто проверяет писателя? Главный инвариант живёт именно в
// прошивке: "не знаю" не должно выдаваться за "выключено" (и наоборот).
// Неподключённый вход АЦП висит в воздухе и читается КАК УГОДНО, вплоть до
// полных 3.3 В, поэтому односторонняя проверка доверия тут не годится — а
// увидеть это на железе нельзя, не отпаяв провод.
//
// Собирается вместе с настоящим main_v2.cpp, функции берутся из него, не из
// пересказа. Время и АЦП подменяются через g_millis / g_adc_mv.
#include <cstdio>
#include "Arduino.h"

extern int  readRailMv();
extern bool senseTrustworthy();
extern const char* powerState();
extern bool waitRail(bool wantOn, unsigned long limitMs);
extern void powerOn();
extern void powerOff();
extern int  railMv;
extern int  railMinMv;
// Два числа берутся из самой прошивки обёрткой fwbuild.sh и приходят через
// -D: ссылаться на них напрямую нельзя (у const на уровне файла в C++
// внутренняя связь), а держать здесь КОПИЮ значило бы проверять копию.
#if !defined(FW_POWER_CTRL_PIN) || !defined(FW_RAIL_ON_MV)
#error "собирать только через fwbuild.sh: он подставляет -DFW_POWER_CTRL_PIN и -DFW_RAIL_ON_MV из прошивки"
#endif
static const int POWER_CTRL_PIN = FW_POWER_CTRL_PIN;
static const int RAIL_ON_MV     = FW_RAIL_ON_MV;
extern void setup();
extern void loop();

static int pass = 0, fail = 0;

static void ok(bool cond, const char* what, const char* detail = "") {
    if (cond) { pass++; printf("  ПРОШЛО: %s %s\n", what, detail); }
    else      { fail++; printf("  НЕ ПРОШЛО: %s %s\n", what, detail); }
}

// Привести шилд в состояние "команда отдана давно", чтобы переходный
// процесс не маскировал ответ.
static void settle(bool on, uint32_t adc_mv) {
    g_millis += 10000;
    if (on) powerOn(); else powerOff();
    g_millis += 3000;           // больше 1500 мс окна переходного процесса
    g_adc_mv = adc_mv;
    readRailMv();
}

int main() {
    g_millis = 1000;
    setup();
    loop();

    printf("=== ТЕСТ 1: ключ питания снят после старта ESP ===\n");
    // Если бы вывод оставался поднятым, перезагрузка моста включала бы плату
    // сама, и "обесточена" переставало бы быть устойчивым состоянием.
    ok(g_pin_level[POWER_CTRL_PIN] == LOW, "после setup() питание снято");

    printf("=== ТЕСТ 2: пересчёт делителя ===\n");
    char buf[96];
    g_adc_mv = 0;    readRailMv();
    ok(railMv == 0, "нуль на входе = нуль на рельсе");
    g_adc_mv = 1647; readRailMv();          // 3.3 В через делитель ~1:2
    snprintf(buf, sizeof buf, "(вход 1647 мВ -> рельс %d мВ)", railMv);
    ok(railMv > 3250 && railMv < 3350, "рабочая точка 3.3 В узнаётся", buf);
    g_adc_mv = 823;  readRailMv();          // половина -> ~1.65 В
    snprintf(buf, sizeof buf, "(вход 823 мВ -> рельс %d мВ)", railMv);
    ok(railMv > 1600 && railMv < 1700, "масштаб линеен, а не удвоен дважды", buf);

    printf("=== ТЕСТ 3: три состояния рельса ===\n");
    settle(true, 1647);  ok(powerState()[0] == 'o' && powerState()[1] == 'n', "подано -> on");
    settle(false, 5);    ok(powerState()[0] == 'o' && powerState()[1] == 'f', "снято -> off");
    settle(true, 900);   ok(powerState()[0] == 's', "между порогами -> sag", "(просадка, а не выключено)");

    printf("=== ТЕСТ 4: 'не знаю' не выдаётся за ответ ===\n");
    // Обе половины обязательны: первая ловит отсутствие провода, вторая —
    // висящий в воздухе вход, который иначе читался бы как живое питание.
    settle(true, 10);
    ok(!senseTrustworthy(), "ключ включён, а на входе нуль -> датчику не верим");
    ok(powerState()[0] == 'u', "и состояние именно unknown, не off");
    settle(false, 1647);
    ok(!senseTrustworthy(), "ключ выключен, а на входе напряжение -> не верим");
    ok(powerState()[0] == 'u', "и состояние именно unknown, не on");

    printf("=== ТЕСТ 5: переходный процесс не объявляется поломкой ===\n");
    g_millis += 10000; g_adc_mv = 5; readRailMv();
    powerOn();                                  // команда только что отдана
    g_adc_mv = 5; readRailMv();                 // рельс ещё не поднялся
    ok(senseTrustworthy(), "сразу после команды судить рано, доверие сохранено");

    printf("=== ТЕСТ 6: ожидание рельса кончается, а не висит ===\n");
    settle(true, 1647);
    ok(waitRail(true, 2500), "рельс уже поднят -> ждать нечего");
    unsigned long t0 = g_millis;
    g_adc_mv = 1647;                            // рельс НЕ опустится
    bool down = waitRail(false, 4000);
    snprintf(buf, sizeof buf, "(прошло %lu мс)", g_millis - t0);
    ok(!down, "спада не случилось -> честный отказ по таймауту", buf);
    ok(g_millis - t0 >= 3900 && g_millis - t0 < 5000, "и вышли по сроку, а не раньше", buf);

    printf("=== ТЕСТ 7: просадка между опросами не теряется ===\n");
    settle(true, 1647);
    railMinMv = 99999; readRailMv();
    g_adc_mv = 400; readRailMv();               // короткий провал
    g_adc_mv = 1647; readRailMv();              // и обратно
    snprintf(buf, sizeof buf, "(минимум %d мВ при текущих %d мВ)", railMinMv, railMv);
    ok(railMinMv < RAIL_ON_MV && railMv >= RAIL_ON_MV, "минимум помнит провал", buf);

    printf("=== СВОДКА: прошло %d, не прошло %d ===\n", pass, fail);
    return fail == 0 ? 0 : 1;
}
