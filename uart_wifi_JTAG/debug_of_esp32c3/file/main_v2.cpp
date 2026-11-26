// Мост UART<->TCP для RPi4 на Adafruit QT Py ESP32-C3 + управление питанием
// платы через N-MOSFET + ИЗМЕРЕНИЕ напряжения на рельсе 3.3 В платы.
//
// Собрано из двух ветвей: светодиодная индикация и распиновка взяты из
// прошивки, реально залитой в шилд (main_v2.1.cpp), замер питания добавлен
// к ней. ВАЖНО: POWER_CTRL_PIN = 10 — это проверенный на железе вывод
// (SCK на гребёнке QT Py C3); в ветви с замером стояла 1, что было ошибкой.

#include <WiFi.h>
#include <esp_wifi.h>
#include <WebServer.h>

const char* ssid = "OpenWrt2.4";
const char* password = "623636889";

const int POWER_CTRL_PIN = 10;          // затвор N-MOSFET -> питание RPi4 (SCK)
const int TX_LED_PIN     = 7;           // MO
const int RX_LED_PIN     = 8;           // MI

const unsigned long RESTART_OFF_MS = 3000;    // сколько держим питание снятым при /restart
const unsigned long IDLE_TIMEOUT_MS = 10000;  // через сколько простоя уходим в энергосбережение Wi-Fi

const unsigned long LED_ACTIVITY_MS = 5;      // вспышка на пачку байтов
const unsigned long LED_BLINK_MS    = 200;    // полупериод служебного мигания

// UART
HardwareSerial UartBridge(1);
WiFiServer server(23);
WiFiClient client;
WebServer httpServer(80);

// Wi-Fi power save
unsigned long lastActivityTime = 0;
bool psActive = false;                        // true - режим NONE (без сна, без задержки первого пакета)

// --------------------------------------------------
// LED INDICATION
// --------------------------------------------------

struct LedState {
    bool active = false;
    unsigned long offTime = 0;
};

LedState txLed;
LedState rxLed;

struct BlinkSequence {
    bool running = false;
    bool ledState = false;
    uint8_t pulses = 0;
    uint8_t completedPulses = 0;
    unsigned long lastChange = 0;
};

BlinkSequence startupBlink;

void ledOn(int pin) {
    digitalWrite(pin, HIGH);
}

void ledOff(int pin) {
    digitalWrite(pin, LOW);
}

void triggerLed(LedState &led, int pin) {
    led.active = true;
    led.offTime = millis() + LED_ACTIVITY_MS;
    ledOn(pin);
}

void updateActivityLed(LedState &led, int pin) {
    if (led.active && (long)(millis() - led.offTime) >= 0) {
        led.active = false;
        ledOff(pin);
    }
}

void startBlink(uint8_t pulses) {
    startupBlink.running = true;
    startupBlink.ledState = true;
    startupBlink.pulses = pulses;
    startupBlink.completedPulses = 0;
    startupBlink.lastChange = millis();

    ledOn(TX_LED_PIN);
    ledOn(RX_LED_PIN);
}

void updateBlink() {
    if (!startupBlink.running) return;

    unsigned long now = millis();

    if (now - startupBlink.lastChange < LED_BLINK_MS) return;

    startupBlink.lastChange = now;

    if (startupBlink.ledState) {
        ledOff(TX_LED_PIN);
        ledOff(RX_LED_PIN);

        startupBlink.ledState = false;
        startupBlink.completedPulses++;

        if (startupBlink.completedPulses >= startupBlink.pulses) {
            startupBlink.running = false;
        }
    } else {
        ledOn(TX_LED_PIN);
        ledOn(RX_LED_PIN);
        startupBlink.ledState = true;
    }
}

void updateLeds() {
    if (startupBlink.running) {
        updateBlink();
        return;
    }

    updateActivityLed(txLed, TX_LED_PIN);
    updateActivityLed(rxLed, RX_LED_PIN);
}

// ============================================================================
// ИЗМЕРЕНИЕ ПИТАНИЯ ПЛАТЫ (а не предположение о нём)
// ============================================================================
// ЗАЧЕМ. До этого "включена ли плата" выводилось КОСВЕННО: послали /on и
// смотрели, растёт ли журнал консоли. Два отказа подряд 2026-11-26 показали
// цену такого вывода:
//   * у уже включённой платы журнал не растёт — харнесс пять раз позвал /on
//     и объявил "плата не включается", хотя она стояла на приглашении;
//   * один /off НЕ снял питание, плата продолжала писать, а прогон пошёл
//     проверять целостность — не состоявшийся обрыв замаскировался под
//     дефект проверки (issuse.txt №83).
// Оба случая — вердикт из косвенного признака. Напряжение на рельсе 3.3 В
// самой платы отвечает на вопрос прямо.
//
// ПОЧЕМУ АЦП, А НЕ ПРОСТО ЦИФРОВОЙ ВХОД. Цифровой вход различает только
// "есть/нет", а нам нужна ещё и ПРОСАДКА: ведущая гипотеза №83 — что
// неудавшийся /off всё же просадил питание, не сбросив процессор. Такое
// видно только числом. Заодно минимум между опросами запоминается, поэтому
// короткий провал не теряется между запросами.
//
// ПОДКЛЮЧЕНИЕ (делает человек, см. POWER-SENSE.md рядом):
//   RPi4 3V3 (вывод 1 или 17 гребёнки) --[99.5k]--+--[99.2k]-- GND
//                                                |
//                                         GPIO3 (A1 на QT Py C3)
// Делитель ~1:2 обязателен: АЦП ESP32-C3 линеен примерно до 2.5 В, а 3.3 В
// он бы просто упёр в потолок. ~100 кОм заодно ограничивают ток до ~33 мкА —
// это защита на случай, когда ESP обесточен, а плата под питанием.
// Земля у моста и платы общая уже по UART.
// Номиналы ИЗМЕРЕНЫ (2026-11-26), а не взяты с маркировки, и подставлены
// ниже. Поправка к ровному 1:2 — всего 0.15% (на 3.3 В это 5 мВ), то есть
// заметно МЕНЬШЕ собственной погрешности АЦП; на порогах 2800/800 мВ она не
// меняет ничего. Константы всё равно вынесены: когда делитель соберут на
// других резисторах, правка будет в двух числах, а не в формуле.
// Вывод 3 свободен: заняты 7/8 (светодиоды), 10 (ключ питания), 20/21 (UART).
const int POWER_SENSE_PIN = 3;              // ADC1_CH3; свободная альтернатива — GPIO4 (A0)
const int SENSE_R_TOP_OHM = 99500;          // измерено: от 3V3 платы к узлу
const int SENSE_R_BOT_OHM = 99200;          // измерено: от узла к GND (на нём и мерим)
const int RAIL_ON_MV      = 2800;           // от этого и выше — рельс поднят
const int RAIL_OFF_MV     = 800;            // до этого и ниже — снято
const int RAIL_WIRED_MV   = 300;            // ниже этого при включённом ключе = датчик не подключён
const unsigned long SENSE_PERIOD_MS = 5;    // как часто берём отсчёт в loop()
const unsigned long RAIL_ON_WAIT_MS  = 2500; // сколько ждём подъёма рельса после /on
const unsigned long RAIL_OFF_WAIT_MS = 4000; // и спада после /off (конденсаторы платы)

bool ctrlOn = false;                  // что МЫ скомандовали ключу
int  railMv = 0;                      // последний отсчёт, приведённый к рельсу
int  railMinMv = 99999;               // минимум с прошлого запроса /power
unsigned long lastSenseMs = 0;
unsigned long ctrlChangedMs = 0;

int readRailMv() {
    // analogReadMilliVolts учитывает заводскую калибровку АЦП — без неё
    // пришлось бы держать свои поправочные коэффициенты на каждый экземпляр.
    // Приведение к рельсу: V_рельс = V_узел * (Rв + Rн) / Rн. Умножение в
    // 64 битах, потому что 3300 мВ * 198700 Ом переполнило бы int не сразу,
    // но от такого запаса зависит правильность, а не скорость.
    int mv = (int)((long long)analogReadMilliVolts(POWER_SENSE_PIN)
                   * (SENSE_R_TOP_OHM + SENSE_R_BOT_OHM) / SENSE_R_BOT_OHM);
    railMv = mv;
    if (mv < railMinMv) railMinMv = mv;
    return mv;
}

// МОЖНО ЛИ ВЕРИТЬ ДАТЧИКУ. Проверка ДВУСТОРОННЯЯ, и вторая половина не
// лишняя: НЕподключённый вход АЦП висит в воздухе и читается как угодно,
// в том числе как полные 3.3 В. Односторонняя проверка ("ключ включён, а
// на входе нуль") такой случай пропускала бы, и при снятом питании шилд
// бодро отвечал бы "on" — то есть ложная уверенность вместо честного
// "не знаю". Поэтому:
//   * ключ включён, а на входе почти нуль  -> провода нет;
//   * ключ выключен, а на входе напряжение -> вход висит (или плата питается
//     откуда-то ещё, чего на этом стенде быть не должно).
// В обоих случаях ответ — unknown, и харнесс переходит на прежние косвенные
// признаки, вместо того чтобы поверить вымыслу.
bool senseTrustworthy() {
    if (millis() - ctrlChangedMs < 1500) return true;  // переходный процесс, судить рано
    if (ctrlOn)  return railMv >= RAIL_WIRED_MV;
    return railMv <= RAIL_OFF_MV;
}

const char* powerState() {
    if (!senseTrustworthy()) return "unknown";
    if (railMv >= RAIL_ON_MV)  return "on";
    if (railMv <= RAIL_OFF_MV) return "off";
    return "sag";                                  // между порогами — просадка
}

// Перекачка байтов UART<->TCP. Объявлена здесь, потому что её обязано
// вызывать ожидание рельса: без этого /on блокировал бы цикл на 2.5 с, и
// НАЧАЛО ЗАГРУЗКИ ПЛАТЫ (баннер U-Boot) уходило бы в никуда — приёмный
// буфер UART всего 1 КБ. Потерянный загрузочный лог стоил бы отдельной
// сессии разбирательств, причём на пустом месте.
bool pumpBridge();

// Ждём, пока рельс придёт в ожидаемое состояние. Возвращает true, если
// пришёл. Именно это превращает "послали команду" в "команда подействовала".
bool waitRail(bool wantOn, unsigned long limitMs) {
    unsigned long start = millis();
    while (millis() - start < limitMs) {
        readRailMv();
        if (wantOn  && railMv >= RAIL_ON_MV)  return true;
        if (!wantOn && railMv <= RAIL_OFF_MV) return true;
        pumpBridge();   // не теряем консоль, пока ждём
        updateLeds();   // и индикация не залипает на все 2.5-4 с ожидания
        delay(5);
    }
    return false;
}

String powerReport() {
    String s;
    s += "state="; s += powerState();
    s += " rail_mv="; s += railMv;
    s += " rail_min_mv="; s += (railMinMv == 99999 ? railMv : railMinMv);
    s += " ctrl="; s += (ctrlOn ? "on" : "off");
    s += " trust="; s += (senseTrustworthy() ? "yes" : "no");
    s += "\n";
    return s;
}

// --------------------------------------------------
// WIFI POWER SAVE
// --------------------------------------------------

void setPowerSaveMode(bool wantActive) {
    if (wantActive == psActive) return;   // уже в нужном режиме, не дёргаем лишний раз

    if (wantActive) {
        esp_wifi_set_ps(WIFI_PS_NONE);       // полная мощность, без задержки первого пакета
    } else {
        esp_wifi_set_ps(WIFI_PS_MIN_MODEM);  // энергосбережение, меньше нагрев в простое
    }

    psActive = wantActive;
}

// --------------------------------------------------
// RPI4 POWER CONTROL
// --------------------------------------------------

void powerOn() {
    digitalWrite(POWER_CTRL_PIN, HIGH);
    ctrlOn = true; ctrlChangedMs = millis();
    Serial.println("RPi4 power: ON");
}

void powerOff() {
    digitalWrite(POWER_CTRL_PIN, LOW);
    ctrlOn = false; ctrlChangedMs = millis();
    Serial.println("RPi4 power: OFF");
}

// Ответ содержит ИЗМЕРЕННЫЙ исход, а не факт отправки команды. Префикс
// "OK:"/"WARN:" оставлен, чтобы старые вызывающие (они смотрят только на код
// 200) не поломались, а новые могли отличить подействовало от нет.
void handlePowerOn() {
    powerOn();
    bool up = waitRail(true, RAIL_ON_WAIT_MS);
    String body = (up ? "OK: power on\n" : "WARN: power on commanded, rail did NOT come up\n");
    if (!senseTrustworthy()) body = "OK: power on (sense untrusted, state unknown)\n";
    httpServer.send(200, "text/plain", body + powerReport());
}

void handlePowerOff() {
    powerOff();
    bool down = waitRail(false, RAIL_OFF_WAIT_MS);
    String body = (down ? "OK: power off\n" : "WARN: power off commanded, rail still UP\n");
    httpServer.send(200, "text/plain", body + powerReport());
}

void handlePowerRestart() {
    unsigned long t0 = millis();
    powerOff();
    bool down = waitRail(false, RAIL_OFF_WAIT_MS);
    // Пауза считается ОТ КОМАНДЫ, а ожидание спада входит в неё. Иначе
    // ответ приходил бы позже, чем `curl -m 10` в наших же скриптах
    // (4с спад + 3с пауза + 2.5с подъём = 9.5с — впритык к обрыву).
    unsigned long spent = millis() - t0;
    if (spent < RESTART_OFF_MS) delay(RESTART_OFF_MS - spent);
    powerOn();
    bool up = waitRail(true, RAIL_ON_WAIT_MS);
    String body = (down && up) ? "OK: restarted\n"
                 : (!down ? "WARN: rail did not go down\n" : "WARN: rail did not come back up\n");
    httpServer.send(200, "text/plain", body + powerReport());
}

// Опрос состояния питания. Отдаёт и минимум с прошлого запроса — так
// короткая просадка между опросами не теряется, а именно её мы и ищем
// (issuse.txt №83). Минимум сбрасывается ПОСЛЕ отдачи.
void handlePower() {
    readRailMv();
    httpServer.send(200, "text/plain", powerReport());
    railMinMv = 99999;
}

// --------------------------------------------------
// SETUP
// --------------------------------------------------

void setup() {
    pinMode(POWER_CTRL_PIN, OUTPUT);
    digitalWrite(POWER_CTRL_PIN, LOW);  // питание остаётся снятым при старте/перезагрузке ESP32
    ctrlOn = false; ctrlChangedMs = millis();

    pinMode(TX_LED_PIN, OUTPUT);
    pinMode(RX_LED_PIN, OUTPUT);

    ledOff(TX_LED_PIN);
    ledOff(RX_LED_PIN);

    // 12 бит и аттенюация 11 дБ: с делителем 1:2 рабочая точка 3.3 В -> 1.65 В
    // лежит в линейной части, а не у потолка АЦП.
    analogReadResolution(12);
    analogSetPinAttenuation(POWER_SENSE_PIN, ADC_11db);

    Serial.begin(115200);
    delay(1500);                        // время открыть Serial Monitor до первых логов

    // ESP32 boot indication: one blink
    startBlink(1);

    // Увеличенные буферы UART - важно для потокового вывода (например логов sel4test)
    UartBridge.setRxBufferSize(1024);
    UartBridge.setTxBufferSize(1024);
    UartBridge.begin(115200, SERIAL_8N1, 20, 21);  // RX=20, TX=21 -> к RPi4

    WiFi.mode(WIFI_STA);
    esp_wifi_set_ps(WIFI_PS_NONE);        // стартуем в активном режиме - мгновенный отклик сразу после подключения
    psActive = true;
    WiFi.setTxPower(WIFI_POWER_11dBm);   // критично для стабильного коннекта на этой плате

    Serial.print("Connecting to WiFi: ");
    Serial.println(ssid);

    WiFi.begin(ssid, password);

    uint32_t start = millis();

    while (WiFi.status() != WL_CONNECTED &&
           millis() - start < 30000) {
        updateLeds();
        delay(10);
    }

    if (WiFi.status() == WL_CONNECTED) {
        Serial.print("Connected! IP address: ");
        Serial.println(WiFi.localIP());

        server.begin();
        server.setNoDelay(true);

        lastActivityTime = millis();   // чтобы не уйти в сон сразу же после подключения

        httpServer.on("/on", handlePowerOn);
        httpServer.on("/off", handlePowerOff);
        httpServer.on("/restart", handlePowerRestart);
        httpServer.on("/power", handlePower);
        httpServer.begin();

        // Wi-Fi connected indication: two blinks
        startBlink(2);

    } else {
        Serial.println("WiFi FAILED to connect.");
    }
}

// --------------------------------------------------
// LOOP
// --------------------------------------------------

// Один проход перекачки в обе стороны. true = байты были.
// Вынесено из loop() ради waitRail (см. объявление выше): логика ровно та
// же, пачками, а не по байту.
// Приёмник UART опустошается ДАЖЕ без TCP-клиента (байты тогда отбрасываются):
// если этого не делать, буфер в 1 КБ забивается, драйвер начинает терять
// НОВЫЕ байты, и после переподключения мы получаем начало провала вместо
// актуального вывода — включая приглашение шелла, по которому ищут готовность.
bool pumpBridge()
{
    static uint8_t buf[256];
    bool had = false;

    // Из сети -> в UART (TX)
    while (client && client.connected() && client.available()) {
        int n = client.read(buf, min((int)client.available(), (int)sizeof(buf)));
        if (n > 0) {
            UartBridge.write(buf, n);
            triggerLed(txLed, TX_LED_PIN);
            had = true;
        }
    }

    // Из UART -> в сеть (RX)
    while (UartBridge.available()) {
        int n = UartBridge.read(buf, min((int)UartBridge.available(), (int)sizeof(buf)));
        if (n > 0) {
            if (client && client.connected()) {
                client.write(buf, n);
            }
            triggerLed(rxLed, RX_LED_PIN);
            had = true;
        }
    }

    return had;
}

void loop()
{
    updateLeds();

    if (WiFi.status() != WL_CONNECTED) {
        static unsigned long lastReconnectAttempt = 0;

        if (millis() - lastReconnectAttempt > 2000) {
            Serial.println("WiFi lost, reconnecting...");

            WiFi.disconnect();
            WiFi.begin(ssid, password);

            lastReconnectAttempt = millis();
        }

        return;
    }

    httpServer.handleClient();

    // Отсчёт напряжения — в общем цикле, а не только по запросу: иначе
    // просадка между двумя опросами просто не существовала бы для нас.
    if (millis() - lastSenseMs >= SENSE_PERIOD_MS) {
        lastSenseMs = millis();
        readRailMv();
    }

    if (!client || !client.connected()) {
        client = server.available();

        if (client) {
            client.setNoDelay(true);   // явно отключаем Nagle для этого соединения
        }
    }

    bool hadActivity = pumpBridge();

    // Переключение power-save: активность -> полная мощность, простой -> сон
    if (hadActivity) {
        setPowerSaveMode(true);
        lastActivityTime = millis();

    } else if (psActive &&
               millis() - lastActivityTime > IDLE_TIMEOUT_MS) {
        setPowerSaveMode(false);
    }

    updateLeds();
}
