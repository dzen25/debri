// Заглушки Arduino-ядра: ровно столько, сколько нужно, чтобы СОБРАТЬ
// прошивку шилда на сервере и подёргать её логику. Поведение периферии не
// воспроизводится; всё, что должно быть управляемым из теста, вынесено в
// глобальные g_* (см. stubs.cpp).
#pragma once
#include <string>
#include <cstdint>

#define HIGH 1
#define LOW 0
#define OUTPUT 1
#define SERIAL_8N1 0x800001c

extern unsigned long g_millis;      // тест двигает время сам
extern uint32_t g_adc_mv;           // что "видит" АЦП на входе (ДО делителя)
extern int g_pin_level[64];         // последнее состояние вывода

unsigned long millis();
void delay(unsigned long);
void pinMode(int, int);
void digitalWrite(int, int);
uint32_t analogReadMilliVolts(int);
void analogReadResolution(int);
enum adc_attenuation_t { ADC_0db, ADC_2_5db, ADC_6db, ADC_11db };
void analogSetPinAttenuation(int, adc_attenuation_t);
template <class T> T min(T a, T b) { return a < b ? a : b; }

class String {
public:
    std::string s;
    String() {}
    String(const char* p) : s(p) {}
    String& operator+=(const char* p) { s += p; return *this; }
    String& operator+=(const String& o) { s += o.s; return *this; }
    String& operator+=(int v) { s += std::to_string(v); return *this; }
    String& operator+=(unsigned long v) { s += std::to_string(v); return *this; }
};
inline String operator+(const String& a, const String& b) { String r = a; r += b; return r; }

class IPAddress {};

class Print {
public:
    void print(const char*) {}
    void print(int) {}
    void println(const char*) {}
    void println() {}
    void println(IPAddress) {}
};

class HardwareSerial : public Print {
public:
    HardwareSerial(int = 0) {}
    void begin(unsigned long, uint32_t = SERIAL_8N1, int = -1, int = -1) {}
    void setRxBufferSize(int) {}
    void setTxBufferSize(int) {}
    int available() { return 0; }
    int read(uint8_t*, int) { return 0; }
    int write(const uint8_t*, int) { return 0; }
};
extern HardwareSerial Serial;
