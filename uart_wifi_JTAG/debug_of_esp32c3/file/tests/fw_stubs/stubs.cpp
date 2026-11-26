#include "Arduino.h"
#include "WiFi.h"
#include "esp_wifi.h"

HardwareSerial Serial;
WiFiClass WiFi;

unsigned long g_millis = 0;
uint32_t g_adc_mv = 0;
int g_pin_level[64] = {0};

unsigned long millis() { return g_millis; }
// delay не спит, а ДВИГАЕТ время: иначе ожидание рельса в waitRail() стало
// бы бесконечным циклом, и тест завис бы вместо того, чтобы что-то сказать.
void delay(unsigned long ms) { g_millis += ms; }
void pinMode(int, int) {}
void digitalWrite(int pin, int v) { if (pin >= 0 && pin < 64) g_pin_level[pin] = v; }
uint32_t analogReadMilliVolts(int) { return g_adc_mv; }
void analogReadResolution(int) {}
void analogSetPinAttenuation(int, adc_attenuation_t) {}
int esp_wifi_set_ps(wifi_ps_type_t) { return 0; }
