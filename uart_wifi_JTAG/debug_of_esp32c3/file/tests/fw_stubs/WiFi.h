#pragma once
#include "Arduino.h"
#define WL_CONNECTED 3
enum wifi_mode { WIFI_STA = 1 };
enum wifi_power { WIFI_POWER_11dBm = 44 };

class WiFiClass {
public:
    void mode(wifi_mode) {}
    void begin(const char*, const char*) {}
    void disconnect() {}
    int status() { return WL_CONNECTED; }
    IPAddress localIP() { return IPAddress(); }
    void setTxPower(wifi_power) {}
};
extern WiFiClass WiFi;

class WiFiClient {
public:
    operator bool() const { return false; }
    bool connected() { return false; }
    int available() { return 0; }
    int read(uint8_t*, int) { return 0; }
    int write(const uint8_t*, int) { return 0; }
    void setNoDelay(bool) {}
};

class WiFiServer {
public:
    WiFiServer(int) {}
    void begin() {}
    void setNoDelay(bool) {}
    WiFiClient available() { return WiFiClient(); }
};
