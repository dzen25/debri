#pragma once
// h/pbkdf2.h — SHA-1, HMAC-SHA1 и PBKDF2-HMAC-SHA1 одной копией на всё
// дерево.
//
// ПОЧЕМУ ВЫНЕСЕНО. Код жил в wifi_driver.cpp (ключ WPA2 считается на
// плате). Шагу 3 модели доступа он нужен для паролей пользователей, и
// считать их обязан ROOT, а не шелл: шелл не должен ВООБЩЕ видеть
// содержимое /etc/users, иначе ограниченный пользователь уносит хеши и
// перебирает их офлайн. Копировать же реализацию во второй файл нельзя —
// у нас уже был случай, когда одна из двух копий жила непроверенной
// (см. wifi_join_with_pmk в wifi_driver.cpp).
//
// Самотест (wifi_pbkdf2_selftest в wifi_driver.cpp) печатается на каждой
// загрузке и проверяет ровно этот код — значит и пароли считаются тем, что
// уже проверено на железе.
#include <stdint.h>

static void sha1_transform(uint32_t state[5], const uint8_t block[64]) {
    uint32_t w[80];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i * 4] << 24) | ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) | ((uint32_t)block[i * 4 + 3]);
    }
    for (int i = 16; i < 80; i++) {
        uint32_t v = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
        w[i] = (v << 1) | (v >> 31);
    }
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3], e = state[4];
    for (int i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20)      { f = (b & c) | ((~b) & d);      k = 0x5A827999u; }
        else if (i < 40) { f = b ^ c ^ d;                 k = 0x6ED9EBA1u; }
        else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDCu; }
        else             { f = b ^ c ^ d;                 k = 0xCA62C1D6u; }
        uint32_t temp = ((a << 5) | (a >> 27)) + f + e + k + w[i];
        e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = temp;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d; state[4] += e;
}

// len ограничена практическим использованием ниже (HMAC-ключи/сообщения,
// максимум ~128 байт) — буфер хвоста/паддинга размером 128 байт с запасом.
static void sha1(const uint8_t *data, uint32_t len, uint8_t out[20]) {
    uint32_t state[5] = {0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u};
    uint64_t bitlen = (uint64_t)len * 8u;
    uint32_t full_blocks = len / 64u;
    for (uint32_t b = 0; b < full_blocks; b++) sha1_transform(state, data + b * 64u);

    uint8_t buf[128];
    uint32_t rem = len - full_blocks * 64u;
    for (uint32_t i = 0; i < rem; i++) buf[i] = data[full_blocks * 64u + i];
    buf[rem] = 0x80u;
    uint32_t padlen = rem + 1u;
    uint32_t total_blocks = (padlen + 8u <= 64u) ? 1u : 2u;
    uint32_t total_len = total_blocks * 64u;
    for (uint32_t i = padlen; i < total_len - 8u; i++) buf[i] = 0;
    for (int i = 0; i < 8; i++) buf[total_len - 1 - i] = (uint8_t)(bitlen >> (i * 8));
    for (uint32_t b = 0; b < total_blocks; b++) sha1_transform(state, buf + b * 64u);

    for (int i = 0; i < 5; i++) {
        out[i * 4]     = (uint8_t)(state[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(state[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(state[i] >> 8);
        out[i * 4 + 3] = (uint8_t)(state[i]);
    }
}

// --- HMAC-SHA1 (RFC 2104). key_len до 64 байт покрывает пароль (максимум
// 63 по спецификации WPA2) без необходимости хешировать сам ключ. ---
static void hmac_sha1(const uint8_t *key, uint32_t key_len,
                       const uint8_t *msg, uint32_t msg_len, uint8_t out[20]) {
    uint8_t k[64];
    if (key_len > 64u) {
        uint8_t kh[20];
        sha1(key, key_len, kh);
        for (uint32_t i = 0; i < 20u; i++) k[i] = kh[i];
        for (uint32_t i = 20u; i < 64u; i++) k[i] = 0;
    } else {
        uint32_t i = 0;
        for (; i < key_len; i++) k[i] = key[i];
        for (; i < 64u; i++) k[i] = 0;
    }
    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; i++) { ipad[i] = (uint8_t)(k[i] ^ 0x36u); opad[i] = (uint8_t)(k[i] ^ 0x5Cu); }

    // msg_len здесь никогда не превышает ~36 байт (SSID(32)+4-байтный
    // счётчик PBKDF2, либо 20-байтный промежуточный хеш) — 128 байт с запасом.
    uint8_t inner_buf[64 + 128];
    for (int i = 0; i < 64; i++) inner_buf[i] = ipad[i];
    for (uint32_t i = 0; i < msg_len; i++) inner_buf[64 + i] = msg[i];
    uint8_t inner_hash[20];
    sha1(inner_buf, 64u + msg_len, inner_hash);

    uint8_t outer_buf[64 + 20];
    for (int i = 0; i < 64; i++) outer_buf[i] = opad[i];
    for (int i = 0; i < 20; i++) outer_buf[64 + i] = inner_hash[i];
    sha1(outer_buf, 64u + 20u, out);
}

// --- PBKDF2-HMAC-SHA1 (RFC 2898) — используется WPA2-PSK для превращения
// passphrase+SSID в 256-битный PMK, 4096 итераций (802.11i). ---
static void pbkdf2_hmac_sha1(const uint8_t *password, uint32_t password_len,
                              const uint8_t *salt, uint32_t salt_len,
                              uint32_t iterations, uint8_t *out, uint32_t dklen) {
    constexpr uint32_t HLEN = 20;
    uint32_t blocks = (dklen + HLEN - 1u) / HLEN;
    uint8_t salt_buf[36]; // SSID (<=32) + 4-байтный BE-счётчик блока
    for (uint32_t block_idx = 1; block_idx <= blocks; block_idx++) {
        for (uint32_t i = 0; i < salt_len; i++) salt_buf[i] = salt[i];
        salt_buf[salt_len + 0] = (uint8_t)(block_idx >> 24);
        salt_buf[salt_len + 1] = (uint8_t)(block_idx >> 16);
        salt_buf[salt_len + 2] = (uint8_t)(block_idx >> 8);
        salt_buf[salt_len + 3] = (uint8_t)(block_idx);

        uint8_t u[20];
        hmac_sha1(password, password_len, salt_buf, salt_len + 4u, u); // U1
        uint8_t t[20];
        for (int i = 0; i < 20; i++) t[i] = u[i];
        for (uint32_t iter = 1; iter < iterations; iter++) {
            uint8_t u_next[20];
            hmac_sha1(password, password_len, u, 20u, u_next);
            for (int i = 0; i < 20; i++) { u[i] = u_next[i]; t[i] = (uint8_t)(t[i] ^ u_next[i]); }
        }
        uint32_t offset = (block_idx - 1u) * HLEN;
        uint32_t copy_len = (offset + HLEN <= dklen) ? HLEN : (dklen - offset);
        for (uint32_t i = 0; i < copy_len; i++) out[offset + i] = t[i];
    }
}

