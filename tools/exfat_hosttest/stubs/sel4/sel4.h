#pragma once
// Заглушка seL4 для ХОСТОВОГО теста разбора exFAT (tools/exfat_hosttest).
//
// ЗАЧЕМ. Строгая проверка метаданных (issuse.txt №81) срабатывает ТОЛЬКО на
// испорченной записи каталога, а испортить её с платы нечем: сырого доступа
// к секторам у процессов нет, а карту прошивает человек со своей машины.
// Значит весь этот код не исполнял ни один прогон на железе — и именно в нём
// нашлось переполнение буфера (issuse.txt №84), найденное перечитыванием, а
// не тестом. Разбор записи — чистая логика над байтами, поэтому собираем
// НАСТОЯЩИЙ src/exfat.cpp на хосте и подсовываем ему том в памяти.
//
// Заглушка намеренно минимальна: ровно то, что нужно, чтобы common.h и
// fs_policy.h скомпилировались. Никакой логики seL4 здесь нет и быть не
// должно — тестируется файловая система, а не ядро.
#include <stdint.h>
#include <stddef.h>

typedef uint64_t seL4_Word;
typedef seL4_Word seL4_CPtr;
typedef int seL4_Error;
enum { seL4_NoError = 0 };
enum { seL4_MsgMaxLength = 120 };
enum { seL4_CapInitThreadCNode = 2 };
enum { seL4_WordBits = 64 };

typedef struct { seL4_Word words[1]; } seL4_MessageInfo_t;
typedef struct {
    seL4_Word tag;
    seL4_Word msg[seL4_MsgMaxLength];
    seL4_Word userData;
    seL4_Word caps_or_badges[3];
    seL4_CPtr receiveCNode, receiveIndex, receiveDepth;
} seL4_IPCBuffer;

static inline void seL4_Yield(void) {}
static inline int  seL4_CanRead(void) { return 1; }
static inline seL4_MessageInfo_t seL4_MessageInfo_new(seL4_Word a, seL4_Word b, seL4_Word c, seL4_Word d)
{ (void)a; (void)b; (void)c; seL4_MessageInfo_t m; m.words[0] = d; return m; }
static inline seL4_Word seL4_MessageInfo_get_length(seL4_MessageInfo_t m) { return m.words[0]; }
static inline void seL4_SetMR(int i, seL4_Word v) { (void)i; (void)v; }
static inline seL4_Word seL4_GetMR(int i) { (void)i; return 0; }
static inline seL4_MessageInfo_t seL4_Call(seL4_CPtr e, seL4_MessageInfo_t m) { (void)e; return m; }
static inline void seL4_Send(seL4_CPtr e, seL4_MessageInfo_t m) { (void)e; (void)m; }
static inline seL4_MessageInfo_t seL4_Recv(seL4_CPtr e, seL4_Word* b) { (void)e; if (b) *b = 0; return seL4_MessageInfo_new(0,0,0,0); }
static inline seL4_MessageInfo_t seL4_Wait(seL4_CPtr e, seL4_Word* b) { return seL4_Recv(e, b); }
static inline void seL4_Signal(seL4_CPtr e) { (void)e; }
static inline seL4_Error seL4_CNode_Delete(seL4_CPtr r, seL4_Word i, seL4_Word d) { (void)r; (void)i; (void)d; return seL4_NoError; }
static inline seL4_Error seL4_CNode_SaveCaller(seL4_CPtr r, seL4_Word i, seL4_Word d) { (void)r; (void)i; (void)d; return seL4_NoError; }
static inline seL4_Error seL4_IRQHandler_Ack(seL4_CPtr h) { (void)h; return seL4_NoError; }
static inline void seL4_SetCapReceivePath(seL4_CPtr a, seL4_CPtr b, seL4_Word c) { (void)a; (void)b; (void)c; }
static inline void seL4_BenchmarkResetLog(void) {}
static inline void seL4_BenchmarkFinalizeLog(void) {}
static inline void seL4_BenchmarkGetThreadUtilisation(seL4_CPtr t) { (void)t; }
