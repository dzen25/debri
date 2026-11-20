#ifndef ALLOCATOR_H
#define ALLOCATOR_H

extern "C" {
#include <sel4/sel4.h>
#include <sel4platsupport/bootinfo.h>
#include <stdint.h>
#include <stddef.h>
}

class PsychAllocator {
private:
    seL4_Word current_slot;
    seL4_Word max_slot;
    seL4_BootInfo* boot_info; // Для get_untyped_cap

    // Пул свободных слотов (защита от Out of CSlots).
    //
    // РАЗМЕР ВЫБРАН НЕ НА ГЛАЗ. Разбор одного процесса возвращает слоты
    // непрерывной серией, без выделений посередине: все отслеживаемые капы
    // (до MAX_TRACKED_CAPS = 640, из них основная часть — по одной на
    // КАЖДУЮ 4-КБ страницу образа ELF) плюс копии общих страниц (до
    // SHM_TOTAL_PAGES = 96) плюс капы отложенных ответов. При прежнем
    // размере 256 этого не хватало: у wifi_driver 212 страниц PT_LOAD,
    // 13 базовых кап и 69 копий SHM — 294 возврата подряд, то есть 38
    // индексов молча терялись на каждом его восстановлении, потому что
    // free() при полном пуле просто выходит. Запас 800 покрывает худший
    // случай (640 + 96 + ответы) целиком; цена — 6.4 КБ в rootserver'е.
    static const int FREE_POOL_SIZE = 800;
    seL4_Word free_slots[FREE_POOL_SIZE];
    int free_count;
    // Сколько индексов всё-таки потеряно (пул был полон). Молчаливая
    // потеря недопустима: она проявляется много позже как отказ спавна.
    int lost_slots;

public:
    // Оригинальный конструктор, который ожидает main.cpp
    PsychAllocator(seL4_BootInfo* info);
    
    // Оригинальные методы
    seL4_CPtr alloc_slot(); 
    seL4_CPtr get_untyped_cap(int idx);

    // Наш новый метод для возврата слотов
    void free(seL4_Word slot);
    int  lost_slot_count() const { return lost_slots; }
};
int find_untyped_by_paddr(seL4_BootInfo *info, uintptr_t phys_addr, int need_device, size_t min_size_bits, size_t *out_idx);
#endif