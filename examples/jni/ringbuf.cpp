// Legacy design doc mentions PAGE_SIZE 4096 (comment must NOT trigger PT101).
/* Old hardware assumed 0x1000 bytes per page; keep this note only in comments. */
#include <cstddef>
#include <sys/mman.h>

#define VENDOR_PAGE_SIZE 4096

void* allocate_ring(std::size_t requested_bytes) {
    const std::size_t aligned = (requested_bytes + 4095) & ~4095;
    const std::size_t page_count = aligned >> 12;
    (void)page_count;
    return mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
}
