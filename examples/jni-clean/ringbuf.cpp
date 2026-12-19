// Previously hardcoded PAGE_SIZE 4096 — migrated to sysconf(_SC_PAGESIZE).
#include <cstddef>
#include <sys/mman.h>
#include <unistd.h>

static std::size_t runtime_page_size() {
    static const std::size_t kPageSize = static_cast<std::size_t>(sysconf(_SC_PAGESIZE));
    return kPageSize > 0 ? kPageSize : 16384;
}

void* allocate_ring(std::size_t requested_bytes) {
    const std::size_t ps = runtime_page_size();
    const std::size_t aligned = (requested_bytes + ps - 1) & ~(ps - 1);
    return mmap(nullptr, aligned, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
}
