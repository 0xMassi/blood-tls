#include <fcntl.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

static _Atomic uint64_t spare[2];
static _Atomic uint64_t *seen = spare;

__attribute__((constructor)) static void start(void) {
    const char *path = getenv("ALLOCATIONS");
    int file = path ? open(path, O_RDWR | O_CREAT, 0600) : -1;
    if (file < 0 || ftruncate(file, 16) != 0) return;
    void *shared = mmap(NULL, 16, PROT_READ | PROT_WRITE, MAP_SHARED, file, 0);
    if (shared != MAP_FAILED) seen = shared;
    close(file);
}

static void count(size_t size) {
    atomic_fetch_add(&seen[0], 1);
    atomic_fetch_add(&seen[1], size);
}

static void *count_malloc(size_t size) {
    count(size);
    return malloc(size);
}
static void *count_calloc(size_t many, size_t size) {
    count(many * size);
    return calloc(many, size);
}
static void *count_realloc(void *old, size_t size) {
    count(size);
    return realloc(old, size);
}
static int count_memalign(void **out, size_t align, size_t size) {
    count(size);
    return posix_memalign(out, align, size);
}

#define REPLACE(with, what) __attribute__((used, section("__DATA,__interpose"))) static const void *what##_pair[2] = {(const void *)with, (const void *)what}
REPLACE(count_malloc, malloc);
REPLACE(count_calloc, calloc);
REPLACE(count_realloc, realloc);
REPLACE(count_memalign, posix_memalign);
