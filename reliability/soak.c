#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach/mach.h>
#endif

enum { THREADS = 24, FILES = 1024, KEPT = 128, KEY = 256, STATE = 131072, BODY = 100000 };

struct calls {
    void *context;
    uintptr_t open, close, keep, take, send, receive, is_ready, arrived, failed;
};

int64_t blood_tls_roots(const char *, size_t, char *, size_t);
int32_t blood_tls_fetch(const struct calls *, uint32_t, uint32_t, uint32_t, const char *, size_t, const char *, size_t, const char *, size_t, const char *, size_t,
                        const char *, size_t);
int32_t blood_thread_enter(void);
void blood_thread_leave(void);
int32_t blood_cdylib_last_trap(void);

struct page {
    char url[128];
    size_t size;
    enum { WHOLE, REFUSED, ECHO, POSTED, MORTAL } kind;
};

struct kept {
    int64_t fd;
    size_t key_size, size;
    char key[KEY];
    char *state;
};

struct fetch {
    char story[600];
    size_t size, line_size;
    char line[256];
    int is_mixed;
    uint32_t status;
    int pages, failures;
    char why[200];
};

static struct page pages[64];
static int page_count;
static char *roots;
static size_t root_size;
static double per_second;
static atomic_ullong turn, wrong, traps, received, opened, reused, resumed, damaged, cut;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static struct kept pool[KEPT];
static int pool_size;
static unsigned dice = 1;
static atomic_int is_over;
static struct timespec began;

static double elapsed(void) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (double)(now.tv_sec - began.tv_sec) + (double)(now.tv_nsec - began.tv_nsec) / 1e9;
}

static void tell(void *context, const char *what, long long number) {
    struct fetch *fetch = context;
    size_t at = strlen(fetch->story);
    snprintf(fetch->story + at, sizeof fetch->story - at, " %s %lld @%.1f", what, number, elapsed() * 1000);
}

static void nap(double seconds) {
    struct timespec wait = {(time_t)seconds, (long)((seconds - (double)(time_t)seconds) * 1e9)};
    if (seconds > 0) nanosleep(&wait, NULL);
}

static int64_t on_open(void *context, const char *name, size_t length, uint32_t port) {
    (void)name, (void)length;
    struct sockaddr_in address = {.sin_family = AF_INET, .sin_port = htons((uint16_t)port)};
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int fd = socket(AF_INET, SOCK_STREAM, 0), on = 1;
    atomic_fetch_add(&opened, 1);
    tell(context, "open", fd);
    if (fd < 0) return -1;
    struct linger linger = {1, 0};
    struct timeval wait = {10, 0};
    setsockopt(fd, SOL_SOCKET, SO_LINGER, &linger, sizeof linger);
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &wait, sizeof wait);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &wait, sizeof wait);
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on);
#ifdef SO_NOSIGPIPE
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof on);
#endif
    if (connect(fd, (struct sockaddr *)&address, sizeof address) == 0) return fd;
    close(fd);
    return -1;
}

static void on_close(void *context, int64_t fd) {
    tell(context, "close", fd);
    close((int)fd);
}

static void drop(int at) {
    if (pool[at].fd >= 0) close((int)pool[at].fd);
    free(pool[at].state);
    pool[at] = pool[--pool_size];
}

static void on_keep(void *context, int64_t fd, const char *key, size_t key_size, const char *state, size_t size, uint32_t seconds) {
    (void)context;
    (void)seconds;
    if (key_size > KEY || size > STATE) abort();
    pthread_mutex_lock(&lock);
    if (pool_size == KEPT) drop(rand_r(&dice) % KEPT);
    struct kept *kept = &pool[pool_size++];
    *kept = (struct kept){.fd = fd, .key_size = key_size, .size = size, .state = malloc(size)};
    memcpy(kept->key, key, key_size);
    memcpy(kept->state, state, size);
    pthread_mutex_unlock(&lock);
}

static int64_t on_take(void *context, const char *key, size_t key_size, char *into, size_t size) {
    int64_t fd = -1;
    pthread_mutex_lock(&lock);
    int first = pool_size ? rand_r(&dice) % pool_size : 0;
    for (int i = 0; i < pool_size; i++) {
        int at = (first + i) % pool_size;
        struct kept *kept = &pool[at];
        if (kept->key_size != key_size || memcmp(kept->key, key, key_size) != 0) continue;
        if (kept->size > size) {
            fd = -(int64_t)kept->size;
            break;
        }
        memcpy(into, kept->state, kept->size);
        if (rand_r(&dice) % 50 == 0) {
            into[(size_t)rand_r(&dice) % kept->size] ^= (char)(1 << rand_r(&dice) % 8);
            atomic_fetch_add(&damaged, 1);
        }
        atomic_fetch_add(kept->fd < 0 ? &resumed : &reused, 1);
        fd = kept->fd < 0 ? 0 : kept->fd;
        kept->fd = -1;
        drop(at);
        break;
    }
    pthread_mutex_unlock(&lock);
    tell(context, "take", fd);
    return fd;
}

static int64_t on_send(void *context, int64_t fd, const char *bytes, size_t length) {
    tell(context, "send", (long long)length);
    while (length > 0) {
        ssize_t count = write((int)fd, bytes, length);
        if (count <= 0) return -1;
        bytes += count;
        length -= (size_t)count;
    }
    return 0;
}

static int64_t on_receive(void *context, int64_t fd, char *into, size_t length) {
    ssize_t count = read((int)fd, into, length);
    tell(context, "got", count);
    if (count > 0) atomic_fetch_add(&received, (unsigned long long)count);
    return count;
}

static int64_t on_ready(void *context, int64_t fd, uint64_t patience) {
    (void)context;
    struct pollfd one = {(int)fd, POLLIN, 0};
    return poll(&one, 1, (int)(patience / 1000000));
}

static void on_arrived(void *context, uint32_t status, const char *url, size_t url_size, const char *headers, size_t header_size, const char *body, size_t size) {
    (void)url, (void)url_size, (void)headers, (void)header_size;
    struct fetch *fetch = context;
    fetch->status = status;
    fetch->size = size;
    fetch->pages++;
    for (size_t i = 0; fetch->line_size && i < size; i++) fetch->is_mixed |= body[i] != fetch->line[i % fetch->line_size];
}

static void on_failed(void *context, const char *why, size_t length) {
    struct fetch *fetch = context;
    fetch->failures++;
    snprintf(fetch->why, sizeof fetch->why, "%.*s", (int)length, why);
}

static void *work(void *unused) {
    (void)unused;
    blood_thread_enter();
    char *body = malloc(BODY);
    while (!atomic_load(&is_over)) {
        unsigned long long mine = atomic_fetch_add(&turn, 1);
        nap((double)(mine / THREADS * THREADS) / per_second - elapsed());
        const struct page *page = &pages[mine % (unsigned)page_count];
        struct fetch fetch = {0};
        char url[256], header[64] = "";
        size_t size = page->size;
        snprintf(url, sizeof url, "%s", page->url);
        const char *method = page->kind == POSTED ? "POST" : "GET";
        size_t body_size = page->kind == POSTED ? mine * 104729 % BODY : 0;
        if (page->kind >= ECHO) {
            size = mine % 7 ? mine * 7919 % 3000 : mine * 7919 % 200000;
            snprintf(header, sizeof header, "X-Mine: %llu", mine % 5 ? mine % 11 : mine);
            snprintf(url, sizeof url, "%s/echo/%llu/%zu", page->url, mine, size);
            uint32_t sum = 2166136261;
            for (size_t i = 0; i < body_size; i++) {
                body[i] = (char)(mine >> i % 32);
                sum = (sum ^ (uint8_t)body[i]) * 16777619;
            }
            fetch.line_size = (size_t)snprintf(fetch.line, sizeof fetch.line, "%s %s %u\n", url + strlen("https://"), header + strlen("X-Mine: "), sum);
        }
        struct calls calls = {&fetch, (uintptr_t)on_open, (uintptr_t)on_close, (uintptr_t)on_keep, (uintptr_t)on_take, (uintptr_t)on_send,
                              (uintptr_t)on_receive, (uintptr_t)on_ready, (uintptr_t)on_arrived, (uintptr_t)on_failed};
        int32_t is_done = blood_tls_fetch(&calls, (uint32_t)(mine / (unsigned)page_count % 2), 0, 20, method, strlen(method), url, strlen(url), header, strlen(header),
                                          body, body_size, roots, root_size);
        int is_whole = is_done == 1 && fetch.failures == 0 && fetch.status == 200 && fetch.size == size && !fetch.is_mixed;
        int is_refused = is_done == 0 && fetch.failures == 1 && fetch.pages == 0;
        if (blood_cdylib_last_trap() != 0) atomic_fetch_add(&traps, 1);
        if (page->kind == MORTAL && is_refused) atomic_fetch_add(&cut, 1);
        if (page->kind != REFUSED && is_whole) continue;
        if ((page->kind == REFUSED || page->kind == MORTAL) && is_refused) continue;
        if (atomic_fetch_add(&wrong, 1) < 10)
            fprintf(stderr, "%s: returned %d, status %u, %zu of %zu bytes%s, %s;%s\n", url, is_done, fetch.status, fetch.size, size, fetch.is_mixed ? " of another page" : "", fetch.why, fetch.story);
    }
    free(body);
    blood_thread_leave();
    return NULL;
}

static double megabytes(void) {
#ifdef __APPLE__
    task_vm_info_data_t info;
    mach_msg_type_number_t count = TASK_VM_INFO_COUNT;
    if (task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&info, &count) != KERN_SUCCESS) return -1;
    return (double)info.phys_footprint / 1048576;
#else
    long total = 0, resident = 0;
    FILE *file = fopen("/proc/self/statm", "r");
    if (!file || fscanf(file, "%ld %ld", &total, &resident) != 2) return -1;
    fclose(file);
    return (double)resident * (double)sysconf(_SC_PAGESIZE) / 1048576;
#endif
}

static int files(void) {
    int count = 0;
    for (int fd = 0; fd < FILES; fd++) count += fcntl(fd, F_GETFD) >= 0;
    return count;
}

int main(int count, char **args) {
    if (count < 5) return 2;
    double seconds = atof(args[1]);
    per_second = atof(args[2]);
    FILE *file = fopen(args[3], "r");
    if (!file) return 2;
    char pem[65536];
    size_t pem_size = fread(pem, 1, sizeof pem, file);
    fclose(file);
    roots = malloc(sizeof pem);
    int64_t packed = blood_tls_roots(pem, pem_size, roots, sizeof pem);
    if (packed < 0) return 2;
    root_size = (size_t)packed;
    for (page_count = 0; page_count < count - 4 && page_count < 64; page_count++) {
        struct page *page = &pages[page_count];
        const char *word = args[page_count + 4];
        page->kind = word[0] == 'w' ? WHOLE : word[0] == 'r' ? REFUSED : word[0] == 'e' ? ECHO : word[0] == 'p' ? POSTED : MORTAL;
        sscanf(word + 1, "%127[^=]=%zu", page->url, &page->size);
    }
    alarm((unsigned)seconds + 45);
    int files_before = files();
    clock_gettime(CLOCK_MONOTONIC, &began);
    pthread_t threads[THREADS];
    for (int i = 0; i < THREADS; i++) pthread_create(&threads[i], NULL, work, NULL);
    for (int step = 1; step <= 40; step++) {
        nap(seconds * step / 40 - elapsed());
        printf("%.1f %llu %.1f %d\n", elapsed(), atomic_load(&turn), megabytes(), files() - files_before);
        fflush(stdout);
    }
    atomic_store(&is_over, 1);
    for (int i = 0; i < THREADS; i++) pthread_join(threads[i], NULL);
    while (pool_size > 0) drop(0);
    printf("pool %llu %llu %llu %llu %llu\n", atomic_load(&opened), atomic_load(&reused), atomic_load(&resumed), atomic_load(&damaged), atomic_load(&cut));
    printf("end %llu %llu %llu %llu %d\n", atomic_load(&turn), atomic_load(&wrong), atomic_load(&traps), atomic_load(&received), files() - files_before);
    return 0;
}
