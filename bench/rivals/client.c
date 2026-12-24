#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static SSL_CTX *context;
static SSL_SESSION *sessions[64];
static int held;
static pthread_mutex_t guard = PTHREAD_MUTEX_INITIALIZER;
static struct addrinfo *known;
static int resumes, stays, is_stepped, times = 1;
static char host[256], port[8] = "443";
static const char *url, *path, *file;
static int is_plain;

struct Reply {
    char *bytes;
    size_t length, room, body;
};

static double now(void) {
    struct timespec at;
    clock_gettime(CLOCK_MONOTONIC, &at);
    return (double)at.tv_sec * 1e3 + (double)at.tv_nsec / 1e6;
}

static void fail(const char *why) {
    printf("%s,,,,,,,000\n", url);
    fprintf(stderr, "%s: %s\n", url, why);
    ERR_print_errors_fp(stderr);
    exit(1);
}

static int keep(SSL *ssl, SSL_SESSION *fresh) {
    (void)ssl;
    pthread_mutex_lock(&guard);
    int has_room = held < 64;
    if (has_room) sessions[held++] = fresh;
    pthread_mutex_unlock(&guard);
    return has_room;
}

static SSL_SESSION *take(void) {
    pthread_mutex_lock(&guard);
    SSL_SESSION *newest = held > 0 ? sessions[--held] : NULL;
    pthread_mutex_unlock(&guard);
    return newest;
}

static void wait_turn(void) {
    char asked[8];
    puts("ready");
    fflush(stdout);
    if (!fgets(asked, sizeof asked, stdin)) exit(0);
}

static int dial(struct addrinfo *addresses) {
    for (struct addrinfo *at = addresses; at; at = at->ai_next) {
        int one = socket(at->ai_family, SOCK_STREAM, 0), on = 1;
        if (one < 0) continue;
        if (connect(one, at->ai_addr, at->ai_addrlen) == 0) {
            setsockopt(one, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on);
            return one;
        }
        close(one);
    }
    fail("connect");
    return -1;
}

static void reserve(struct Reply *reply) {
    if (reply->room - reply->length > 16384) return;
    reply->room = reply->room ? reply->room * 2 : 32768;
    reply->bytes = (char *)realloc(reply->bytes, reply->room);
    if (!reply->bytes) fail("memory");
}

static int parse(struct Reply *reply) {
    reply->bytes[reply->length] = 0;
    char *end = strstr(reply->bytes, "\r\n\r\n");
    char *length = strstr(reply->bytes, "Content-Length: ");
    if (!end || !length || strncmp(reply->bytes, "HTTP/1.1 ", 9) != 0) fail("response");
    reply->body = (size_t)(end + 4 - reply->bytes);
    if (reply->length - reply->body != strtoul(length + 16, NULL, 10)) fail("response cut short");
    return atoi(reply->bytes + 9);
}

static SSL *secure(int connection) {
    SSL *ssl = SSL_new(context);
    if (!ssl || SSL_set_tlsext_host_name(ssl, host) != 1 || SSL_set1_host(ssl, host) != 1) fail("setup");
    SSL_set_fd(ssl, connection);
    SSL_SESSION *session = resumes ? take() : NULL;
    if (session) {
        SSL_set_session(ssl, session);
        SSL_SESSION_free(session);
    }
    if (SSL_connect(ssl) != 1) fail("handshake");
    return ssl;
}

static void fetch(int is_quiet) {
    double steps[6];
    struct addrinfo hints = {}, *addresses = known;
    hints.ai_socktype = SOCK_STREAM;
    steps[0] = now();
    if (!addresses && getaddrinfo(host, port, &hints, &addresses) != 0) fail("DNS");
    steps[1] = now();
    int connection = dial(addresses);
    if (!known) freeaddrinfo(addresses);
    steps[2] = now();
    SSL *ssl = is_plain ? NULL : secure(connection);
    steps[3] = now();
    if (is_stepped) wait_turn();
    char request[1024];
    int length = snprintf(request, sizeof request, "GET %s HTTP/1.1\r\nHost: %s:%s\r\nConnection: close\r\n\r\n", path, host, port);
    if ((ssl ? SSL_write(ssl, request, length) : (int)write(connection, request, (size_t)length)) != length) fail("write");
    struct Reply reply = {};
    for (;;) {
        reserve(&reply);
        size_t room = reply.room - reply.length - 1;
        int count = ssl ? SSL_read(ssl, reply.bytes + reply.length, (int)room) : (int)read(connection, reply.bytes + reply.length, room);
        if (reply.length == 0) steps[4] = now();
        if (count <= 0) {
            if (ssl && SSL_get_error(ssl, count) != SSL_ERROR_ZERO_RETURN) fail("read");
            break;
        }
        reply.length += (size_t)count;
    }
    if (reply.length == 0) fail("empty");
    int status = parse(&reply);
    steps[5] = now();
    if (ssl) {
        SSL_shutdown(ssl);
        SSL_free(ssl);
    }
    close(connection);
    if (is_stepped) {
        printf("%.0f %.0f\n", (steps[3] - steps[2]) * 1e6, (steps[5] - steps[4]) * 1e6);
        fflush(stdout);
    } else if (!is_quiet) {
        printf("%s,%.3f,%.3f,%.3f,0,%.3f,%.3f,%d\n", url, steps[1] - steps[0], steps[2] - steps[1], steps[3] - steps[2], steps[4] - steps[3],
               steps[5] - steps[0], status);
        if (file) {
            FILE *out = fopen(file, "wb");
            if (!out || fwrite(reply.bytes + reply.body, 1, reply.length - reply.body, out) != reply.length - reply.body || fclose(out) != 0) fail(file);
        }
    }
    free(reply.bytes);
}

static void stay(void) {
    struct addrinfo hints = {}, *addresses;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &addresses) != 0) fail("DNS");
    int connection = dial(addresses);
    freeaddrinfo(addresses);
    SSL *ssl = secure(connection);
    const char *fields = getenv("FIELDS");
    char request[2048];
    for (int i = 0; i < times; i++) {
        int length = snprintf(request, sizeof request, "GET %s HTTP/1.1\r\nHost: %s:%s\r\n%s\r\n", path, host, port, fields ? fields : "");
        if (length >= (int)sizeof request) fail("request");
        if (SSL_write(ssl, request, length) != length) fail("write");
        struct Reply reply = {};
        for (;;) {
            reserve(&reply);
            int count = SSL_read(ssl, reply.bytes + reply.length, (int)(reply.room - reply.length - 1));
            if (count <= 0) fail("read");
            reply.length += (size_t)count;
            reply.bytes[reply.length] = 0;
            char *end = strstr(reply.bytes, "\r\n\r\n"), *size = strstr(reply.bytes, "Content-Length: ");
            if (end && size && reply.length - (size_t)(end + 4 - reply.bytes) >= strtoul(size + 16, NULL, 10)) break;
        }
        if (parse(&reply) != 200) fail("status");
        free(reply.bytes);
    }
    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(connection);
}

static void serve(void) {
    char asked[8];
    while (fgets(asked, sizeof asked, stdin)) {
        if (is_stepped) {
            fetch(1);
            continue;
        }
        int connection = dial(known);
        double start = now();
        SSL *ssl = secure(connection);
        double taken = now() - start;
        SSL_free(ssl);
        close(connection);
        printf("%.0f\n", taken * 1e6);
        fflush(stdout);
    }
}

static void *work(void *unused) {
    if (stays) stay();
    else for (int i = 0; i < times; i++) fetch(1);
    return unused;
}

static void split(void) {
    is_plain = strncmp(url, "http://", 7) == 0;
    const char *start = url + (is_plain ? 7 : 8);
    path = strchr(start, '/');
    if (!path || (size_t)(path - start) >= sizeof host) fail("address");
    memcpy(host, start, (size_t)(path - start));
    if (is_plain) strcpy(port, "80");
    char *colon = strchr(host, ':');
    if (colon) {
        *colon = 0;
        snprintf(port, sizeof port, "%s", colon + 1);
    }
}

int main(int count, char **arguments) {
    int threads = 0, serves = 0, i = 1;
    const char *groups = "X25519MLKEM768:X25519";
    for (; i < count && arguments[i][0] == '-'; i++) {
        if (strcmp(arguments[i], "--x25519") == 0) groups = "X25519";
        if (strcmp(arguments[i], "--resume") == 0) resumes = 1;
        if (strcmp(arguments[i], "--serve") == 0) serves = 1;
        if (strcmp(arguments[i], "--steps") == 0) serves = is_stepped = 1;
        if (strcmp(arguments[i], "--keep") == 0) stays = 1;
        if (strcmp(arguments[i], "--threads") == 0 && i + 1 < count) threads = atoi(arguments[++i]);
        if (strcmp(arguments[i], "--times") == 0 && i + 1 < count) times = atoi(arguments[++i]);
    }
    if (i >= count) {
        fprintf(stderr, "usage: client [--x25519] [--resume] [--serve | --steps] [--keep] [--times N] [--threads N] URL [FILE]\n");
        return 2;
    }
    url = arguments[i];
    file = i + 1 < count ? arguments[i + 1] : NULL;
    split();
    signal(SIGPIPE, SIG_IGN);
    if (!is_plain) {
        context = SSL_CTX_new(TLS_client_method());
        const char *trust = getenv("SSL_CERT_FILE");
        if (!context || SSL_CTX_load_verify_locations(context, trust ? trust : "/etc/ssl/cert.pem", NULL) != 1) fail("authorities");
        if (SSL_CTX_set1_groups_list(context, groups) != 1) fail("groups");
        SSL_CTX_set_verify(context, SSL_VERIFY_PEER, NULL);
        SSL_CTX_set_min_proto_version(context, TLS1_2_VERSION);
        if (resumes) {
            SSL_CTX_set_session_cache_mode(context, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL);
            SSL_CTX_sess_set_new_cb(context, keep);
        }
    }
    if (serves) {
        struct addrinfo hints = {};
        hints.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(host, port, &hints, &known) != 0) fail("DNS");
        serve();
        return 0;
    }
    if (threads == 0) {
        for (int turn = 0; turn < times; turn++) fetch(0);
        return 0;
    }
    pthread_t workers[256];
    if (threads > 256) fail("too many threads");
    for (int t = 0; t < threads; t++) {
        if (pthread_create(&workers[t], NULL, work, NULL) != 0) fail("thread");
    }
    for (int t = 0; t < threads; t++) pthread_join(workers[t], NULL);
    return 0;
}
