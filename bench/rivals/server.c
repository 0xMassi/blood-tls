#include <arpa/inet.h>
#include <fcntl.h>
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
#include <unistd.h>

enum { PORTS = 8, FAMILIES = 2, SMALL = 1024, MEDIUM = 4 << 20, LARGE = 32 << 20, BROWSER_LINES = 16 };
static const char *SUITES[PORTS] = {"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256", NULL,
                                    "TLS_AES_128_GCM_SHA256", "TLS_AES_128_GCM_SHA256", "TLS_AES_128_GCM_SHA256", "TLS_AES_128_GCM_SHA256"};
static const char *GROUPS[PORTS] = {"X25519MLKEM768:X25519", "X25519MLKEM768:X25519", "X25519MLKEM768:X25519", NULL, "X25519", "X25519MLKEM768:X25519", "X25519MLKEM768:X25519", "X25519MLKEM768:X25519"};
static const char *CHAINS[PORTS] = {"p256", "p256", "p256", NULL, "p256", "rsa", "p384", "p256"};
static const char *FIELDS[][2] = {
    {"date", "Thu, 24 Dec 2026 12:00:00 GMT"}, {"content-type", "text/html; charset=utf-8"}, {"content-length", "1024"},
    {"cache-control", "private, max-age=0"}, {"vary", "accept-encoding"}, {"server", "bench"},
    {"etag", "\"5e1f-60a3c2b1\""}, {"strict-transport-security", "max-age=31536000; includeSubDomains"},
    {"x-content-type-options", "nosniff"}, {"x-frame-options", "SAMEORIGIN"},
};
enum { HEADERS = 1, SETTINGS = 4, PING = 6, GOAWAY = 7, ACK = 1, END_STREAM = 1, END_HEADERS = 4, FIRST_DYNAMIC = 62 };
static char *body;

struct Door {
    int listener;
    SSL_CTX *context;
};

struct Visit {
    int socket;
    SSL_CTX *context;
};

static int send_all(int socket, const char *data, size_t length) {
    while (length > 0) {
        ssize_t count = write(socket, data, length);
        if (count <= 0) return 0;
        data += count;
        length -= (size_t)count;
    }
    return 1;
}

static int is_kept(const char *request) { return strncmp(request, "GET /kept ", 10) == 0; }

static int count_lines(const char *text) {
    int lines = 0;
    while ((text = strstr(text, "\r\n"))) {
        text += 2;
        lines++;
    }
    return lines;
}

static size_t answer(const char *request, char *head, size_t room) {
    if (strncmp(request, "GET /again ", 11) == 0) {
        snprintf(head, room, "HTTP/1.1 302 Found\r\nLocation: /small\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        return 0;
    }
    size_t length = strncmp(request, "GET /large ", 11) == 0 ? LARGE : strncmp(request, "GET /medium ", 12) == 0 ? MEDIUM : SMALL;
    snprintf(head, room, "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\nConnection: %s\r\n\r\n", length, is_kept(request) ? "keep-alive" : "close");
    return length;
}

static void note(SSL *ssl) {
    char line[160];
    int length = snprintf(line, sizeof line, "%s %s %s\n", SSL_get_cipher_name(ssl),
                          SSL_group_to_name(ssl, (int)SSL_get_negotiated_group(ssl)), SSL_session_reused(ssl) ? "resumed" : "full");
    if (write(STDOUT_FILENO, line, (size_t)length) < 0) exit(1);
}

static int read_all(SSL *ssl, unsigned char *into, int length) {
    while (length > 0) {
        int count = SSL_read(ssl, into, length);
        if (count <= 0) return 0;
        into += count;
        length -= count;
    }
    return 1;
}

static size_t frame(unsigned char *out, size_t length, int type, int flags, const unsigned char *stream) {
    unsigned char head[9] = {(unsigned char)(length >> 16), (unsigned char)(length >> 8), (unsigned char)length, (unsigned char)type, (unsigned char)flags};
    if (stream) memcpy(head + 5, stream, 4);
    memcpy(out, head, sizeof head);
    return sizeof head;
}

static size_t fields(unsigned char *out, int is_first) {
    size_t size = 0, count = sizeof FIELDS / sizeof *FIELDS;
    out[size++] = 0x88;
    for (size_t i = 0; i < count; i++) {
        if (!is_first) {
            out[size++] = (unsigned char)(0x80 | (FIRST_DYNAMIC + count - 1 - i));
            continue;
        }
        out[size++] = 0x40;
        for (int part = 0; part < 2; part++) {
            size_t length = strlen(FIELDS[i][part]);
            out[size++] = (unsigned char)length;
            memcpy(out + size, FIELDS[i][part], length);
            size += length;
        }
    }
    return size;
}

static void talk(SSL *ssl) {
    unsigned char in[16384], out[2048 + SMALL], head[9];
    int is_first = 1;
    if (!read_all(ssl, in, 24) || memcmp(in, "PRI * HTTP/2.0", 14) != 0) return;
    SSL_write(ssl, out, (int)frame(out, 0, SETTINGS, 0, NULL));
    while (read_all(ssl, head, sizeof head)) {
        int length = head[0] << 16 | head[1] << 8 | head[2], type = head[3], flags = head[4];
        if (length > (int)sizeof in || !read_all(ssl, in, length) || type == GOAWAY) return;
        size_t size = 0;
        if (type == HEADERS) {
            if ((flags & (END_STREAM | END_HEADERS)) != (END_STREAM | END_HEADERS)) return;
            size_t packed = fields(out + sizeof head, is_first);
            is_first = 0;
            size = frame(out, packed, HEADERS, END_HEADERS, head + 5) + packed;
            size += frame(out + size, SMALL, 0, END_STREAM, head + 5);
            memcpy(out + size, body, SMALL);
            size += SMALL;
        } else if ((type == SETTINGS || type == PING) && !(flags & ACK)) {
            size_t echoed = type == PING ? 8 : 0;
            size = frame(out, echoed, type, ACK, NULL);
            memcpy(out + size, in, echoed);
            size += echoed;
        }
        if (size > 0) SSL_write(ssl, out, (int)size);
    }
}

static int choose(SSL *ssl, const unsigned char **out, unsigned char *length, const unsigned char *offered, unsigned count, void *unused) {
    (void)ssl;
    (void)unused;
    return SSL_select_next_proto((unsigned char **)out, length, (const unsigned char *)"\x02h2", 3, offered, count) == OPENSSL_NPN_NEGOTIATED ? SSL_TLSEXT_ERR_OK : SSL_TLSEXT_ERR_ALERT_FATAL;
}

static void *serve(void *argument) {
    struct Visit visit = *(struct Visit *)argument;
    free(argument);
    char request[8192] = {0}, head[160 + SMALL];
    size_t have = 0;
    SSL *ssl = NULL;
    if (visit.context) {
        ssl = SSL_new(visit.context);
        SSL_set_fd(ssl, visit.socket);
        if (SSL_accept(ssl) != 1) goto done;
        note(ssl);
        const unsigned char *agreed;
        unsigned length;
        SSL_get0_alpn_selected(ssl, &agreed, &length);
        if (length == 2) {
            talk(ssl);
            goto done;
        }
    }
again:
    while (!strstr(request, "\r\n\r\n")) {
        size_t room = sizeof request - 1 - have;
        int count = ssl ? SSL_read(ssl, request + have, (int)room) : (int)read(visit.socket, request + have, room);
        if (count <= 0) goto done;
        have += (size_t)count;
    }
    if (is_kept(request) && count_lines(request) != BROWSER_LINES) goto done;
    size_t length = answer(request, head, sizeof head);
    if (!ssl) {
        if (send_all(visit.socket, head, strlen(head))) send_all(visit.socket, body, length);
        goto done;
    }
    if (is_kept(request)) {
        size_t start = strlen(head);
        memcpy(head + start, body, length);
        SSL_write(ssl, head, (int)(start + length));
        memset(request, 0, sizeof request);
        have = 0;
        goto again;
    }
    BIO *ready = BIO_new(BIO_s_mem());
    SSL_set0_wbio(ssl, ready);
    SSL_write(ssl, head, (int)strlen(head));
    if (length > 0) SSL_write(ssl, body, (int)length);
    SSL_shutdown(ssl);
    char *sealed;
    long size = BIO_get_mem_data(ready, &sealed);
    send_all(visit.socket, sealed, (size_t)size);
done:
    shutdown(visit.socket, SHUT_WR);
    while (read(visit.socket, request, sizeof request) > 0) {}
    if (ssl) SSL_free(ssl);
    close(visit.socket);
    return NULL;
}

static void *welcome(void *argument) {
    struct Door *door = argument;
    for (;;) {
        int on = 1;
        struct Visit *visit = malloc(sizeof *visit);
        visit->context = door->context;
        visit->socket = accept(door->listener, NULL, NULL);
        if (visit->socket < 0) {
            free(visit);
            continue;
        }
        setsockopt(visit->socket, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on);
        pthread_t thread;
        if (pthread_create(&thread, NULL, serve, visit) != 0) exit(1);
        pthread_detach(thread);
    }
}

static SSL_CTX *context(int port) {
    char certificate[32], key[32];
    snprintf(certificate, sizeof certificate, "%s-chain.pem", CHAINS[port]);
    snprintf(key, sizeof key, "%s-site.key", CHAINS[port]);
    SSL_CTX *made = SSL_CTX_new(TLS_server_method());
    SSL_CTX_set_min_proto_version(made, TLS1_3_VERSION);
    if (SSL_CTX_set_ciphersuites(made, SUITES[port]) != 1 || SSL_CTX_use_certificate_chain_file(made, certificate) != 1 ||
        SSL_CTX_use_PrivateKey_file(made, key, SSL_FILETYPE_PEM) != 1 || SSL_CTX_set1_groups_list(made, GROUPS[port]) != 1) {
        ERR_print_errors_fp(stderr);
        exit(1);
    }
    if (port == PORTS - 1) SSL_CTX_set_alpn_select_cb(made, choose, NULL);
    return made;
}

int main(int count, char **arguments) {
    if (count != 2) {
        fprintf(stderr, "usage: server FIRST_PORT\n");
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);
    body = malloc(LARGE);
    int source = open("/dev/urandom", O_RDONLY);
    for (size_t at = 0; at < LARGE; at += 1 << 20) {
        if (read(source, body + at, 1 << 20) != 1 << 20) return 1;
    }
    close(source);
    static struct Door doors[PORTS * FAMILIES];
    pthread_t threads[PORTS * FAMILIES];
    for (int i = 0; i < PORTS * FAMILIES; i++) {
        uint16_t port = htons((uint16_t)(atoi(arguments[1]) + i / FAMILIES));
        struct sockaddr_in old = {.sin_family = AF_INET, .sin_port = port, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
        struct sockaddr_in6 new = {.sin6_family = AF_INET6, .sin6_port = port, .sin6_addr = IN6ADDR_LOOPBACK_INIT};
        int is_new = i % FAMILIES, on = 1;
        doors[i].context = SUITES[i / FAMILIES] ? context(i / FAMILIES) : NULL;
        doors[i].listener = socket(is_new ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
        setsockopt(doors[i].listener, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
        if (bind(doors[i].listener, is_new ? (struct sockaddr *)&new : (struct sockaddr *)&old, is_new ? sizeof new : sizeof old) != 0 ||
            listen(doors[i].listener, 256) != 0) {
            perror("listen");
            return 1;
        }
        if (pthread_create(&threads[i], NULL, welcome, &doors[i]) != 0) return 1;
    }
    if (write(STDOUT_FILENO, "ready\n", 6) != 6) return 1;
    pthread_join(threads[0], NULL);
}
