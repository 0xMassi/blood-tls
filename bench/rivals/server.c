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

enum { PORTS = 7, FAMILIES = 2, SMALL = 1024, LARGE = 32 << 20 };
static const char *SUITES[PORTS] = {"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256", NULL,
                                    "TLS_AES_128_GCM_SHA256", "TLS_AES_128_GCM_SHA256", "TLS_AES_128_GCM_SHA256"};
static const char *GROUPS[PORTS] = {"X25519MLKEM768:X25519", "X25519MLKEM768:X25519", "X25519MLKEM768:X25519", NULL, "X25519", "X25519MLKEM768:X25519", "X25519MLKEM768:X25519"};
static const char *CHAINS[PORTS] = {"p256", "p256", "p256", NULL, "p256", "rsa", "p384"};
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

static size_t answer(const char *request, char *head, size_t room) {
    if (strncmp(request, "GET /again ", 11) == 0) {
        snprintf(head, room, "HTTP/1.1 302 Found\r\nLocation: /small\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        return 0;
    }
    size_t length = strncmp(request, "GET /large ", 11) == 0 ? LARGE : SMALL;
    snprintf(head, room, "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n", length);
    return length;
}

static void note(SSL *ssl) {
    char line[160];
    int length = snprintf(line, sizeof line, "%s %s %s\n", SSL_get_cipher_name(ssl),
                          SSL_group_to_name(ssl, (int)SSL_get_negotiated_group(ssl)), SSL_session_reused(ssl) ? "resumed" : "full");
    if (write(STDOUT_FILENO, line, (size_t)length) < 0) exit(1);
}

static void *serve(void *argument) {
    struct Visit visit = *(struct Visit *)argument;
    free(argument);
    char request[8192] = {0}, head[160];
    size_t have = 0;
    SSL *ssl = NULL;
    if (visit.context) {
        ssl = SSL_new(visit.context);
        SSL_set_fd(ssl, visit.socket);
        if (SSL_accept(ssl) != 1) goto done;
        note(ssl);
    }
    while (!strstr(request, "\r\n\r\n")) {
        size_t room = sizeof request - 1 - have;
        int count = ssl ? SSL_read(ssl, request + have, (int)room) : (int)read(visit.socket, request + have, room);
        if (count <= 0) goto done;
        have += (size_t)count;
    }
    size_t length = answer(request, head, sizeof head);
    if (!ssl) {
        if (send_all(visit.socket, head, strlen(head))) send_all(visit.socket, body, length);
        goto done;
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
