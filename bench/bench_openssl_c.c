/*
 * Standalone OpenSSL 3.x C baseline benchmark for perno-tls comparison.
 *
 * Measures the three comparative workloads over loopback TCP (TCP_NODELAY,
 * nonblocking I/O + poll):
 *   1. Bulk streaming throughput (16 KiB and 64 KiB chunks)
 *   2. Small-payload ping-pong latency (64 B and 1 KiB, p50 / p95 / p99)
 *   3. Handshake latency (full TLS 1.3 vs. resumed TLS 1.3 session ticket)
 *
 * Build (inside `pixi run`):
 *   cc -O3 -Wall -Wextra -Werror -I"$CONDA_PREFIX/include" \
 *      -L"$CONDA_PREFIX/lib" -Wl,-rpath,"$CONDA_PREFIX/lib" \
 *      bench/bench_openssl_c.c -lssl -lcrypto -lpthread -o /tmp/bench_openssl_c
 */

#if !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

/* Deterministic P-256 test PKI matching tests/support/test_certs.mojo (valid 2020..2040). */
static const char kCaCertPem[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBjjCCATOgAwIBAgICA+kwCgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwSUGVybm8g\n"
    "VGVzdCBSb290IENBMB4XDTIwMDEwMTAwMDAwMFoXDTQwMDEwMTAwMDAwMFowHTEb\n"
    "MBkGA1UEAwwSUGVybm8gVGVzdCBSb290IENBMFkwEwYHKoZIzj0CAQYIKoZIzj0D\n"
    "AQcDQgAEmN/n03q/e50yAAvWdWwYmONPvS6PI3oQ8bmVwOUeMsjStcPJuU6TxYib\n"
    "m5Tv7XOD5KVOBcXhVZmJW4pCigA9F6NjMGEwHQYDVR0OBBYEFLKWTilI2zCeh+4v\n"
    "KC8cx97lOMCfMB8GA1UdIwQYMBaAFLKWTilI2zCeh+4vKC8cx97lOMCfMA8GA1Ud\n"
    "EwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgGGMAoGCCqGSM49BAMCA0kAMEYCIQC/\n"
    "kiQpReUby/DLqaSns9ifE89VrJKd3xFSWMcJlRFrPgIhAJylSqV0p+7Nyvt4PiKI\n"
    "ZJ8iOwDs6Tx+9gpBXO+dbBOJ\n"
    "-----END CERTIFICATE-----\n";

static const char kIntermediateCertPem[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBmTCCAT6gAwIBAgICB9EwCgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwSUGVybm8g\n"
    "VGVzdCBSb290IENBMB4XDTIwMDEwMTAwMDAwMFoXDTQwMDEwMTAwMDAwMFowJTEj\n"
    "MCEGA1UEAwwaUGVybm8gVGVzdCBJbnRlcm1lZGlhdGUgQ0EwWTATBgcqhkjOPQIB\n"
    "BggqhkjOPQMBBwNCAARPD3fdkt8A8AdR0EswAa9PCJAU/zecnBauhS78DTZkIsT8\n"
    "kiZkaPt3WCcehNtlnprryszaPMiqATcjsUKAwFy+o2YwZDAdBgNVHQ4EFgQUbkDv\n"
    "+Yuy3AjpLP4cD+Tyw9tp8q0wHwYDVR0jBBgwFoAUspZOKUjbMJ6H7i8oLxzH3uU4\n"
    "wJ8wEgYDVR0TAQH/BAgwBgEB/wIBADAOBgNVHQ8BAf8EBAMCAYYwCgYIKoZIzj0E\n"
    "AwIDSQAwRgIhALeWkuOM3Pldp481QeK71QHMRoubNqi18YdqkbRJP0PVAiEA0y3w\n"
    "zT81Zn5s5IyYcGM4d9TnUiSiLdcwxbtJFUS+e3Q=\n"
    "-----END CERTIFICATE-----\n";

static const char kServerLeafCertPem[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIB2DCCAX6gAwIBAgICC7kwCgYIKoZIzj0EAwIwJTEjMCEGA1UEAwwaUGVybm8g\n"
    "VGVzdCBJbnRlcm1lZGlhdGUgQ0EwHhcNMjAwMTAxMDAwMDAwWhcNNDAwMTAxMDAw\n"
    "MDAwWjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjOPQMB\n"
    "BwNCAASTECC7JUfypoua6ONKpbEiE2PodTQdnL9TI3IpC8ImOVyGh3JeKCwpfudf\n"
    "BtshAzX1QJeGzqY5Bd8K7ehbq5l6o4GuMIGrMB0GA1UdDgQWBBQ963qI0o4MpTFU\n"
    "8mHiaw/WGnuRKDAfBgNVHSMEGDAWgBRuQO/5i7LcCOks/hwP5PLD22nyrTAJBgNV\n"
    "HRMEAjAAMA4GA1UdDwEB/wQEAwIFoDATBgNVHSUEDDAKBggrBgEFBQcDATA5BgNV\n"
    "HREEMjAwgglsb2NhbGhvc3SCC2V4YW1wbGUuY29thwR/AAABhxAAAAAAAAAAAAAA\n"
    "AAAAAAABMAoGCCqGSM49BAMCA0gAMEUCIHKUyA8fYakRPTDuwr6LmQlO70I3Xkdk\n"
    "BMwtK/Xty805AiEAm7ypfbRaWj5siUBEvP9hTnSim8yUyJTvR/e7KwIaoPA=\n"
    "-----END CERTIFICATE-----\n";

static const char kServerKeyPem[] =
    "-----BEGIN EC PRIVATE KEY-----\n"
    "MHcCAQEEIFNYPXwcBruEiiuQlrRmlaRsJz9/mJY3klTVWrBmb+W4oAoGCCqGSM49\n"
    "AwEHoUQDQgAEkxAguyVH8qaLmujjSqWxIhNj6HU0HZy/UyNyKQvCJjlchodyXigs\n"
    "KX7nXwbbIQM19UCXhs6mOQXfCu3oW6uZeg==\n"
    "-----END EC PRIVATE KEY-----\n";

static const char kTls12Ciphers[] =
    "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
    "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
    "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305";

static const char kTls13Ciphersuites[] =
    "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256";

static void die_openssl(const char *msg) {
    fprintf(stderr, "OpenSSL error (%s):\n", msg);
    ERR_print_errors_fp(stderr);
    exit(1);
}

static void die_errno(const char *msg) {
    fprintf(stderr, "System error (%s): %s\n", msg, strerror(errno));
    exit(1);
}

static uint64_t now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        die_errno("clock_gettime");
    }
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t va = *(const uint64_t *)a;
    uint64_t vb = *(const uint64_t *)b;
    return (va > vb) - (va < vb);
}

static double ns_to_us(uint64_t ns) {
    return (double)ns / 1000.0;
}

static void print_latency_stats(const char *label, uint64_t *samples, size_t n) {
    if (n == 0) {
        return;
    }
    qsort(samples, n, sizeof(uint64_t), cmp_u64);
    uint64_t sum = 0;
    for (size_t i = 0; i < n; i++) {
        sum += samples[i];
    }
    size_t idx_p50 = (n * 50) / 100;
    size_t idx_p95 = (n * 95) / 100;
    size_t idx_p99 = (n * 99) / 100;
    if (idx_p50 >= n) idx_p50 = n - 1;
    if (idx_p95 >= n) idx_p95 = n - 1;
    if (idx_p99 >= n) idx_p99 = n - 1;
    printf(
        "%-34s n=%-5zu min=%7.2f us  mean=%7.2f us  p50=%7.2f us  p95=%7.2f us  p99=%7.2f us  max=%7.2f us\n",
        label,
        n,
        ns_to_us(samples[0]),
        ns_to_us(sum / n),
        ns_to_us(samples[idx_p50]),
        ns_to_us(samples[idx_p95]),
        ns_to_us(samples[idx_p99]),
        ns_to_us(samples[n - 1])
    );
}

static void set_nonblocking_nodelay(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
        die_errno("fcntl O_NONBLOCK");
    }
    int one = 1;
    if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) != 0) {
        die_errno("TCP_NODELAY");
    }
}

static int create_loopback_listener(uint16_t *out_port) {
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) {
        die_errno("socket");
    }
    int one = 1;
    if (setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0) {
        die_errno("SO_REUSEADDR");
    }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        die_errno("bind");
    }
    if (listen(lfd, 128) != 0) {
        die_errno("listen");
    }
    socklen_t alen = sizeof(addr);
    if (getsockname(lfd, (struct sockaddr *)&addr, &alen) != 0) {
        die_errno("getsockname");
    }
    *out_port = ntohs(addr.sin_port);
    return lfd;
}

static int connect_loopback(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        die_errno("client socket");
    }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        die_errno("connect");
    }
    set_nonblocking_nodelay(fd);
    return fd;
}

static int wait_fd(int fd, short events) {
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = events;
    pfd.revents = 0;
    for (;;) {
        int rc = poll(&pfd, 1, 5000);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            die_errno("poll");
        }
        if (rc == 0) {
            fprintf(stderr, "poll timed out\n");
            exit(1);
        }
        return 0;
    }
}

static void ssl_handshake_nb(SSL *ssl, int fd) {
    for (;;) {
        int rc = SSL_do_handshake(ssl);
        if (rc == 1) {
            return;
        }
        int err = SSL_get_error(ssl, rc);
        if (err == SSL_ERROR_WANT_READ) {
            wait_fd(fd, POLLIN);
        } else if (err == SSL_ERROR_WANT_WRITE) {
            wait_fd(fd, POLLOUT);
        } else {
            die_openssl("SSL_do_handshake");
        }
    }
}

static void ssl_write_all_nb(SSL *ssl, int fd, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        int chunk = (int)((len - off) > (size_t)INT32_MAX ? (size_t)INT32_MAX : (len - off));
        int rc = SSL_write(ssl, buf + off, chunk);
        if (rc > 0) {
            off += (size_t)rc;
            continue;
        }
        int err = SSL_get_error(ssl, rc);
        if (err == SSL_ERROR_WANT_READ) {
            wait_fd(fd, POLLIN);
        } else if (err == SSL_ERROR_WANT_WRITE) {
            wait_fd(fd, POLLOUT);
        } else {
            die_openssl("SSL_write");
        }
    }
}

static size_t ssl_read_exact_nb(SSL *ssl, int fd, uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        int chunk = (int)((len - off) > (size_t)INT32_MAX ? (size_t)INT32_MAX : (len - off));
        int rc = SSL_read(ssl, buf + off, chunk);
        if (rc > 0) {
            off += (size_t)rc;
            continue;
        }
        int err = SSL_get_error(ssl, rc);
        if (err == SSL_ERROR_ZERO_RETURN) {
            break;
        } else if (err == SSL_ERROR_WANT_READ) {
            wait_fd(fd, POLLIN);
        } else if (err == SSL_ERROR_WANT_WRITE) {
            wait_fd(fd, POLLOUT);
        } else {
            die_openssl("SSL_read");
        }
    }
    return off;
}

static void ssl_shutdown_nb(SSL *ssl, int fd) {
    for (;;) {
        int rc = SSL_shutdown(ssl);
        if (rc == 1 || rc == 0) {
            return;
        }
        int err = SSL_get_error(ssl, rc);
        if (err == SSL_ERROR_WANT_READ) {
            wait_fd(fd, POLLIN);
        } else if (err == SSL_ERROR_WANT_WRITE) {
            wait_fd(fd, POLLOUT);
        } else {
            return;
        }
    }
}

static X509 *parse_x509_pem(const char *pem) {
    BIO *bio = BIO_new_mem_buf(pem, (int)strlen(pem));
    if (!bio) {
        die_openssl("BIO_new_mem_buf");
    }
    X509 *cert = PEM_read_bio_X509(bio, NULL, NULL, NULL);
    BIO_free(bio);
    if (!cert) {
        die_openssl("PEM_read_bio_X509");
    }
    return cert;
}

static EVP_PKEY *parse_pkey_pem(const char *pem, OSSL_LIB_CTX *libctx) {
    BIO *bio = BIO_new_mem_buf(pem, (int)strlen(pem));
    if (!bio) {
        die_openssl("BIO_new_mem_buf key");
    }
    EVP_PKEY *pkey = PEM_read_bio_PrivateKey_ex(bio, NULL, NULL, NULL, libctx, NULL);
    BIO_free(bio);
    if (!pkey) {
        die_openssl("PEM_read_bio_PrivateKey_ex");
    }
    return pkey;
}

static SSL_CTX *build_server_ctx(OSSL_LIB_CTX *libctx) {
    SSL_CTX *ctx = SSL_CTX_new_ex(libctx, NULL, TLS_server_method());
    if (!ctx) {
        die_openssl("SSL_CTX_new_ex server");
    }
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) != 1) {
        die_openssl("server proto version");
    }
    SSL_CTX_set_options(
        ctx,
        SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION | SSL_OP_CIPHER_SERVER_PREFERENCE
    );
    if (SSL_CTX_set_cipher_list(ctx, kTls12Ciphers) != 1 ||
        SSL_CTX_set_ciphersuites(ctx, kTls13Ciphersuites) != 1) {
        die_openssl("server ciphers");
    }

    X509 *leaf = parse_x509_pem(kServerLeafCertPem);
    X509 *interm = parse_x509_pem(kIntermediateCertPem);
    EVP_PKEY *pkey = parse_pkey_pem(kServerKeyPem, libctx);

    if (SSL_CTX_use_certificate(ctx, leaf) != 1) {
        die_openssl("SSL_CTX_use_certificate");
    }
    if (SSL_CTX_add_extra_chain_cert(ctx, interm) != 1) {
        die_openssl("SSL_CTX_add_extra_chain_cert");
    }
    /* SSL_CTX_add_extra_chain_cert takes ownership of interm. */
    if (SSL_CTX_use_PrivateKey(ctx, pkey) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1) {
        die_openssl("SSL_CTX_use_PrivateKey");
    }
    X509_free(leaf);
    EVP_PKEY_free(pkey);
    return ctx;
}

typedef struct {
    SSL_SESSION *saved;
} client_session_slot_t;

static int g_client_slot_ex_idx = -1;

static int client_new_session_cb(SSL *ssl, SSL_SESSION *sess) {
    client_session_slot_t *slot =
        (client_session_slot_t *)SSL_get_ex_data(ssl, g_client_slot_ex_idx);
    if (!slot) {
        return 0;
    }
    if (slot->saved != NULL) {
        SSL_SESSION_free(slot->saved);
    }
    slot->saved = sess;
    return 1; /* transfer ownership to slot->saved */
}

static SSL_CTX *build_client_ctx(OSSL_LIB_CTX *libctx) {
    SSL_CTX *ctx = SSL_CTX_new_ex(libctx, NULL, TLS_client_method());
    if (!ctx) {
        die_openssl("SSL_CTX_new_ex client");
    }
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) != 1) {
        die_openssl("client proto version");
    }
    SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION);
    if (SSL_CTX_set_cipher_list(ctx, kTls12Ciphers) != 1 ||
        SSL_CTX_set_ciphersuites(ctx, kTls13Ciphersuites) != 1) {
        die_openssl("client ciphers");
    }

    X509 *ca = parse_x509_pem(kCaCertPem);
    X509_STORE *store = SSL_CTX_get_cert_store(ctx);
    if (X509_STORE_add_cert(store, ca) != 1) {
        die_openssl("X509_STORE_add_cert");
    }
    X509_free(ca);

    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_session_cache_mode(
        ctx, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL_STORE
    );
    SSL_CTX_sess_set_new_cb(ctx, client_new_session_cb);
    return ctx;
}

static SSL *make_client_ssl(SSL_CTX *ctx, int fd, client_session_slot_t *slot) {
    SSL *ssl = SSL_new(ctx);
    if (!ssl) {
        die_openssl("SSL_new client");
    }
    if (fd >= 0 && SSL_set_fd(ssl, fd) != 1) {
        die_openssl("SSL_set_fd client");
    }
    SSL_set_tlsext_host_name(ssl, "localhost");
    X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
    if (X509_VERIFY_PARAM_set1_host(param, "localhost", 9) != 1) {
        die_openssl("X509_VERIFY_PARAM_set1_host");
    }
    if (slot) {
        SSL_set_ex_data(ssl, g_client_slot_ex_idx, slot);
    }
    SSL_set_connect_state(ssl);
    return ssl;
}

/* -------------------------------------------------------------------------
 * Workload 1 & 2 Server Thread
 * ------------------------------------------------------------------------- */

typedef struct {
    int listen_fd;
    SSL_CTX *server_ctx;
    size_t bulk_bytes;
    size_t bulk_chunk_1;
    size_t bulk_chunk_2;
    size_t ping_warmup;
    size_t ping_iters;
    size_t handshake_warmup;
    size_t handshake_iters;
} bench_plan_t;

static void *server_thread_fn(void *arg) {
    const bench_plan_t *plan = (const bench_plan_t *)arg;
    size_t max_buf = plan->bulk_chunk_2 > 4096 ? plan->bulk_chunk_2 : 4096;
    uint8_t *buf = (uint8_t *)malloc(max_buf);
    if (!buf) {
        die_errno("malloc server buf");
    }

    /* 1. Bulk streaming: chunk_1 and chunk_2 */
    size_t bulk_chunks[2] = { plan->bulk_chunk_1, plan->bulk_chunk_2 };
    for (int run = 0; run < 2; run++) {
        (void)bulk_chunks[run];
        int cfd = accept(plan->listen_fd, NULL, NULL);
        if (cfd < 0) die_errno("accept bulk");
        set_nonblocking_nodelay(cfd);

        SSL *ssl = SSL_new(plan->server_ctx);
        SSL_set_fd(ssl, cfd);
        SSL_set_accept_state(ssl);
        ssl_handshake_nb(ssl, cfd);

        size_t total_read = 0;
        while (total_read < plan->bulk_bytes) {
            size_t want = plan->bulk_bytes - total_read;
            if (want > max_buf) want = max_buf;
            size_t got = ssl_read_exact_nb(ssl, cfd, buf, want);
            if (got == 0) break;
            total_read += got;
        }
        uint8_t ack = 0xAA;
        ssl_write_all_nb(ssl, cfd, &ack, 1);
        ssl_shutdown_nb(ssl, cfd);
        SSL_free(ssl);
        close(cfd);
    }

    /* 2. Small-payload ping-pong: 64 B and 1024 B */
    size_t ping_sizes[2] = { 64, 1024 };
    size_t total_pings = plan->ping_warmup + plan->ping_iters;
    for (int run = 0; run < 2; run++) {
        size_t sz = ping_sizes[run];
        int cfd = accept(plan->listen_fd, NULL, NULL);
        if (cfd < 0) die_errno("accept ping");
        set_nonblocking_nodelay(cfd);

        SSL *ssl = SSL_new(plan->server_ctx);
        SSL_set_fd(ssl, cfd);
        SSL_set_accept_state(ssl);
        ssl_handshake_nb(ssl, cfd);

        for (size_t i = 0; i < total_pings; i++) {
            size_t got = ssl_read_exact_nb(ssl, cfd, buf, sz);
            if (got != sz) {
                fprintf(stderr, "server ping short read: %zu != %zu\n", got, sz);
                exit(1);
            }
            ssl_write_all_nb(ssl, cfd, buf, sz);
        }
        ssl_shutdown_nb(ssl, cfd);
        SSL_free(ssl);
        close(cfd);
    }

    /* 3a. Full TLS 1.3 handshakes (warmup + measured) */
    size_t total_full_hs = plan->handshake_warmup + plan->handshake_iters;
    for (size_t i = 0; i < total_full_hs; i++) {
        int cfd = accept(plan->listen_fd, NULL, NULL);
        if (cfd < 0) die_errno("accept full hs");
        set_nonblocking_nodelay(cfd);

        SSL *ssl = SSL_new(plan->server_ctx);
        SSL_set_fd(ssl, cfd);
        SSL_set_accept_state(ssl);
        ssl_handshake_nb(ssl, cfd);
        uint8_t byte = 0x01;
        ssl_write_all_nb(ssl, cfd, &byte, 1);
        ssl_shutdown_nb(ssl, cfd);
        SSL_free(ssl);
        close(cfd);
    }

    /* 3b. Ticket acquisition warmup + resumed TLS 1.3 handshakes */
    size_t total_res_hs = 1 + plan->handshake_warmup + plan->handshake_iters;
    for (size_t i = 0; i < total_res_hs; i++) {
        int cfd = accept(plan->listen_fd, NULL, NULL);
        if (cfd < 0) die_errno("accept res hs");
        set_nonblocking_nodelay(cfd);

        SSL *ssl = SSL_new(plan->server_ctx);
        SSL_set_fd(ssl, cfd);
        SSL_set_accept_state(ssl);
        ssl_handshake_nb(ssl, cfd);
        uint8_t byte = 0x02;
        ssl_write_all_nb(ssl, cfd, &byte, 1);
        ssl_shutdown_nb(ssl, cfd);
        SSL_free(ssl);
        close(cfd);
    }

    free(buf);
    return NULL;
}

/* -------------------------------------------------------------------------
 * Optional BIO_new_bio_pair In-Memory Baseline (no kernel TCP overhead)
 * ------------------------------------------------------------------------- */

static void bio_pump_pair(SSL *src_ssl, BIO *src_net, BIO *dst_net) {
    (void)src_ssl;
    uint8_t tmp[16384];
    size_t pending;
    while ((pending = BIO_ctrl_pending(src_net)) > 0) {
        int to_read = pending > sizeof(tmp) ? (int)sizeof(tmp) : (int)pending;
        int n = BIO_read(src_net, tmp, to_read);
        if (n <= 0) break;
        int off = 0;
        while (off < n) {
            int w = BIO_write(dst_net, tmp + off, n - off);
            if (w <= 0) die_openssl("BIO_write pair");
            off += w;
        }
    }
}

static void run_bio_pair_handshake_bench(
    SSL_CTX *srv_ctx,
    SSL_CTX *cli_ctx,
    size_t warmup,
    size_t iters
) {
    uint64_t *full_ns = (uint64_t *)calloc(iters, sizeof(uint64_t));
    uint64_t *res_ns = (uint64_t *)calloc(iters, sizeof(uint64_t));
    if (!full_ns || !res_ns) die_errno("calloc bio_pair");

    client_session_slot_t slot = { NULL };

    for (size_t i = 0; i < warmup + iters; i++) {
        SSL *cli = make_client_ssl(cli_ctx, -1, i == 0 ? &slot : NULL);
        SSL *srv = SSL_new(srv_ctx);
        BIO *cli_int = NULL, *cli_net = NULL, *srv_int = NULL, *srv_net = NULL;
        if (BIO_new_bio_pair(&cli_int, 32768, &cli_net, 32768) != 1 ||
            BIO_new_bio_pair(&srv_int, 32768, &srv_net, 32768) != 1) {
            die_openssl("BIO_new_bio_pair");
        }
        SSL_set_bio(cli, cli_int, cli_int);
        SSL_set_bio(srv, srv_int, srv_int);
        SSL_set_accept_state(srv);

        uint64_t t0 = now_ns();
        while (!SSL_is_init_finished(cli) || !SSL_is_init_finished(srv)) {
            if (!SSL_is_init_finished(cli)) {
                int r = SSL_do_handshake(cli);
                if (r <= 0) {
                    int e = SSL_get_error(cli, r);
                    if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) {
                        die_openssl("bio cli handshake");
                    }
                }
            }
            bio_pump_pair(cli, cli_net, srv_net);
            if (!SSL_is_init_finished(srv)) {
                int r = SSL_do_handshake(srv);
                if (r <= 0) {
                    int e = SSL_get_error(srv, r);
                    if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) {
                        die_openssl("bio srv handshake");
                    }
                }
            }
            bio_pump_pair(srv, srv_net, cli_net);
        }
        uint64_t t1 = now_ns();
        if (i >= warmup) {
            full_ns[i - warmup] = t1 - t0;
        }
        if (i == 0) {
            /* Trigger TLS 1.3 NewSessionTicket send + client read */
            uint8_t b = 1;
            SSL_write(srv, &b, 1);
            bio_pump_pair(srv, srv_net, cli_net);
            SSL_read(cli, &b, 1);
        }

        SSL_shutdown(cli);
        SSL_shutdown(srv);
        SSL_free(cli);
        SSL_free(srv);
        BIO_free(cli_net);
        BIO_free(srv_net);
    }

    if (!slot.saved) {
        fprintf(stderr, "Failed to capture TLS 1.3 session ticket in bio_pair mode\n");
        exit(1);
    }

    for (size_t i = 0; i < warmup + iters; i++) {
        SSL *cli = make_client_ssl(cli_ctx, -1, &slot);
        SSL *srv = SSL_new(srv_ctx);
        SSL_set_session(cli, slot.saved);
        BIO *cli_int = NULL, *cli_net = NULL, *srv_int = NULL, *srv_net = NULL;
        BIO_new_bio_pair(&cli_int, 32768, &cli_net, 32768);
        BIO_new_bio_pair(&srv_int, 32768, &srv_net, 32768);
        SSL_set_bio(cli, cli_int, cli_int);
        SSL_set_bio(srv, srv_int, srv_int);
        SSL_set_accept_state(srv);

        uint64_t t0 = now_ns();
        while (!SSL_is_init_finished(cli) || !SSL_is_init_finished(srv)) {
            if (!SSL_is_init_finished(cli)) {
                int r = SSL_do_handshake(cli);
                if (r <= 0) {
                    int e = SSL_get_error(cli, r);
                    if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) {
                        die_openssl("bio cli resumed handshake");
                    }
                }
            }
            bio_pump_pair(cli, cli_net, srv_net);
            if (!SSL_is_init_finished(srv)) {
                int r = SSL_do_handshake(srv);
                if (r <= 0) {
                    int e = SSL_get_error(srv, r);
                    if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) {
                        die_openssl("bio srv resumed handshake");
                    }
                }
            }
            bio_pump_pair(srv, srv_net, cli_net);
        }
        uint64_t t1 = now_ns();
        if (!SSL_session_reused(cli)) {
            fprintf(stderr, "Expected resumed TLS 1.3 session in bio_pair\n");
            exit(1);
        }
        /* Refresh single-use TLS 1.3 NewSessionTicket after timing window. */
        {
            uint8_t b = 1;
            SSL_write(srv, &b, 1);
            bio_pump_pair(srv, srv_net, cli_net);
            SSL_read(cli, &b, 1);
        }
        if (i >= warmup) {
            res_ns[i - warmup] = t1 - t0;
        }
        SSL_shutdown(cli);
        SSL_shutdown(srv);
        SSL_free(cli);
        SSL_free(srv);
        BIO_free(cli_net);
        BIO_free(srv_net);
    }

    printf("\n--- Pure In-Memory BIO_pair Handshakes (no sockets) ---\n");
    print_latency_stats("bio_pair full TLS 1.3 hs", full_ns, iters);
    print_latency_stats("bio_pair resumed TLS 1.3 hs", res_ns, iters);

    SSL_SESSION_free(slot.saved);
    free(full_ns);
    free(res_ns);
}

int main(int argc, char **argv) {
    size_t bulk_mb = 32;
    size_t ping_iters = 5000;
    size_t hs_iters = 500;
    int include_bio_pair = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--bulk-mb") == 0 && i + 1 < argc) {
            bulk_mb = (size_t)atol(argv[++i]);
        } else if (strcmp(argv[i], "--ping-iters") == 0 && i + 1 < argc) {
            ping_iters = (size_t)atol(argv[++i]);
        } else if (strcmp(argv[i], "--hs-iters") == 0 && i + 1 < argc) {
            hs_iters = (size_t)atol(argv[++i]);
        } else if (strcmp(argv[i], "--bio-pair") == 0) {
            include_bio_pair = 1;
        }
    }

    if (OPENSSL_version_major() != 3) {
        fprintf(stderr, "Expected OpenSSL 3.x, got %u\n", OPENSSL_version_major());
        return 1;
    }

    OPENSSL_init_ssl(0, NULL);
    OSSL_LIB_CTX *libctx = OSSL_LIB_CTX_new();
    if (!libctx) die_openssl("OSSL_LIB_CTX_new");
    g_client_slot_ex_idx = SSL_get_ex_new_index(0, NULL, NULL, NULL, NULL);
    if (g_client_slot_ex_idx < 0) die_openssl("SSL_get_ex_new_index");

    SSL_CTX *srv_ctx = build_server_ctx(libctx);
    SSL_CTX *cli_ctx = build_client_ctx(libctx);

    uint16_t port = 0;
    int lfd = create_loopback_listener(&port);

    bench_plan_t plan;
    plan.listen_fd = lfd;
    plan.server_ctx = srv_ctx;
    plan.bulk_bytes = bulk_mb * 1024ULL * 1024ULL;
    plan.bulk_chunk_1 = 16384;
    plan.bulk_chunk_2 = 65536;
    plan.ping_warmup = 500;
    plan.ping_iters = ping_iters;
    plan.handshake_warmup = 50;
    plan.handshake_iters = hs_iters;

    printf("=== OpenSSL 3.x C Baseline Benchmark (%s) ===\n", OpenSSL_version(OPENSSL_VERSION));
    printf("Config: bulk=%zu MiB, ping_iters=%zu, hs_iters=%zu, loopback=127.0.0.1:%u\n\n",
           bulk_mb, ping_iters, hs_iters, port);

    pthread_t srv_tid;
    if (pthread_create(&srv_tid, NULL, server_thread_fn, &plan) != 0) {
        die_errno("pthread_create");
    }

    /* 1. Bulk streaming throughput */
    printf("--- Workload 1: Bulk Streaming Throughput (loopback TCP, TLS 1.3) ---\n");
    size_t chunks[2] = { plan.bulk_chunk_1, plan.bulk_chunk_2 };
    uint8_t *send_buf = (uint8_t *)malloc(plan.bulk_chunk_2);
    if (!send_buf) die_errno("malloc send_buf");
    memset(send_buf, 0x5A, plan.bulk_chunk_2);

    for (int run = 0; run < 2; run++) {
        size_t chunk_sz = chunks[run];
        int fd = connect_loopback(port);
        SSL *ssl = make_client_ssl(cli_ctx, fd, NULL);
        ssl_handshake_nb(ssl, fd);

        uint64_t t0 = now_ns();
        size_t sent = 0;
        while (sent < plan.bulk_bytes) {
            size_t n = plan.bulk_bytes - sent;
            if (n > chunk_sz) n = chunk_sz;
            ssl_write_all_nb(ssl, fd, send_buf, n);
            sent += n;
        }
        uint8_t ack = 0;
        if (ssl_read_exact_nb(ssl, fd, &ack, 1) != 1 || ack != 0xAA) {
            fprintf(stderr, "Missing bulk ack\n");
            exit(1);
        }
        uint64_t t1 = now_ns();
        double secs = (double)(t1 - t0) / 1e9;
        double mib_s = ((double)plan.bulk_bytes / (1024.0 * 1024.0)) / secs;
        double gbps = ((double)plan.bulk_bytes * 8.0) / (secs * 1e9);
        printf("bulk_%zuKiB                       %zu MiB in %.4f s -> %8.2f MiB/s (%.3f Gbps) [cipher=%s]\n",
               chunk_sz / 1024, bulk_mb, secs, mib_s, gbps, SSL_get_cipher_name(ssl));

        ssl_shutdown_nb(ssl, fd);
        SSL_free(ssl);
        close(fd);
    }
    free(send_buf);

    /* 2. Small-payload ping-pong latency */
    printf("\n--- Workload 2: Small-Payload Ping-Pong RTT (loopback TCP, TLS 1.3) ---\n");
    size_t ping_sizes[2] = { 64, 1024 };
    uint8_t ping_tx[1024];
    uint8_t ping_rx[1024];
    memset(ping_tx, 0x3C, sizeof(ping_tx));
    uint64_t *ping_samples = (uint64_t *)calloc(plan.ping_iters, sizeof(uint64_t));
    if (!ping_samples) die_errno("calloc ping_samples");

    for (int run = 0; run < 2; run++) {
        size_t sz = ping_sizes[run];
        int fd = connect_loopback(port);
        SSL *ssl = make_client_ssl(cli_ctx, fd, NULL);
        ssl_handshake_nb(ssl, fd);

        size_t total = plan.ping_warmup + plan.ping_iters;
        for (size_t i = 0; i < total; i++) {
            uint64_t t0 = now_ns();
            ssl_write_all_nb(ssl, fd, ping_tx, sz);
            size_t got = ssl_read_exact_nb(ssl, fd, ping_rx, sz);
            uint64_t t1 = now_ns();
            if (got != sz) {
                fprintf(stderr, "client ping short read\n");
                exit(1);
            }
            if (i >= plan.ping_warmup) {
                ping_samples[i - plan.ping_warmup] = t1 - t0;
            }
        }
        char label[48];
        snprintf(label, sizeof(label), "ping_pong_%zuB_rtt", sz);
        print_latency_stats(label, ping_samples, plan.ping_iters);

        ssl_shutdown_nb(ssl, fd);
        SSL_free(ssl);
        close(fd);
    }
    free(ping_samples);

    /* 3a. Full TLS 1.3 handshake latency */
    printf("\n--- Workload 3: Handshake Latency (Full TLS 1.3 vs Resumed Ticket) ---\n");
    uint64_t *hs_only_ns = (uint64_t *)calloc(plan.handshake_iters, sizeof(uint64_t));
    uint64_t *hs_total_ns = (uint64_t *)calloc(plan.handshake_iters, sizeof(uint64_t));
    if (!hs_only_ns || !hs_total_ns) die_errno("calloc hs arrays");

    for (size_t i = 0; i < plan.handshake_warmup + plan.handshake_iters; i++) {
        uint64_t t_conn0 = now_ns();
        int fd = connect_loopback(port);
        SSL *ssl = make_client_ssl(cli_ctx, fd, NULL);
        uint64_t t_hs0 = now_ns();
        ssl_handshake_nb(ssl, fd);
        uint64_t t_hs1 = now_ns();

        if (SSL_version(ssl) != TLS1_3_VERSION || SSL_session_reused(ssl) != 0) {
            fprintf(stderr, "Expected fresh TLS 1.3 handshake\n");
            exit(1);
        }
        uint8_t b = 0;
        if (ssl_read_exact_nb(ssl, fd, &b, 1) != 1 || b != 0x01) {
            fprintf(stderr, "Missing hs ack\n");
            exit(1);
        }
        if (i >= plan.handshake_warmup) {
            size_t idx = i - plan.handshake_warmup;
            hs_only_ns[idx] = t_hs1 - t_hs0;
            hs_total_ns[idx] = t_hs1 - t_conn0;
        }
        ssl_shutdown_nb(ssl, fd);
        SSL_free(ssl);
        close(fd);
    }
    print_latency_stats("full_tls13_handshake_only", hs_only_ns, plan.handshake_iters);
    print_latency_stats("full_tls13_tcp_plus_handshake", hs_total_ns, plan.handshake_iters);

    /* 3b. Resumed TLS 1.3 session ticket handshake latency */
    client_session_slot_t ticket_slot = { NULL };
    {
        int fd = connect_loopback(port);
        SSL *ssl = make_client_ssl(cli_ctx, fd, &ticket_slot);
        ssl_handshake_nb(ssl, fd);
        uint8_t b = 0;
        /* Read triggers processing of server's post-handshake NewSessionTicket. */
        if (ssl_read_exact_nb(ssl, fd, &b, 1) != 1 || b != 0x02) {
            fprintf(stderr, "Missing ticket warmup ack\n");
            exit(1);
        }
        ssl_shutdown_nb(ssl, fd);
        SSL_free(ssl);
        close(fd);
    }
    if (!ticket_slot.saved) {
        fprintf(stderr, "Failed to capture TLS 1.3 session ticket\n");
        exit(1);
    }

    for (size_t i = 0; i < plan.handshake_warmup + plan.handshake_iters; i++) {
        uint64_t t_conn0 = now_ns();
        int fd = connect_loopback(port);
        SSL *ssl = make_client_ssl(cli_ctx, fd, &ticket_slot);
        if (SSL_set_session(ssl, ticket_slot.saved) != 1) {
            die_openssl("SSL_set_session");
        }
        uint64_t t_hs0 = now_ns();
        ssl_handshake_nb(ssl, fd);
        uint64_t t_hs1 = now_ns();

        if (SSL_version(ssl) != TLS1_3_VERSION || SSL_session_reused(ssl) != 1) {
            fprintf(stderr, "Expected resumed TLS 1.3 session (reused=%d)\n",
                    SSL_session_reused(ssl));
            exit(1);
        }
        uint8_t b = 0;
        if (ssl_read_exact_nb(ssl, fd, &b, 1) != 1 || b != 0x02) {
            fprintf(stderr, "Missing resumed hs ack\n");
            exit(1);
        }
        if (i >= plan.handshake_warmup) {
            size_t idx = i - plan.handshake_warmup;
            hs_only_ns[idx] = t_hs1 - t_hs0;
            hs_total_ns[idx] = t_hs1 - t_conn0;
        }
        ssl_shutdown_nb(ssl, fd);
        SSL_free(ssl);
        close(fd);
    }
    print_latency_stats("resumed_tls13_handshake_only", hs_only_ns, plan.handshake_iters);
    print_latency_stats("resumed_tls13_tcp_plus_hs", hs_total_ns, plan.handshake_iters);

    SSL_SESSION_free(ticket_slot.saved);
    free(hs_only_ns);
    free(hs_total_ns);

    pthread_join(srv_tid, NULL);
    close(lfd);

    if (include_bio_pair) {
        run_bio_pair_handshake_bench(srv_ctx, cli_ctx, plan.handshake_warmup, plan.handshake_iters);
    }

    SSL_CTX_free(cli_ctx);
    SSL_CTX_free(srv_ctx);
    OSSL_LIB_CTX_free(libctx);
    return 0;
}
