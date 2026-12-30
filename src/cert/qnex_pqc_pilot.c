#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <time.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <openssl/rand.h>
#include <openssl/core_names.h>

#define EK_LEN 1184
#define CT_LEN 1088
#define SS_LEN 32
#define TAG_LEN 16
#define NONCE_LEN 12
#define MAX_FRAME 16384

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static void percentiles(uint64_t *v, size_t n, uint64_t *p50, uint64_t *p95, uint64_t *p99, uint64_t *avg) {
    qsort(v, n, sizeof(uint64_t), cmp_u64);
    *p50 = v[n / 2];
    *p95 = v[(n * 95) / 100 < n ? (n * 95) / 100 : n - 1];
    *p99 = v[(n * 99) / 100 < n ? (n * 99) / 100 : n - 1];
    uint64_t s = 0;
    for (size_t i = 0; i < n; i++) s += v[i];
    *avg = s / n;
}

static int load_key(const char *path, uint8_t *key, size_t *klen) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    size_t n = fread(key, 1, 64, f);
    fclose(f);
    if (n < 16) return -1;
    *klen = n;
    return 0;
}

static int read_full(int fd, uint8_t *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t n = read(fd, buf + got, len - got);
        if (n <= 0) return -1;
        got += (size_t)n;
    }
    return 0;
}

static int write_full(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w <= 0) return -1;
        off += (size_t)w;
    }
    return 0;
}

static int derive_session(const uint8_t *psk, size_t psklen, const uint8_t *ss, uint8_t sess[32]) {
    static const char label[] = "QNXL-PQC-HYBRID-v1";
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    unsigned int mdlen = 0;
    if (!c) return -1;
    int ok = (EVP_DigestInit_ex(c, EVP_sha256(), NULL) == 1 &&
              EVP_DigestUpdate(c, label, sizeof(label) - 1) == 1 &&
              EVP_DigestUpdate(c, psk, psklen) == 1 &&
              EVP_DigestUpdate(c, ss, SS_LEN) == 1 &&
              EVP_DigestFinal_ex(c, sess, &mdlen) == 1 && mdlen == 32);
    EVP_MD_CTX_free(c);
    return ok ? 0 : -1;
}

static int pqc_client_handshake(int fd, const uint8_t *psk, size_t psklen, uint8_t sess[32]) {
    EVP_PKEY_CTX *kg = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL);
    EVP_PKEY *key = NULL;
    if (!kg || EVP_PKEY_keygen_init(kg) <= 0 || EVP_PKEY_keygen(kg, &key) <= 0 || !key) return 1;
    uint8_t ek[EK_LEN]; size_t eklen = sizeof(ek);
    if (EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, ek, sizeof(ek), &eklen) <= 0) return 2;
    uint8_t hdr[4] = {'Q', 'H', 'N', 'D'};
    if (write_full(fd, hdr, 4) || write_full(fd, ek, eklen)) return 3;
    uint8_t ct[CT_LEN];
    if (read_full(fd, ct, sizeof(ct))) return 4;
    EVP_PKEY_CTX *dc = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    uint8_t ss[SS_LEN]; size_t sslen = sizeof(ss);
    if (!dc || EVP_PKEY_decapsulate_init(dc, NULL) <= 0 ||
        EVP_PKEY_decapsulate(dc, ss, &sslen, ct, sizeof(ct)) <= 0 || sslen != SS_LEN) return 5;
    int kdf_rc = derive_session(psk, psklen, ss, sess);
    EVP_PKEY_free(key); EVP_PKEY_CTX_free(kg); EVP_PKEY_CTX_free(dc);
    return kdf_rc ? 6 : 0;
}

static int pqc_server_handshake(int fd, const uint8_t *psk, size_t psklen, uint8_t sess[32]) {
    uint8_t hdr[4];
    if (read_full(fd, hdr, 4)) return 1;
    if (memcmp(hdr, "QHND", 4) != 0) return 2;
    uint8_t ek[EK_LEN];
    if (read_full(fd, ek, sizeof(ek))) return 3;
    OSSL_PARAM params[2];
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, ek, sizeof(ek));
    params[1] = OSSL_PARAM_construct_end();
    EVP_PKEY_CTX *ictx = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL);
    EVP_PKEY *peer = NULL;
    if (!ictx || EVP_PKEY_fromdata_init(ictx) <= 0 ||
        EVP_PKEY_fromdata(ictx, &peer, EVP_PKEY_PUBLIC_KEY, params) <= 0 || !peer) return 4;
    EVP_PKEY_CTX *ec = EVP_PKEY_CTX_new_from_pkey(NULL, peer, NULL);
    uint8_t ct[CT_LEN], ss[SS_LEN];
    size_t ctlen = sizeof(ct), sslen = sizeof(ss);
    if (!ec || EVP_PKEY_encapsulate_init(ec, NULL) <= 0 ||
        EVP_PKEY_encapsulate(ec, ct, &ctlen, ss, &sslen) <= 0 ||
        ctlen != CT_LEN || sslen != SS_LEN) return 5;
    if (write_full(fd, ct, ctlen)) return 6;
    int kdf_rc = derive_session(psk, psklen, ss, sess);
    EVP_PKEY_free(peer); EVP_PKEY_CTX_free(ictx); EVP_PKEY_CTX_free(ec);
    return kdf_rc ? 7 : 0;
}

static int gcm_seal(const uint8_t key[32], const uint8_t nonce[12], uint8_t *buf, size_t len) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int outl = 0, total = 0;
    if (!ctx) return -1;
    int ok = EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, nonce) == 1 &&
             EVP_EncryptUpdate(ctx, buf, &outl, buf, (int)len) == 1;
    total = outl;
    if (ok) ok = EVP_EncryptFinal_ex(ctx, buf + total, &outl) == 1;
    total += outl;
    uint8_t tag[TAG_LEN];
    if (ok) ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAG_LEN, tag) == 1;
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) return -1;
    memcpy(buf + len, tag, TAG_LEN);
    return 0;
}

static int gcm_open(const uint8_t key[32], const uint8_t nonce[12], uint8_t *buf, size_t len) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int outl = 0, total = 0;
    if (!ctx) return -1;
    int ok = EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, nonce) == 1 &&
             EVP_DecryptUpdate(ctx, buf, &outl, buf, (int)len) == 1;
    total = outl;
    if (ok) ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TAG_LEN, buf + len) == 1;
    if (ok) ok = EVP_DecryptFinal_ex(ctx, buf + total, &outl) == 1;
    total += outl;
    EVP_CIPHER_CTX_free(ctx);
    return ok ? 0 : -1;
}

static int cmd_micro(int iters) {
    EVP_PKEY *key = NULL;
    uint8_t ek[EK_LEN], ct[CT_LEN], ss1[SS_LEN], ss2[SS_LEN];
    size_t eklen, ctlen, sslen;
    uint64_t *t_kg = calloc((size_t)iters, sizeof(uint64_t));
    uint64_t *t_enc = calloc((size_t)iters, sizeof(uint64_t));
    uint64_t *t_dec = calloc((size_t)iters, sizeof(uint64_t));
    uint64_t *t_gcm = calloc((size_t)iters * 10, sizeof(uint64_t));
    if (!t_kg || !t_enc || !t_dec || !t_gcm) return 2;

    for (int i = 0; i < iters; i++) {
        EVP_PKEY_CTX *kg = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL);
        if (!kg) { printf("MICRO-FAIL no-ML-KEM-768 in provider\n"); return 1; }
        uint64_t a = now_ns();
        if (EVP_PKEY_keygen_init(kg) <= 0 || EVP_PKEY_keygen(kg, &key) <= 0) return 3;
        EVP_PKEY_CTX_free(kg);
        uint64_t b = now_ns();
        eklen = sizeof(ek);
        if (EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, ek, sizeof(ek), &eklen) <= 0) return 4;
        OSSL_PARAM params[2] = {
            OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, ek, eklen),
            OSSL_PARAM_construct_end()
        };
        EVP_PKEY_CTX *ictx = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL);
        EVP_PKEY *peer = NULL;
        EVP_PKEY_fromdata_init(ictx);
        EVP_PKEY_fromdata(ictx, &peer, EVP_PKEY_PUBLIC_KEY, params);
        EVP_PKEY_CTX *ec = EVP_PKEY_CTX_new_from_pkey(NULL, peer, NULL);
        EVP_PKEY_encapsulate_init(ec, NULL);
        ctlen = sizeof(ct); sslen = sizeof(ss1);
        EVP_PKEY_encapsulate(ec, ct, &ctlen, ss1, &sslen);
        uint64_t c = now_ns();
        EVP_PKEY_CTX *dc = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
        size_t sslen2 = sizeof(ss2);
        EVP_PKEY_decapsulate_init(dc, NULL);
        EVP_PKEY_decapsulate(dc, ss2, &sslen2, ct, ctlen);
        uint64_t d = now_ns();
        if (sslen2 != SS_LEN || memcmp(ss1, ss2, SS_LEN) != 0) return 5;
        t_kg[i] = b - a; t_enc[i] = c - b; t_dec[i] = d - c;
        EVP_PKEY_free(peer); EVP_PKEY_CTX_free(ictx); EVP_PKEY_CTX_free(ec); EVP_PKEY_CTX_free(dc);
        EVP_PKEY_free(key); key = NULL;
    }

    uint8_t key32[32], nonce[NONCE_LEN], *page = malloc(4096 + TAG_LEN);
    if (!page || RAND_bytes(key32, 32) != 1) return 6;
    for (int i = 0; i < 4096; i++) page[i] = (uint8_t)(i * 7 + 3);
    for (int i = 0; i < iters * 10; i++) {
        memset(nonce, 0, 8);
        uint64_t ctr = (uint64_t)i + 1;
        memcpy(nonce + 8, &ctr, 4);
        uint64_t a = now_ns();
        if (gcm_seal(key32, nonce, page, 4096) != 0) return 7;
        if (gcm_open(key32, nonce, page, 4096) != 0) return 8;
        uint64_t b = now_ns();
        t_gcm[i] = b - a;
    }

    uint64_t p50, p95, p99, avg;
    percentiles(t_kg, (size_t)iters, &p50, &p95, &p99, &avg);
    printf("MICRO ML-KEM-768 keygen   n=%d avg_us=%.2f p50_us=%.2f p95_us=%.2f p99_us=%.2f\n",
           iters, avg / 1e3, p50 / 1e3, p95 / 1e3, p99 / 1e3);
    percentiles(t_enc, (size_t)iters, &p50, &p95, &p99, &avg);
    printf("MICRO ML-KEM-768 encap    n=%d avg_us=%.2f p50_us=%.2f p95_us=%.2f p99_us=%.2f\n",
           iters, avg / 1e3, p50 / 1e3, p95 / 1e3, p99 / 1e3);
    percentiles(t_dec, (size_t)iters, &p50, &p95, &p99, &avg);
    printf("MICRO ML-KEM-768 decap    n=%d avg_us=%.2f p50_us=%.2f p95_us=%.2f p99_us=%.2f\n",
           iters, avg / 1e3, p50 / 1e3, p95 / 1e3, p99 / 1e3);
    percentiles(t_gcm, (size_t)iters * 10, &p50, &p95, &p99, &avg);
    double gbps = (8192.0 * 8.0) / (double)avg;
    printf("MICRO AES-256-GCM 4K s+o  n=%d avg_us=%.2f p50_us=%.2f p95_us=%.2f p99_us=%.2f gbit_s=%.2f\n",
           iters * 10, avg / 1e3, p50 / 1e3, p95 / 1e3, p99 / 1e3, gbps);
    printf("MICRO-OK\n");
    free(t_kg); free(t_enc); free(t_dec); free(t_gcm); free(page);
    return 0;
}

static int anti_replay_check(uint64_t seq, uint64_t *last, uint64_t *win) {
    if (seq == 0) return -1;
    if (seq > *last) {
        uint64_t shift = seq - *last;
        *win = (shift >= 64) ? 1ULL : ((*win << shift) | 1ULL);
        *last = seq;
        return 0;
    }
    uint64_t diff = *last - seq;
    if (diff >= 64 || (*win & (1ULL << diff))) return -1;
    *win |= (1ULL << diff);
    return 0;
}

static int cmd_server(int port, const char *keyfile) {
    uint8_t psk[64]; size_t psklen = 0;
    if (load_key(keyfile, psk, &psklen) != 0) return 1;
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET; sa.sin_port = htons((uint16_t)port); sa.sin_addr.s_addr = INADDR_ANY;
    if (bind(srv, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(srv, 8) != 0) { perror("bind"); return 1; }
    printf("PILOT-SERVER-READY port=%d\n", port); fflush(stdout);

    for (;;) {
        int fd = accept(srv, NULL, NULL);
        if (fd < 0) continue;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        uint8_t sess[32];
        uint64_t t0 = now_ns();
        int hs = pqc_server_handshake(fd, psk, psklen, sess);
        uint64_t t1 = now_ns();
        if (hs != 0) { printf("SERVER-HS-FAIL rc=%d\n", hs); close(fd); continue; }
        printf("SERVER-HS-OK ms=%.3f\n", (double)(t1 - t0) / 1e6); fflush(stdout);

        uint8_t hdr[10], buf[MAX_FRAME + TAG_LEN];
        uint64_t frames = 0, bytes = 0, bad_tag = 0, replay = 0, last_seq = 0, win = 0;
        uint64_t start = now_ns();
        for (;;) {
            if (read_full(fd, hdr, 10) != 0) break;
            uint16_t len; uint64_t seq;
            memcpy(&len, hdr, 2); memcpy(&seq, hdr + 2, 8);
            if (len == 0 || len > MAX_FRAME) break;
            if (read_full(fd, buf, (size_t)len + TAG_LEN) != 0) break;
            if (anti_replay_check(seq, &last_seq, &win) != 0) { replay++; continue; }
            uint8_t nonce[NONCE_LEN] = {0};
            memcpy(nonce, &seq, 8);
            if (gcm_open(sess, nonce, buf, len) != 0) { bad_tag++; continue; }
            frames++; bytes += len;
            if (gcm_seal(sess, nonce, buf, len) != 0) break;
            if (write_full(fd, hdr, 10) != 0 || write_full(fd, buf, (size_t)len + TAG_LEN) != 0) break;
        }
        uint64_t dur = now_ns() - start;
        printf("SERVER-DONE frames=%llu bytes=%llu bad_tag=%llu replay=%llu sec=%.3f mbps=%.2f\n",
               (unsigned long long)frames, (unsigned long long)bytes,
               (unsigned long long)bad_tag, (unsigned long long)replay,
               (double)dur / 1e9, (double)bytes * 8000.0 / (double)dur);
        fflush(stdout);
        close(fd);
    }
    return 0;
}

static int cmd_client(const char *host, int port, const char *keyfile, int seconds, int frame_len) {
    uint8_t psk[64]; size_t psklen = 0;
    if (load_key(keyfile, psk, &psklen) != 0) return 1;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET; sa.sin_port = htons((uint16_t)port);
    sa.sin_addr.s_addr = inet_addr(host);
    uint64_t tc0 = now_ns();
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) { perror("connect"); return 1; }
    uint64_t tc1 = now_ns();
    uint8_t sess[32];
    uint64_t th0 = now_ns();
    int hs = pqc_client_handshake(fd, psk, psklen, sess);
    uint64_t th1 = now_ns();
    if (hs != 0) { printf("CLIENT-HS-FAIL rc=%d\n", hs); return 1; }

    uint8_t hdr[10], *buf = malloc(MAX_FRAME + TAG_LEN);
    if (!buf) return 1;
    size_t samples_cap = (size_t)seconds * 4000 + 1024;
    uint64_t *rtt = calloc(samples_cap, sizeof(uint64_t));
    size_t nsamp = 0;
    uint64_t seq = 0, bytes = 0, errors = 0;
    uint64_t start = now_ns(), end = start + (uint64_t)seconds * 1000000000ULL;

    while (now_ns() < end) {
        seq++;
        uint16_t len = (uint16_t)frame_len;
        for (int i = 0; i < frame_len; i++) buf[i] = (uint8_t)(seq + (uint64_t)i);
        uint8_t nonce[NONCE_LEN] = {0};
        memcpy(nonce, &seq, 8);
        memcpy(hdr, &len, 2); memcpy(hdr + 2, &seq, 8);
        if (gcm_seal(sess, nonce, buf, len) != 0) return 2;
        uint64_t s0 = now_ns();
        if (write_full(fd, hdr, 10) || write_full(fd, buf, (size_t)len + TAG_LEN)) break;
        if (read_full(fd, hdr, 10) || read_full(fd, buf, (size_t)len + TAG_LEN)) break;
        if (gcm_open(sess, nonce, buf, len) != 0) { errors++; continue; }
        uint64_t s1 = now_ns();
        if (nsamp < samples_cap) rtt[nsamp++] = s1 - s0;
        bytes += (uint64_t)len;
    }

    /* Negative control 1: replay last seq — must be silently dropped by server */
    uint64_t bad_seq = seq;
    uint16_t len = (uint16_t)frame_len;
    uint8_t nonce1[NONCE_LEN] = {0};
    memcpy(nonce1, &bad_seq, 8);
    memcpy(hdr, &len, 2); memcpy(hdr + 2, &bad_seq, 8);
    gcm_seal(sess, nonce1, buf, len);
    if (write_full(fd, hdr, 10) || write_full(fd, buf, (size_t)len + TAG_LEN)) return 4;
    /* Negative control 2: new seq but corrupted GCM tag */
    seq++;
    uint8_t nonce2[NONCE_LEN] = {0};
    for (int i = 0; i < frame_len; i++) buf[i] = (uint8_t)(seq + (uint64_t)i);
    memcpy(hdr + 2, &seq, 8);
    memcpy(nonce2, &seq, 8);
    gcm_seal(sess, nonce2, buf, len);
    buf[len + TAG_LEN - 1] ^= 0x01;
    if (write_full(fd, hdr, 10) || write_full(fd, buf, (size_t)len + TAG_LEN)) return 5;
    shutdown(fd, SHUT_WR);
    usleep(200000);
    close(fd);

    uint64_t dur = now_ns() - start;
    uint64_t p50 = 0, p95 = 0, p99 = 0, avg = 0;
    if (nsamp > 0) percentiles(rtt, nsamp, &p50, &p95, &p99, &avg);
    printf("CLIENT-RESULT host=%s frame=%d sec=%d tcp_ms=%.3f hs_ms=%.3f frames=%llu bytes=%llu mbps=%.2f "
           "rtt_min_us=%.1f rtt_avg_us=%.1f rtt_p50_us=%.1f rtt_p95_us=%.1f rtt_p99_us=%.1f errors=%llu injected_neg=2\n",
           host, frame_len, seconds, (double)(tc1 - tc0) / 1e6, (double)(th1 - th0) / 1e6,
           (unsigned long long)nsamp, (unsigned long long)bytes, (double)bytes * 8000.0 / (double)dur,
           nsamp ? (double)rtt[0] / 1e3 : 0.0, avg / 1e3, p50 / 1e3, p95 / 1e3, p99 / 1e3,
           (unsigned long long)errors);
    printf("CLIENT-OK\n");
    free(rtt); free(buf);
    return errors ? 3 : 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s selftest | micro [iters] | server <port> <keyfile> | client <host> <port> <keyfile> <sec> <frame_len>\n", argv[0]);
        return 2;
    }
    if (!strcmp(argv[1], "selftest")) {
        EVP_PKEY_CTX *kg = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL);
        if (!kg) { printf("SELFTEST-FAIL no-ML-KEM-768\n"); return 1; }
        EVP_PKEY_CTX_free(kg);
        uint8_t k[32] = {1}, n[12] = {2}, b[100 + TAG_LEN] = {3};
        if (gcm_seal(k, n, b, 100) || gcm_open(k, n, b, 100)) return 1;
        b[100] ^= 1;
        if (gcm_open(k, n, b, 100) == 0) return 1;
        printf("SELFTEST-OK mlkem768+aes256gcm\n");
        return 0;
    }
    if (!strcmp(argv[1], "micro")) return cmd_micro(argc >= 3 ? atoi(argv[2]) : 500);
    if (!strcmp(argv[1], "server") && argc >= 4) return cmd_server(atoi(argv[2]), argv[3]);
    if (!strcmp(argv[1], "client") && argc >= 7)
        return cmd_client(argv[2], atoi(argv[3]), argv[4], atoi(argv[5]), atoi(argv[6]));
    return 2;
}
