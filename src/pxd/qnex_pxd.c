/*
 * qnex_pxd.c — Persistent PQC command & order channel for all QNEX nodes (FSoF-002 / D5).
 * Primary control plane: hub <-> QNEX nodes. SSH remains fallback only.
 *
 *   qnex-pxd hub-server <port> <hub_seed32> <reg_dir> <exec_dir> <map_file>
 *   qnex-pxd node-agent <hub_host> <port> <node_seed32> <hub_ek> <spool_dir>
 *
 * Security: per-node ML-KEM-768 keys, mutual AKE ("QNPX"), transcript-bound session key,
 *           AEAD AES-256-GCM with replay window, hostname binding via map_file.
 * Reliability: poll() deadlines, 10s encrypted PING/PONG, disk spool + ACK (store-and-forward).
 */
#define _POSIX_C_SOURCE 200809L
#include "qnex_pqc_cert.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define EK_LEN QNEX_MLKEM768_EK_LEN
#define DK_LEN QNEX_MLKEM768_DK_LEN
#define CT_LEN QNEX_MLKEM768_CT_LEN
#define SS_LEN QNEX_MLKEM768_SS_LEN
#define MAX_MSG 65000u
#define HELLO_META_LEN 64u
#define MAX_NODES 64
#define AKE_TIMEOUT_MS 3000
#define IDLE_TIMEOUT_MS 45000
#define PING_INTERVAL_MS 10000

#define MSG_HELLO 'H'
#define MSG_PING 'P'
#define MSG_PONG 'O'
#define MSG_CMD 'C'
#define MSG_RES 'R'
#define MSG_ACK 'A'

static volatile sig_atomic_t g_stop = 0;
static void on_sig(int s) { (void)s; g_stop = 1; }

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static int read_full_to(int fd, void *buf, size_t n, int timeout_ms) {
    uint8_t *p = buf;
    uint64_t deadline = now_ms() + (uint64_t)timeout_ms;
    while (n > 0) {
        uint64_t now = now_ms();
        if (now >= deadline) return -1;
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, (int)(deadline - now));
        if (pr <= 0 || (pfd.revents & (POLLERR | POLLNVAL))) return -1;
        ssize_t r = read(fd, p, n);
        if (r == 0) return -1;
        if (r < 0) { if (errno == EINTR || errno == EAGAIN) continue; return -1; }
        p += r; n -= (size_t)r;
    }
    return 0;
}

static int write_full_to(int fd, const void *buf, size_t n, int timeout_ms) {
    const uint8_t *p = buf;
    uint64_t deadline = now_ms() + (uint64_t)timeout_ms;
    while (n > 0) {
        uint64_t now = now_ms();
        if (now >= deadline) return -1;
        struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
        int pr = poll(&pfd, 1, (int)(deadline - now));
        if (pr <= 0 || (pfd.revents & (POLLERR | POLLNVAL))) return -1;
        ssize_t r = write(fd, p, n);
        if (r < 0) { if (errno == EINTR || errno == EAGAIN) continue; return -1; }
        if (r == 0) return -1;
        p += r; n -= (size_t)r;
    }
    return 0;
}

static int read_file(const char *path, uint8_t *buf, size_t n) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    size_t r = fread(buf, 1, n, f);
    fclose(f);
    return (r == n) ? 0 : -1;
}

static void sha256(const void *d, size_t n, uint8_t out[32]) {
    EVP_Digest(d, n, out, NULL, EVP_sha256(), NULL);
}

static void hmac256(const uint8_t *k, size_t kl, const void *d, size_t n, uint8_t out[32]) {
    unsigned int ol = 32;
    HMAC(EVP_sha256(), k, (int)kl, d, n, out, &ol);
}

static void id_of_ek(const uint8_t ek[EK_LEN], char id_hex[17]) {
    uint8_t h[32];
    sha256(ek, EK_LEN, h);
    for (int i = 0; i < 8; ++i) snprintf(id_hex + 2*i, 3, "%02x", h[i]);
    id_hex[16] = 0;
}

static int node_from_seed(const uint8_t seed[32], qnex_kem_keypair_t *kp, char id_hex[17]) {
    uint8_t s64[64];
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    if (!md) return -1;
    EVP_DigestInit_ex(md, EVP_sha512(), NULL);
    EVP_DigestUpdate(md, "qnex-node-mlkem-v2", 19);
    EVP_DigestUpdate(md, seed, 32);
    EVP_DigestFinal_ex(md, s64, NULL);
    EVP_MD_CTX_free(md);
    int rc = qnex_kem_keygen_deterministic(s64, kp);
    qnex_secure_zero(s64, sizeof(s64));
    if (rc != 0) return -1;
    if (id_hex) id_of_ek(kp->ek, id_hex);
    return 0;
}

static void set_nonblock(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

static int tcp_connect_any(const char *host, int port, int timeout_ms) {
    char port_s[16];
    snprintf(port_s, sizeof(port_s), "%d", port);
    struct addrinfo hints = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM };
    struct addrinfo *res = NULL;
    if (getaddrinfo(host, port_s, &hints, &res) != 0) return -1;
    int fd = -1;
    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        set_nonblock(fd);
        int rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (rc != 0 && errno == EINPROGRESS) {
            struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
            rc = poll(&pfd, 1, timeout_ms);
            if (rc > 0) {
                int err = 0; socklen_t el = sizeof(err);
                getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el);
                rc = err ? -1 : 0;
            } else rc = -1;
        }
        if (rc == 0) {
            int one = 1;
            setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
            setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
            break;
        }
        close(fd); fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

static int tcp_listen(int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons((uint16_t)port), .sin_addr.s_addr = htonl(INADDR_ANY) };
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(fd, 64) != 0) { close(fd); return -1; }
    set_nonblock(fd);
    return fd;
}

#define TR_LEN (4 + 32 + 2 * EK_LEN + 2 * CT_LEN)

static int ake_client_fd(int fd, const uint8_t c_ek[EK_LEN], const uint8_t c_dk[DK_LEN],
                         const uint8_t s_ek[EK_LEN], const uint8_t *meta, size_t meta_len, uint8_t sess_out[32]) {
    const char *magic = "QNPX";
    uint8_t ct_c[CT_LEN], ss_c[SS_LEN], mkey[32];
    if (qnex_kem_encapsulate(s_ek, ct_c, ss_c) != 0) return -1;
    if (qnex_hybrid_kdf(ss_c, ss_c, (const uint8_t *)magic, 4, 3, mkey) != 0) return -1;
    uint8_t *enc = malloc(meta_len + 16);
    if (!enc) return -1;
    memcpy(enc, meta, meta_len);
    if (qnex_aead_seal(mkey, 3, 1, enc, meta_len, meta_len + 16) != 0) { free(enc); return -1; }
    char c_id[17]; id_of_ek(c_ek, c_id);
    uint8_t hdr[4 + 16 + EK_LEN + CT_LEN];
    memcpy(hdr, magic, 4); memcpy(hdr + 4, c_id, 16);
    memcpy(hdr + 20, c_ek, EK_LEN); memcpy(hdr + 20 + EK_LEN, ct_c, CT_LEN);
    int rc = write_full_to(fd, hdr, sizeof(hdr), AKE_TIMEOUT_MS) ||
             write_full_to(fd, enc, meta_len + 16, AKE_TIMEOUT_MS);
    free(enc); qnex_secure_zero(mkey, 32);
    if (rc != 0) return -1;

    uint8_t ct_s[CT_LEN];
    if (read_full_to(fd, ct_s, CT_LEN, AKE_TIMEOUT_MS) != 0) return -1;
    uint8_t ss_s[SS_LEN];
    if (qnex_kem_decapsulate(c_dk, ct_s, ss_s) != 0) return -1;
    uint8_t ikm[2 * SS_LEN], tr[TR_LEN], th[32];
    memcpy(ikm, ss_c, SS_LEN); memcpy(ikm + SS_LEN, ss_s, SS_LEN);
    char s_id[17]; id_of_ek(s_ek, s_id);
    memcpy(tr, magic, 4); memcpy(tr + 4, c_id, 16); memcpy(tr + 20, s_id, 16);
    memcpy(tr + 36, c_ek, EK_LEN); memcpy(tr + 36 + EK_LEN, s_ek, EK_LEN);
    memcpy(tr + 36 + 2*EK_LEN, ct_c, CT_LEN); memcpy(tr + 36 + 2*EK_LEN + CT_LEN, ct_s, CT_LEN);
    sha256(tr, sizeof(tr), th);
    if (qnex_hybrid_kdf(ikm, ikm + SS_LEN, th, 32, 3, sess_out) != 0) return -1;
    qnex_secure_zero(ikm, sizeof(ikm)); qnex_secure_zero(ss_c, sizeof(ss_c)); qnex_secure_zero(ss_s, sizeof(ss_s));

    uint8_t s_conf[32], c_conf[32], exp_s[32];
    if (read_full_to(fd, s_conf, 32, AKE_TIMEOUT_MS) != 0) return -1;
    hmac256(sess_out, 32, "S-confirm", 9, exp_s);
    if (memcmp(s_conf, exp_s, 32) != 0) return -1;
    hmac256(sess_out, 32, "C-confirm", 9, c_conf);
    return write_full_to(fd, c_conf, 32, AKE_TIMEOUT_MS);
}

static int ake_server_fd(int fd, const uint8_t s_ek[EK_LEN], const uint8_t s_dk[DK_LEN],
                         const char *reg_dir, uint8_t *meta_out, size_t meta_cap,
                         char c_id_out[17], uint8_t sess_out[32]) {
    const char *magic = "QNPX";
    uint8_t hdr[4 + 16 + EK_LEN + CT_LEN];
    if (read_full_to(fd, hdr, sizeof(hdr), AKE_TIMEOUT_MS) != 0 || memcmp(hdr, magic, 4) != 0) return -1;
    memcpy(c_id_out, hdr + 4, 16); c_id_out[16] = 0;
    uint8_t c_ek[EK_LEN];
    memcpy(c_ek, hdr + 20, EK_LEN);
    char check_id[17]; id_of_ek(c_ek, check_id);
    if (strcmp(check_id, c_id_out) != 0) return -1;
    char p[512]; uint8_t reg_ek[EK_LEN];
    snprintf(p, sizeof(p), "%s/%s.ek", reg_dir, c_id_out);
    if (read_file(p, reg_ek, EK_LEN) != 0 || memcmp(reg_ek, c_ek, EK_LEN) != 0) return -2;

    uint8_t ct_c[CT_LEN], ss_c[SS_LEN], mkey[32];
    memcpy(ct_c, hdr + 20 + EK_LEN, CT_LEN);
    if (qnex_kem_decapsulate(s_dk, ct_c, ss_c) != 0) return -1;
    if (qnex_hybrid_kdf(ss_c, ss_c, (const uint8_t *)magic, 4, 3, mkey) != 0) return -1;
    /* Fixed-size sealed meta (HELLO_META_LEN + tag): the read length must match
     * the client write length exactly; a variable-length read here deadlocks the
     * handshake (AKE regression v0102+, NH-242). */
    if (meta_cap != HELLO_META_LEN || read_full_to(fd, meta_out, HELLO_META_LEN + 16, AKE_TIMEOUT_MS) != 0) return -1;
    size_t mlen = HELLO_META_LEN;
    qnex_replay_state_t rst = {0};
    if (qnex_aead_open(mkey, &rst, 3, 1, meta_out, mlen) != 0) return -1;
    qnex_secure_zero(mkey, 32);

    uint8_t ct_s[CT_LEN], ss_s[SS_LEN];
    if (qnex_kem_encapsulate(c_ek, ct_s, ss_s) != 0) return -1;
    if (write_full_to(fd, ct_s, CT_LEN, AKE_TIMEOUT_MS) != 0) return -1;

    uint8_t ikm[2 * SS_LEN], tr[TR_LEN], th[32];
    memcpy(ikm, ss_c, SS_LEN); memcpy(ikm + SS_LEN, ss_s, SS_LEN);
    char s_id[17]; id_of_ek(s_ek, s_id);
    memcpy(tr, magic, 4); memcpy(tr + 4, c_id_out, 16); memcpy(tr + 20, s_id, 16);
    memcpy(tr + 36, c_ek, EK_LEN); memcpy(tr + 36 + EK_LEN, s_ek, EK_LEN);
    memcpy(tr + 36 + 2*EK_LEN, ct_c, CT_LEN); memcpy(tr + 36 + 2*EK_LEN + CT_LEN, ct_s, CT_LEN);
    sha256(tr, sizeof(tr), th);
    if (qnex_hybrid_kdf(ikm, ikm + SS_LEN, th, 32, 3, sess_out) != 0) return -1;
    qnex_secure_zero(ikm, sizeof(ikm)); qnex_secure_zero(ss_c, sizeof(ss_c)); qnex_secure_zero(ss_s, sizeof(ss_s));

    uint8_t s_conf[32], c_conf[32], exp_c[32];
    hmac256(sess_out, 32, "S-confirm", 9, s_conf);
    if (write_full_to(fd, s_conf, 32, AKE_TIMEOUT_MS) != 0) return -1;
    if (read_full_to(fd, c_conf, 32, AKE_TIMEOUT_MS) != 0) return -1;
    hmac256(sess_out, 32, "C-confirm", 9, exp_c);
    return memcmp(exp_c, c_conf, 32) == 0 ? 0 : -1;
}

static int send_msg(int fd, const uint8_t sess[32], uint64_t *seq, uint8_t type, const void *payload, size_t plen) {
    if (plen + 1 > MAX_MSG) return -1;
    uint8_t *buf = malloc(plen + 1 + 16);
    if (!buf) return -1;
    buf[0] = type;
    if (plen) memcpy(buf + 1, payload, plen);
    uint64_t s = ++(*seq);
    uint8_t hdr[10];
    for (int k = 0; k < 8; ++k) hdr[k] = (uint8_t)(s >> (56 - 8*k));
    uint16_t clen = (uint16_t)(plen + 1 + 16);
    hdr[8] = (uint8_t)(clen >> 8); hdr[9] = (uint8_t)clen;
    if (qnex_aead_seal(sess, 3, s, buf, plen + 1, plen + 1 + 16) != 0) { free(buf); return -1; }
    int rc = write_full_to(fd, hdr, 10, 10000) || write_full_to(fd, buf, clen, 10000);
    free(buf);
    return rc ? -1 : 0;
}

static int recv_msg(int fd, const uint8_t sess[32], qnex_replay_state_t *rst, int timeout_ms,
                    uint8_t *type, uint8_t *payload, size_t *plen, uint64_t *seq_out) {
    uint8_t hdr[10];
    if (read_full_to(fd, hdr, 10, timeout_ms) != 0) return -1;
    uint64_t seq = 0;
    for (int k = 0; k < 8; ++k) seq = (seq << 8) | hdr[k];
    uint16_t clen = (uint16_t)((hdr[8] << 8) | hdr[9]);
    if (clen < 17 || clen > MAX_MSG + 16) return -1;
    uint8_t *buf = malloc(clen);
    if (!buf) return -1;
    if (read_full_to(fd, buf, clen, timeout_ms) != 0) { free(buf); return -1; }
    int orc = qnex_aead_open(sess, rst, 3, seq, buf, clen - 16);
    if (orc != 0) { free(buf); return orc == -EAGAIN ? 1 : -1; }
    *type = buf[0];
    *plen = clen - 16 - 1;
    if (*plen) memcpy(payload, buf + 1, *plen);
    payload[*plen] = 0;
    *seq_out = seq;
    free(buf);
    return 0;
}

static int map_lookup(const char *map_file, const char *key_id, char *host_out, size_t cap) {
    FILE *f = fopen(map_file, "r");
    if (!f) return -1;
    char line[256], kid[32], host[128];
    int found = 0;
    while (fgets(line, sizeof(line), f)) {
        if (sscanf(line, "%31s %127s", kid, host) == 2 && strcmp(kid, key_id) == 0) {
            snprintf(host_out, cap, "%.63s", host);
            found = 1; break;
        }
    }
    fclose(f);
    return found ? 0 : -1;
}

static void map_bind(const char *map_file, const char *key_id, const char *host) {
    FILE *f = fopen(map_file, "a");
    if (!f) return;
    fprintf(f, "%s %s\n", key_id, host);
    fclose(f);
    chmod(map_file, 0644);
}

/* ---------------- HUB SERVER ---------------- */
struct peer {
    int fd;
    char key_id[17];
    char host[64];
    uint8_t sess[32];
    uint64_t tx_seq;
    qnex_replay_state_t rx;
    uint64_t last_rx_ms;
    int ready;
};

static int hub_server(int port, const char *seed_path, const char *reg_dir, const char *exec_dir, const char *map_file) {
    uint8_t hseed[32];
    if (read_file(seed_path, hseed, 32) != 0) return 1;
    qnex_kem_keypair_t hub;
    if (node_from_seed(hseed, &hub, NULL) != 0) return 1;
    int lfd = tcp_listen(port);
    if (lfd < 0) return 1;
    mkdir(exec_dir, 0755);
    printf("PXD-HUB-READY port=%d exec=%s\n", port, exec_dir); fflush(stdout);

    struct peer peers[MAX_NODES];
    memset(peers, 0, sizeof(peers));
    for (int i = 0; i < MAX_NODES; ++i) peers[i].fd = -1;
    uint64_t last_scan = 0;

    while (!g_stop) {
        int cfd = accept(lfd, NULL, NULL);
        if (cfd >= 0) {
            int one = 1; setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
            int slot = -1;
            for (int i = 0; i < MAX_NODES; ++i) if (peers[i].fd < 0) { slot = i; break; }
            if (slot < 0) close(cfd);
            else {
                uint8_t meta[HELLO_META_LEN + 16] = {0}, sess[32]; char kid[17];
                int arc = ake_server_fd(cfd, hub.ek, hub.dk, reg_dir, meta, HELLO_META_LEN, kid, sess);
                if (arc != 0) {
                    printf("PXD-HUB-REJECT id=%s rc=%d\n", kid, arc); fflush(stdout);
                    close(cfd);
                } else {
                    struct peer *p = &peers[slot];
                    memset(p, 0, sizeof(*p));
                    p->fd = cfd; memcpy(p->sess, sess, 32); snprintf(p->key_id, 17, "%s", kid);
                    uint8_t t = 0, pl[256]; size_t plen = 0; uint64_t seq = 0;
                    qnex_replay_state_t tmp_rx = {0};
                    if (recv_msg(cfd, sess, &tmp_rx, AKE_TIMEOUT_MS, &t, pl, &plen, &seq) == 0 && t == MSG_HELLO && plen > 0 && plen < 64) {
                        int clean = 1;
                        for (size_t k = 0; k < plen; ++k) if (!isalnum(pl[k]) && pl[k] != '-' && pl[k] != '_' && pl[k] != '.') clean = 0;
                        if (clean) {
                            pl[plen] = 0;
                            char mapped[64] = {0};
                            if (map_lookup(map_file, kid, mapped, sizeof(mapped)) == 0 && strcmp(mapped, (char *)pl) != 0) {
                                printf("PXD-HUB-SPOOF-DENY id=%s claimed=%s mapped=%s\n", kid, pl, mapped); fflush(stdout);
                                close(cfd); continue;
                            }
                            if (mapped[0] == 0) map_bind(map_file, kid, (char *)pl);
                            snprintf(p->host, sizeof(p->host), "%.63s", (char *)pl);
                            p->rx = tmp_rx; p->tx_seq = seq; p->ready = 1;
                            p->last_rx_ms = now_ms();
                            send_msg(cfd, p->sess, &p->tx_seq, MSG_ACK, "HELLO", 5);
                            printf("PXD-HUB-ONLINE id=%s host=%s slot=%d\n", kid, p->host, slot); fflush(stdout);
                            continue;
                        }
                    }
                    close(cfd);
                }
            }
        }

        uint64_t now = now_ms();
        if (now - last_scan >= 1000) {
            last_scan = now;
            for (int i = 0; i < MAX_NODES; ++i) {
                struct peer *p = &peers[i];
                if (p->fd < 0 || !p->ready) continue;
                char cmd_path[512], sent_path[512];
                snprintf(cmd_path, sizeof(cmd_path), "%s/%s.cmd", exec_dir, p->host);
                FILE *f = fopen(cmd_path, "r");
                if (!f) continue;
                char line[MAX_MSG]; line[0] = 0;
                if (fgets(line, sizeof(line) - 2, f)) {
                    fclose(f);
                    size_t ll = strlen(line);
                    while (ll && (line[ll-1] == '\n' || line[ll-1] == '\r')) line[--ll] = 0;
                    snprintf(sent_path, sizeof(sent_path), "%s/%s.cmd.sent", exec_dir, p->host);
                    rename(cmd_path, sent_path);
                    if (send_msg(p->fd, p->sess, &p->tx_seq, MSG_CMD, line, ll) == 0) {
                        printf("PXD-HUB-CMD-SENT host=%s bytes=%zu\n", p->host, ll); fflush(stdout);
                    }
                } else fclose(f);
            }
        }

        struct pollfd pfds[MAX_NODES];
        int idx_map[MAX_NODES], np = 0;
        for (int i = 0; i < MAX_NODES; ++i) {
            if (peers[i].fd >= 0) {
                pfds[np].fd = peers[i].fd; pfds[np].events = POLLIN; pfds[np].revents = 0;
                idx_map[np++] = i;
            }
        }
        if (np > 0) poll(pfds, (nfds_t)np, 500);
        now = now_ms();
        for (int k = 0; k < np; ++k) {
            struct peer *p = &peers[idx_map[k]];
            int drop = 0;
            if (pfds[k].revents & (POLLERR | POLLHUP | POLLNVAL)) drop = 1;
            if (!drop && (pfds[k].revents & POLLIN)) {
                uint8_t t = 0, pl[MAX_MSG + 1]; size_t plen = 0; uint64_t seq = 0;
                int rr = recv_msg(p->fd, p->sess, &p->rx, 5000, &t, pl, &plen, &seq);
                if (rr < 0) drop = 1;
                else if (rr == 0) {
                    p->last_rx_ms = now;
                    if (t == MSG_PING) send_msg(p->fd, p->sess, &p->tx_seq, MSG_PONG, NULL, 0);
                    else if (t == MSG_RES && plen > 0) {
                        char res_path[512];
                        snprintf(res_path, sizeof(res_path), "%s/%s.res", exec_dir, p->host);
                        FILE *rf = fopen(res_path, "a");
                        if (rf) { fwrite(pl, 1, plen, rf); fputc('\n', rf); fclose(rf); }
                        char id_s[64] = {0};
                        sscanf((char *)pl, "EXEC-RES %*s %63s", id_s);
                        send_msg(p->fd, p->sess, &p->tx_seq, MSG_ACK, id_s, strlen(id_s));
                        printf("PXD-HUB-RES host=%s id=%s bytes=%zu\n", p->host, id_s, plen); fflush(stdout);
                    }
                }
            }
            if (!drop && now - p->last_rx_ms > IDLE_TIMEOUT_MS) drop = 1;
            if (!drop && now - p->last_rx_ms > PING_INTERVAL_MS && p->tx_seq % 4 == 0) {
                if (send_msg(p->fd, p->sess, &p->tx_seq, MSG_PING, NULL, 0) != 0) drop = 1;
            }
            if (drop) {
                printf("PXD-HUB-OFFLINE id=%s host=%s\n", p->key_id, p->host); fflush(stdout);
                close(p->fd); p->fd = -1;
            }
        }
    }
    close(lfd);
    return 0;
}

/* ---------------- NODE AGENT ---------------- */
static int run_order_spooled(const char *spool_dir, const char *hostname, const char *order, char *out, size_t out_cap) {
    char id[64] = "0";
    const char *cmd = order;
    while (*cmd && !isspace((unsigned char)*cmd)) ++cmd;
    size_t idl = (size_t)(cmd - order);
    if (idl > 0 && idl < sizeof(id)) { memcpy(id, order, idl); id[idl] = 0; }
    while (*cmd && isspace((unsigned char)*cmd)) ++cmd;

    char in_path[512];
    snprintf(in_path, sizeof(in_path), "%s/inbox/%s.cmd", spool_dir, id);
    FILE *sf = fopen(in_path, "w");
    if (sf) { fprintf(sf, "%s\n", order); fclose(sf); }

    int pipefd[2];
    if (pipe(pipefd) != 0) return -1;
    pid_t pid = fork();
    if (pid == 0) {
        dup2(pipefd[1], STDOUT_FILENO);
        dup2(pipefd[1], STDERR_FILENO);
        close(pipefd[0]); close(pipefd[1]);
        alarm(60);
        execl("/bin/sh", "sh", "-c", cmd, (char *)NULL);
        _exit(127);
    }
    close(pipefd[1]);
    size_t used = 0;
    for (;;) {
        ssize_t r = read(pipefd[0], out + used, out_cap - 1 - used);
        if (r <= 0) break;
        used += (size_t)r;
        if (used >= out_cap - 1) break;
    }
    close(pipefd[0]);
    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    int rc = WIFEXITED(st) ? WEXITSTATUS(st) : 128;
    out[used] = 0;
    char hdr[128];
    int hl = snprintf(hdr, sizeof(hdr), "EXEC-RES %s %s rc=%d\n", hostname, id, rc);
    if ((size_t)hl < out_cap - used) {
        memmove(out + hl, out, used + 1);
        memcpy(out, hdr, (size_t)hl);
        used += (size_t)hl;
    }
    return (int)used;
}

static int node_agent(const char *hub_host, int port, const char *seed_path, const char *hub_ek_path, const char *spool_dir) {
    uint8_t nseed[32], hub_ek[EK_LEN];
    if (read_file(seed_path, nseed, 32) != 0 || read_file(hub_ek_path, hub_ek, EK_LEN) != 0) return 1;
    qnex_kem_keypair_t node;
    char nid[17];
    if (node_from_seed(nseed, &node, nid) != 0) return 1;
    char hostname[64] = "qnex-node";
    if (gethostname(hostname, sizeof(hostname) - 1) != 0) strcpy(hostname, "qnex-node");
    hostname[63] = 0;

    char p_in[512], p_out[512];
    snprintf(p_in, sizeof(p_in), "%s/inbox", spool_dir);
    snprintf(p_out, sizeof(p_out), "%s/outbox", spool_dir);
    mkdir(spool_dir, 0700);
    if (mkdir(p_in, 0700) != 0 && errno != EEXIST) return 1;
    if (mkdir(p_out, 0700) != 0 && errno != EEXIST) return 1;

    int backoff = 1;
    printf("PXD-NODE-START id=%s host=%s hub=%s:%d\n", nid, hostname, hub_host, port); fflush(stdout);

    while (!g_stop) {
        int fd = tcp_connect_any(hub_host, port, 8000);
        if (fd < 0) { sleep((unsigned)backoff); if (backoff < 10) backoff *= 2; continue; }
        uint8_t meta[HELLO_META_LEN] = {0}, sess[32];
        size_t hl = strlen(hostname);
        if (hl >= HELLO_META_LEN) hl = HELLO_META_LEN - 1;
        memcpy(meta, hostname, hl);
        if (ake_client_fd(fd, node.ek, node.dk, hub_ek, meta, HELLO_META_LEN, sess) != 0) {
            close(fd); sleep((unsigned)backoff); if (backoff < 10) backoff *= 2; continue;
        }
        uint64_t tx_seq = 1, last_tx = now_ms();
        qnex_replay_state_t rx = {0};
        if (send_msg(fd, sess, &tx_seq, MSG_HELLO, hostname, hl) != 0) { close(fd); continue; }
        printf("PXD-NODE-ONLINE id=%s host=%s\n", nid, hostname); fflush(stdout);
        backoff = 1;

        while (!g_stop) {
            struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
            int pr = poll(&pfd, 1, 1000);
            if (pr < 0 && errno == EINTR) continue;
            if (pr < 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) break;
            uint64_t now = now_ms();
            if (now - last_tx > PING_INTERVAL_MS) {
                if (send_msg(fd, sess, &tx_seq, MSG_PING, NULL, 0) != 0) break;
                last_tx = now;
            }
            if (pr > 0 && (pfd.revents & POLLIN)) {
                uint8_t t = 0, pl[MAX_MSG + 1]; size_t plen = 0; uint64_t seq = 0;
                int rr = recv_msg(fd, sess, &rx, 10000, &t, pl, &plen, &seq);
                if (rr < 0) break;
                if (rr == 0) {
                    last_tx = now;
                    if (t == MSG_CMD && plen > 0) {
                        static char out[MAX_MSG];
                        int ol = run_order_spooled(spool_dir, hostname, (char *)pl, out, sizeof(out));
                        if (ol > 0) {
                            if (send_msg(fd, sess, &tx_seq, MSG_RES, out, (size_t)ol) != 0) break;
                            printf("PXD-NODE-RES-SENT bytes=%d\n", ol); fflush(stdout);
                        }
                    } else if (t == MSG_ACK && plen > 0 && plen < 64) {
                        char ack_id[64];
                        memcpy(ack_id, pl, plen);
                        ack_id[plen] = 0;
                        int clean = 1;
                        for (size_t k = 0; k < plen; ++k) if (!isdigit(pl[k])) clean = 0;
                        if (clean) {
                            char p[512];
                            snprintf(p, sizeof(p), "%s/inbox/%s.cmd", spool_dir, ack_id);
                            unlink(p);
                        }
                    }
                }
            }
        }
        close(fd);
        printf("PXD-NODE-DISCONNECTED id=%s retry_in=%ds\n", nid, backoff); fflush(stdout);
        sleep((unsigned)backoff);
        if (backoff < 10) backoff *= 2;
    }
    return 0;
}

int main(int argc, char **argv) {
    setenv("OPENSSL_CONF", "/dev/null", 0);
    OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL);
    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);
    signal(SIGPIPE, SIG_IGN);
    if (argc >= 7 && strcmp(argv[1], "hub-server") == 0)
        return hub_server(atoi(argv[2]), argv[3], argv[4], argv[5], argv[6]);
    if (argc >= 7 && strcmp(argv[1], "node-agent") == 0)
        return node_agent(argv[2], atoi(argv[3]), argv[4], argv[5], argv[6]);
    if (argc >= 4 && strcmp(argv[1], "pubkey") == 0) {
        uint8_t nseed[32];
        if (read_file(argv[2], nseed, 32) != 0) return 1;
        qnex_kem_keypair_t node;
        char nid[17];
        if (node_from_seed(nseed, &node, nid) != 0) return 1;
        FILE *f = fopen(argv[3], "wb");
        if (!f) return 1;
        size_t w = fwrite(node.ek, 1, EK_LEN, f);
        fclose(f);
        if (w != EK_LEN) return 1;
        printf("%s\n", nid);
        return 0;
    }
    fprintf(stderr, "usage: %s hub-server <port> <hub_seed32> <reg_dir> <exec_dir> <map_file> | node-agent <hub_host> <port> <node_seed32> <hub_ek> <spool_dir> | pubkey <node_seed32> <node_ek_out>\n", argv[0]);
    return 2;
}
