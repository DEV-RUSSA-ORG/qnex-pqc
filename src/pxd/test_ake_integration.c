/*
 * test_ake_integration.c — NH-242 regression + AKE handshake integration test.
 *
 * Covers the real ake_client_fd()/ake_server_fd() pair from qnex_pxd.c (this directory)
 * over socketpairs with a scripted MITM relay:
 *   AKE-INT-1  positive: v-fixed client <-> v-fixed server, session keys match
 *              (also the NH-242 framing regression test: the server must read
 *              exactly HELLO_META_LEN+16 bytes, not meta_cap)
 *   AKE-NEG-1  message substitution: sealed meta ciphertext tampered -> reject
 *   AKE-NEG-2  transcript tamper: client KEM ct flipped -> reject
 *   AKE-NEG-3  identity substitution: c_id does not match hash(c_ek) -> reject
 *   AKE-NEG-4  downgrade-attempt: AKE magic "QNPX" altered -> reject
 *   AKE-NEG-5  replay: recorded ClientHello + recorded C-confirm against a fresh
 *              server (fresh server ephemeral) -> reject at confirm step
 *
 * Exit code 0 iff all checks pass.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/wait.h>

#define main pxd_main_internal
#include "qnex_pxd.c"
#undef main

static int fails = 0;
#define CHECK(cond, tag, what) do { \
    if (cond) { printf("AKE-PASS %s (%s)\n", tag, what); } \
    else { printf("AKE-FAIL %s (%s)\n", tag, what); fails++; } \
} while (0)

#define HDR_SZ (4 + 16 + EK_LEN + CT_LEN)
#define ENC_SZ (HELLO_META_LEN + 16)

typedef struct {
    int   rc;
    uint8_t sess[32];
    char  kid[17];
} res_t;

static void write_res(int fd, const res_t *r) {
    if (write(fd, r, sizeof(*r)) != (ssize_t)sizeof(*r)) _exit(3);
}

/* child roles */
static void child_client(int fd, int rp, const qnex_kem_keypair_t *c,
                         const uint8_t s_ek[EK_LEN], const uint8_t *meta) {
    uint8_t sess[32];
    int rc = ake_client_fd(fd, c->ek, c->dk, s_ek, meta, HELLO_META_LEN, sess);
    res_t r; memset(&r, 0, sizeof(r)); r.rc = rc; memcpy(r.sess, sess, 32);
    write_res(rp, &r); _exit(0);
}
static void child_server(int fd, int rp, const qnex_kem_keypair_t *s,
                         const char *reg_dir) {
    uint8_t meta[ENC_SZ]; memset(meta, 0, sizeof(meta));
    uint8_t sess[32]; char kid[17];
    int rc = ake_server_fd(fd, s->ek, s->dk, reg_dir, meta, HELLO_META_LEN, kid, sess);
    res_t r; memset(&r, 0, sizeof(r)); r.rc = rc; memcpy(r.sess, sess, 32); memcpy(r.kid, kid, 17);
    write_res(rp, &r); _exit(0);
}

static int rd(int fd, void *b, size_t n) { /* plain blocking read-full */
    uint8_t *p = b; size_t got = 0;
    while (got < n) { ssize_t r = read(fd, p + got, n - got); if (r <= 0) return -1; got += (size_t)r; }
    return 0;
}
static int wr(int fd, const void *b, size_t n) {
    const uint8_t *p = b; size_t sent = 0;
    while (sent < n) { ssize_t r = write(fd, p + sent, n - sent); if (r <= 0) return -1; sent += (size_t)r; }
    return 0;
}

enum { T_NONE = 0, T_META_FLIP, T_CT_FLIP, T_ID_FLIP, T_MAGIC };
static const char *tname[] = { "none", "meta-flip", "ct-flip", "id-flip", "magic" };

/* relay + tamper; records client->server transcript when rec != NULL */
static void relay(int cfd, int sfd, int tamper, uint8_t *rec, size_t rec_cap, size_t *rec_len) {
    uint8_t hdr[HDR_SZ], enc[ENC_SZ];
    if (rd(cfd, hdr, sizeof(hdr)) != 0) return;
    if (tamper == T_MAGIC) hdr[3] ^= 0x01;
    if (tamper == T_ID_FLIP) hdr[4] ^= 0xFF;
    if (tamper == T_CT_FLIP) hdr[20 + EK_LEN + 500] ^= 0xFF; /* inside client KEM ct */
    if (rec && *rec_len + sizeof(hdr) <= rec_cap) { memcpy(rec + *rec_len, hdr, sizeof(hdr)); *rec_len += sizeof(hdr); }
    if (wr(sfd, hdr, sizeof(hdr)) != 0) return;
    if (rd(cfd, enc, sizeof(enc)) != 0) return;
    if (tamper == T_META_FLIP) enc[20] ^= 0xFF;
    if (rec && *rec_len + sizeof(enc) <= rec_cap) { memcpy(rec + *rec_len, enc, sizeof(enc)); *rec_len += sizeof(enc); }
    if (wr(sfd, enc, sizeof(enc)) != 0) return;
    /* server->client: ct_s then s_conf (only if the server got that far) */
    uint8_t buf[CT_LEN];
    if (rd(sfd, buf, sizeof(buf)) == 0) wr(cfd, buf, sizeof(buf));
    if (rd(sfd, buf, 32) == 0) wr(cfd, buf, 32);
    /* client->server: c_conf */
    if (rd(cfd, buf, 32) == 0) {
        if (rec && *rec_len + 32 <= rec_cap) { memcpy(rec + *rec_len, buf, 32); *rec_len += 32; }
        wr(sfd, buf, 32);
    }
}

/* one live-handshake scenario; returns server rc / client rc via out params */
static void scenario_live(const char *tag, int tamper,
                          const qnex_kem_keypair_t *ckp, const qnex_kem_keypair_t *skp,
                          const char *reg_dir, const uint8_t *meta,
                          int *srv_rc, int *cli_rc, uint8_t srv_sess[32], uint8_t cli_sess[32]) {
    int cs[2], ss[2], pr_s[2], pr_c[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, cs);
    socketpair(AF_UNIX, SOCK_STREAM, 0, ss);
    pipe(pr_s); pipe(pr_c);
    pid_t pc = fork();
    if (pc == 0) { close(cs[0]); close(ss[0]); close(ss[1]); close(pr_s[0]); close(pr_c[0]);
                   child_client(cs[1], pr_c[1], ckp, skp->ek, meta); }
    pid_t ps = fork();
    if (ps == 0) { close(ss[0]); close(cs[0]); close(cs[1]); close(pr_s[0]); close(pr_c[0]); close(pr_c[1]);
                   child_server(ss[1], pr_s[1], skp, reg_dir); }
    close(cs[1]); close(ss[1]); close(pr_s[1]); close(pr_c[1]);
    relay(cs[0], ss[0], tamper, NULL, 0, NULL);
    close(cs[0]); close(ss[0]);
    int st; waitpid(pc, &st, 0); waitpid(ps, &st, 0);
    res_t rs, rc2; ssize_t n1 = read(pr_s[0], &rs, sizeof(rs)); ssize_t n2 = read(pr_c[0], &rc2, sizeof(rc2));
    close(pr_s[0]); close(pr_c[0]);
    *srv_rc = (n1 == (ssize_t)sizeof(rs)) ? rs.rc : -100;
    *cli_rc = (n2 == (ssize_t)sizeof(rc2)) ? rc2.rc : -100;
    if (srv_sess) memcpy(srv_sess, rs.sess, 32);
    if (cli_sess) memcpy(cli_sess, rc2.sess, 32);
    (void)tag;
}

int main(void) {
    setenv("OPENSSL_CONF", "/dev/null", 0);
    OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL);

    uint8_t cseed[32], sseed[32];
    memset(cseed, 0x11, sizeof(cseed)); memset(sseed, 0x77, sizeof(sseed));
    qnex_kem_keypair_t ckp, skp;
    if (node_from_seed(cseed, &ckp, NULL) != 0 || node_from_seed(sseed, &skp, NULL) != 0) {
        printf("AKE-FAIL keygen\n"); return 2;
    }
    char reg_dir[] = "/tmp/ake-int-XXXXXX";
    if (!mkdtemp(reg_dir)) { perror("mkdtemp"); return 2; }
    char kid[17]; id_of_ek(ckp.ek, kid);
    char pk[512]; snprintf(pk, sizeof(pk), "%s/%s.ek", reg_dir, kid);
    FILE *f = fopen(pk, "wb"); fwrite(ckp.ek, 1, EK_LEN, f); fclose(f);

    uint8_t meta[HELLO_META_LEN]; memset(meta, 0, sizeof(meta));
    memcpy(meta, "ake-int-node", 12);

    /* AKE-INT-1: honest handshake, fixed framing both sides */
    int src, crc; uint8_t ss_[32], cs_[32];
    scenario_live("int-1", T_NONE, &ckp, &skp, reg_dir, meta, &src, &crc, ss_, cs_);
    CHECK(src == 0 && crc == 0, "AKE-INT-1", "honest handshake completed both sides");
    CHECK(memcmp(ss_, cs_, 32) == 0, "AKE-INT-KEYS", "client/server session keys match");

    /* AKE-NEG-1: substituted sealed meta */
    scenario_live("neg-1", T_META_FLIP, &ckp, &skp, reg_dir, meta, &src, &crc, NULL, NULL);
    CHECK(src != 0 && crc != 0, "AKE-NEG-1", "substituted meta rejected both sides");

    /* AKE-NEG-2: transcript tamper (client KEM ct flipped) */
    scenario_live("neg-2", T_CT_FLIP, &ckp, &skp, reg_dir, meta, &src, &crc, NULL, NULL);
    CHECK(src != 0 && crc != 0, "AKE-NEG-2", "tampered client KEM ct rejected");

    /* AKE-NEG-3: identity substitution (c_id vs hash(c_ek) mismatch) */
    scenario_live("neg-3", T_ID_FLIP, &ckp, &skp, reg_dir, meta, &src, &crc, NULL, NULL);
    CHECK(src != 0 && crc != 0, "AKE-NEG-3", "c_id mismatch rejected before registration check");

    /* AKE-NEG-4: downgrade-attempt (magic altered) */
    scenario_live("neg-4", T_MAGIC, &ckp, &skp, reg_dir, meta, &src, &crc, NULL, NULL);
    CHECK(src != 0 && crc != 0, "AKE-NEG-4", "altered AKE magic rejected");

    /* AKE-NEG-5: replay of a recorded complete ClientHello against a fresh server */
    uint8_t rec[4096]; size_t rec_len = 0;
    int rsrc, rcli;
    /* first record an honest transcript via the relay (client discarded afterwards) */
    {
        int cs[2], ss[2], pr_s[2], pr_c[2];
        socketpair(AF_UNIX, SOCK_STREAM, 0, cs);
        socketpair(AF_UNIX, SOCK_STREAM, 0, ss);
        pipe(pr_s); pipe(pr_c);
        pid_t pc = fork();
        if (pc == 0) { close(cs[0]); close(ss[0]); close(ss[1]); close(pr_s[0]); close(pr_c[0]);
                       child_client(cs[1], pr_c[1], &ckp, skp.ek, meta); }
        pid_t ps = fork();
        if (ps == 0) { close(ss[0]); close(cs[0]); close(cs[1]); close(pr_s[0]); close(pr_c[0]); close(pr_c[1]);
                       child_server(ss[1], pr_s[1], &skp, reg_dir); }
        close(cs[1]); close(ss[1]); close(pr_s[1]); close(pr_c[1]);
        relay(cs[0], ss[0], T_NONE, rec, sizeof(rec), &rec_len);
        close(cs[0]); close(ss[0]);
        int st; waitpid(pc, &st, 0); waitpid(ps, &st, 0);
        res_t rs, rc2; read(pr_s[0], &rs, sizeof(rs)); read(pr_c[0], &rc2, sizeof(rc2));
        close(pr_s[0]); close(pr_c[0]);
        rsrc = rs.rc; rcli = rc2.rc;
    }
    CHECK(rsrc == 0 && rcli == 0 && rec_len == HDR_SZ + ENC_SZ + 32,
          "AKE-REC", "honest transcript recorded for replay");
    /* replay: fresh server, recorded client bytes, recorded c_conf at the end */
    {
        int ss[2], pr_s[2];
        socketpair(AF_UNIX, SOCK_STREAM, 0, ss);
        pipe(pr_s);
        pid_t ps = fork();
        if (ps == 0) { close(ss[0]); close(pr_s[0]);
                       child_server(ss[1], pr_s[1], &skp, reg_dir); }
        close(ss[1]); close(pr_s[1]);
        /* driver: recorded hdr + enc (fresh server will produce fresh ct_s/s_conf) */
        if (wr(ss[0], rec, HDR_SZ + ENC_SZ) != 0) { printf("AKE-FAIL replay-write\n"); fails++; }
        uint8_t drop[CT_LEN + 32];
        rd(ss[0], drop, sizeof(drop));              /* fresh server ephemeral + s_conf */
        wr(ss[0], rec + HDR_SZ + ENC_SZ, 32);       /* recorded c_confirm */
        shutdown(ss[0], SHUT_WR);
        close(ss[0]);
        int st; waitpid(ps, &st, 0);
        res_t rs; ssize_t n = read(pr_s[0], &rs, sizeof(rs)); close(pr_s[0]);
        int rep_rc = (n == (ssize_t)sizeof(rs)) ? rs.rc : -100;
        CHECK(rep_rc != 0, "AKE-NEG-5", "recorded ClientHello replay rejected (fresh server ephemeral)");
    }

    char cmd[600]; snprintf(cmd, sizeof(cmd), "rm -rf %s", reg_dir); system(cmd);
    if (fails) { printf("AKE-SUMMARY result=FAIL fails=%d\n", fails); return 1; }
    printf("AKE-SUMMARY result=PASS positive=1 substituted_meta=1 transcript_tamper=1 identity=1 downgrade=1 replay=1\n");
    return 0;
}
