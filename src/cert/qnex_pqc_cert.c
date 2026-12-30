#include "qnex_pqc_cert.h"

#include <errno.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <string.h>
#include <time.h>

/* OpenSSL < 3.5 не содержит ML-KEM (FIPS 203): KEM-часть отключается,
 * публичные kem-функции возвращают -ENOSYS. AEAD/anti-replay не затронуты.
 * Зафиксировано: сборка на OpenSSL 3.0.13 — KEM-тесты BLOCKED до OpenSSL 3.5+. */
#if !defined(OSSL_PKEY_PARAM_ML_KEM_SEED) && !defined(OSSL_PKEY_PARAM_ML_KEM_DK)
#define QNEX_KEM_UNSUPPORTED 1
#endif

#ifndef QNEX_KEM_UNSUPPORTED

static int kem_from_peer_ek(const uint8_t ek[QNEX_MLKEM768_EK_LEN], EVP_PKEY **out) {
    OSSL_PARAM params[2];
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                                  (void *)ek, QNEX_MLKEM768_EK_LEN);
    params[1] = OSSL_PARAM_construct_end();
    EVP_PKEY_CTX *ictx = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL);
    if (ictx == NULL || EVP_PKEY_fromdata_init(ictx) <= 0 ||
        EVP_PKEY_fromdata(ictx, out, EVP_PKEY_PUBLIC_KEY, params) <= 0 || *out == NULL) {
        EVP_PKEY_CTX_free(ictx);
        return -EIO;
    }
    EVP_PKEY_CTX_free(ictx);
    return 0;
}

static int kem_keygen_common(const uint8_t *seed, qnex_kem_keypair_t *kp) {
    if (kp == NULL) return -EINVAL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL);
    EVP_PKEY *key = NULL;
    OSSL_PARAM params[2];
    size_t eklen = sizeof(kp->ek), dklen = sizeof(kp->dk);
    int rc = -EIO;

    if (ctx == NULL || EVP_PKEY_keygen_init(ctx) <= 0) goto done;
    if (seed != NULL) {
        params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED,
                                                      (void *)seed, QNEX_MLKEM768_SEED_LEN);
        params[1] = OSSL_PARAM_construct_end();
        if (EVP_PKEY_CTX_set_params(ctx, params) <= 0) goto done;
    }
    if (EVP_PKEY_keygen(ctx, &key) <= 0 || key == NULL) goto done;
    if (EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY,
                                        kp->ek, sizeof(kp->ek), &eklen) <= 0 ||
        EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PRIV_KEY,
                                        kp->dk, sizeof(kp->dk), &dklen) <= 0) goto done;
    if (eklen != QNEX_MLKEM768_EK_LEN || dklen != QNEX_MLKEM768_DK_LEN) goto done;
    rc = 0;
done:
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(ctx);
    if (rc != 0) OPENSSL_cleanse(kp, sizeof(*kp));
    return rc;
}

int qnex_kem_keygen(qnex_kem_keypair_t *kp) {
    return kem_keygen_common(NULL, kp);
}

int qnex_kem_keygen_deterministic(const uint8_t seed[QNEX_MLKEM768_SEED_LEN], qnex_kem_keypair_t *kp) {
    if (seed == NULL) return -EINVAL;
    return kem_keygen_common(seed, kp);
}

int qnex_kem_encapsulate(const uint8_t ek[QNEX_MLKEM768_EK_LEN],
                         uint8_t ct[QNEX_MLKEM768_CT_LEN],
                         uint8_t ss[QNEX_MLKEM768_SS_LEN]) {
    if (ek == NULL || ct == NULL || ss == NULL) return -EINVAL;
    EVP_PKEY *peer = NULL;
    if (kem_from_peer_ek(ek, &peer) != 0) return -EIO;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, peer, NULL);
    size_t ctlen = QNEX_MLKEM768_CT_LEN, sslen = QNEX_MLKEM768_SS_LEN;
    int rc = -EIO;
    if (ctx != NULL && EVP_PKEY_encapsulate_init(ctx, NULL) > 0 &&
        EVP_PKEY_encapsulate(ctx, ct, &ctlen, ss, &sslen) > 0 &&
        ctlen == QNEX_MLKEM768_CT_LEN && sslen == QNEX_MLKEM768_SS_LEN) {
        rc = 0;
    }
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(peer);
    if (rc != 0) OPENSSL_cleanse(ss, QNEX_MLKEM768_SS_LEN);
    return rc;
}

int qnex_kem_decapsulate(const uint8_t dk[QNEX_MLKEM768_DK_LEN],
                         const uint8_t ct[QNEX_MLKEM768_CT_LEN],
                         uint8_t ss[QNEX_MLKEM768_SS_LEN]) {
    if (dk == NULL || ct == NULL || ss == NULL) return -EINVAL;
    OSSL_PARAM params[2];
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY,
                                                  (void *)dk, QNEX_MLKEM768_DK_LEN);
    params[1] = OSSL_PARAM_construct_end();
    EVP_PKEY_CTX *ictx = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL);
    EVP_PKEY *key = NULL;
    if (ictx == NULL || EVP_PKEY_fromdata_init(ictx) <= 0 ||
        EVP_PKEY_fromdata(ictx, &key, EVP_PKEY_KEYPAIR, params) <= 0 || key == NULL) {
        EVP_PKEY_CTX_free(ictx);
        return -EIO;
    }
    EVP_PKEY_CTX_free(ictx);

    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    size_t sslen = QNEX_MLKEM768_SS_LEN;
    int rc = -EIO;
    if (ctx != NULL && EVP_PKEY_decapsulate_init(ctx, NULL) > 0 &&
        EVP_PKEY_decapsulate(ctx, ss, &sslen, ct, QNEX_MLKEM768_CT_LEN) > 0 &&
        sslen == QNEX_MLKEM768_SS_LEN) {
        rc = 0;
    }
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(key);
    if (rc != 0) OPENSSL_cleanse(ss, QNEX_MLKEM768_SS_LEN);
    return rc;
}
#else
int qnex_kem_keygen(qnex_kem_keypair_t *kp) { (void)kp; return -ENOSYS; }
int qnex_kem_keygen_deterministic(const uint8_t seed[QNEX_MLKEM768_SEED_LEN], qnex_kem_keypair_t *kp) { (void)seed; (void)kp; return -ENOSYS; }
int qnex_kem_encapsulate(const uint8_t ek[QNEX_MLKEM768_EK_LEN],
                         uint8_t ct[QNEX_MLKEM768_CT_LEN],
                         uint8_t ss[QNEX_MLKEM768_SS_LEN]) { (void)ek; (void)ct; (void)ss; return -ENOSYS; }
int qnex_kem_decapsulate(const uint8_t dk[QNEX_MLKEM768_DK_LEN],
                         const uint8_t ct[QNEX_MLKEM768_CT_LEN],
                         uint8_t ss[QNEX_MLKEM768_SS_LEN]) { (void)dk; (void)ct; (void)ss; return -ENOSYS; }
#endif

int qnex_hybrid_kdf(const uint8_t psk[QNEX_PSK_LEN],
                    const uint8_t ss[QNEX_MLKEM768_SS_LEN],
                    const uint8_t *transcript, size_t transcript_len,
                    uint32_t epoch, uint8_t out_key[QNEX_KEY_LEN]) {
    if (psk == NULL || ss == NULL || out_key == NULL ||
        (transcript_len > 0 && transcript == NULL)) return -EINVAL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    uint8_t salt[32], ikm[QNEX_PSK_LEN + QNEX_MLKEM768_SS_LEN];
    uint8_t info[32];
    static const char domain[] = "QNEX-PQC-HYBRID-v2";
    size_t infolen = 0;
    int rc = -EIO;

    if (ctx == NULL) goto done;
    EVP_Digest(domain, sizeof(domain) - 1, salt, NULL, EVP_sha256(), NULL);
    if (transcript_len > 0) {
        EVP_MD_CTX *md = EVP_MD_CTX_new();
        if (md == NULL) goto done;
        unsigned int sl = 0;
        if (EVP_DigestInit_ex(md, EVP_sha256(), NULL) != 1 ||
            EVP_DigestUpdate(md, domain, sizeof(domain) - 1) != 1 ||
            EVP_DigestUpdate(md, transcript, transcript_len) != 1 ||
            EVP_DigestFinal_ex(md, salt, &sl) != 1 || sl != 32u) {
            EVP_MD_CTX_free(md);
            goto done;
        }
        EVP_MD_CTX_free(md);
    }
    memcpy(ikm, psk, QNEX_PSK_LEN);
    memcpy(ikm + QNEX_PSK_LEN, ss, QNEX_MLKEM768_SS_LEN);

    memcpy(info, "qnex/session/v2", 15);
    info[15] = (uint8_t)(epoch >> 24);
    info[16] = (uint8_t)(epoch >> 16);
    info[17] = (uint8_t)(epoch >> 8);
    info[18] = (uint8_t)epoch;
    infolen = 19;

    size_t outlen = QNEX_KEY_LEN;
    if (EVP_PKEY_derive_init(ctx) > 0 &&
        EVP_PKEY_CTX_set_hkdf_md(ctx, EVP_sha256()) > 0 &&
        EVP_PKEY_CTX_set1_hkdf_salt(ctx, salt, sizeof(salt)) > 0 &&
        EVP_PKEY_CTX_set1_hkdf_key(ctx, ikm, sizeof(ikm)) > 0 &&
        EVP_PKEY_CTX_add1_hkdf_info(ctx, info, infolen) > 0 &&
        EVP_PKEY_derive(ctx, out_key, &outlen) > 0 && outlen == QNEX_KEY_LEN) {
        rc = 0;
    }
done:
    OPENSSL_cleanse(ikm, sizeof(ikm));
    OPENSSL_cleanse(salt, sizeof(salt));
    EVP_PKEY_CTX_free(ctx);
    return rc;
}

void qnex_make_nonce(uint32_t epoch, uint64_t seq, uint8_t nonce[QNEX_NONCE_LEN]) {
    nonce[0] = (uint8_t)(epoch >> 24);
    nonce[1] = (uint8_t)(epoch >> 16);
    nonce[2] = (uint8_t)(epoch >> 8);
    nonce[3] = (uint8_t)epoch;
    for (int i = 0; i < 8; i++) nonce[4 + i] = (uint8_t)(seq >> (56 - 8 * i));
}

/* ---- CCTV-AAD-01 ред.2: полный аутентифицируемый контекст кадра (37 байт) ----
 * [0]version [1]suite [2..5]device [6..13]session [14..17]epoch [18..25]seq
 * [26..29]key_id [30..31]len [32]flags [33..36]timestamp
 */
static void put32(uint8_t *p, uint32_t v) { p[0]=v>>24; p[1]=v>>16; p[2]=v>>8; p[3]=v; }
static void put64(uint8_t *p, uint64_t v) { for (int i=0;i<8;i++) p[i]=(uint8_t)(v>>(56-8*i)); }
static uint32_t get32(const uint8_t *p){return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3];}
static uint64_t get64(const uint8_t *p){uint64_t v=0;for(int i=0;i<8;i++)v=(v<<8)|p[i];return v;}

static void make_aad2(uint8_t aad[QNEX_HDR_LEN],
                      uint32_t device_id, uint64_t session_id,
                      uint32_t epoch, uint64_t seq, uint32_t key_id,
                      size_t len, uint8_t flags, uint32_t ts) {
    aad[0] = (uint8_t)QNEX_AEAD_VERSION;
    aad[1] = (uint8_t)QNEX_AEAD_SUITE;
    put32(aad + 2, device_id);
    put64(aad + 6, session_id);
    put32(aad + 14, epoch);
    put64(aad + 18, seq);
    put32(aad + 26, key_id);
    aad[30] = (uint8_t)(len >> 8); aad[31] = (uint8_t)len;
    aad[32] = flags;
    put32(aad + 33, ts);
}

int qnex_replay_bind(qnex_replay_state_t *st, uint32_t device_id, uint64_t session_id, uint32_t epoch) {
    if (st == NULL) return -EINVAL;
    if (st->bound) return -EALREADY;
    st->device_id = device_id;
    st->session_id = session_id;
    st->epoch = epoch;
    st->last_seq = 0;
    st->window = 0;
    st->bound = 1;
    return 0;
}

/* Atomic check-and-commit с контекстной сверкой (P5/P6; CCTV-AR-02) */
static int replay_commit(qnex_replay_state_t *st,
                         uint32_t device_id, uint64_t session_id,
                         uint32_t epoch, uint64_t seq) {
    if (st == NULL || !st->bound) return -EINVAL;
    if (st->device_id != device_id || st->session_id != session_id) return -EBADMSG;
    if (epoch < st->epoch) return -EBADMSG;
    if (epoch > st->epoch) { st->epoch = epoch; st->window = 0; }
    if (seq > st->last_seq) {
        uint64_t shift = seq - st->last_seq;
        st->window = (shift >= 64u) ? 1u : ((st->window << shift) | 1u);
        st->last_seq = seq;
        return 0;
    }
    uint64_t diff = st->last_seq - seq;
    if (diff >= 64u || (st->window & (1ULL << diff)) != 0) return -EAGAIN;
    st->window |= (1ULL << diff);
    return 0;
}

/* ---- CCTV-MEM-01 ред.2: пул контекстов (один на поток), reset вместо new/free ---- */
int qnex_aead_pool_init(qnex_aead_pool_t *pool) {
    if (pool == NULL) return -EINVAL;
    pool->ectx = EVP_CIPHER_CTX_new();
    pool->dctx = EVP_CIPHER_CTX_new();
    pool->ok = (pool->ectx != NULL && pool->dctx != NULL) ? 1 : 0;
    return pool->ok ? 0 : -ENOMEM;
}
void qnex_aead_pool_free(qnex_aead_pool_t *pool) {
    if (pool == NULL) return;
    if (pool->ectx) EVP_CIPHER_CTX_free(pool->ectx);
    if (pool->dctx) EVP_CIPHER_CTX_free(pool->dctx);
    pool->ectx = pool->dctx = NULL;
    pool->ok = 0;
}

/* Новый CCTV-профиль: buf = [AAD 37][ciphertext len][tag 16] */
int qnex_aead_seal_ctx(qnex_aead_pool_t *pool,
                       const uint8_t key[QNEX_KEY_LEN],
                       uint32_t device_id, uint64_t session_id,
                       uint32_t epoch, uint64_t seq, uint32_t key_id,
                       uint8_t *buf, size_t len, size_t cap) {
    if (key == NULL || buf == NULL || len > cap || cap < len + QNEX_HDR_LEN + QNEX_TAG_LEN || len > 65535u)
        return -EINVAL;
    uint8_t *hdr = buf + QNEX_HDR_LEN;
    if (hdr != buf) memmove(hdr, buf, len);
    uint8_t nonce[QNEX_NONCE_LEN], aad[QNEX_HDR_LEN];
    qnex_make_nonce(epoch, seq, nonce);
    make_aad2(aad, device_id, session_id, epoch, seq, key_id, len, 0, (uint32_t)time(NULL));
    memcpy(buf, aad, QNEX_HDR_LEN);
    EVP_CIPHER_CTX *ctx0 = NULL;
    int owned = 0;
    EVP_CIPHER_CTX *ctx;
    if (pool != NULL && pool->ok) { EVP_CIPHER_CTX_reset(pool->ectx); ctx = pool->ectx; }
    else { ctx0 = EVP_CIPHER_CTX_new(); ctx = ctx0; owned = 1; }
    if (ctx == NULL) return -ENOMEM;
    int outl = 0, total = 0, ok;
    ok = (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, nonce) == 1 &&
          EVP_EncryptUpdate(ctx, NULL, &outl, aad, QNEX_HDR_LEN) == 1 &&
          EVP_EncryptUpdate(ctx, hdr, &outl, hdr, (int)len) == 1);
    total = outl;
    if (ok) ok = (EVP_EncryptFinal_ex(ctx, hdr + total, &outl) == 1);
    total += outl;
    if (ok) ok = (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, QNEX_TAG_LEN, hdr + total) == 1);
    if (owned) EVP_CIPHER_CTX_free(ctx0);
    return ok ? 0 : -EIO;
}

int qnex_aead_open_ctx(qnex_aead_pool_t *pool,
                       const uint8_t key[QNEX_KEY_LEN],
                       qnex_replay_state_t *st,
                       uint32_t device_id, uint64_t session_id,
                       uint32_t epoch, uint64_t seq,
                       uint8_t *buf, size_t len) {
    /* len = полный кадр: 37 AAD + ct + 16 tag */
    if (key == NULL || st == NULL || buf == NULL || len < QNEX_HDR_LEN + QNEX_TAG_LEN + 1 || len > 65535u + QNEX_HDR_LEN + QNEX_TAG_LEN)
        return -EINVAL;
    uint8_t aad[QNEX_HDR_LEN];
    memcpy(aad, buf, QNEX_HDR_LEN);
    if (aad[0] != (uint8_t)QNEX_AEAD_VERSION || aad[1] != (uint8_t)QNEX_AEAD_SUITE) return -EBADMSG;
    if (get32(aad + 2) != device_id || get64(aad + 6) != session_id) return -EBADMSG;
    if (get32(aad + 14) != epoch || get64(aad + 18) != seq) return -EBADMSG;
    size_t ctlen = len - QNEX_HDR_LEN - QNEX_TAG_LEN;
    if (((size_t)aad[30] << 8 | aad[31]) != ctlen) return -EBADMSG;
    uint8_t nonce[QNEX_NONCE_LEN];
    qnex_make_nonce(epoch, seq, nonce);
    uint8_t *ct = buf + QNEX_HDR_LEN;
    EVP_CIPHER_CTX *ctx0 = NULL;
    int owned = 0;
    EVP_CIPHER_CTX *ctx;
    if (pool != NULL && pool->ok) { EVP_CIPHER_CTX_reset(pool->dctx); ctx = pool->dctx; }
    else { ctx0 = EVP_CIPHER_CTX_new(); ctx = ctx0; owned = 1; }
    if (ctx == NULL) return -ENOMEM;
    int outl = 0, ok;
    ok = (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, nonce) == 1 &&
          EVP_DecryptUpdate(ctx, NULL, &outl, aad, QNEX_HDR_LEN) == 1 &&
          EVP_DecryptUpdate(ctx, ct, &outl, ct, (int)ctlen) == 1);
    if (ok) ok = (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, QNEX_TAG_LEN, ct + ctlen) == 1);
    if (ok) ok = (EVP_DecryptFinal_ex(ctx, ct + outl, &outl) == 1);
    if (owned) EVP_CIPHER_CTX_free(ctx0);
    if (!ok) {                       /* P4: состояние anti-replay не меняется */
        st->rejected_auth++;
        OPENSSL_cleanse(ct, ctlen);
        return -EBADMSG;
    }
    int rc = replay_commit(st, device_id, session_id, epoch, seq);
    if (rc != 0) {                   /* P3/P5: duplicate/stale/откат */
        st->rejected_replay++;
        OPENSSL_cleanse(ct, ctlen);
        return rc;
    }
    memmove(buf, ct, ctlen);
    return (int)ctlen;
}

/* ---- legacy v1 (DEPRECATED для CCTV-профиля; сохранено как историческое, CCTV-COV-01) ---- */
static void make_aad(uint32_t epoch, uint64_t seq, size_t len, uint8_t aad[14]) {
    qnex_make_nonce(epoch, seq, aad);
    aad[12] = (uint8_t)(len >> 8);
    aad[13] = (uint8_t)len;
}

int qnex_aead_seal(const uint8_t key[QNEX_KEY_LEN],
                   uint32_t epoch, uint64_t seq,
                   uint8_t *buf, size_t len, size_t cap) {
    if (key == NULL || buf == NULL || len > cap || cap - len < QNEX_TAG_LEN || len > 65535u)
        return -EINVAL;
    uint8_t nonce[QNEX_NONCE_LEN], aad[14];
    qnex_make_nonce(epoch, seq, nonce);
    make_aad(epoch, seq, len, aad);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int outl = 0, total = 0, ok;
    if (ctx == NULL) return -ENOMEM;
    ok = (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, nonce) == 1 &&
          EVP_EncryptUpdate(ctx, NULL, &outl, aad, 14) == 1 &&
          EVP_EncryptUpdate(ctx, buf, &outl, buf, (int)len) == 1);
    total = outl;
    if (ok) ok = (EVP_EncryptFinal_ex(ctx, buf + total, &outl) == 1);
    total += outl;
    if (ok) ok = (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, QNEX_TAG_LEN, buf + len) == 1);
    EVP_CIPHER_CTX_free(ctx);
    return ok ? 0 : -EIO;
}

int qnex_replay_accept(qnex_replay_state_t *st, uint64_t seq) {
    if (st == NULL || seq == 0) return -EINVAL;
    if (seq > st->last_seq) {
        uint64_t shift = seq - st->last_seq;
        st->window = (shift >= 64u) ? 1u : ((st->window << shift) | 1u);
        st->last_seq = seq;
        return 0;
    }
    uint64_t diff = st->last_seq - seq;
    if (diff >= 64u || (st->window & (1ULL << diff)) != 0) {
        st->rejected_replay++;
        return -EAGAIN;
    }
    st->window |= (1ULL << diff);
    return 0;
}

/* CCTV-AR-01 fix (NH-256): GCM tag is verified BEFORE any anti-replay state
 * mutation. A forged frame therefore cannot advance the window (strict,
 * fail-closed). Wire format is unchanged: buf = [ciphertext len][tag 16]. */
int qnex_aead_open(const uint8_t key[QNEX_KEY_LEN],
                   qnex_replay_state_t *st,
                   uint32_t epoch, uint64_t seq,
                   uint8_t *buf, size_t len) {
    if (key == NULL || st == NULL || buf == NULL || len > 65535u) return -EINVAL;
    uint8_t nonce[QNEX_NONCE_LEN], aad[14];
    qnex_make_nonce(epoch, seq, nonce);
    make_aad(epoch, seq, len, aad);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int outl = 0, total = 0, ok;
    if (ctx == NULL) return -ENOMEM;
    ok = (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, nonce) == 1 &&
          EVP_DecryptUpdate(ctx, NULL, &outl, aad, 14) == 1 &&
          EVP_DecryptUpdate(ctx, buf, &outl, buf, (int)len) == 1);
    total = outl;
    if (ok) ok = (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, QNEX_TAG_LEN, buf + len) == 1);
    if (ok) ok = (EVP_DecryptFinal_ex(ctx, buf + total, &outl) == 1);
    total += outl;
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) {
        /* P4: tag failure leaves the replay window untouched */
        st->rejected_auth++;
        OPENSSL_cleanse(buf, len);
        return -EBADMSG;
    }
    /* tag verified: only now may the window advance; on replay the state
     * is not mutated further (qnex_replay_accept commits atomically). */
    if (qnex_replay_accept(st, seq) != 0) return -EAGAIN;
    return 0;
}

void qnex_secure_zero(void *ptr, size_t len) {
    if (ptr != NULL && len > 0) OPENSSL_cleanse(ptr, len);
}
