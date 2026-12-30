#ifndef QNEX_PQC_CERT_H
#define QNEX_PQC_CERT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define QNEX_MLKEM768_EK_LEN 1184u
#define QNEX_MLKEM768_DK_LEN 2400u
#define QNEX_MLKEM768_CT_LEN 1088u
#define QNEX_MLKEM768_SS_LEN 32u
#define QNEX_MLKEM768_SEED_LEN 64u
#define QNEX_PSK_LEN 32u
#define QNEX_KEY_LEN 32u
#define QNEX_NONCE_LEN 12u
#define QNEX_TAG_LEN 16u
/* CCTV-AAD-01 ред.2: AAD покрывает version,suite,device,session,epoch,seq,key_id,len,flags,timestamp */
#define QNEX_HDR_LEN 37u
#define QNEX_AEAD_VERSION 1u
#define QNEX_AEAD_SUITE 1u

typedef struct {
    uint8_t ek[QNEX_MLKEM768_EK_LEN];
    uint8_t dk[QNEX_MLKEM768_DK_LEN];
} qnex_kem_keypair_t;

/* CCTV-AR-02 ред.2: состояние привязано к устройству/сессии/эпохе */
typedef struct {
    uint64_t last_seq;
    uint64_t window;
    uint64_t rejected_replay;
    uint64_t rejected_auth;
    uint32_t epoch;
    uint32_t device_id;
    uint64_t session_id;
    int      bound;
} qnex_replay_state_t;

/* Пул AEAD-контекстов (CCTV-MEM-01 ред.2): без new/free в hot path.
 * Один пул на поток; контексты переиспользуются через EVP_CIPHER_CTX_reset. */
typedef struct {
    void *ectx;
    void *dctx;
    int  ok;
} qnex_aead_pool_t;

int qnex_kem_keygen(qnex_kem_keypair_t *kp);
int qnex_kem_keygen_deterministic(const uint8_t seed[QNEX_MLKEM768_SEED_LEN], qnex_kem_keypair_t *kp);
int qnex_kem_encapsulate(const uint8_t ek[QNEX_MLKEM768_EK_LEN],
                         uint8_t ct[QNEX_MLKEM768_CT_LEN],
                         uint8_t ss[QNEX_MLKEM768_SS_LEN]);
int qnex_kem_decapsulate(const uint8_t dk[QNEX_MLKEM768_DK_LEN],
                         const uint8_t ct[QNEX_MLKEM768_CT_LEN],
                         uint8_t ss[QNEX_MLKEM768_SS_LEN]);

int qnex_hybrid_kdf(const uint8_t psk[QNEX_PSK_LEN],
                    const uint8_t ss[QNEX_MLKEM768_SS_LEN],
                    const uint8_t *transcript, size_t transcript_len,
                    uint32_t epoch, uint8_t out_key[QNEX_KEY_LEN]);

void qnex_make_nonce(uint32_t epoch, uint64_t seq, uint8_t nonce[QNEX_NONCE_LEN]);
/* Привязка replay-состояния к контексту (CCTV-AR-02): обязательна до первого accept */
int qnex_replay_bind(qnex_replay_state_t *st, uint32_t device_id, uint64_t session_id, uint32_t epoch);
/* Пул AEAD-контекстов (CCTV-MEM-01) */
int qnex_aead_pool_init(qnex_aead_pool_t *pool);
void qnex_aead_pool_free(qnex_aead_pool_t *pool);
int qnex_aead_seal_ctx(qnex_aead_pool_t *pool,
                       const uint8_t key[QNEX_KEY_LEN],
                       uint32_t device_id, uint64_t session_id,
                       uint32_t epoch, uint64_t seq, uint32_t key_id,
                       uint8_t *buf, size_t len, size_t cap);
int qnex_aead_seal(const uint8_t key[QNEX_KEY_LEN],
                   uint32_t epoch, uint64_t seq,
                   uint8_t *buf, size_t len, size_t cap);
/* CCTV-AR-01 ред.2: верификация тега — до atomic replay commit (P4);
 * device/session/epoch сверяются с привязанным состоянием (P5/P6) */
int qnex_aead_open(const uint8_t key[QNEX_KEY_LEN],
                   qnex_replay_state_t *st,
                   uint32_t epoch, uint64_t seq,
                   uint8_t *buf, size_t len);
int qnex_aead_open_ctx(qnex_aead_pool_t *pool,
                       const uint8_t key[QNEX_KEY_LEN],
                       qnex_replay_state_t *st,
                       uint32_t device_id, uint64_t session_id,
                       uint32_t epoch, uint64_t seq,
                       uint8_t *buf, size_t len);
int qnex_replay_accept(qnex_replay_state_t *st, uint64_t seq);
void qnex_secure_zero(void *ptr, size_t len);

#ifdef __cplusplus
}
#endif
#endif
