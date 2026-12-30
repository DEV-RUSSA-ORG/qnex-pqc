// qnex_pqc.c — пост-квантовый слой QNXL (АФП-ГОСТ, шаг PQC): гибридное рукопожатие
// ML-KEM-768 (FIPS 203) + классический PSK. Сессионный ключ = SHA-256(psk || mlkem_ss || метка):
// стойкость сохраняется, пока держится ХОТЯ БЫ один слой (гибрид по рекомендациям NIST/BSI).
// Кадр остаётся QNXL; меняется только ключевая подсистема (crypto-agility).
// ГОСТ-линия: libqngost (Стрибог/Кузнечик/34.10) встаёт сюда же третьим слоем.
// Устав: C11, без malloc на пути кадра (EVP-объекты — вне RT-пути, в рукопожатии).
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/sha.h>

#define PQC_EK_LEN 1184 /* ML-KEM-768 encapsulation key */
#define PQC_CT_LEN 1088 /* ML-KEM-768 ciphertext */
#define PQC_SS_LEN 32   /* shared secret */

static int read_full_pqc(int fd, uint8_t* p, size_t n) {
    size_t got = 0;
    while (got < n) { ssize_t r = read(fd, p + got, n - got); if (r <= 0) return -1; got += (size_t)r; }
    return 0;
}
static int write_full_pqc(int fd, const uint8_t* p, size_t n) {
    size_t put = 0;
    while (put < n) { ssize_t r = write(fd, p + put, n - put); if (r <= 0) return -1; put += (size_t)r; }
    return 0;
}

static void derive_session(const uint8_t* psk, size_t psklen,
                           const uint8_t* ss, uint8_t sess[32]) {
    static const char label[] = "QNXL-PQC-HYBRID-v1";
    SHA256_CTX c;
    SHA256_Init(&c);
    SHA256_Update(&c, label, sizeof(label) - 1);
    SHA256_Update(&c, psk, psklen);
    SHA256_Update(&c, ss, PQC_SS_LEN);
    SHA256_Final(sess, &c);
}

/* self-test: keygen -> encap -> decap, секреты обязаны совпасть */
int pqc_selftest(void) {
    EVP_PKEY_CTX* kg = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL);
    if (!kg) return 1;
    EVP_PKEY* key = NULL;
    if (EVP_PKEY_keygen_init(kg) <= 0 || EVP_PKEY_keygen(kg, &key) <= 0 || !key) return 2;
    uint8_t ek[PQC_EK_LEN]; size_t eklen = sizeof(ek);
    if (EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, ek, sizeof(ek), &eklen) <= 0) return 3;

    OSSL_PARAM params[2];
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, ek, eklen);
    params[1] = OSSL_PARAM_construct_end();
    EVP_PKEY_CTX* ictx = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL);
    EVP_PKEY* peer = NULL;
    if (!ictx || EVP_PKEY_fromdata_init(ictx) <= 0 ||
        EVP_PKEY_fromdata(ictx, &peer, EVP_PKEY_PUBLIC_KEY, params) <= 0 || !peer) return 4;

    EVP_PKEY_CTX* ec = EVP_PKEY_CTX_new_from_pkey(NULL, peer, NULL);
    uint8_t ct[PQC_CT_LEN], ss1[PQC_SS_LEN], ss2[PQC_SS_LEN];
    size_t ctlen = 0, sslen = 0;
    if (!ec || EVP_PKEY_encapsulate_init(ec, NULL) <= 0) return 5;
    if (EVP_PKEY_encapsulate(ec, NULL, &ctlen, NULL, &sslen) <= 0) return 6;
    if (ctlen != PQC_CT_LEN || sslen != PQC_SS_LEN) return 7;
    if (EVP_PKEY_encapsulate(ec, ct, &ctlen, ss1, &sslen) <= 0) return 8;

    EVP_PKEY_CTX* dc = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    size_t sslen2 = 0;
    if (!dc || EVP_PKEY_decapsulate_init(dc, NULL) <= 0) return 9;
    if (EVP_PKEY_decapsulate(dc, NULL, &sslen2, ct, ctlen) <= 0) return 10;
    if (EVP_PKEY_decapsulate(dc, ss2, &sslen2, ct, ctlen) <= 0) return 11;
    if (sslen2 != PQC_SS_LEN || memcmp(ss1, ss2, PQC_SS_LEN) != 0) return 12;

    EVP_PKEY_free(key); EVP_PKEY_free(peer);
    EVP_PKEY_CTX_free(kg); EVP_PKEY_CTX_free(ictx); EVP_PKEY_CTX_free(ec); EVP_PKEY_CTX_free(dc);
    return 0;
}

/* клиент: keygen -> [QHND|ek] -> ct -> decap -> sess */
int pqc_client_handshake(int fd, const uint8_t* psk, size_t psklen, uint8_t sess[32]) {
    EVP_PKEY_CTX* kg = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL);
    EVP_PKEY* key = NULL;
    if (!kg || EVP_PKEY_keygen_init(kg) <= 0 || EVP_PKEY_keygen(kg, &key) <= 0 || !key) return 1;
    uint8_t ek[PQC_EK_LEN]; size_t eklen = sizeof(ek);
    if (EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, ek, sizeof(ek), &eklen) <= 0) return 2;

    uint8_t hdr[4] = {'Q', 'H', 'N', 'D'};
    if (write_full_pqc(fd, hdr, 4) || write_full_pqc(fd, ek, eklen)) return 3;

    uint8_t ct[PQC_CT_LEN];
    if (read_full_pqc(fd, ct, sizeof(ct))) return 4;

    EVP_PKEY_CTX* dc = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    uint8_t ss[PQC_SS_LEN]; size_t sslen = sizeof(ss);
    if (!dc || EVP_PKEY_decapsulate_init(dc, NULL) <= 0 ||
        EVP_PKEY_decapsulate(dc, ss, &sslen, ct, sizeof(ct)) <= 0 || sslen != PQC_SS_LEN) return 5;
    derive_session(psk, psklen, ss, sess);
    EVP_PKEY_free(key); EVP_PKEY_CTX_free(kg); EVP_PKEY_CTX_free(dc);
    return 0;
}

/* сервер: [QHND|ek] -> import -> encap -> [ct] -> sess */
int pqc_server_handshake(int fd, const uint8_t* psk, size_t psklen, uint8_t sess[32]) {
    uint8_t hdr[4];
    if (read_full_pqc(fd, hdr, 4)) return 1;
    if (memcmp(hdr, "QHND", 4) != 0) return 2;
    uint8_t ek[PQC_EK_LEN];
    if (read_full_pqc(fd, ek, sizeof(ek))) return 3;

    OSSL_PARAM params[2];
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, ek, sizeof(ek));
    params[1] = OSSL_PARAM_construct_end();
    EVP_PKEY_CTX* ictx = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL);
    EVP_PKEY* peer = NULL;
    if (!ictx || EVP_PKEY_fromdata_init(ictx) <= 0 ||
        EVP_PKEY_fromdata(ictx, &peer, EVP_PKEY_PUBLIC_KEY, params) <= 0 || !peer) return 4;

    EVP_PKEY_CTX* ec = EVP_PKEY_CTX_new_from_pkey(NULL, peer, NULL);
    uint8_t ct[PQC_CT_LEN], ss[PQC_SS_LEN];
    size_t ctlen = sizeof(ct), sslen = sizeof(ss);
    if (!ec || EVP_PKEY_encapsulate_init(ec, NULL) <= 0 ||
        EVP_PKEY_encapsulate(ec, ct, &ctlen, ss, &sslen) <= 0 ||
        ctlen != PQC_CT_LEN || sslen != PQC_SS_LEN) return 5;
    if (write_full_pqc(fd, ct, ctlen)) return 6;
    derive_session(psk, psklen, ss, sess);
    EVP_PKEY_free(peer); EVP_PKEY_CTX_free(ictx); EVP_PKEY_CTX_free(ec);
    return 0;
}
