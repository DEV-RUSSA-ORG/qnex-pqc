#include "qnex_pqc_cert.h"
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
/* генерирует EK узла из seed32 по канону node_from_seed (SHA512("qnex-node-mlkem-v2"||seed) -> ML-KEM-768 det) */
int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "usage: gen_node_ek <seed32> <out.ek>\n"); return 2; }
    FILE *f = fopen(argv[1], "rb");
    if (!f) return 1;
    uint8_t seed[32]; if (fread(seed, 1, 32, f) != 32) return 1; fclose(f);
    uint8_t s64[64];
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    EVP_DigestInit_ex(md, EVP_sha512(), NULL);
    EVP_DigestUpdate(md, "qnex-node-mlkem-v2", 19);
    EVP_DigestUpdate(md, seed, 32);
    EVP_DigestFinal_ex(md, s64, NULL);
    EVP_MD_CTX_free(md);
    qnex_kem_keypair_t kp;
    if (qnex_kem_keygen_deterministic(s64, &kp) != 0) { fprintf(stderr, "kem_keygen failed\n"); return 1; }
    FILE *o = fopen(argv[2], "wb");
    fwrite(kp.ek, 1, QNEX_MLKEM768_EK_LEN, o);
    fclose(o);
    printf("EK-WRITTEN %s bytes=%u\n", argv[2], QNEX_MLKEM768_EK_LEN);
    return 0;
}
