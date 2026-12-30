#include "qnex_pqc_cert.h"
#include "qnex_pqc_cert.hpp"

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

static int g_fail = 0;
#define CHECK(cond, name) do { \
    if (!(cond)) { std::printf("CERT-FAIL %s line=%d\n", name, __LINE__); g_fail++; } \
    else { std::printf("CERT-PASS %s\n", name); } \
} while (0)

int main() {
    std::uint8_t seed[QNEX_MLKEM768_SEED_LEN];
    for (std::size_t i = 0; i < sizeof(seed); i++) seed[i] = static_cast<std::uint8_t>(i);

    qnex_kem_keypair_t kp1{}, kp2{};
    CHECK(qnex_kem_keygen_deterministic(seed, &kp1) == 0, "det-keygen-1");
    CHECK(qnex_kem_keygen_deterministic(seed, &kp2) == 0, "det-keygen-2");
    CHECK(std::memcmp(&kp1, &kp2, sizeof(kp1)) == 0, "det-keygen-reproducible-acvp");

    std::uint8_t ct[QNEX_MLKEM768_CT_LEN];
    std::array<std::uint8_t, QNEX_MLKEM768_SS_LEN> ss1{}, ss2{};
    CHECK(qnex_kem_encapsulate(kp1.ek, ct, ss1.data()) == 0, "encapsulate");
    CHECK(qnex_kem_decapsulate(kp1.dk, ct, ss2.data()) == 0, "decapsulate");
    CHECK(ss1 == ss2, "shared-secret-match");

    std::uint8_t ct_bad[QNEX_MLKEM768_CT_LEN], ss_bad[QNEX_MLKEM768_SS_LEN];
    std::memcpy(ct_bad, ct, sizeof(ct));
    ct_bad[100] ^= 0x80;
    int drc = qnex_kem_decapsulate(kp1.dk, ct_bad, ss_bad);
    CHECK(drc == 0 && std::memcmp(ss1.data(), ss_bad, ss1.size()) != 0, "fips203-implicit-rejection");

    std::array<std::uint8_t, QNEX_PSK_LEN> psk{};
    for (std::size_t i = 0; i < psk.size(); i++) psk[i] = static_cast<std::uint8_t>(0xA0 + i);
    const char tr[] = "QHND-transcript-client-ek-server-ct";

    qnex::pqc::Session tx(psk, ss1, std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t *>(tr), sizeof(tr) - 1), 7);
    qnex::pqc::Session rx(psk, ss2, std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t *>(tr), sizeof(tr) - 1), 7);

    std::uint8_t page[4096];
    for (std::size_t i = 0; i < sizeof(page); i++) page[i] = static_cast<std::uint8_t>(i * 13 + 5);
    auto frame = tx.seal(1, std::span<const std::byte>(
        reinterpret_cast<const std::byte *>(page), sizeof(page)));
    CHECK(frame.size() == sizeof(page) + QNEX_TAG_LEN, "seal-4k-len");
    auto back = rx.open(1, frame);
    CHECK(back.size() == sizeof(page) && std::memcmp(back.data(), page, sizeof(page)) == 0, "open-4k-roundtrip");

    bool replay_caught = false;
    try { (void)rx.open(1, frame); }
    catch (const std::system_error &e) { replay_caught = (e.code().value() == EAGAIN); }
    CHECK(replay_caught && rx.stats().rejected_replay == 1, "anti-replay-reject-dup-seq1");

    auto f2 = tx.seal(2, std::span<const std::byte>(
        reinterpret_cast<const std::byte *>(page), 128));
    f2.back() ^= std::byte{0x01};
    bool tag_caught = false;
    try { (void)rx.open(2, f2); }
    catch (const std::system_error &e) { tag_caught = (e.code().value() == EBADMSG); }
    CHECK(tag_caught && rx.stats().rejected_auth == 1, "gcm-tampered-tag-rejected");

    auto f3 = tx.seal(3, std::span<const std::byte>(
        reinterpret_cast<const std::byte *>(page), 128));
    auto f4 = tx.seal(4, std::span<const std::byte>(
        reinterpret_cast<const std::byte *>(page), 128));
    CHECK(rx.open(4, f4).size() == 128 && rx.open(3, f3).size() == 128, "out-of-order-window64-accept");

    std::array<std::uint8_t, QNEX_PSK_LEN> wrong_psk = psk;
    wrong_psk[0] ^= 0x01;
    qnex::pqc::Session rx_wrong(wrong_psk, ss1, std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t *>(tr), sizeof(tr) - 1), 7);
    auto f5 = tx.seal(5, std::span<const std::byte>(
        reinterpret_cast<const std::byte *>(page), 64));
    bool psk_caught = false;
    try { (void)rx_wrong.open(5, f5); }
    catch (const std::system_error &e) { psk_caught = (e.code().value() == EBADMSG); }
    CHECK(psk_caught, "wrong-psk-hybrid-binding-rejected");

    qnex_kem_keypair_t kp_zero{};
    qnex_secure_zero(&kp_zero, sizeof(kp_zero));
    bool all_zero = true;
    for (std::size_t i = 0; i < sizeof(kp_zero.dk); i++)
        if (kp_zero.dk[i] != 0) { all_zero = false; break; }
    CHECK(all_zero, "secure-zero-wipe");

    std::printf("CERT-SUMMARY fail=%d\n", g_fail);
    return g_fail ? 1 : 0;
}
