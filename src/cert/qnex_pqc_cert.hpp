#ifndef QNEX_PQC_CERT_HPP
#define QNEX_PQC_CERT_HPP

#include "qnex_pqc_cert.h"

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <span>
#include <system_error>
#include <vector>

namespace qnex::pqc {

class Session {
public:
    using Key = std::array<std::uint8_t, QNEX_KEY_LEN>;

    Session(const std::array<std::uint8_t, QNEX_PSK_LEN> &psk,
            const std::array<std::uint8_t, QNEX_MLKEM768_SS_LEN> &ss,
            std::span<const std::uint8_t> transcript, std::uint32_t epoch)
        : epoch_(epoch) {
        const int rc = qnex_hybrid_kdf(psk.data(), ss.data(), transcript.data(),
                                       transcript.size(), epoch_, key_.data());
        if (rc != 0) throw std::system_error(-rc, std::generic_category(), "qnex_hybrid_kdf");
    }

    ~Session() { qnex_secure_zero(key_.data(), key_.size()); }
    Session(const Session &) = delete;
    Session &operator=(const Session &) = delete;

    Session(Session &&other) noexcept : key_(other.key_), epoch_(other.epoch_), rx_(other.rx_) {
        qnex_secure_zero(other.key_.data(), other.key_.size());
    }

    [[nodiscard]] std::vector<std::byte> seal(std::uint64_t seq, std::span<const std::byte> pt) const {
        if (pt.size() > 65535u) throw std::system_error(EINVAL, std::generic_category());
        std::vector<std::byte> out(pt.begin(), pt.end());
        out.resize(pt.size() + QNEX_TAG_LEN);
        const int rc = qnex_aead_seal(key_.data(), epoch_, seq,
                                      reinterpret_cast<std::uint8_t *>(out.data()),
                                      pt.size(), out.size());
        if (rc != 0) throw std::system_error(-rc, std::generic_category(), "qnex_aead_seal");
        return out;
    }

    [[nodiscard]] std::vector<std::byte> open(std::uint64_t seq, std::span<const std::byte> frame) {
        if (frame.size() < QNEX_TAG_LEN) throw std::system_error(EBADMSG, std::generic_category());
        const std::size_t len = frame.size() - QNEX_TAG_LEN;
        std::vector<std::byte> out(frame.begin(), frame.end());
        const int rc = qnex_aead_open(key_.data(), &rx_, epoch_, seq,
                                      reinterpret_cast<std::uint8_t *>(out.data()), len);
        if (rc != 0) throw std::system_error(-rc, std::generic_category(), "qnex_aead_open");
        out.resize(len);
        return out;
    }

    [[nodiscard]] const qnex_replay_state_t &stats() const noexcept { return rx_; }

private:
    Key key_{};
    std::uint32_t epoch_;
    qnex_replay_state_t rx_{};
};

}  // namespace qnex::pqc
#endif
