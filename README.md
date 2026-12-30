# qnex-pqc

Post-quantum cryptographic components of the QNEX project — a pilot-grade
toolkit built around **ML-KEM-768 (FIPS 203)** hybrid key establishment with
classical pre-shared keys, and **AES-256-GCM** authenticated encryption with
anti-replay protection.

**Status: pilot / research prototype.** The code has been exercised in lab
and WAN test runs (see `docs/evidence/`) but has not received an independent
security audit. Do not use as the sole security layer in production.

## Components

| Path | Description |
|------|-------------|
| `src/cert/` | Certification-pilot crypto library: ML-KEM-768 KEM, hybrid HKDF session keys, AES-256-GCM frame seal/open with a 64-bit anti-replay window, AEAD context pool. C API (`qnex_pqc_cert.h`) plus a C++20 RAII wrapper (`qnex_pqc_cert.hpp`). Also contains `qnex_pqc_pilot.c` — a standalone echo-benchmark daemon (micro/server/client/selftest modes) used for the network measurements. |
| `src/pxd/` | `qnex-pxd` — persistent PQC command/order channel daemon (two development snapshots: `qnex_pxd.c`, `qnex_pxd_d5v2.c`). Per-node ML-KEM-768 keys, mutual authenticated key exchange, transcript-bound session keys, encrypted PING/PONG, disk spool with store-and-forward. Includes an AKE integration test and an end-to-end regression script. |
| `src/pqmux/` | `qnex-pqcmux` — multi-channel PQC traffic router model: a frame fleet is spread over K independent channels by health scoring, the receiver re-orders via a sequence window; channel hash-chain integrity tags; failover without loss. Self-contained with a built-in deterministic selftest. |
| `src/rtcore/` | PQC handshake layer (`qnex_pqc.c`) extracted from the QNEX rtcore data-plane: hybrid ML-KEM-768 + PSK session derivation and client/server handshake routines. No `main`; it is meant to be linked into a larger program (see `src/rtcore/README.md`). |
| `scripts/` | `deploy-pxd.sh` — reference static-build/deploy script for `qnex-pxd` (podman-based). |
| `docs/` | Certification submission context (Russian) and `evidence/` — logs of the 2026-12-11 pilot runs. |

## Dependencies

- C compiler (gcc or clang) and, for the C++ test, a C++20 compiler (`g++`/`clang++`).
- OpenSSL 3.x development files (`libssl-dev` / `openssl-devel`, link with `-lcrypto`).

**ML-KEM-768 requires OpenSSL 3.5 or newer.** On older OpenSSL (3.0–3.4) the
library still builds: AEAD, anti-replay and HKDF paths are fully functional, but
the KEM entry points return `-ENOSYS` and KEM-dependent tests are skipped
(the library detects support at compile time via `OSSL_PKEY_PARAM_ML_KEM_SEED`).

## Building and running tests

```sh
mkdir -p build

# 1. Certification library unit test (C++20). Prints CERT-PASS / CERT-SUMMARY.
#    The C library must be compiled as C (gcc); linking is done with g++.
gcc -std=c11 -O2 -Wall -c src/cert/qnex_pqc_cert.c -o build/qnex_pqc_cert.o
g++ -std=c++20 -O2 -Wall -c src/cert/test_qnex_pqc_cert.cpp -o build/test_qnex_pqc_cert.o
g++ build/test_qnex_pqc_cert.o build/qnex_pqc_cert.o -o build/test_cert -lcrypto
./build/test_cert

# 2. Standalone pilot daemon.
gcc -O2 -Wall src/cert/qnex_pqc_pilot.c -o build/qnex-pqc-pilot -lcrypto -lpthread
./build/qnex-pqc-pilot selftest          # needs ML-KEM-capable OpenSSL
./build/qnex-pqc-pilot micro 500         # keygen/encap/decap/GCM percentiles
# two-party run:
./build/qnex-pqc-pilot server 47100 psk.bin
./build/qnex-pqc-pilot client 127.0.0.1 47100 psk.bin 8 4096

# 3. Multi-channel router selftest (pure C11, no dependencies).
gcc -std=c11 -O2 -Wall src/pqmux/qnex_pqcmux.c -o build/qnex-pqcmux
./build/qnex-pqcmux

# 4. pxd daemon (links against the cert library).
gcc -std=c11 -O2 -Wall -Isrc/cert src/pxd/qnex_pxd.c src/cert/qnex_pqc_cert.c \
    -o build/qnex-pxd -lcrypto -lpthread

# 5. rtcore PQC layer: compile-only (library fragment, no main).
gcc -std=c11 -O2 -Wall -c src/rtcore/qnex_pqc.c -o build/qnex_pqc.o
```

A verified build log (podman container, gcc 14.2 / OpenSSL 3.5) is kept in
`docs/build-verification-2026-12-30.log`.

## License

Apache License 2.0, see [LICENSE](LICENSE).
