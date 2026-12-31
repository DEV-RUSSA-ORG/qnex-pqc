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
| `docs/` | Certification submission context (Russian), `algorithms/ru/` — математическое обоснование алгоритмов, `labs/ru/` — лабораторные работы по передаче информации между клиентами, `evidence/` — logs of the 2026-12-11 pilot runs. |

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

---

## Блочные алгоритмы

> Block diagrams of the pilot cryptographic pipelines. Full mathematical
> treatment (Russian): [`docs/algorithms/ru/`](docs/algorithms/ru). Hands-on
> labs between two clients: [`docs/labs/ru/`](docs/labs/ru).

### Гибридное выделение сессионного ключа (ML-KEM-768 + PSK → HKDF)

Обе стороны вносят два независимых компонента: пост-квантовый общий секрет `ss`
(32 байта, ML-KEM-768) и предварительно распределённый ключ `psk` (32 байта).
Сессионный ключ `K = HKDF-SHA256(salt, ikm = psk ‖ ss, info)` вырабатывается
только если оба компонента известны — стойкость сохраняется, пока секретен
хотя бы один из них (hybrid / «belt-and-suspenders»).

```mermaid
sequenceDiagram
    autonumber
    participant A as Алиса (инициатор)
    participant B as Боб (респондент)
    Note over A: keygen() → (ek_A, dk_A)<br/>ek = 1184 B, dk = 2400 B
    A->>B: ek_A (публичный ключ ML-KEM-768)
    Note over B: encapsulate(ek_A) → (ct, ss)<br/>ct = 1088 B, ss = 32 B
    B->>A: ct (криптограмма)
    Note over A: decapsulate(dk_A, ct) → ss
    Note over A,B: ss_A == ss_B (проверяется memcmp в selftest)
    Note over A: K = HKDF(salt, psk ‖ ss, info)
    Note over B: K = HKDF(salt, psk ‖ ss, info)
    Note over A,B: K — 32-байтовый AES-256 ключ сессии
```

Детали KDF (соль от доменной строки и транскрипта, info = `qnex/session/v2 ‖ epoch`):
[`docs/algorithms/ru/ml-kem-768-hybrid.md`](docs/algorithms/ru/ml-kem-768-hybrid.md).

### Формат защищённого фрейма AES-256-GCM

Кадр в памяти (`qnex_aead_seal_ctx`, CCTV-профиль): `buf = [AAD 37][ciphertext len][tag 16]`.
Nonce 12 байт = `epoch(4, BE) ‖ seq(8, BE)` — уникален в пределах эпохи.

| Поле | Смещение | Размер | Назначение |
|------|----------|--------|------------|
| `version` | 0 | 1 | `QNEX_AEAD_VERSION` = 1 |
| `suite` | 1 | 1 | `QNEX_AEAD_SUITE` = 1 (AES-256-GCM) |
| `device_id` | 2 | 4 | идентификатор устройства (AAD) |
| `session_id` | 6 | 8 | идентификатор сессии (AAD) |
| `epoch` | 14 | 4 | эпоха ключа (часть nonce) |
| `seq` | 18 | 8 | порядковый номер (часть nonce, anti-replay) |
| `key_id` | 26 | 4 | идентификатор ключа (AAD) |
| `len` | 30 | 2 | длина шифртекста |
| `flags` | 32 | 1 | флаги кадра |
| `timestamp` | 33 | 4 | метка времени `time()` (AAD) |
| **ciphertext** | 37 | len | AES-256-GCM CTR, `len ≤ 65535` |
| **tag (GCM)** | 37+len | 16 | `QNEX_TAG_LEN` — аутентификатор GHASH |

Любое изменение заголовка или шифртекста обнаруживается верификацией тега
(проверка выполняется **до** сдвига anti-replay окна — fail-closed).
Детали: [`docs/algorithms/ru/aes-256-gcm-frame.md`](docs/algorithms/ru/aes-256-gcm-frame.md).

### Анти-replay: 64-битное скользящее окно

Окно шириной 64 кадра битовой маской: бит `i` маски = «кадр `last_seq − i`
уже принят». Порядок проверок: верификация GCM-тега → контекстная сверка
(device/session/epoch) → атомарный check-and-commit окна.

```mermaid
flowchart TD
    S([Кадр получен]) --> V[Верификация GCM-тега]
    V -- тег неверен --> DROP1[Отказ, окно НЕ двигается<br/>rejected_auth++]
    V -- тег верен --> C{"seq > last_seq ?"}
    C -- да --> SH[Сдвиг маски на seq − last_seq<br/>win = 1, last_seq = seq<br/>принять]
    C -- нет --> D{"last_seq − seq ≥ 64<br/>или бит уже выставлен ?"}
    D -- да --> DROP2[Отказ replay<br/>rejected_replay++]
    D -- нет --> SET[Выставить бит diff = last_seq − seq<br/>принять]
```

Детали: [`docs/algorithms/ru/anti-replay-window.md`](docs/algorithms/ru/anti-replay-window.md).

### Взаимодействие клиентов: pilot-daemon

```mermaid
sequenceDiagram
    autonumber
    participant C as Клиент (pilot client)
    participant S as Сервер (pilot server)
    C->>S: TCP connect
    C->>S: "QHND" ‖ ek (1184 B)
    S->>C: ct (1088 B)
    Note over C,S: обе стороны: sess = SHA-256("QNXL-PQC-HYBRID-v1" ‖ psk ‖ ss)
    loop Пока не истёк интервал
        C->>S: hdr10(len‖seq) + sealed frame(len + 16 B tag)
        S->>S: anti-replay check → gcm_open
        S->>C: тот же кадр обратно (echo)
        C->>C: gcm_open, замер RTT
    end
    Note over C: негативные контроли: повтор seq → replay=1,<br/>битовый флип тега → bad_tag=1
    C->>S: shutdown(SHUT_WR) — завершение
```

### Взаимодействие клиентов: qnex-pxd (store-and-forward)

```mermaid
sequenceDiagram
    autonumber
    participant N as Узел (node-agent)
    participant H as Хаб (hub-server)
    N->>H: TCP connect ( backoff 1→10 с при отказе )
    N->>H: "QNPX" ‖ c_id ‖ ek_N ‖ ct_N + sealed HELLO-meta
    H->>N: ct_N' (ответная инкапсуляция)
    Note over N,H: взаимная AKE: ikm = ss_1‖ss_2,<br/>K = HKDF(salt = H(domain‖transcript), ikm)
    H->>N: S-confirm = HMAC(K, "S-confirm")
    N->>H: C-confirm = HMAC(K, "C-confirm")
    N->>H: MSG_HELLO (hostname) ←→ H: MSG_ACK
    loop Каждые 10 с
        N->>H: MSG_PING (зашифрован)
        H->>N: MSG_PONG (зашифрован)
    end
    H->>N: MSG_CMD (приказ из exec/<host>.cmd)
    N->>N: исполнение, спул в inbox/
    N->>H: MSG_RES (результат)
    H->>H: append exec/<host>.res
    H->>N: MSG_ACK(id) → узел удаляет inbox/<id>.cmd
    Note over N,H: при недоступности узла приказ<br/>остаётся в exec/ и доставляется после подъёма
```

Детали: [`docs/algorithms/ru/pxd-ake-transcript.md`](docs/algorithms/ru/pxd-ake-transcript.md),
[`docs/algorithms/ru/pqmux-routing.md`](docs/algorithms/ru/pqmux-routing.md).

## License

Apache License 2.0, see [LICENSE](LICENSE).
