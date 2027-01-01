# qnex-pqc

**Аннотация.** Работа посвящена пилотной реализации постквантовых криптографических
компонентов защищённых каналов. Предложен и реализован гибридный
механизм выделения сессионных ключей, сочетающий механизм инкапсуляции ключа
ML-KEM-768 (FIPS 203) на модульных решётках с классическим предварительно
распределённым ключом (PSK) посредством детерминированного KDF на базе HKDF-SHA256;
стойкость схемы сохраняется при компрометации любого одного из двух компонентов.
Поверх выделенного ключа функционирует кадровый канал AES-256-GCM с 64-битным
скользящим окном анти-replay и привязкой состояния к устройству, сессии и эпохе.
Набор компонентов включает сертификационную криптобиблиотеку (C11/C++20,
OpenSSL ≥ 3.5), постоянный командный канал «хаб ↔ узлы» с дисковым спулом
store-and-forward, модель мультиканального маршрутизатора PQC-трафика с
резервированием K = 4 каналов и handshake-слой data-plane. Приводятся результаты
функциональных гейтов (14/14 unit, 8/8 AKE-интеграция), самотеста маршрутизатора
(400–600 кадров, ускорение 2.9×/2.68× к одноканальной базовой линии) и пилотных
WAN-прогонов. Код имеет статус пилотного исследовательского прототипа и не
проходил независимый аудит безопасности.

**Ключевые слова:** постквантовая криптография; ML-KEM-768; FIPS 203; гибридное
выделение ключа; предварительно распределённые ключи; AES-256-GCM; анти-replay;
защищённые каналы; store-and-forward.

**Abstract.** This paper presents a pilot implementation of the post-quantum
cryptographic components of the standalone qnex-pqc secure-channel stack. We design and
implement a hybrid key-establishment mechanism combining the ML-KEM-768 (FIPS 203)
key-encapsulation mechanism on module lattices with a classical pre-shared key
(PSK) via a deterministic HKDF-SHA256-based KDF, so that security is preserved
even if either component alone is compromised. On top of the derived key, an
AES-256-GCM framed channel provides a 64-bit sliding anti-replay window with
state bound to device, session and epoch. The toolkit comprises a certification
crypto library (C11/C++20, OpenSSL ≥ 3.5), a persistent hub↔node command channel
with store-and-forward spooling, a K = 4 multi-channel PQC traffic router model,
and a data-plane handshake layer. We report functional gates (14/14 unit, 8/8
AKE integration), the router self-test (400–600 frames, 2.9×/2.68× speedup over
the single-channel baseline), and pilot WAN measurements. The code is a
pilot-grade research prototype and has not received an independent security audit.

**Keywords:** post-quantum cryptography; ML-KEM-768; FIPS 203; hybrid key
establishment; pre-shared keys; AES-256-GCM; anti-replay; secure channels;
store-and-forward.

## 1. Введение

Переход на постквантовую криптографию (PQC) для защищённых каналов перестаёт
быть превентивной мерой: практическая перспектива криптоанализа на квантовом
компьютере делает уязвимой инфраструктуру с длительным сроком жизни трафика
(«harvest now, decrypt later»). Стандартизация NIST механизмов на решётках —
FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA) — создаёт основу для
миграции транспортных протоколов.

Для инженерных контуров распределённых систем (командные каналы управления группой узлов,
передача файлов, служебный трафик data-plane) миграция осложняется двумя
обстоятельствами. Во-первых, отдельные узлы контура не гарантируют качественного
генератора случайности на всех фазах жизни ключа, а исторически накопленные
деплои опираются на симметричные предварительно распределённые ключи (PSK).
Во-вторых, каналы проходят через сегменты с потерями и недетерминированными
задержками, что требует анти-replay защиты и доставки «с хранением».

Настоящая работа описывает пилотный набор qnex-pqc, в котором эти требования
решаются гибридизацией: постквантовый общий секрет ML-KEM-768 объединяется с
классическим PSK через KDF, а канальная часть строится как кадровый протокол
AEAD с окном анти-replay. Такая конструкция консервативна: она не хуже PSK-only
при полной компрометации PQC-компонента и не хуже ML-KEM-only при компрометации
PSK-инфраструктуры.

## 2. Постановка задачи и архитектура

### 2.1. Компоненты

Репозиторий содержит четыре независимых компонента и сценарии развёртывания:

| Компонент | Путь | Назначение |
|-----------|------|------------|
| Сертификационная криптобиблиотека | `src/cert/` | ML-KEM-768 KEM, гибридный HKDF, AES-256-GCM seal/open, 64-битное anti-replay окно, пул AEAD-контекстов; C API (`qnex_pqc_cert.h`) и C++20 RAII-обёртка (`qnex_pqc_cert.hpp`); standalone echo-бенчмарк-демон `qnex_pqc_pilot.c` |
| Командный канал «хаб ↔ узлы» | `src/pxd/` | `qnex-pxd` — постоянный PQC-канал приказов: взаимная AKE, транскрипт-связанные сессионные ключи, шифрованные PING/PONG, дисковый спул store-and-forward; два снапшота разработки (`qnex_pxd.c`, `qnex_pxd_d5v2.c`), интеграционный тест AKE, e2e-регресс |
| Мультиканальный маршрутизатор | `src/pqmux/` | `qnex-pqcmux` — модель распределения потока кадров по K = 4 независимым PQC-каналам с health-скорингом, hash-цепочками целостности и переупорядочиванием; встроенный детерминированный самотест |
| Handshake-слой data-plane | `src/rtcore/` | `qnex_pqc.c` — гибридная выработка сессии и клиент/серверное рукопожатие, извлечённые из кодовой базы rtcore; без `main`, линкуется внешним носителем |

### 2.2. Модель угроз

Рассматриваются: (i) пассивный наблюдатель, накапливающий шифртекст для
последующего квантового дешифрования; (ii) активный MITM-противник, способный
подменять, вставлять повторно и переупорядочивать кадры, а также пытаться к
downgrade протокола; (iii) компрометация ровно одного компонента гибридного
ключа (либо PSK-инфраструктуры, либо реализации ML-KEM); (iv) отказ каналов
среди K = 4 на середине передачи. Предполагается, что OpenSSL ≥ 3.5 корректно
реализует примитивы, а долговременные PSK распределены по out-of-band каналу.

## 3. Методы

Полное математическое обоснование — в [`docs/algorithms/ru/`](docs/algorithms/ru);
здесь приведены формальные описания, достаточные для воспроизведения конструкции.

### 3.1. Гибридное выделение сессионного ключа (ML-KEM-768 + PSK → HKDF)

ML-KEM-768 определён над кольцом многочленов
R_q = **Z**_3329[X]/(X^256 + 1) с модульным рангом k = 3 [1]. Стороны получают
постквантовый общий секрет ss ∈ {0,1}^256 инкапсуляцией (|ek| = 1184 B,
|ct| = 1088 B, |ss| = 32 B). Сессионный ключ вырабатывается по схеме HKDF [4]:
PRK = HKDF-Extract(salt, psk ‖ ss), K = HKDF-Expand(PRK, info), где
info = «qnex/session/v2» ‖ epoch, salt — от доменной строки и транскрипта
рукопожатия. Стойкость схемы равна стойкости наиболее сильного из компонентов.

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

Рис. 1. Гибридное выделение сессионного ключа.

Детали KDF: [`docs/algorithms/ru/ml-kem-768-hybrid.md`](docs/algorithms/ru/ml-kem-768-hybrid.md).

### 3.2. Формат защищённого фрейма AES-256-GCM (CCTV-профиль)

Кадровый уровень — AEAD на AES-256 (FIPS 197) в режиме GCM (SP 800-38D) [2, 3].
Кадр в памяти: `buf = [AAD 37][ciphertext len][tag 16]`, полный размер —
`37 + len + 16` байт, `len ≤ 65535`. Заголовок целиком входит в AAD
(CCTV-AAD-01 ред.2) и передаётся открытым текстом; шифруется только полезная
нагрузка, 16-байтовый тег GHASH примыкает к шифртексту. Нонс 96 бит
= epoch(4, BE) ‖ seq(8, BE) — уникален в пределах эпохи.

**Таблица 1. Карта блока защищённого фрейма (формат `qnex_aead_seal_ctx`).**

| Поле | Смещение | Размер | Назначение |
|------|----------|--------|------------|
| `version` | 0 | 1 | `QNEX_AEAD_VERSION` = 1 |
| `suite` | 1 | 1 | `QNEX_AEAD_SUITE` = 1 (AES-256-GCM) |
| `device_id` | 2 | 4 | идентификатор устройства (AAD, BE) |
| `session_id` | 6 | 8 | идентификатор сессии (AAD, BE) |
| `epoch` | 14 | 4 | эпоха ключа (часть nonce, BE) |
| `seq` | 18 | 8 | порядковый номер (часть nonce, anti-replay, BE) |
| `key_id` | 26 | 4 | идентификатор ключа (AAD, BE) |
| `len` | 30 | 2 | длина шифртекста (BE) |
| `flags` | 32 | 1 | флаги кадра |
| `timestamp` | 33 | 4 | метка времени `time()` (AAD) |
| **ciphertext** | 37 | len | AES-256-GCM CTR, `len ≤ 65535` |
| **tag (GCM)** | 37+len | 16 | `QNEX_TAG_LEN` — аутентификатор GHASH |

Любое изменение заголовка или шифртекста обнаруживается верификацией тега
(проверка выполняется **до** сдвига anti-replay окна — fail-closed).
Детали: [`docs/algorithms/ru/aes-256-gcm-frame.md`](docs/algorithms/ru/aes-256-gcm-frame.md).

### 3.3. Сетевой кадр пилотного демона

Проводной формат echo-канала демона (`qnex_pqc_pilot`, режимы server/client):
`hdr10 + ciphertext len + tag 16`. Это упрощённый контур без эпох и
device/session-контекста; его нонс-схема отличается от CCTV-профиля
(см. разд. 6).

**Таблица 2. Карта блока сетевого кадра пилотного демона.**

| Поле | Смещение | Размер | Назначение |
|------|----------|--------|------------|
| `len` | 0 | 2 | длина шифртекста (LE) |
| `seq` | 2 | 8 | порядковый номер (LE, anti-replay) |
| **ciphertext** | 10 | len | AES-256-GCM CTR, `1 ≤ len ≤ 16384` |
| **tag (GCM)** | 10+len | 16 | аутентификатор GHASH |

Нонс 96 бит = seq(8, LE) ‖ 00000000 — эпохи нет, уникальность обеспечивается
монотонностью `seq` в рамках TCP-сессии. (Режим `micro` использует третью
схему: нонс = 0000000000000000 ‖ ctr(4, LE) — счётчик итераций бенчмарка.)

### 3.4. Анти-replay: 64-битное скользящее окно

GCM сам по себе не защищает от повторной передачи кадра: верификация тега
пройдёт и для записанного ранее кадра. Окно шириной 64 кадра (битовая маска
`uint64_t`): бит `i` = «кадр `last_seq − i` уже принят». Порядок проверок
строго фиксирован: верификация GCM-тега → контекстная сверка
(device/session/epoch) → атомарный check-and-commit окна; при отказе тега
состояние окна не меняется (fail-closed).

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

Рис. 2. Конвейер приёма кадра с анти-replay окном.

Детали: [`docs/algorithms/ru/anti-replay-window.md`](docs/algorithms/ru/anti-replay-window.md).

### 3.5. Пилотный echo-канал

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

Рис. 3. Обмен пилотного демона между двумя клиентами.

### 3.6. Командный канал qnex-pxd (store-and-forward)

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

Рис. 4. Протокол взаимной AKE и доставки приказов qnex-pxd.

Детали: [`docs/algorithms/ru/pxd-ake-transcript.md`](docs/algorithms/ru/pxd-ake-transcript.md).

### 3.7. Мультиканальная маршрутизация qnex-pqcmux (K = 4)

Поток из F кадров распределяется по K = 4 независимым PQC-каналам. Маршрут —
жадный health-скоринг: выбирается живой канал с максимумом
`−busy_us + jitter` (наименьшая накопленная занятость). Целостность кадра на
канале c — hash-цепочечный тег `FNV(key_c, payload ⊕ seq·φ)`, φ — константа
золотого сечения; несхождение тега отклоняет кадр. Приёмник собирает поток в
глобальном порядке seq через окно переупорядочивания из 512 слотов;
недоставленные кадры ретранслируются. Отказ канала приводит к
перераспределению потока без потерь. Гейты самотеста: доставка каждого кадра
ровно один раз, в порядке seq; отклонение подмены; ускорение к одноканальной
базовой линии ≥ 1.8; побайтовая детерминированность двух прогонов.

```mermaid
flowchart LR
    subgraph TX["Передатчик"]
        A[Поток кадров<br/>seq = 0..399] --> B{pick_chan:<br/>argmax −busy_us + джиттер<br/>по живым каналам}
        B -->|канал 0| C0[CH0<br/>busy 300 мкс]
        B -->|канал 1| C1[CH1<br/>busy 350 мкс<br/>отказ на кадре 200]
        B -->|канал 2| C2[CH2<br/>busy 400 мкс]
        B -->|канал 3| C3[CH3<br/>busy 450 мкс]
    end
    C0 & C1 & C2 & C3 --> D["Проверка hash-chain тега FNV(key_c, payload ^ seq·φ)<br/>тег не сходится → tamper_rejected++ (кадр 260)"]
    D --> E[Окно переупорядочивания<br/>WIN = 512 слотов]
    E --> F{seq == next_seq ?}
    F -- да --> G[delivered++, next_seq++,<br/>дрейн буфера]
    F -- нет --> H[Буфер до 512 слотов,<br/>ретранслят недоставленных]
    G --> I[Выдача в глобальном порядке seq]
    H --> I
```

Рис. 5. Маршрутизация потока кадров по K = 4 каналам.

Детали: [`docs/algorithms/ru/pqmux-routing.md`](docs/algorithms/ru/pqmux-routing.md).

## 4. Реализация

Компоненты реализованы на C11 (библиотека и демоны) и C++20 (unit-гейт и RAII-
обёртка) поверх OpenSSL EVP; криптография — только из OpenSSL ≥ 3.5
(`OSSL_PKEY_PARAM_ML_KEM_SEED` обнаруживается на этапе компиляции: на 3.0–3.4
KEM-точки возвращают `-ENOSYS`, канальная часть работает без изменений).
Библиотека `src/cert/` компилируется как C (`gcc -std=c11 -c`) и линкуется
g++; горячий путь AEAD использует пул переиспользуемых `EVP_CIPHER_CTX`
без аллокаций (CCTV-MEM-01). Anti-replay-состояние привязано к
устройству/сессии/эпохе до первого accept (CCTV-AR-02), верификация тега
предшествует атомарному commit окна (CCTV-AR-01). Самотест маршрутизатора —
чистый C11 без зависимостей, детерминированный ГПСЧ с фиксированным seed.
Сценарий `scripts/deploy-pxd.sh` — референс статической сборки/деплоя
qnex-pxd в podman.

## 5. Экспериментальная оценка

### 5.1. Функциональные гейты

**Таблица 3. Результаты функциональных гейтов (devpc000, gcc 16.2.1, OpenSSL 3.5.9;
контейнерный прогон gcc 14.2 / OpenSSL 3.5.10 — `docs/build-verification-2026-12-30.log`).**

| Гейт | Результат | Покрытие |
|------|-----------|----------|
| `test_cert` (unit, C++20) | **PASS, 14/14**, `CERT-SUMMARY fail=0` | детерминированный keygen, encap/decap, FIPS 203 implicit rejection, seal/open 4K, anti-replay, отклонение подмены тега, внепорядковое окно 64, отклонение неверного PSK, secure zero |
| `test_cert` под TSan | **PASS, findings = 0** | тот же набор, сборка `-fsanitize=thread` |
| `test_ake_integration` | **PASS, 8/8**, `AKE-SUMMARY result=PASS` | положительное рукопожатие + 5 негативов: подмена meta, подмена транскрипта, подмена идентичности, downgrade magic, replay ClientHello |
| `qnex-pqc-pilot selftest` | **PASS**, `SELFTEST-OK mlkem768+aes256gcm` | сквозной контур KEM+GCM |
| `test_px_e2e.sh` | **PASS, 4/4**, `PXE2E-SUMMARY fails=0` | ONLINE-перестановки снапшотов pxd + негативный контроль BROKEN-FIXED REJECT |
| `src/rtcore/qnex_pqc.c` | **PASS** (compile-only) | фрагмент библиотеки без `main` |

### 5.2. Производительность примитивов и маршрутизатора

**Таблица 4. Микробенчмарк `qnex-pqc-pilot micro 200` (devpc000, n = 200 итераций;
GCM — n = 2000 операций seal+open 4 KiB).**

| Операция | avg, мкс | p50 | p95 | p99 |
|----------|----------|-----|-----|-----|
| ML-KEM-768 keygen | 79.0 | 57.7 | 127.2 | 285.7 |
| ML-KEM-768 encapsulate | 87.9 | 67.1 | 148.2 | 159.5 |
| ML-KEM-768 decapsulate | 82.3 | 61.9 | 140.2 | 158.3 |
| AES-256-GCM 4K seal+open | 4.42 (14.8 Гбит/с) | 3.77 | 7.41 | 8.29 |

**Таблица 5. Самотест маршрутизатора `qnex-pqcmux` (K = 4, детерминированный
прогон; базовая линия — один канал с ретранслятами).**

| Конфигурация | Кадров | Доставлено | В порядке seq | Failover без потерь | Подмена отклонена | Ускорение |
|--------------|--------|------------|---------------|---------------------|-------------------|-----------|
| FRAMES = 400 (гейт) | 400 | 400 | да | да (CH1 ↓ на кадре 200) | да (кадр 260) | **2.90×** (142 200 / 49 050 мкс) |
| FRAMES = 600 (демо) | 600 | 600 | да | да | да | **2.68×** (212 400 / 79 200 мкс) |

Контейнерный прогон 2026-12-30 дал согласованный результат на гейте:
`NH129-SELFTEST-RESULT frames=400 channels=4 delivered=400 ordered=1
failover_no_loss=1 tamper_rejected=1 speedup=2.90 det=1 result=PASS`.

### 5.3. Пилотные WAN-прогоны

**Таблица 6. Сквозные прогоны пилотного демона 2026-12-11 (лог
`docs/evidence/net-results.log`, санитизирован; узел-получатель под нагрузкой
CPU 99 %, кроме строки A; RTT — по echo-кадрам).**

| Прогон | Кадр | Условия | Кадров за 8 с | Мбит/с | RTT avg, мс | errors |
|--------|------|---------|---------------|--------|-------------|--------|
| A. PQC-туннель | 4096 B | idle | 323 | 1.29 | 24.8 | 0 |
| B. PQC-туннель | 4096 B | CPU 99 % | 325 | 1.30 | 24.6 | 0 |
| C. PQC-туннель | 1400 B | CPU 99 % | 332 | 0.45 | 24.1 | 0 |
| D. WireGuard (сравнение) | 4096 B | CPU 99 % | 327 | 1.31 | 24.5 | 0 |

В каждом прогоне клиент инжектировал 2 негативных контроля; сервер
корректно отверг их (bad_tag = 1, replay = 1) без влияния на основной поток.
Пропускная способность ограничена последовательным echo-протоколом
(один кадр в полёте) и сетевым RTT, а не криптографией: вклад AES-256-GCM
составляет ~4.4 мкс на 4 KiB (табл. 4), что на два порядка меньше RTT.

## 6. Обсуждение

**Статус и ограничения.** Код — пилотный исследовательский прототип: он
прогнан функциональными гейтами и пилотными замерами, но не проходил
независимый аудит безопасности и не должен применяться как единственный
защитный слой в production. Пилотный демон намеренно упрощён (фиксированные
размеры, один кадр в полёте) и служит измерительным стендом, а не
продукционным транспортом; продуктивные контуры — `qnex-pxd` и rtcore-слой.

**Несогласованность нонс-схем.** CCTV-профиль (`src/cert/`) использует
нонс `epoch(4, BE) ‖ seq(8, BE)` с контекстной привязкой, тогда как сетевой
кадр пилотного демона — `seq(8, LE) ‖ 00000000` без эпох. Обе схемы
корректны в своих предположениях (монотонность seq в рамках TCP-сессии),
но различие порядка байт и состава нонса — технический долг: унификация
нонс-формата и эпохального механизма для пилотного контура отнесена к
future work.

**Направления развития.** Независимый аудит и формальная верификация
протокольного уровня; интеграция с механизмами постквантовой подписи
(FIPS 204/205) для аутентификации сторон без PSK; многопоточный канал с
окном в полёте; согласование нонс-схем; формальная модель анти-replay
окна при K = 4.

## 7. Заключение

Предложенный пилотный набор qnex-pqc демонстрирует работоспособную
постквантовую миграцию служебных каналов распределённых систем: гибридная схема
ML-KEM-768 + PSK выдерживает компрометацию любого одного компонента;
кадровый AEAD-канал с 64-битным анти-replay окном и транскрипт-связанными
ключами обеспечивает целостность и защиту от повторов; мультиканальная
маршрутизация K = 4 даёт ускорение 2.7–2.9× к одноканальной базовой линии
без потерь при отказе канала. Функциональные гейты (14/14 unit, 8/8 AKE,
TSan 0 findings, 4/4 e2e) и пилотные WAN-прогоны согласуются с
микробенчмарками: криптографическая составляющая не является узким местом
канала. Публикация кода и воспроизводимые артефакты (SBOM, PROVENANCE,
sha256-манифест) закладывают основу для аудита и дальнейшей стандартизации
контура.

## Список литературы

1. FIPS 203. Module-Lattice-Based Key-Encapsulation Mechanism Standard
   (ML-KEM). NIST, 2024.
2. FIPS 197. Advanced Encryption Standard (AES). NIST, 2001.
3. SP 800-38D. Recommendation for Block Cipher Modes of Operation:
   Galois/Counter Mode (GCM). NIST, 2007.
4. RFC 5869. HMAC-based Extract-and-Expand Key Derivation Function (HKDF).
   IETF, 2010.
5. NIST Post-Quantum Cryptography Standardization: FIPS 203/204/205,
   первый набор стандартов PQC. NIST, 13 августа 2024.

## Приложение А. Документация и лабораторные

- `docs/algorithms/ru/` — блочные алгоритмы с математическим обоснованием:
  - [`ml-kem-768-hybrid.md`](docs/algorithms/ru/ml-kem-768-hybrid.md) — ML-KEM-768 и гибридный KDF (ss ‖ PSK → HKDF);
  - [`aes-256-gcm-frame.md`](docs/algorithms/ru/aes-256-gcm-frame.md) — формат защищённого фрейма AES-256-GCM (AAD, nonce-схемы, тег);
  - [`anti-replay-window.md`](docs/algorithms/ru/anti-replay-window.md) — 64-битное скользящее окно анти-replay;
  - [`pxd-ake-transcript.md`](docs/algorithms/ru/pxd-ake-transcript.md) — взаимная AKE qnex-pxd, транскрипт, store-and-forward;
  - [`pqmux-routing.md`](docs/algorithms/ru/pqmux-routing.md) — мультиканальная маршрутизация K = 4, hash-цепочки, failover.
- `docs/labs/ru/` — 6 лабораторных работ по передаче данных между двумя клиентами:
  - [`lab-01-hybrid-key.md`](docs/labs/ru/lab-01-hybrid-key.md) — гибридное выделение ключа ML-KEM-768 + PSK между Алисой и Бобом;
  - [`lab-02-gcm-channel.md`](docs/labs/ru/lab-02-gcm-channel.md) — защищённый канал AES-256-GCM с анти-replay (8 сообщений по 4096 Б);
  - [`lab-03-pxd-spool.md`](docs/labs/ru/lab-03-pxd-spool.md) — store-and-forward через qnex-pxd: дисковый спул, шифрованные PING/PONG;
  - [`lab-04-pqcmux.md`](docs/labs/ru/lab-04-pqcmux.md) — мультиканальная маршрутизация qnex-pqcmux: failover без потерь;
  - [`lab-05-wan-emulation.md`](docs/labs/ru/lab-05-wan-emulation.md) — два клиента через «WAN»: эмуляция задержек/потерь, замеры против открытого baseline;
  - [`lab-06-file-transfer.md`](docs/labs/ru/lab-06-file-transfer.md) — интеграция PQC-канала с файловой передачей и контроль целостности SHA-256.
- `docs/evidence/` — логи пилотных прогонов 2026-12-11 (cert-test, WAN-замеры; санитизированы для публикации).
- `docs/QNEX-PQC-ASTRA-LINUX-SUBMISSION-RU.md` — контекст сертификационной подачи (Астра Linux, ru).

## Приложение Б. Сборка и тесты

Зависимости: C-компилятор (gcc/clang), для C++-теста — компилятор C++20,
файлы разработки OpenSSL 3.x (`libssl-dev` / `openssl-devel`, линковка
`-lcrypto`). **ML-KEM-768 требует OpenSSL ≥ 3.5**; на 3.0–3.4 библиотека
собирается (AEAD/anti-replay/HKDF работают), но KEM-точки возвращают
`-ENOSYS`, а KEM-тесты пропускаются.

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

Верифицированный лог сборки (podman, gcc 14.2 / OpenSSL 3.5) —
`docs/build-verification-2026-12-30.log`.

## Сообщения об ошибках / Bug reports

Найденный дефект присылайте письмом (тема: краткое описание; тело: версия/ветка
или коммит, шаги воспроизведения, ожидаемое/фактическое поведение, логи и
вывод самотестов):

- PQC (пост-квантовая криптография): **bugs_pqc@russa.org**
- SQUFS (кластерное хранилище): **bugs_squfs@russa.org**

Bug reports by email, please include: branch/commit, reproduction steps,
expected vs actual behavior, logs. You will not receive automated
confirmations; fixes land in this repository.

## Лицензия / License

Apache License 2.0, см. [LICENSE](LICENSE).
