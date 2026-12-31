# Лабораторная 05. Два клиента через «WAN»: эмуляция задержек/потерь, замеры против открытого baseline

**Время:** ~40 мин. **Клиенты:** сервер и клиент пилотного демона.
**Требование:** `tc` (`iproute2`) с правами root для варианта А; без root —
вариант Б (двухузловая эмуляция задержкой подъёма канала).

## Цель

Измерить стоимость PQC-канала (рукопожатие ML-KEM-768 + AES-256-GCM кадры)
в условиях канала с задержкой 100 мс, потерями 3–5 % и реордерингом,
и сравнить throughput/latency с открытым baseline (netcat + dd).

## Материалы

- `build/qnex-pqc-pilot`, `psk.bin` (`openssl rand 32`).
- Вариант А: `sudo tc qdisc add dev lo root netem …` (виртуальный WAN на
  loopback-интерфейсе).
- Вариант Б (без root): два хоста `10.0.0.10` / `10.0.0.20` (VM/podman) с
  теми же командами.
- baseline: `nc` (netcat-openbsd) или `ncat`.

## Теория

- [`docs/algorithms/ru/ml-kem-768-hybrid.md`](../../algorithms/ru/ml-kem-768-hybrid.md)
  — стоимость keygen/encap/decap (lab-01) и её вклад в `hs_ms`.
- [`docs/algorithms/ru/aes-256-gcm-frame.md`](../../algorithms/ru/aes-256-gcm-frame.md)
  — служебные 26 байт на кадр (hdr 10 + tag 16).
- [`docs/algorithms/ru/anti-replay-window.md`](../../algorithms/ru/anti-replay-window.md)
  — почему канал переживает реордеринг без дублирования доставки.

## Порядок выполнения

### Вариант А: netem на loopback (нужен root)

```sh
# Эмуляция WAN на lo: RTT ~100 мс, потери 4 %, реордеринг 10 %
sudo tc qdisc add dev lo root netem delay 50ms 10ms loss 4% reorder 10% 25%

# Замер PQC-канала (10 секунд, кадры 4096 B):
./build/qnex-pqc-pilot server 47100 psk.bin 2>&1 | tee lab-05-pqc-server.log &
sleep 1
./build/qnex-pqc-pilot client 127.0.0.1 47100 psk.bin 10 4096 2>&1 | tee lab-05-pqc-client.log
# Дождаться SERVER-DONE, затем:

# Baseline: тот же объём по открытому TCP (нет шифрования, тот же netem):
nc -l 127.0.0.1 47101 > /dev/null &
NC_PID=$!
dd if=/dev/zero bs=4096 count=20000 | nc 127.0.0.1 47101
wait $NC_PID

sudo tc qdisc del dev lo root   # вернуть lo в исходное состояние
```

### Вариант Б: два хоста

На `10.0.0.10`: `qnex-pqc-pilot server 47100 psk.bin`; на `10.0.0.20`:
`client 10.0.0.10 47100 psk.bin 30 4096`. При необходимости netem ставится
на egress-интерфейс одного из хостов тем же `tc netem`.

## Ожидаемый вывод

PQC-канал (фрагменты):

```
SERVER-HS-OK ms=…                    ← заметно выросло: ~RTT + encap/decap
SERVER-DONE frames=… bad_tag=1 replay=1 …

CLIENT-RESULT host=… frame=4096 sec=10 … mbps=… rtt_avg_us=… rtt_p95_us=…
errors=0 injected_neg=2
CLIENT-OK
```

Baseline (dd):

```
20000+0 records in …
… bytes … copied, … s, … MB/s
```

Признаки успеха: `errors=0` при потерях/реордеринге — TLS-подобный
поток TCP пережил netem; `bad_tag=1 replay=1` — негативные контроли
сработали и через WAN.

## Анализ (обязательная часть отчёта)

1. **Рукопожатие:** `hs_ms` ≈ 1 RTT + encap/decap (из lab-01, мкс-уровень).
   Вычислите ожидание `hs_ms` из замеренного RTT и сравните с фактом.
2. **Throughput:** при RTT 100 мс и кадре 4096 B предел канала
   ≈ `4096·8 / RTT` бит/с при поочерёдном обмене (echo). Сравните с
   `mbps` из `CLIENT-RESULT` и с baseline.
3. **Служебные издержки:** 26 байт на 4096-байтный кадр ≈ 0.63 %; оцените,
   какой кадр выгоднее при данном RTT.
4. Вывод: при каких RTT выигрыш от укрупнения кадра перекрывает рост
   издержек retransmission при потерях.

## Контрольные вопросы

1. Почему при echo-режиме throughput упирается в RTT, а не в
   производительность AES-256-GCM (см. `gbit_s` из lab-01)?
2. Потери 4 % на уровне netem — это потери TCP-потока. Почему PQC-канал
   не требует повторной верификации ключа после потери SYN/кадра?
3. Что изменится в `CLIENT-RESULT` при увеличении `frame_len` до 8192 и
   почему `mbps` вырастет при той же потере пакетов?
4. Какой компонент рукопожатия (keygen, encap, decap, KDF) доминирует в
   `hs_ms` и почему это важно для коротких сессий?

## Что сдаётся

- `lab-05-pqc-server.log`, `lab-05-pqc-client.log`, вывод dd (baseline).
- Таблица: PQC vs baseline (mbps, rtt_avg), с указанием параметров netem.
- Пункты 1–4 из «Анализ» и ответы на контрольные вопросы.

## Очистка

```sh
sudo tc qdisc del dev lo root 2>/dev/null; pkill -f qnex-pqc-pilot; rm -f psk.bin
```
