# Лабораторная 01. Гибридное выделение ключа ML-KEM-768 + PSK между двумя клиентами

**Время:** ~20 мин. **Клиенты:** Алиса и Боб (два процесса на одном хосте,
`127.0.0.1`; в двух-VM-варианте — `10.0.0.10` и `10.0.0.20`).

## Цель

Проверить, что два клиента, не имеющие до этого общих секретов, вырабатывают
**одинаковый** 32-байтовый сессионный ключ по гибридной схеме
ML-KEM-768 (общий секрет `ss`) + PSK через детерминированный KDF, и измерить
стоимость каждой фазы (keygen / encapsulate / decapsulate / GCM).

## Материалы

- Собранный пилотный демон `build/qnex-pqc-pilot` (сборка — из корневого
  `README.md`, режимы `selftest` и `micro`).
- OpenSSL 3.5+ (проверка: `openssl version` ≥ 3.5).
- PSK-файл, сгенерированный на месте: `openssl rand 32 > psk.bin`.

## Теория

- Гибридный KDF: [`docs/algorithms/ru/ml-kem-768-hybrid.md`](../../algorithms/ru/ml-kem-768-hybrid.md)
  (ML-KEM-768: `q = 3329`, `n = 256`, `k = 3`; ek 1184 B, dk 2400 B, ct 1088 B, ss 32 B).
- Размеры ключей и формат кадра: [`docs/algorithms/ru/aes-256-gcm-frame.md`](../../algorithms/ru/aes-256-gcm-frame.md).

Гибрид означает: сессионный ключ `K = KDF(psk ‖ ss)` зависит от **обоих**
компонентов. Компрометация любого одного (например, будущая пост-квантовая
атака на ML-KEM) не вскрывает сессию, пока секретен второй.

## Порядок выполнения

```sh
mkdir -p build
gcc -O2 -Wall src/cert/qnex_pqc_pilot.c -o build/qnex-pqc-pilot -lcrypto -lpthread

# 0. Проверка окружения: ML-KEM доступен в провайдере OpenSSL
./build/qnex-pqc-pilot selftest
openssl rand 32 > psk.bin        # PSK генерируем, не храним в репозитории

# 1. Selftest: encap/decap round-trip, ss совпадает (memcmp в коде)
./build/qnex-pqc-pilot selftest

# 2. Micro-бенч: 500 итераций keygen/encap/decap + GCM seal/open 4 КиБ
./build/qnex-pqc-pilot micro 500
```

Двухпроцессная проверка совпадения сессионного ключа (Алиса = клиент,
Боб = сервер):

```sh
# Терминал 1 (Боб):
./build/qnex-pqc-pilot server 47100 psk.bin

# Терминал 2 (Алиса):
./build/qnex-pqc-pilot client 127.0.0.1 47100 psk.bin 1 4096
```

Во время рукопожатия Алиса генерирует пару (ek, dk), отправляет `ek` (1184 B),
Боб инкапсулирует и возвращает `ct` (1088 B), Алиса декапсулирует; обе
стороны вычисляют `sess = SHA-256("QNXL-PQC-HYBRID-v1" ‖ psk ‖ ss)`.
Успешный обмен кадрами (echo 4096 B) доказывает побайтовое совпадение
сессионных ключей — иначе верификация GCM-тега на каждом кадре дала бы
`errors > 0`.

```sh
# 3. Убрать PSK после лабы
rm -f psk.bin
```

## Ожидаемый вывод

```
SELFTEST-OK mlkem768+aes256gcm

MICRO ML-KEM-768 keygen   n=500 avg_us=…  p50_us=…  p95_us=…  p99_us=…
MICRO ML-KEM-768 encap    n=500 avg_us=…  …
MICRO ML-KEM-768 decap    n=500 avg_us=…  …
MICRO AES-256-GCM 4K s+o  n=5000 avg_us=… … gbit_s=…
MICRO-OK
```

Двухпроцессный прогон (фрагменты):

```
PILOT-SERVER-READY port=47100
SERVER-HS-OK ms=…
SERVER-DONE frames=… bytes=… bad_tag=0 replay=0 …

CLIENT-RESULT host=127.0.0.1 frame=4096 sec=1 tcp_ms=… hs_ms=… frames=…
bytes=… mbps=… … errors=0 injected_neg=2
CLIENT-OK
```

Ключевые признаки успеха: `bad_tag=0`, `replay=0`, `errors=0` — сессионные
ключи обеих сторон побайтово совпали.

## Контрольные вопросы

1. Почему `errors=0` в прогоне доказывает равенство сессионных ключей
   Алисы и Боба, хотя `sess` напрямую не выводится в лог?
2. Какой размер у публичного ключа, секретного ключа и криптограммы
   ML-KEM-768 и как они связаны с параметром `k = 3`?
3. Что даёт добавление PSK к `ss` — приведите сценарий, где схема без PSK
   уже скомпрометирована, а гибридная — нет.
4. Почему `micro` выполняет `decap` и сравнивает `ss1 == ss2` через
   `memcmp`, а не доверяет коду возврата OpenSSL?

## Что сдаётся

- Лог `lab-01-micro.log` (полный вывод `micro 500`).
- Логи `lab-01-server.log` / `lab-01-client.log` с пометкой
  `bad_tag=0 replay=0 errors=0`.
- Ответы на контрольные вопросы (полстраницы на вопрос).
