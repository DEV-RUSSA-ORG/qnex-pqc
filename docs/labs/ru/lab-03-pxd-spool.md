# Лабораторная 03. Store-and-forward через qnex-pxd: дисковый спул и шифрованные PING/PONG

**Время:** ~40 мин. **Клиенты:** hub-server (хаб) и node-agent (узел);
узел дважды «падает» и поднимается.

## Цель

Продемонстрировать передачу приказов между двумя клиентами через
постоянный PQC-канал `qnex-pxd`: приказ, созданный на хабе при
недоступном узле, остаётся в дисковом спуле и доставляется после подъёма
узла; служебные PING/PONG и приказы/результаты передаются в зашифрованных
AEAD-кадрах; доставка подтверждается ACK.

## Материалы

- `build/qnex-pxd` (сборка из корневого `README.md`, п. 4).
- Рабочие каталоги: `reg/` (регистрация публичных ключей узлов),
  `exec/` (исходящие приказы и результаты), `spool/` (inbox/outbox узла).
- seed-файлы только сгенерированные: `openssl rand 32`.

## Теория

- Протокол AKE и спул: [`docs/algorithms/ru/pxd-ake-transcript.md`](../../algorithms/ru/pxd-ake-transcript.md)
  — взаимная инкапсуляция ML-KEM, привязка ключа к транскрипту 4580 байт,
  HMAC-подтверждения, store-and-forward.
- Формат канального сообщения: `seq(8,BE) ‖ clen(2,BE)` + AEAD `[type ‖ payload]`.

## Подготовка (один раз)

```sh
mkdir -p build reg exec spool
gcc -std=c11 -O2 -Wall -Isrc/cert src/pxd/qnex_pxd.c src/cert/qnex_pqc_cert.c \
    -o build/qnex-pxd -lcrypto -lpthread

openssl rand 32 > hub.seed
openssl rand 32 > node.seed

# Публичный ключ хаба и регистрация узла (c_id = 16 hex из SHA-256(ek))
./build/qnex-pxd pubkey hub.seed hub.ek                 # печатает id хаба
NID=$(./build/qnex-pxd pubkey node.seed node.ek)        # печатает id узла
echo "node id = $NID"
cp node.ek reg/$NID.ek
```

## Часть А. Обычный обмен (оба клиента онлайн)

```sh
# Терминал 1 (хаб):
./build/qnex-pxd hub-server 47200 hub.seed reg exec map.txt 2>&1 | tee lab-03-hub.log

# Терминал 2 (узел):
./build/qnex-pxd node-agent 127.0.0.1 47200 node.seed hub.ek spool 2>&1 | tee lab-03-node.log
```

В третьем терминале — клиент-оператор, «пишущий» приказ хабу:

```sh
# hostname узла — из PXD-NODE-START (или $(hostname))
echo 'o1 uname -sr' > exec/<hostname-узла>.cmd
sleep 4
cat exec/<hostname-узла>.res        # EXEC-RES <host> o1 rc=0 + вывод uname
```

Ожидается цепочка: `PXD-HUB-CMD-SENT` → `PXD-NODE-RES-SENT` → `PXD-HUB-RES`.

## Часть Б. Store-and-forward (узел офлайн)

```sh
# Остановить узел (Ctrl+C в терминале 2), убедиться: lsof -i :47200 показывает
# только слушающий сокет хаба.

# Положить приказ в спул хаба:
echo 'o2 echo delivered-after-reboot' > exec/<hostname-узла>.cmd

# Поднять узел заново (терминал 2):
./build/qnex-pxd node-agent 127.0.0.1 47200 node.seed hub.ek spool 2>&1 | tee -a lab-03-node.log

sleep 5
cat exec/<hostname-узла>.res
```

Ожидается: файл `.cmd` не был потерян, после `PXD-NODE-ONLINE` хаб отправил
`PXD-HUB-CMD-SENT`, узел исполнил и ответил, результат дописан в `.res`.

## Часть В. Шифрованные PING/PONG

В логах узла и хаба периодически (каждые ~10 с) идёт обмен; проверка, что
по проводу служебный трафик зашифрован:

```sh
# при запущенной паре:
sudo tcpdump -i lo -A -c 20 port 47200 | tee lab-03-sniff.log
# в захвате не должно быть читаемых строк hostname/приказов
```

## Ожидаемый вывод (фрагменты)

```
PXD-HUB-READY port=47200 exec=exec
PXD-HUB-ONLINE id=……………… host=…… slot=0
PXD-HUB-CMD-SENT host=…… bytes=12
PXD-HUB-RES host=…… id=o1 bytes=…

PXD-NODE-START id=……………… host=…… hub=127.0.0.1:47200
PXD-NODE-ONLINE id=……………… host=……
PXD-NODE-RES-SENT bytes=…
PXD-NODE-DISCONNECTED id=……………… retry_in=1s   ← после остановки
```

После store-and-forward приказ `o2` появляется в `exec/<host>.res` с
`rc=0` и строкой `delivered-after-reboot`.

## Контрольные вопросы

1. Чем структура спула на хабе (`.cmd` → `.cmd.sent` → ACK) обеспечивает
   «не потерять приказ», но «не исполнить дважды»?
2. Как транскрипт AKE (`"QNPX"‖c_id‖s_id‖ek_N‖ek_H‖ct_N‖ct_H`) защищает от
   MITM, заменяющего публичный ключ узла на свой?
3. Зачем в AKE нужны **две** инкапсуляции (узел→хаб и хаб→узел) вместо одной?
   Что входит в `ikm`?
4. Что произойдёт, если узел пришлёт hostname, отличающийся от записи в
   `map.txt` для своего `c_id`? Найдите ветку в `hub_server`.

## Что сдаётся

- `lab-03-hub.log`, `lab-03-node.log` с помеченными строками
  `PXD-HUB-ONLINE`, `PXD-HUB-CMD-SENT`, `PXD-HUB-RES`, `PXD-NODE-RES-SENT`.
- Вывод `cat exec/<host>.res` для приказов `o1` и `o2` (доказательство
  доставки после рестарта узла).
- `lab-03-sniff.log` (часть В) или аргументированный отказ от захвата.
- Ответы на контрольные вопросы.

## Очистка

```sh
pkill -f qnex-pxd; rm -f hub.seed node.seed hub.ek node.ek map.txt
rm -rf reg exec spool
```
