# Методология пост-квантовой криптографической защиты состояний в целевой ОС и путь к сертификации в контуре Astra Linux

**Документ:** QNEX-PQC-ASTRA-SUBMISSION-001  
**Редакция:** 1.0  
**Дата:** 2026-12-11  
**Язык:** русский (нормативные термины приведены также на английском)  
**Автор:** Субботин Максим Евгеньевич, разработчик пост-квантового контура  
**Адресат:** ГК «Астра» / ООО «РусБИТех-Астра» — архитекторам ОС Astra Linux, отделам криптографии, информационной безопасности и сертификации  
**Статус сведений:** техническая демонстрация работающего прототипа и результатов измерений. Документ не содержит секретов, приватных ключей, паролей и сведений, составляющих государственную тайну. Все приведённые числовые результаты получены на реальных узлах и подтверждены сырыми журналами с хэшами SHA-256 (раздел 10).

---

> **Примечание к публикации (2026-12-30):** внутренние имена хостов и адреса заменены
> псевдонимами (`gpu-node`, `hub-node`) и адресами из диапазонов RFC 5737
> (192.0.2.0/24, 198.51.100.0/24). Содержательные результаты не изменены.

---

## 1. Резюме

В **целевой ОС** реализован и экспериментально проверен сквозной механизм защиты передачи состояний между физическими и виртуальными узлами на основе **гибридной пост-квантовой криптографии**:

- **ML-KEM-768** (FIPS 203, модульные решётки, параметр \(k=3\)) — для выработки общего секрета, устойчивого к атакам с использованием квантового компьютера (включая сценарий *harvest now, decrypt later* — «записать трафик сейчас, расшифровать позже»);
- **гибридный ключевой контур** с предварительно распределённым ключом (PSK) и доменно-разделённым KDF (`SHA-256` в production v1; `HKDF-SHA256` с привязкой к транскрипту и эпохе в сертификационном профиле v2) — стойкость сессии сохраняется, пока секретен **хотя бы один** из двух независимых компонентов;
- **AES-256-GCM** (NIST SP 800-38D, 96-битный nonce, 128-битный тег) — аутентифицированное шифрование кадров и 4-КиБ страниц состояния;
- **64-битное скользящее окно anti-replay** (по мотивам RFC 6479) и двухслойное **onion-шифрование (E2E + hop)** для транзитных цепочек узлов A→B→C;
- **трёхступенчатый автоматический механизм регистрации и «простукивания»** (ICMP Enrollment `QNEN`/`QNER` → HMAC Port-Knocking → PQC-сессия с маяком `ALIVE`), позволяющий клонированной виртуальной машине или новому серверу автоматически идентифицироваться, открыть себе узкий доступ в межсетевом экране и поднять защищённый канал без ручной раздачи ключей и без постоянно открытых портов управления.

Реализация существует на двух уровнях:
1. **Пользовательское пространство (production-контур, C11, OpenSSL 3.5+):** `qnex_pqc.c`, `qnex_tunnel.c` (L3 TUN), `qnex_link.c` (L2 `AF_PACKET`, HMAC-владение, knock/ALIVE/EXEC), `qnex_enroll.c` + `qnex-enrolld.c`.
2. **Модуль ядра Linux `6.18.67-qnex+` (`drivers/qnex/kem/`, `qnexkem`):** `qnex_kem.c` (ML-KEM-768), `qnex_seal.c` (шифрование 4-КиБ страниц через ядерный Crypto API `gcm(aes)`), `qnex_onion.c` (E2E+hop). В соответствии с актуальной политикой целевой ОС по умолчанию ML-KEM исполняется в пользовательской службе; ядерный профиль рассматривается как оптимизация горячего пути после отдельного анализа угроз.

**Ключевые подтверждённые результаты (без экстраполяции):**
- Батарея ядерных гейтов **I-31…I-42: 12/12 PASS** (QEMU, ядро `6.18.67-qnex+`): VM↔VM **500/500** состояний, транзитная цепочка из трёх VM **100/100/100**, отбраковка повторов и подменённых тегов.
- Сетевые испытания **R04: 3000/3000** обменов (0 сбоев) в условиях `netem`: потери 3–5 %, задержка 100–200 мс, реордеринг 10 %.
- **Пилот между узлами распределённого контура (2026-12-11)** `hub-node` (Debian 13, OpenSSL 3.5.10, 1 vCPU) ↔ `gpu-node` (32 CPU, AES-NI, статическая сборка OpenSSL 3.5): **0 ошибок** в 4 прогонах через живой PQC-туннель `192.0.2.0/30` и WG; рукопожатие ML-KEM-768 через WAN — **26.0–28.4 мс**; RTT p99 под 99 %-ной CPU-нагрузкой сервера — **30.6 мс** (против 31.4 мс в простое); повтор кадра и битовый флип тега отбракованы в **каждом** прогоне (`replay=1`, `bad_tag=1`).
- Сертификационный модуль `qnex_pqc_cert` (C11 + C++20 RAII/`std::span`): сборка с `-Wall -Wextra -Werror -pedantic`, **14/14 модульных проверок PASS**, включая неявное отклонение повреждённого шифртекста по FIPS 203, чистота под AddressSanitizer/UBSan.
- Отечественные примитивы уже верифицированы в ядре на официальных векторах: **Кузнечик** (ГОСТ Р 34.12-2015, I-17), **Магма** (ГОСТ Р 34.12-2015, I-18, `TC26ParamSetZ`), **Стрибог-512/256** (ГОСТ Р 34.11-2012, I-19).

**Принципиальная позиция по сертификации в РФ:** ML-KEM — стандарт NIST, а не ГОСТ; он **не заменяет** сертифицированные ФСБ России СКЗИ и не даёт сам по себе права обработки государственной тайны. Архитектура целевой ОС строится на **криптографической гибкости (crypto-agility)**: PQC-слой встраивается как гибридный надстройкой над сертифицированными отечественными примитивами (Кузнечик/MGM, Стрибог, ГОСТ Р 34.10-2012) и сертифицированными СКЗИ (классы КС1–КС3, КВ, КА), что позволяет пройти путь от коммерческого/КИИ-контура на **Astra Linux Special Edition** до контура государственной тайны без переписывания транспортной и прикладной логики.

---

## 2. Методология пост-квантовой защиты целевой ОС

### 2.1. Модель угроз

Проектируемый контур защищает передачу состояний (дескрипторы страниц, снимки памяти, координаты состояния, служебные команды) между узлами и решает следующие угрозы:

| Угроза | Механизм противодействия в целевой ОС |
|---|---|
| **HNDL («записать сейчас — расшифровать квантовым ПК позже»)** против классического Диффи–Хеллмана (X25519, ECDH, RSA) | Эфемерный **ML-KEM-768** (FIPS 203): пассивная запись `ek` (1184 B) и `ct` (1088 B) не раскрывает 32-байтный общий секрет на классическом или квантовом компьютере при текущих оценках стойкости категории 3 NIST |
| Компрометация PSK (утечка общего ключа образа/конфигурации) | Гибридный KDF: компрометация PSK без компрометации эфемерного ML-KEM не раскрывает прошлые и текущие сессии (forward secrecy от эфемерной пары) |
| Будущий криптоанализ решётчатых схем | Гибридный KDF с PSK: при сохранении секретности PSK сессия остаётся стойкой даже при гипотетическом взломе ML-KEM |
| Активный MITM, подмена битов, вставка команд | AEAD **AES-256-GCM** (128-битный тег) на каждом кадре; в профиле v2 — аутентификация заголовка как **AAD**; привязка KDF к транскрипту рукопожатия |
| Повтор кадров (replay), переупорядочивание, откат состояния | 64-битное скользящее окно по монотонному `seq` + эпохи/поколения объектов; отклонение дублей и устаревших эпох |
| Компрометация промежуточного ретранслятора B в цепочке A→B→C | Двухслойное **onion-шифрование**: узел B снимает только hop-слой (A–B) и видит лишь E2E-шифртекст пары (A–C) |
| Сканирование портов управления, подбор ключей, DoS на listener | **HMAC Port-Knocking** перед открытием доступа к порту `:47005` (TTL 60 с в nftables) + Enrollment по ICMP без открытых входящих портов на узле |
| Клонирование VM из одного образа | Автоматическая регистрация по **HWID** = `SHA-256(diskSN ‖ MAC ‖ timestamp)` с выдачей идемпотентного `Installation ID` |
| Нарушение жёстких дедлайнов при криптографической нагрузке | Вынос ML-KEM из горячего пути кадра (только handshake/rekey), preallocated-буферы без `malloc` на пути кадра, RT-планирование и изоляция помех (см. п. 2.5 и раздел 6) |

### 2.2. Трёхуровневая модель транспорта состояний

Целевая ОС разделяет стоимость и требования к защите по трём уровням (спецификация Э5 v1.1–v1.3, домен `LVL_D5`):

1. **L0 — внутриузловой обмен (intra-node):** передача дескрипторов через SPSC/MPMC-очереди общей памяти без криптографического оверхеда на кадр. Целостность обеспечивается единственным владельцем (A3), поколениями/эпохами (защита от ABA), квотами (A4) и обязательной очисткой при отзыве (`wipe`: revoke → zeroize → confirm, гейт I-27).
2. **L1 — межузловой обмен (inter-node):** при адресации назначения на другом узле выполняется сериализация состояния и **AEAD-seal** ключом сессии, выработанным через ML-KEM-768. Для многошаговых маршрутов применяется onion-кадр (E2E + hop).
3. **L2 — процессный API:** единый вызов `push(destination, page)` через `/dev/qnex` (ioctl UAPI) либо прозрачный сетевой интерфейс TUN/TAP (`qnex0`…`qnexN`). Прикладная программа не реализует криптографию сама: защита встроена в транспортный слой ОС.

### 2.3. Композиция криптографических примитивов (фактический код)

| Примитив | Стандарт / источник | Параметры | Где реализовано и проверено |
|---|---|---|---|
| KEM | **ML-KEM-768** (FIPS 203, август 2024) | `ek = 1184 B`, `dk = 2400 B`, `ct = 1088 B`, `ss = 32 B` | Userspace: OpenSSL EVP `ML-KEM-768` (`qnex_pqc.c`, `qnex_pqc_cert.c`); Kernel: reference `pq-crystals` (public domain), `drivers/qnex/kem/mlkem_ref/` (I-31) |
| Гибридный KDF (production v1) | SHA-256 (FIPS 180-4) | `sess = SHA-256("QNXL-PQC-HYBRID-v1" ‖ psk ‖ ss)` | `qnex_pqc.c: derive_session()`; проверено в `qnex_tunnel` / `qnex_link listenp` |
| Гибридный KDF (сертификационный v2) | **HKDF-SHA256** (RFC 5869) | `salt = SHA-256("QNEX-PQC-HYBRID-v2" ‖ transcript)`, `ikm = psk(32) ‖ ss(32)`, `info = "qnex/session/v2" ‖ epoch_be32` | `qnex_pqc_cert.c: qnex_hybrid_kdf()`; тест `wrong-psk-hybrid-binding-rejected` |
| AEAD (production v1) | **AES-256-GCM** (NIST SP 800-38D) | Ключ 32 B, nonce 12 B (случайный из CSPRNG в `qnex_tunnel`; `seq` в пилоте), тег 16 B | `qnex_tunnel.c`, ядро `crypto_alloc_aead("gcm(aes)")` (I-32) |
| AEAD (сертификационный v2) | **AES-256-GCM + AAD** | `nonce = epoch_be32 ‖ seq_be64` (детерминированный, исключает повторное использование nonce); `AAD = nonce ‖ len_be16` | `qnex_pqc_cert.c: qnex_aead_seal/open()`; тесты битфлипа тега и replay |
| Anti-replay | Скользящее окно 64 (RFC 6479) | `last_seq` + 64-битная битовая маска; `diff ≥ 64` или повторный бит → отказ | `qnex_replay_accept()`, ядерный гейт I-35, I-39 |
| Onion E2E + hop | Двойной AEAD | `hop = Seal(ss_AB, Seal(ss_AC, page))`; B снимает только `ss_AB` | Ядро `qnex_onion.c` (I-37…I-42), `/qnex/qnex-onion-demo` |
| Отечественный симметричный шифр | **ГОСТ Р 34.12-2015** («Кузнечик», «Магма») | 128-битный блок, ключ 256 B; S-box Магмы — `TC26ParamSetZ` | Ядерные KAT-гейты I-17, I-18; сверка байт-в-байт с `gostcrypto` |
| Отечественный хэш | **ГОСТ Р 34.11-2012** («Стрибог») | 512 и 256 бит | Ядерный KAT-гейт I-19 |

### 2.4. Почему гибридная композиция — рациональный выбор

Для консервативной оценки стойкости рассмотрим вывод ключа \(K = \operatorname{KDF}(PSK \,\|\, SS_{\mathrm{MLKEM}})\) с доменным разделением и привязкой к транскрипту \(T\):

\[
K = \operatorname{HKDF}_{\text{SHA-256}}\big(
  salt = H(\text{"QNEX-PQC-HYBRID-v2"} \,\|\, T),\;
  ikm = PSK \,\|\, SS,\;
  info = \text{"qnex/session/v2"} \,\|\, epoch
\big).
\]

При модели независимости входов и стойкости SHA-256/HKDF как PRF:

\[
\mathbf{Adv}^{\mathrm{session}}_{\mathcal{A}}
\;\lesssim\;
\min\!\Big(
  \mathbf{Adv}^{\mathrm{KEM}}_{\mathcal{A}}(\lambda_{\mathrm{ML-KEM}}),\;
  \mathbf{Adv}^{\mathrm{PRF/PSK}}_{\mathcal{A}}(256)
\Big)
\;+\;
\mathbf{Adv}^{\mathrm{Hash/KDF}}_{\mathcal{A}}.
\]

Практический смысл для ОС общего назначения и КИИ:
1. **Переходный период безопасен.** Классический ECDH/X25519 уже уязвим для *harvest now, decrypt later* (алгоритм Шора), а чисто пост-квантовый алгоритм имеет сравнительно короткую историю криптоанализа. Композиция двух независимых механизмов не уменьшает стойкость ниже стойкости более сильного из них.
2. **Дешевизна относительно сети.** Стоимость ML-KEM-768 (~60–80 мкс CPU на операцию, см. раздел 6) на два порядка меньше типичного WAN RTT (~23 мс) и амортизируется на тысячи кадров сессии.
3. **Crypto-agility без смены кадра.** Замена или добавление отечественного KEM/ЭП (по мере утверждения стандартов ТК 26 / ФСБ) и замена AES-GCM на «Кузнечик-MGM» затрагивают только провайдер примитивов, не меняя формат дескрипторов, очереди и прикладной API.

### 2.5. Жёсткое реальное время (Hard RT) как сквозной инвариант

По спецификации `LVL_D0`/`LVL_D1` ред. 1.1 от 2026-12-11 **целевая ОС всегда является операционной системой жёсткого реального времени**; не-RT режимы и fallback запрещены. Для криптографической подсистемы это означает:

- на пути обработки кадра **запрещены** неограниченные аллокации (`malloc` в userspace RT-пути; `GFP_KERNEL`-аллокации в горячем цикле ядра заменяются предвыделенными пулами);
- ML-KEM keygen/encap/decap выполняются **вне горячего пути кадра** (в момент установления сессии или плановой смены эпохи ключа);
- для гарантированного выполнения дедлайнов необходимо доказательство \(WCRT_a \le D_a\) с учётом помех от прерываний, драйверов и блокировок (наш замер на 1-vCPU узле в разделе 6.3 прямо показывает скачок p99 до ~4.1 мс при вытеснении обычным CFS-планировщиком — что подтверждает необходимость RT-изоляции и приоритетов, а не только наличия `PREEMPT_RT` в конфигурации).

---

## 3. Механизм автоматического «простукивания», регистрации и поддержания связи

В целевой ОС «простукивание» не является самодельной заменой криптографии: это **трёхступенчатый протокол снижения поверхности атаки и автоматического ввода узла в строй**, в котором каждая ступень имеет строгое криптографическое назначение.

### 3.1. Ступень 0 — Первичная регистрация (Enrollment по ICMP `QNEN`/`QNER`)

Файлы: `qnex_enroll.c` (узел), `qnex-enrolld.c` (hub, systemd `qnex-enrolld.service`, `CAP_NET_RAW`). Спецификация: `tasks/ENROLL.md` (v1, гейт E2E пройден 2026-12-06, в том числе сценарий «клон VM из единого образа сам регистрируется»).

1. При первой загрузке (отсутствует `/etc/qnex/enroll.id`) узел формирует `HWID = SHA-256(diskSN ‖ MAC ‖ ts)` с деградацией источника серийного номера: NVMe → ATA/SCSI sysfs → DMI UUID → `machine-id`.
2. Узел выполняет **однонаправленную encapsulation ML-KEM-768** к встроенному в образ публичному ключу hub (`hub-enroll.pub`, 1184 B; приватный ключ находится только на hub): получает `ct` (1088 B) и `ss` (32 B).
3. Ключ шифрования блока регистрации: `gkey = SHA-256(ss ‖ "qnex-enroll-v1")`.
4. Открытый блок (110 B): `HWID(32) ‖ MAC(6) ‖ ts_be64(8) ‖ hostname(32) ‖ HMAC-SHA256(image_psk, первые 46 B)(32)`. Блок шифруется `AES-256-GCM` со случайным 96-битным nonce и тегом 16 B.
5. Датаграмма помещается в **ICMP Echo Request** на hub: `"QNEN"(4) ‖ ver=1(1) ‖ ct(1088) ‖ nonce(12) ‖ block(126)` — суммарно **1231 байт < MTU 1500** (без IP-фрагментации). До 3 попыток с таймаутом 5 с.
6. Hub дешифрует блок своим приватным ML-KEM-ключом, проверяет GCM-тег, `HMAC-SHA256(image_psk)`, свежесть метки времени \(|now - ts| \le 300\) с и кэш повторов nonce (1024 записи).
7. Операция **идемпотентна**: для известного `HWID` возвращается тот же `Installation ID = hex(SHA-256(HWID ‖ ts)[0:8])`; для нового — создаётся запись реестра. Ответ идёт в **ICMP Echo Reply** с магией `"QNER"(4) ‖ ver(1) ‖ ID(16 ascii hex)` (21 B), что отличает его от отражённого ядром Echo Request.

**Зачем ICMP, а не открытый TCP-порт регистрации:** свежеразвёрнутый сервер или гостевая VM за NAT/фильтрующим шлюзом не имеет открытых входящих портов и DNS-имени. ICMP Echo проходит там, где закрыты все сервисные порты, а пост-квантовое шифрование тела запроса скрывает `HWID`, MAC и hostname от пассивного наблюдателя.

### 3.2. Ступень 1 — HMAC Port-Knocking (скрытие операционного listener)

Файлы: `qnex_link.c` (`knock` / `knockd`), systemd `qnex-knockd.service` на hub.

1. Операционный порт PQC-шины `:47005` (`qnex_link listenp`) закрыт политикой `nftables` `policy drop` для всех адресов, кроме динамического набора `inet filter knock_allowed`.
2. Узел устанавливает короткое TCP-соединение на порт `:60000` (`knockd`) и отправляет ровно 32 байта: `HMAC-SHA256(key, "qnex-knock-v1")`.
3. `knockd` сверяет токен и добавляет IP отправителя в набор: `nft add element inet filter knock_allowed { <IP> timeout 60s }`.
4. Неверный токен не открывает порт и логируется как `LINK-KNOCK-BAD`. Внешний сканер портов видит полностью закрытый (`DROP`) операционный порт.

*Замечание для сертификационного профиля v2:* в v1 токен `HMAC(key, "qnex-knock-v1")` статичен для данного ключа (повторяем в пределах окна компрометации ключа). В v2 предусмотрено включение в HMAC метки времени/счётчика и nonce hub (challenge-response), а также UDP-вариант стука вместо ICMP-блока ~1.2 КБ, заметного для IDS.

### 3.3. Ступень 2 — PQC-рукопожатие, маяк `ALIVE` и восстановление сессии

После открытия доступа узел инициирует полноценное PQC-рукопожатие (`QHND`, см. листинг §7.2) и в установленной сессии передаёт кадр:

```text
ALIVE <hostname> seq=<unix_ts> t=<uptime_sec>
```

Кадр аутентифицируется `HMAC-SHA256(session_key, payload)` (а в L3-туннеле дополнительно зашифрован AES-256-GCM). Hub может в ответ передать `EXEC <id> <cmd>`, на который узел возвращает `EXEC-RES <hostname> <id> <rc> <output>` в той же защищённой сессии. Цикл вызывается из `init` каждые **45 секунд**.

Для постоянных L3-туннелей (`qnex_tunnel`):
- клиент при потере TCP-соединения автоматически повторяет подключение через **5 секунд** (`TUN-SESSION-DOWN reconnect=5s`), выполняя **новое эфемерное ML-KEM-рукопожатие** (новый ключ сессии);
- сервер последовательно принимает соединения и при сбое рукопожатия (`TUN-PQC-HS-FAIL`) закрывает сокет без перехода в открытый режим (**fail-closed**);
- на стороне `qnex_link listenp` установлены `SO_RCVTIMEO`/`SO_SNDTIMEO` = 25 с и `SO_KEEPALIVE` против полуоткрытых соединений (IB-002), а дочерние процессы соединений автоматически очищаются (`SIGCHLD → SIG_IGN`).

### 3.4. Почему это эффективно для хостов и гостевых виртуальных сред

| Критерий | Классический WireGuard / IPsec | SSH reverse-туннели | **целевая ОС (Knock + PQC + Beacon)** |
|---|---|---|---|
| Пост-квантовая стойкость обмена ключами | В стандартном WG — нет (Curve25519); IPsec требует отдельного профиля RFC 9370 | Зависит от сборки OpenSSH; часто классический ECDH | **Встроена по умолчанию** (ML-KEM-768 + PSK, OpenSSL 3.5+) |
| Ручная раздача ключей на каждый клон VM | Нужны пиры, pubkey, AllowedIPs | Нужны `authorized_keys`, known_hosts | **Автоматический Enrollment** по HWID + идемпотентный ID |
| Поверхность атаки на периметре | UDP-порт слушает всегда | TCP :22 открыт всегда | **Stealth-listener** за HMAC-knock (TTL 60 с) |
| Работа через строгий NAT/фильтры | UDP часто режется/флапает | Требует открытого TCP :22 | ICMP enrollment + TCP-туннель + 45-с маяк с автореконнектом |
| Передача прав владения состоянием | Нет (только IP-пакеты) | Нет (байтовый поток/Shell) | **Семантика владения** (A3, эпохи, квоты, wipe) поверх канала |
| Стоимость handshake на CPU | ~50–100 мкс (X25519) | ~1–5 мс (KEX + подписи) | **~60–150 мкс** на ML-KEM-768 (см. раздел 6) |
| Прозрачность для RT-ОС и zero-copy | Внешний сетевой стек | Внешний процесс | Интеграция с `rt_core` / `/dev/qnex` и TUN/TAP |

---

## 4. Архитектура реализации и интеграция с Astra Linux

### 4.1. Компоненты и форматы кадров

**1. Userspace L3-туннель (`qnex_tunnel.c`, C11, pthreads):**
- TUN-интерфейс `IFF_TUN | IFF_NO_PI`, `MTU = 1400`, `TCP_NODELAY`;
- два потока на сессию: `tun_to_sock` (чтение IP-пакета → 12 B nonce → AES-256-GCM → запись в TCP) и `sock_to_tun` (чтение заголовка `[u16 len][12B nonce][ct+tag16]`, проверка тега, запись в TUN);
- кадр: `[u16 len][12B nonce][ciphertext(len)][16B GCM tag]`.

**2. Шина состояний (`qnex_link.c`, C11):**
- кадр `QNXL`: `[magic u32="QNXL"][seq u64][HMAC-SHA256(payload) 32B][len u16][payload ≤ 4096 B]`;
- режимы: `listenp`/`sendp` (TCP + PQC handshake), `l2listen`/`l2send` (`AF_PACKET` L2), `knock`/`knockd`, `home` (knock → ALIVE → EXEC);
- передача владения: получатель, верифицировавший HMAC токен, становится новым держателем; отправитель обнуляет локальную копию (инвариант «сумма владельцев = 1»).

**3. Ядерный модуль (`drivers/qnex/kem/qnexkem`):**
- `qnex_kem.c` — ML-KEM-768 keypair/encap/decap, проверка ротации секрета при rekey (I-34), окно anti-replay (I-35). Адаптация reference-кода `pq-crystals`: выделение рабочих буферов через `kzalloc(GFP_KERNEL)` вместо стека ядра (7 `polyvec` ≈ 11 КБ превышали безопасный стек);
- `qnex_seal.c` — асинхронный ядерный Crypto API `crypto_alloc_aead("gcm(aes)")` через `scatterlist` и `completion` с обработкой `-EINPROGRESS`/`-EBUSY`;
- `qnex_onion.c` — последовательное наложение E2E-слоя (ключ пары A–C) и hop-слоя (ключ пары A–B), проверка нечитаемости полезной нагрузки на B (I-37), восстановления на C (I-38) и отбраковки битфлипа hop-тега (I-40).

### 4.2. Точки сопряжения с механизмами защиты Astra Linux Special Edition

Интеграция QNEX PQC не требует отключения штатных средств защиты Astra Linux SE:

| Механизм Astra Linux SE | Способ сопряжения с PQC-контуром целевой ОС |
|---|---|
| **ЗПС (замкнутая программная среда)** | Бинарники `qnex_tunnel`, `qnex_link`, `qnex_enroll`, `qnex-enrolld` и модули ядра подписываются ключом администратора/вендора; самопроверка D1 не имеет права активировать неподписанный код (`D1-T18`) |
| **PARSEC: МКЦ и МРД (мандатный контроль целостности и разграничение доступа)** | Демон `qnex-enrolld` выделяется в отдельный мандатный контур с минимальной меткой целостности и `CAP_NET_RAW` только для enrollment; рабочие туннели запускаются с минимальными capabilities (`CAP_NET_ADMIN` для TUN), без полного root-shell |
| **Сетевой фильтр / МЭ Astra Linux (nftables)** | Набор `knock_allowed` с `timeout 60s` управляется только подписанным `knockd`; правило вставляется в начало цепочки `input` до `policy drop` |
| **Аудит (syslog-ng, PARSEC audit, мандатный журнал)** | События `ENROLLD-NEW/KNOWN/BAD-*`, `LINK-KNOCK-OPEN/BAD`, `TUN-SESSION-UP/DOWN` направляются в штатный аудит ОС без записи ключевого материала |
| **СКЗИ (КриптоПро CSP 5.0 КС3, `gost-engine`, Рутокен/HSM)** | Через провайдерный интерфейс (раздел 8): KDF, AEAD, хэширование и подпись enrollment переносятся на сертифицированные ГОСТ-реализации |
| **ГОСТ TLS 1.2/1.3 (сертифицированный стек)** | Управляющий API и канал доставки пакетов обновлений могут работать поверх сертифицированного ГОСТ TLS, а PQC-канал QNEX выступает вторым независимым слоем защиты данных |

---

## 5. Результаты испытаний и пилот под нагрузкой между узлами распределённого контура

### 5.1. Матрица ядерных гейтов I-31…I-42 (2026-12-09, QEMU `6.18.67-qnex+`)

| Гейт | Проверяемое свойство | Результат (из журналов `QNEX-SELFTEST`) |
|---|---|---|
| **I-31** | ML-KEM-768 roundtrip в ядре (`keypair → enc → dec`, `ss1 == ss2`) | **PASS** (`ss-match K=3`) |
| **I-32** | Seal/unseal 4-КиБ страницы через `gcm(aes)`, тег 16 B | **PASS** (roundtrip + `memcmp`) |
| **I-33** | E2E между двумя VM целевой ОС без userspace-туннеля | **PASS** (`SENT-500 = RECV-GOT-500`, SHA-валидация каждого состояния) |
| **I-34** | Ротация ключа (rekey ×3), отсутствие повторного использования `ss` | **PASS** (`ss-rotated no-reuse`) |
| **I-35** | Anti-replay окно 64: приём 0…63, отклонение дубля | **PASS** (`dup-rejected`) |
| **I-36** | Перф-замер seal 4K ×100 в QEMU (software AES) | **PASS** (`avg = 308 280 нс/оп` — см. оговорку в п. 5.4) |
| **I-37** | Onion E2E+hop: промежуточный узел B не читает полезную нагрузку | **PASS** |
| **I-38** | Восстановление исходной страницы 4K на конечном узле C | **PASS** (`memcmp` совпал) |
| **I-39** | Anti-replay по цепочке хопов | **PASS** (`chain nonce replay rejected`) |
| **I-40** | Подмена hop-тега (битфлип `hop[4127] ^= 0xFF`) | **PASS** (`tampered hop-tag rejected`) |
| **I-41** | Транзитная цепочка из трёх VM A→B→C | **PASS** (`A-SENT 100 → B-FWD 100 → C-GOT 100`) |
| **I-42** | Перф-замер onion-цепочки ×100 (4 AEAD-операции 4K) в QEMU | **PASS** (`avg = 1 425 103 нс/кадр`, software AES) |

Дополнительно на сетевом контуре:
- **R04 (2026-12-09):** 3000 телепортаций состояния = 3 режима × 1000 (`clean`; `netem loss 3 % / delay 100 ms`; `netem loss 5 % / delay 200 ms / reorder 10 %`) — **ok = 3000, fail = 0** (валидация SHA-256 каждого обмена).
- **R09:** 100/100 состояний через PQC-туннель РФ ↔ Германия.

### 5.2. Пилотный стенд 2026-12-11: конфигурация

По команде владельца проекта проведён контрольный пилот между двумя действующими узлами распределённого контура без изменения постоянных правил ИБ (временное узкое правило `nftables` на порт `47100` интерфейса `qnex0` создавалось только на время прогона и автоматически удалялось по `trap`).

| Параметр | Узел `gpu-node` (сервер пилота) | Узел `hub-node` (клиент пилота) |
|---|---|---|
| ОС / ядро хоста | Ubuntu 24.04.5 LTS, `6.8.0-151-generic` (хост без PREEMPT_RT) | Debian 13, ядро Debian 6.1/6.12 |
| CPU | 32 логических CPU, флаг `aes` (AES-NI) | 1 vCPU, флаг `aes` (AES-NI) |
| OpenSSL | Штатный 3.0.13 **не содержит ML-KEM**; использована статическая сборка OpenSSL 3.5+ из `localhost/qnex/rtcore-build:0.15` | Штатный OpenSSL **3.5.10** (`ML-KEM-768`, `X25519MLKEM768` в default provider) |
| Сборка пилота | `gcc -std=c11 -O2 -Wall -Wextra -Werror -static … -lcrypto` | Тот же статический бинарник |
| Живой PQC-туннель | `qnex_tunnel client 198.51.100.1 47078 … 192.0.2.2 192.0.2.1 qnex0` (PID 961931) | `qnex-tunnel-server.service` (`192.0.2.1 peer 192.0.2.2`) |
| Модель нагрузки | Простой vs `stress-ng --cpu 31 --cpu-load 99` (99 % CPU, 31 рабочий поток); тестовый процесс закреплён `taskset -c 0` | Простой vs 100 % busy-loop на единственном vCPU |

Методика сетевого прогона (`qnex_pqc_pilot.c`): TCP + `TCP_NODELAY`, гибридное рукопожатие ML-KEM-768 + PSK → ping-pong кадров заданного размера с уникальным `seq` (nonce = `seq`), AES-256-GCM seal/open на каждом кадре, замер RTT по монотонным часам `CLOCK_MONOTONIC`. В конце каждой сессии клиент отправляет **два негативных кадра**: (1) повтор последнего `seq` (replay) и (2) новый `seq` с инвертированным младшим битом GCM-тега.

### 5.3. Результаты микрозамеров криптографии (медиана/среднее/перцентили, мкс)

**Узел `gpu-node` (n = 500 для KEM, n = 5000 для GCM 4K seal+open):**

| Операция | Режим | avg, мкс | p50, мкс | p95, мкс | p99, мкс | Пропускная способность |
|---|---|---|---|---|---|---|
| ML-KEM-768 keygen | Простой | 69.51 | 66.48 | 80.23 | 93.06 | — |
| ML-KEM-768 encapsulate | Простой | 79.62 | 77.50 | 92.58 | 103.59 | — |
| ML-KEM-768 decapsulate | Простой | 75.20 | 73.39 | 86.98 | 98.51 | — |
| AES-256-GCM 4K (seal + open) | Простой | **8.14** | 7.95 | 8.39 | 18.74 | **8.05 Гбит/с** |
| ML-KEM-768 keygen | **99 % CPU (31 поток)** | 129.60 | 125.87 | 147.78 | 152.83 | — |
| ML-KEM-768 encapsulate | **99 % CPU** | 148.94 | 146.56 | 171.94 | 176.84 | — |
| ML-KEM-768 decapsulate | **99 % CPU** | 136.81 | 134.18 | 160.23 | 166.35 | — |
| AES-256-GCM 4K (seal + open) | **99 % CPU** | **14.83** | 15.11 | 15.93 | 19.74 | **4.42 Гбит/с** |

**Узел `hub` (1 vCPU, OpenSSL 3.5.10, n = 300 для KEM, n = 3000 для GCM):**

| Операция | Режим | avg, мкс | p50, мкс | p95, мкс | p99, мкс | Пропускная способность |
|---|---|---|---|---|---|---|
| ML-KEM-768 keygen | Простой | 62.32 | 52.66 | 88.26 | 152.23 | — |
| ML-KEM-768 encapsulate | Простой | 69.76 | 60.42 | 102.66 | 136.50 | — |
| ML-KEM-768 decapsulate | Простой | 59.65 | 51.52 | 85.59 | 114.33 | — |
| AES-256-GCM 4K (seal + open) | Простой | **3.89** | 3.60 | 5.05 | 6.03 | **16.83 Гбит/с** |
| ML-KEM-768 keygen | **100 % busy-loop (1 vCPU)** | 164.27 | 64.73 | 104.28 | **4162.26** | — |
| ML-KEM-768 encapsulate | **100 % busy-loop (1 vCPU)** | 129.67 | 72.06 | 108.23 | **4136.49** | — |
| ML-KEM-768 decapsulate | **100 % busy-loop (1 vCPU)** | 132.56 | 58.34 | 89.75 | **4130.77** | — |
| AES-256-GCM 4K (seal + open) | **100 % busy-loop (1 vCPU)** | 7.05 | 3.11 | 5.10 | 6.12 | **9.30 Гбит/с** |

### 5.4. Результаты сетевого пилота (живой PQC-туннель `192.0.2.0/30` и WG)

Финальный проверенный прогон `2026-12-11T09:11:01Z` (SHA-256 журнала `544778a4e8f1667655b8070a3f476266e71c8451417d350a8e9bde3d1c2dae32`):

| Прогон | TCP connect, мс | PQC handshake (WAN RTT + KEM), мс | Кадров / байт | Goodput (ping-pong)* | RTT p50 / p95 / p99, мс | Ошибки | Сервер: отбраковка |
|---|---|---|---|---|---|---|---|
| **A.** PQC-туннель `192.0.2.2`, 4096 B, простой | 23.77 | **28.37** | 323 / 1 323 008 | 1.29 Мбит/с | 24.39 / 27.41 / 31.40 | **0** | `bad_tag=1`, `replay=1` |
| **B.** PQC-туннель `192.0.2.2`, 4096 B, **99 % CPU на `gpu-node`** | 23.02 | **26.58** | 325 / 1 331 200 | 1.30 Мбит/с | 24.24 / 27.74 / **30.63** | **0** | `bad_tag=1`, `replay=1` |
| **C.** PQC-туннель `192.0.2.2`, 1400 B, **99 % CPU** | 23.03 | **26.04** | 332 / 464 800 | 0.45 Мбит/с | 23.68 / 26.61 / 29.15 | **0** | `bad_tag=1`, `replay=1` |
| **D.** WG `198.51.100.2`, 4096 B, **99 % CPU** (сравнение) | 22.25 | **26.21** | 327 / 1 339 392 | 1.31 Мбит/с | 24.10 / 27.49 / 29.65 | **0** | `bad_tag=1`, `replay=1` |

\* **Как читать Goodput в таблице:** клиент работал в синхронном режиме «один кадр в полёте» (ping-pong) через WAN с RTT ≈ 24 мс. Предельная частота обмена в таком режиме — \(1 / 0.0244 \approx 41\) кадр/с, откуда \(41 \times 4096 \times 8 \approx 1.34\) Мбит/с. Это ограничение **задержки канала и методики ping-pong**, а не криптографии: как видно из п. 5.3, даже одно ядро под 99 %-ной нагрузкой шифрует и расшифровывает 4-КиБ страницы со скоростью **4.42 Гбит/с** (запас по CPU на кадр > 3000×).

**Выводы из пилота:**
1. Надёжность и целостность: **0 ошибок** приёма/расшифрования во всех 1307 успешных ping-pong кадрах; все 4 намеренных повтора и все 4 битфлипа тега отброшены сервером.
2. Стоимость PQC-рукопожатия через реальный WAN (РФ ↔ Европа) практически равна TCP connect + 1 RTT (~26–28 мс): собственно вычисления ML-KEM-768 добавляют ~0.15–0.3 мс.
3. Наложение 99 %-ной CPU-нагрузки на 32-ядерном сервере почти не влияет на RTT (p99 изменился с 31.40 до 30.63 мс — в пределах сетевого джиттера), поскольку обработка одного кадра занимает единицы микросекунд.
4. На **1-vCPU узле** (`hub`) под 100 %-ным вытесняющим циклом медианное время операций остаётся ~60–72 мкс, но **p99 вырастает до ~4.13 мс** из-за ожидания в очереди планировщика CFS. Для жёсткого реального времени этого недостаточно: требуются выделенное ядро/CPU-резервирование, RT-приоритеты и доказательство WCRT (см. п. 2.5).

### 5.5. Честные ограничения текущей реализации (что устраняется перед сертификацией)

Мы сознательно фиксируем эти пункты, чтобы не выдавать прототип за сертифицированное СКЗИ:
1. **Общий PSK в ISO (`/etc/qnex/link.key`):** в текущих образах v0.9.x используется общий ключ образа. Это **release-blocking defect**: для сертификации обязательны уникальные ключи узлов (per-node identity), авторизованный enrollment с электронной подписью и отзыв скомпрометированных ключей (задача `SEC-01`).
2. **Заголовок `len` вне AAD в `qnex_tunnel.c` v0:** в production v1 поле длины кадра передаётся открыто и не входит в GCM AAD (подмена длины приведёт к рассинхронизации TCP-потока и отказу GCM-тега следующего кадра, но не аутентифицируется явно). В профиле `qnex_pqc_cert` v2 заголовок `epoch ‖ seq ‖ len` аутентифицируется как **AAD**.
3. **Случайный 96-битный nonce в `qnex_tunnel.c` v0:** при непрерывной работе на одном ключе случайные 96-битные nonce имеют вероятность коллизии по парадоксу дней рождения (~\(2^{48}\) кадров). В профиле v2 применён строго монотонный счётчик `nonce = epoch_be32 ‖ seq_be64` с обязательной сменой ключа при переполнении/смене эпохи.
4. **Фиксированный `iv = 0` в цикле перф-замера ядерного гейта I-36:** использован только для измерения скорости вызова `crypto_aead_encrypt` в selftest и **не является допустимым боевым режимом**. Также QEMU-стенд не использовал AES-NI (отсюда 308 мкс/оп в I-36 против 8.14 мкс seal+open на реальном AES-NI в п. 5.3).
5. **Статус Hard RT:** ядро целевой ОС собрано с `PREEMPT_RT` и проходит функциональные тесты, однако формальное доказательство `WCRT ≤ D` под зарегистрированной нагрузкой (гейт `RT-01`) ещё не завершено; статус `ready` по канону 1.1 не присваивается.

---

## 6. Сертификационный модуль C11 / C++20 (`qnex_pqc_cert`)

### 6.1. Инженерные требования, реализованные в модуле

Модуль подготовлен как эталонный кандидат для передачи на код-ревью и последующую сертификацию:
- **Языки:** ISO C11 (без расширений GNU в публичном ABI) и C++20 (`std::span`, `std::array`, RAII, `[[nodiscard]]`).
- **Флаги сборки:** `-std=c11 -O2 -Wall -Wextra -Werror -pedantic` и `-std=c++20 -O2 -Wall -Wextra -Werror -pedantic` — **0 предупреждений**.
- **Память и побочные каналы:** явная проверка ёмкости буферов (`cap`), отсутствие `malloc` на пути seal/open, затирание секретов `OPENSSL_cleanse` (`qnex_secure_zero`), защита от неинициализированного ключа при ошибке KDF.
- **FIPS 203:** поддержка детерминированной генерации ключей из 64-байтного seed `(d ‖ z)` (`OSSL_PKEY_PARAM_ML_KEM_SEED`) для воспроизводимых тестовых векторов NIST ACVP; корректная обработка **неявного отклонения (implicit rejection)** при decapsulation повреждённого шифртекста.
- **RFC 5869 / NIST SP 800-38D:** HKDF-SHA256 с привязкой к транскрипту и эпохе; AES-256-GCM с аутентификацией заголовка (AAD) и счётчиковым 96-битным nonce.
- **Обработка ошибок:** возврат отрицательных `errno`-кодов (`-EINVAL`, `-EIO`, `-EAGAIN`, `-EBADMSG`, `-ENOMEM`) в C ABI и типобезопасные `std::system_error` в C++20-обёртке.

### 6.2. Заголовок C ABI — `qnex_pqc_cert.h`

```c
#ifndef QNEX_PQC_CERT_H
#define QNEX_PQC_CERT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define QNEX_MLKEM768_EK_LEN 1184u
#define QNEX_MLKEM768_DK_LEN 2400u
#define QNEX_MLKEM768_CT_LEN 1088u
#define QNEX_MLKEM768_SS_LEN 32u
#define QNEX_MLKEM768_SEED_LEN 64u
#define QNEX_PSK_LEN 32u
#define QNEX_KEY_LEN 32u
#define QNEX_NONCE_LEN 12u
#define QNEX_TAG_LEN 16u
#define QNEX_HDR_LEN 14u

typedef struct {
    uint8_t ek[QNEX_MLKEM768_EK_LEN];
    uint8_t dk[QNEX_MLKEM768_DK_LEN];
} qnex_kem_keypair_t;

typedef struct {
    uint64_t last_seq;
    uint64_t window;
    uint64_t rejected_replay;
    uint64_t rejected_auth;
} qnex_replay_state_t;

int qnex_kem_keygen(qnex_kem_keypair_t *kp);
int qnex_kem_keygen_deterministic(const uint8_t seed[QNEX_MLKEM768_SEED_LEN], qnex_kem_keypair_t *kp);
int qnex_kem_encapsulate(const uint8_t ek[QNEX_MLKEM768_EK_LEN],
                         uint8_t ct[QNEX_MLKEM768_CT_LEN],
                         uint8_t ss[QNEX_MLKEM768_SS_LEN]);
int qnex_kem_decapsulate(const uint8_t dk[QNEX_MLKEM768_DK_LEN],
                         const uint8_t ct[QNEX_MLKEM768_CT_LEN],
                         uint8_t ss[QNEX_MLKEM768_SS_LEN]);

int qnex_hybrid_kdf(const uint8_t psk[QNEX_PSK_LEN],
                    const uint8_t ss[QNEX_MLKEM768_SS_LEN],
                    const uint8_t *transcript, size_t transcript_len,
                    uint32_t epoch, uint8_t out_key[QNEX_KEY_LEN]);

void qnex_make_nonce(uint32_t epoch, uint64_t seq, uint8_t nonce[QNEX_NONCE_LEN]);
int qnex_aead_seal(const uint8_t key[QNEX_KEY_LEN],
                   uint32_t epoch, uint64_t seq,
                   uint8_t *buf, size_t len, size_t cap);
int qnex_aead_open(const uint8_t key[QNEX_KEY_LEN],
                   qnex_replay_state_t *st,
                   uint32_t epoch, uint64_t seq,
                   uint8_t *buf, size_t len);
int qnex_replay_accept(qnex_replay_state_t *st, uint64_t seq);
void qnex_secure_zero(void *ptr, size_t len);

#ifdef __cplusplus
}
#endif
#endif
```

### 6.3. Реализация C11 — `qnex_pqc_cert.c`

```c
#include "qnex_pqc_cert.h"

#include <errno.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <string.h>

static int kem_from_peer_ek(const uint8_t ek[QNEX_MLKEM768_EK_LEN], EVP_PKEY **out) {
    OSSL_PARAM params[2];
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                                  (void *)ek, QNEX_MLKEM768_EK_LEN);
    params[1] = OSSL_PARAM_construct_end();
    EVP_PKEY_CTX *ictx = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL);
    if (ictx == NULL || EVP_PKEY_fromdata_init(ictx) <= 0 ||
        EVP_PKEY_fromdata(ictx, out, EVP_PKEY_PUBLIC_KEY, params) <= 0 || *out == NULL) {
        EVP_PKEY_CTX_free(ictx);
        return -EIO;
    }
    EVP_PKEY_CTX_free(ictx);
    return 0;
}

static int kem_keygen_common(const uint8_t *seed, qnex_kem_keypair_t *kp) {
    if (kp == NULL) return -EINVAL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL);
    EVP_PKEY *key = NULL;
    OSSL_PARAM params[2];
    size_t eklen = sizeof(kp->ek), dklen = sizeof(kp->dk);
    int rc = -EIO;

    if (ctx == NULL || EVP_PKEY_keygen_init(ctx) <= 0) goto done;
    if (seed != NULL) {
        params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED,
                                                      (void *)seed, QNEX_MLKEM768_SEED_LEN);
        params[1] = OSSL_PARAM_construct_end();
        if (EVP_PKEY_CTX_set_params(ctx, params) <= 0) goto done;
    }
    if (EVP_PKEY_keygen(ctx, &key) <= 0 || key == NULL) goto done;
    if (EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY,
                                        kp->ek, sizeof(kp->ek), &eklen) <= 0 ||
        EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PRIV_KEY,
                                        kp->dk, sizeof(kp->dk), &dklen) <= 0) goto done;
    if (eklen != QNEX_MLKEM768_EK_LEN || dklen != QNEX_MLKEM768_DK_LEN) goto done;
    rc = 0;
done:
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(ctx);
    if (rc != 0) OPENSSL_cleanse(kp, sizeof(*kp));
    return rc;
}

int qnex_kem_keygen(qnex_kem_keypair_t *kp) {
    return kem_keygen_common(NULL, kp);
}

int qnex_kem_keygen_deterministic(const uint8_t seed[QNEX_MLKEM768_SEED_LEN], qnex_kem_keypair_t *kp) {
    if (seed == NULL) return -EINVAL;
    return kem_keygen_common(seed, kp);
}

int qnex_kem_encapsulate(const uint8_t ek[QNEX_MLKEM768_EK_LEN],
                         uint8_t ct[QNEX_MLKEM768_CT_LEN],
                         uint8_t ss[QNEX_MLKEM768_SS_LEN]) {
    if (ek == NULL || ct == NULL || ss == NULL) return -EINVAL;
    EVP_PKEY *peer = NULL;
    if (kem_from_peer_ek(ek, &peer) != 0) return -EIO;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, peer, NULL);
    size_t ctlen = QNEX_MLKEM768_CT_LEN, sslen = QNEX_MLKEM768_SS_LEN;
    int rc = -EIO;
    if (ctx != NULL && EVP_PKEY_encapsulate_init(ctx, NULL) > 0 &&
        EVP_PKEY_encapsulate(ctx, ct, &ctlen, ss, &sslen) > 0 &&
        ctlen == QNEX_MLKEM768_CT_LEN && sslen == QNEX_MLKEM768_SS_LEN) {
        rc = 0;
    }
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(peer);
    if (rc != 0) OPENSSL_cleanse(ss, QNEX_MLKEM768_SS_LEN);
    return rc;
}

int qnex_kem_decapsulate(const uint8_t dk[QNEX_MLKEM768_DK_LEN],
                         const uint8_t ct[QNEX_MLKEM768_CT_LEN],
                         uint8_t ss[QNEX_MLKEM768_SS_LEN]) {
    if (dk == NULL || ct == NULL || ss == NULL) return -EINVAL;
    OSSL_PARAM params[2];
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY,
                                                  (void *)dk, QNEX_MLKEM768_DK_LEN);
    params[1] = OSSL_PARAM_construct_end();
    EVP_PKEY_CTX *ictx = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL);
    EVP_PKEY *key = NULL;
    if (ictx == NULL || EVP_PKEY_fromdata_init(ictx) <= 0 ||
        EVP_PKEY_fromdata(ictx, &key, EVP_PKEY_KEYPAIR, params) <= 0 || key == NULL) {
        EVP_PKEY_CTX_free(ictx);
        return -EIO;
    }
    EVP_PKEY_CTX_free(ictx);

    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    size_t sslen = QNEX_MLKEM768_SS_LEN;
    int rc = -EIO;
    if (ctx != NULL && EVP_PKEY_decapsulate_init(ctx, NULL) > 0 &&
        EVP_PKEY_decapsulate(ctx, ss, &sslen, ct, QNEX_MLKEM768_CT_LEN) > 0 &&
        sslen == QNEX_MLKEM768_SS_LEN) {
        rc = 0;
    }
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(key);
    if (rc != 0) OPENSSL_cleanse(ss, QNEX_MLKEM768_SS_LEN);
    return rc;
}

int qnex_hybrid_kdf(const uint8_t psk[QNEX_PSK_LEN],
                    const uint8_t ss[QNEX_MLKEM768_SS_LEN],
                    const uint8_t *transcript, size_t transcript_len,
                    uint32_t epoch, uint8_t out_key[QNEX_KEY_LEN]) {
    if (psk == NULL || ss == NULL || out_key == NULL ||
        (transcript_len > 0 && transcript == NULL)) return -EINVAL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    uint8_t salt[32], ikm[QNEX_PSK_LEN + QNEX_MLKEM768_SS_LEN];
    uint8_t info[32];
    static const char domain[] = "QNEX-PQC-HYBRID-v2";
    size_t infolen = 0;
    int rc = -EIO;

    if (ctx == NULL) goto done;
    EVP_Digest(domain, sizeof(domain) - 1, salt, NULL, EVP_sha256(), NULL);
    if (transcript_len > 0) {
        EVP_MD_CTX *md = EVP_MD_CTX_new();
        if (md == NULL) goto done;
        unsigned int sl = 0;
        if (EVP_DigestInit_ex(md, EVP_sha256(), NULL) != 1 ||
            EVP_DigestUpdate(md, domain, sizeof(domain) - 1) != 1 ||
            EVP_DigestUpdate(md, transcript, transcript_len) != 1 ||
            EVP_DigestFinal_ex(md, salt, &sl) != 1 || sl != 32u) {
            EVP_MD_CTX_free(md);
            goto done;
        }
        EVP_MD_CTX_free(md);
    }
    memcpy(ikm, psk, QNEX_PSK_LEN);
    memcpy(ikm + QNEX_PSK_LEN, ss, QNEX_MLKEM768_SS_LEN);

    memcpy(info, "qnex/session/v2", 15);
    info[15] = (uint8_t)(epoch >> 24);
    info[16] = (uint8_t)(epoch >> 16);
    info[17] = (uint8_t)(epoch >> 8);
    info[18] = (uint8_t)epoch;
    infolen = 19;

    size_t outlen = QNEX_KEY_LEN;
    if (EVP_PKEY_derive_init(ctx) > 0 &&
        EVP_PKEY_CTX_set_hkdf_md(ctx, EVP_sha256()) > 0 &&
        EVP_PKEY_CTX_set1_hkdf_salt(ctx, salt, sizeof(salt)) > 0 &&
        EVP_PKEY_CTX_set1_hkdf_key(ctx, ikm, sizeof(ikm)) > 0 &&
        EVP_PKEY_CTX_add1_hkdf_info(ctx, info, infolen) > 0 &&
        EVP_PKEY_derive(ctx, out_key, &outlen) > 0 && outlen == QNEX_KEY_LEN) {
        rc = 0;
    }
done:
    OPENSSL_cleanse(ikm, sizeof(ikm));
    OPENSSL_cleanse(salt, sizeof(salt));
    EVP_PKEY_CTX_free(ctx);
    return rc;
}

void qnex_make_nonce(uint32_t epoch, uint64_t seq, uint8_t nonce[QNEX_NONCE_LEN]) {
    nonce[0] = (uint8_t)(epoch >> 24);
    nonce[1] = (uint8_t)(epoch >> 16);
    nonce[2] = (uint8_t)(epoch >> 8);
    nonce[3] = (uint8_t)epoch;
    for (int i = 0; i < 8; i++) nonce[4 + i] = (uint8_t)(seq >> (56 - 8 * i));
}

static void make_aad(uint32_t epoch, uint64_t seq, size_t len, uint8_t aad[QNEX_HDR_LEN]) {
    qnex_make_nonce(epoch, seq, aad);
    aad[12] = (uint8_t)(len >> 8);
    aad[13] = (uint8_t)len;
}

int qnex_aead_seal(const uint8_t key[QNEX_KEY_LEN],
                   uint32_t epoch, uint64_t seq,
                   uint8_t *buf, size_t len, size_t cap) {
    if (key == NULL || buf == NULL || len > cap || cap - len < QNEX_TAG_LEN || len > 65535u)
        return -EINVAL;
    uint8_t nonce[QNEX_NONCE_LEN], aad[QNEX_HDR_LEN];
    qnex_make_nonce(epoch, seq, nonce);
    make_aad(epoch, seq, len, aad);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int outl = 0, total = 0, ok;
    if (ctx == NULL) return -ENOMEM;
    ok = (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, nonce) == 1 &&
          EVP_EncryptUpdate(ctx, NULL, &outl, aad, QNEX_HDR_LEN) == 1 &&
          EVP_EncryptUpdate(ctx, buf, &outl, buf, (int)len) == 1);
    total = outl;
    if (ok) ok = (EVP_EncryptFinal_ex(ctx, buf + total, &outl) == 1);
    total += outl;
    if (ok) ok = (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, QNEX_TAG_LEN, buf + len) == 1);
    EVP_CIPHER_CTX_free(ctx);
    return ok ? 0 : -EIO;
}

int qnex_replay_accept(qnex_replay_state_t *st, uint64_t seq) {
    if (st == NULL || seq == 0) return -EINVAL;
    if (seq > st->last_seq) {
        uint64_t shift = seq - st->last_seq;
        st->window = (shift >= 64u) ? 1u : ((st->window << shift) | 1u);
        st->last_seq = seq;
        return 0;
    }
    uint64_t diff = st->last_seq - seq;
    if (diff >= 64u || (st->window & (1ULL << diff)) != 0) {
        st->rejected_replay++;
        return -EAGAIN;
    }
    st->window |= (1ULL << diff);
    return 0;
}

int qnex_aead_open(const uint8_t key[QNEX_KEY_LEN],
                   qnex_replay_state_t *st,
                   uint32_t epoch, uint64_t seq,
                   uint8_t *buf, size_t len) {
    if (key == NULL || st == NULL || buf == NULL || len > 65535u) return -EINVAL;
    if (qnex_replay_accept(st, seq) != 0) return -EAGAIN;
    uint8_t nonce[QNEX_NONCE_LEN], aad[QNEX_HDR_LEN];
    qnex_make_nonce(epoch, seq, nonce);
    make_aad(epoch, seq, len, aad);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int outl = 0, total = 0, ok;
    if (ctx == NULL) return -ENOMEM;
    ok = (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, nonce) == 1 &&
          EVP_DecryptUpdate(ctx, NULL, &outl, aad, QNEX_HDR_LEN) == 1 &&
          EVP_DecryptUpdate(ctx, buf, &outl, buf, (int)len) == 1);
    total = outl;
    if (ok) ok = (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, QNEX_TAG_LEN, buf + len) == 1);
    if (ok) ok = (EVP_DecryptFinal_ex(ctx, buf + total, &outl) == 1);
    total += outl;
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) {
        st->rejected_auth++;
        OPENSSL_cleanse(buf, len);
        return -EBADMSG;
    }
    return 0;
}

void qnex_secure_zero(void *ptr, size_t len) {
    if (ptr != NULL && len > 0) OPENSSL_cleanse(ptr, len);
}
```

### 6.4. Обёртка C++20 (RAII + `std::span`) — `qnex_pqc_cert.hpp`

```cpp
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
```

### 6.5. Модульный тест и результат прогона

Тест `test_qnex_pqc_cert.cpp` (полный текст прилагается в каталоге `src/`) проверяет 14 свойств. Команды воспроизведения:

```bash
gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -c qnex_pqc_cert.c -o qnex_pqc_cert.o
g++ -std=c++20 -O2 -Wall -Wextra -Werror -pedantic test_qnex_pqc_cert.cpp qnex_pqc_cert.o -o test_cert -lcrypto
./test_cert
# Дополнительная проверка памяти и неопределённого поведения:
gcc -std=c11 -O1 -g -fsanitize=address,undefined qnex_pqc_pilot.c -o asan_pilot -lcrypto -lpthread
```

Фактический вывод `./test_cert` на узле `gpu-node` (2026-12-11, `CERT-SUMMARY fail=0`):

```text
CERT-PASS det-keygen-1
CERT-PASS det-keygen-2
CERT-PASS det-keygen-reproducible-acvp
CERT-PASS encapsulate
CERT-PASS decapsulate
CERT-PASS shared-secret-match
CERT-PASS fips203-implicit-rejection
CERT-PASS seal-4k-len
CERT-PASS open-4k-roundtrip
CERT-PASS anti-replay-reject-dup-seq1
CERT-PASS gcm-tampered-tag-rejected
CERT-PASS out-of-order-window64-accept
CERT-PASS wrong-psk-hybrid-binding-rejected
CERT-PASS secure-zero-wipe
CERT-SUMMARY fail=0
```

Проверка под AddressSanitizer + UndefinedBehaviorSanitizer (`-fsanitize=address,undefined`) завершилась без замечаний (`SELFTEST-OK mlkem768+aes256gcm`, `MICRO-OK`). В ходе подготовки пилота флаги `-Werror=array-bounds` и ASan выявили и позволили устранить две ошибки в самом тестовом harness (размер TCP-заголовка 10 B вместо 6 B и 16 байт под GCM-тег в буфере микрозамера) — оба инцидента зафиксированы и закрыты до финального прогона.

---

## 7. Сравнительная оценка: почему выбранный подход превосходит типовые альтернативы для целевой ОС

| Критерий оценки | PQC-контур целевой ОС (гибрид + Knock + Enrollment) | WireGuard (стандартный) | IPsec / IKEv2 | TLS 1.3 (`X25519MLKEM768`) | SSH |
|---|---|---|---|---|---|
| Защита от HNDL «из коробки» | **Да** (ML-KEM-768 + PSK) | Нет (X25519) | Только при явном включении RFC 9370 | Да, в OpenSSL ≥ 3.5 / поддерживаемых стеках | Зависит от версии/конфигурации |
| Стойкость при компрометации одного компонента | **Да** (гибридный KDF) | Нет (один ECDH + PSK опционально вне стандарта) | Частично (PSK в IKEv2) | Гибридная группа да; при чистом ML-KEM — нет | Нет |
| Работа на уровне страниц/владения ОС | **Да** (`rt_core`, A3, эпохи, wipe) | Нет | Нет | Нет (прикладной API) | Нет |
| Автоматическая регистрация клонов VM | **Да** (HWID + ICMP PQC Enrollment) | Нет | Через внешний CA/SCEP | Через внешний CA/ACME | Через внешнюю раздачу ключей |
| Скрытие сервисного порта | **Да** (HMAC knock, TTL 60 с) | Молчаливый UDP, но порт активен | Открытые UDP 500/4500 | Открытый TCP 443 | Открытый TCP 22 |
| Многопрыжковые цепочки без чтения на транзите | **Да** (E2E + hop AEAD в ядре) | Требует пользовательской маршрутизации | Транспортный/туннельный режимы без onion-семантики | End-to-end поверх TLS-прокси | Port-forwarding видит трафик на хопе |
| Готовность к ГОСТ-замене примитивов | **Да** (KAT I-17…I-19 + provider API) | Требует форка (например, ГОСТ-WireGuard) | Есть сертифицированные реализации | Есть сертифицированные реализации | Требует ГОСТ-сборок |
| Накладные расходы на кадр 4 КиБ | 16 B тег (+14 B AAD в v2), ~3–15 мкс CPU | 16 B тег + 32 B заголовок | ESP 16 B тег + IV + padding | 16 B тег + TLS-записи | 16–32 B MAC + шифрование |

Вывод: для классической передачи IP-трафика WireGuard и IPsec остаются зрелыми инструментами, однако они не решают задачу **безопасной передачи владения состоянием в реальном времени** и **автономного ввода клонов ОС в доверенный контур**. Целевая ОС дополняет их собственным тонким криптографическим слоем, а не пытается заменить весь сетевой стек Linux.

---

## 8. Дорожная карта сертификации в РФ (включая контур государственной тайны)

### 8.1. Нормативная рамка и честные границы

Для успешной сертификации важно строго разделять три контура:

1. **Коммерческий сектор и КИИ (без государственной тайны).**
   - Применимы требования ФСТЭК России: **Приказ № 17** (безопасность КИИ), **Приказ № 21** (защита персональных данных), **Приказ № 31** (безопасность значимых объектов КИИ), профили защиты ОС (УД4/ОУД4).
   - На **Astra Linux Special Edition** допускается применение криптографических механизмов с оценкой соответствия, однако при использовании в составе сертифицированной системы криптографические функции должны выполняться сертифицированными СКЗИ либо входить в сертифицируемый комплекс по согласованию с регулятором.
2. **Государственная тайна (до «секретно» / «совершенно секретно»).**
   - Обязательны **только сертифицированные ФСБ России СКЗИ** соответствующего класса (**КС1/КС2/КС3**, для гостайны — **КВ** и **КА**), реализующие отечественные алгоритмы:
     - **ГОСТ Р 34.12-2015** («Кузнечик», «Магма») и режимы **ГОСТ Р 34.13-2015** (в том числе аутентифицированное шифрование **MGM**, RFC 9058);
     - **ГОСТ Р 34.11-2012** («Стрибог»-256/512);
     - **ГОСТ Р 34.10-2012** (электронная подпись для взаимной аутентификации узлов, подписи enrollment и релизов).
   - **ML-KEM (FIPS 203) не является ГОСТом и не сертифицирован ФСБ России.** Он не может заменить отечественный шифр или ЭП при защите гостайны.
3. **Пост-квантовая защита государственной тайны.**
   - В России рабочая группа **ТК 26 «Постквантовые криптографические механизмы»** (создана в 2019 г.) ведёт разработку национальных стандартов ПКК; по состоянию на декабрь 2026 года отечественные ПКК-ГОСТы находятся в стадии пилотов и финализации и ещё не утверждены как обязательная замена классическим ГОСТам.
   - До утверждения стандартов и появления сертифицированных ФСБ реализаций российских ПКК-алгоритмов допустим **гибридный профиль «ГОСТ + PQC»** (по согласованию с регулятором): сертифицированный ГОСТ-слой обеспечивает нормативную стойкость и соответствие требованиям ФСБ, а ML-KEM-слой добавляет защиту от *harvest now, decrypt later*.

### 8.2. Что уже готово в целевой ОС для ГОСТ-контура

- В ядре `6.18.67-qnex+` пройдены официальные контрольные векторы (KAT):
  - **I-17 — «Кузнечик»** (ГОСТ Р 34.12-2015, приложение А.1.1: `7f679d90bebc2430…`);
  - **I-18 — «Магма»** (ГОСТ Р 34.12-2015, приложение А.2.1: `4ee901e5c2d8ca3d…`; выявлено и исправлено использование `TC26ParamSetZ` вместо тестового S-box ГОСТ 28147-89);
  - **I-19 — «Стрибог»-512/256** (ГОСТ Р 34.11-2012: `8e945da209aa869f…` / `3f539a21…`).
- Вендоринг эталонных реализаций выполнен из проверенного `gost-engine` (`os-build/gost-ref/`, фиксация `SHA256SUMS.txt` и `PROVENANCE.md`).
- Архитектура разделяет KEM, KDF и AEAD (см. `qnex_pqc_cert.h`), что позволяет ввести **провайдерный интерфейс crypto-agility**:

```c
/* Целевой интерфейс провайдера для сертификационного профиля целевой ОС (проект C11 ABI) */
typedef struct qnex_crypto_provider {
    uint32_t abi_version;
    const char *name; /* "openssl-mlkem768-aesgcm", "gost-kuznyechik-mgm", "csp-pkcs11" */
    int (*kem_keygen)(void *ctx, uint8_t *ek, size_t *eklen, uint8_t *dk, size_t *dklen);
    int (*kem_encap)(void *ctx, const uint8_t *ek, size_t eklen, uint8_t *ct, uint8_t *ss);
    int (*kem_decap)(void *ctx, const uint8_t *dk, size_t dklen, const uint8_t *ct, uint8_t *ss);
    int (*kdf)(void *ctx, const uint8_t *ikm, size_t ikm_len,
               const uint8_t *info, size_t info_len, uint8_t *out, size_t out_len);
    int (*aead_seal)(void *ctx, const uint8_t *key, const uint8_t *nonce,
                     const uint8_t *aad, size_t aad_len, uint8_t *buf, size_t len, size_t cap);
    int (*aead_open)(void *ctx, const uint8_t *key, const uint8_t *nonce,
                     const uint8_t *aad, size_t aad_len, uint8_t *buf, size_t len);
    void (*wipe)(void *ctx, void *ptr, size_t len);
} qnex_crypto_provider_t;
```

В качестве бэкендов подключаются: OpenSSL 3.5+ (PQC-контур), `gost-engine` / встроенная ядерная библиотека ГОСТ целевой ОС (Кузнечик-MGM + Стрибог), а для высоких классов защиты — **PKCS#11 / КриптоПро CSP 5.0 (КС3) / аппаратные HSM и токены Рутокен** с неизвлекаемыми ключами узлов.

### 8.3. Поэтапный план работ до сертификации

| Этап | Содержание работ | Критерий выхода |
|---|---|---|
| **Этап 1. Устранение дефектов прототипа (0–3 мес.)** | Переход на per-node ключи и enrollment v2 с взаимной аутентификацией (ГОСТ Р 34.10-2012 / сертификат X.509); перенос AAD и счётчикового nonce из `qnex_pqc_cert` в `qnex_tunnel`; challenge-response в knock; удаление приватного `link.key` из ISO и отзыв общего ключа; fuzzing (libFuzzer/AFL++), KCSAN/TLA+ для очередей; доказательство `HARD_RT_VERIFIED` (`RT-01`) | Закрыты блокеры `SEC-01` и `RT-01`; нет общих секретов в дистрибутиве; негативные тесты downgrade/replay/tamper в CI |
| **Этап 2. Порт и стыковка с Astra Linux SE (3–6 мес.)** | Сборка пакетов под Astra Linux SE 1.8 («Воронеж») / 1.7; подпись в ЗПС; профили мандатного доступа PARSEC (МКЦ/МРД) для демонов; бэкенд «Кузнечик-MGM + Стрибог» через `gost-engine` и КриптоПро CSP 5.0 (КС3); интеграция журналов с аудитом Astra Linux; ГОСТ TLS для управляющего API | Совместимость с включёнными PARSEC и ЗПС без ослабления политик; прогон KAT и E2E на Astra Linux SE; SBOM и воспроизводимая сборка |
| **Этап 3. Сертификация (6–12+ мес.)** | Оформление СКЗИ/СЗИ в аккредитованной лаборатории: класс **КС1–КС3** (коммерческий/КИИ контур) либо **КВ/КА** (гостайна, совместно с держателем сертифицированного СКЗИ); анализ защищённости исходного кода C11/C++20, управления ключами, генерации случайных чисел (аппаратный ГСЧ/ТРВГ по требованиям ФСБ), защиты от побочных каналов; согласование гибридного ПКК-профиля с ТК 26 / ФСБ | Получение сертификата соответствия и включение исполнения в формуляр |

---

## 9. Предложение ГК «Астра»

1. **Совместный технический пилот:** развёртывание `qnex_pqc_cert` / `qnex_tunnel` на стенде **Astra Linux Special Edition 1.8** с активными PARSEC (МКЦ) и ЗПС для подтверждения работоспособности без ослабления штатных механизмов защиты.
2. **Проработка ГОСТ-бэкенда:** совместная адаптация провайдерного интерфейса (`qnex_crypto_provider_t`) к сертифицированному стеку ГОСТ TLS / КриптоПро CSP на Astra Linux.
3. **Независимое ревью кода:** передача полного пакета исходников (`docs/certification/src/`, `drivers/qnex/kem/`) и сырых журналов в команду криптографов Astra Linux для верификации и замечаний перед формальной сертификацией.

---

## 10. Приложение: манифест артефактов и воспроизводимость

Все исходники, тесты и сырые журналы финального пилота собраны в репозитории `qnex-pqc` (каталог `src/cert/`, выгрузка пилота 2026-12-11).

| Файл | SHA-256 |
|---|---|
| `qnex_pqc_cert.h` | `94371209e422ae548f84fa9076e0c71797d2bab587e643caaa895e1f2d1c8d32` |
| `qnex_pqc_cert.c` | `fd523601a9ed16bc85acb06c125f283068d9448309f6fea764a0e29bb343709e` |
| `qnex_pqc_cert.hpp` | `2cfa1b22ac46063445311eb3515838b48102fffa27687fd162550b1e15fc6451` |
| `test_qnex_pqc_cert.cpp` | `2012c85fffac5dd7f2cf1183b895a38787061439b508697eb0fe802425cdabe8` |
| `qnex_pqc_pilot.c` | `e46a57eec623d4b19c367d6a21738140999406fede7e36ae4d5f2127d95e2832` |
| `cert-test-ailan.log` (14/14 PASS) | `7823f20785bdfda9a1385a3bd6f95b6ec4defb32b2e3d98c3be71f72363a399b` |
| `net-results.log` (финальный пилот 2026-12-11T09:11:01Z) | `544778a4e8f1667655b8070a3f476266e71c8451417d350a8e9bde3d1c2dae32` |

Ссылки на нормативные документы целевой ОС:
- `CONSTITUTION.md` (разделы 1–2, ред. 2026-12-11);
- `docs/domains/QNEX-LVL-D0-SPEC-001.{ru,en}.md` и `QNEX-LVL-D1-SPEC-001.{ru,en}.md` (ред. 1.1 — обязательный Hard RT);
- `docs/domains/QNEX-LVL-D5-SPEC-001.{ru,en}.md` (распределённое состояние, per-node идентичность, PQC);
- `download/QNEX-Э5-PQC-в-ядро-спека.md`, `download/QNEX-Э6-цепочки-памяти-спека.md`;
- `tasks/ENROLL.md` (протокол регистрации узлов).

Нормативные источники РФ и международные стандарты:
- NIST FIPS 203 (*Module-Lattice-Based Key-Encapsulation Mechanism Standard*, август 2024); NIST SP 800-38D (GCM); IETF RFC 5869 (HKDF), RFC 6479 (anti-replay), RFC 9058 (MGM), RFC 9370 (IKEv2 ML-KEM).
- ГОСТ Р 34.12-2015, ГОСТ Р 34.13-2015, ГОСТ Р 34.11-2012, ГОСТ Р 34.10-2012.
- Приказы ФСТЭК России № 17, № 21, № 31; требования ФСБ России к СКЗИ классов КС/КВ/КА; материалы ТК 26 по пост-квантовым криптографическим механизмам; документация ГК «Астра» по Astra Linux Special Edition, PARSEC, ЗПС и сертифицированным СКЗИ.

---

*Субботин Максим Евгеньевич, разработчик пост-квантового контура · 2026-12-11*
