# SBOM qnex-pqc 1.0.0

- **Формат:** SPDX-lite (инвентаризация компонентов + манифест хэшей `SBOM-1.0.0.sha256`)
- **Дата:** 2026-12-31 · **Тег:** qnex-pqc-1.0.0 · **База:** master @ 787aeb1

## Продукт

| Параметр | Значение |
|----------|----------|
| Название | qnex-pqc (post-quantum cryptographic components of QNEX) |
| Версия | 1.0.0 (тег qnex-pqc-1.0.0) |
| Лицензия | Apache-2.0 (см. LICENSE) |
| Языки | C11, C++20, shell |
| Статус | pilot / research prototype (без независимого security audit) |
| Файлов в манифесте базового коммита | 35 (см. `SBOM-1.0.0.sha256`) |

## Компоненты first-party

| Компонент | Путь | Назначение |
|-----------|------|------------|
| Сертификационная криптобиблиотека | `src/cert/` (`qnex_pqc_cert.c/.h`, `qnex_pqc_cert.hpp`) | ML-KEM-768 KEM, гибридный HKDF, AES-256-GCM seal/open, anti-replay окно, пул AEAD-контекстов |
| Пилотный демон | `src/cert/qnex_pqc_pilot.c` | echo-бенчмарк (selftest/micro/server/client), измерительный стенд канала |
| Командный канал pxd | `src/pxd/` (`qnex_pxd.c`, `qnex_pxd_d5v2.c`, `gen_node_ek.c`, тесты) | взаимная AKE, транскрипт-связанные ключи, store-and-forward спул |
| Маршрутизатор pqmux | `src/pqmux/qnex_pqcmux.c` | модель мультиканальной маршрутизации K = 4 с самотестом |
| Handshake-слой rtcore | `src/rtcore/qnex_pqc.c` | гибридная выработка сессии для data-plane (фрагмент библиотеки) |
| Деплой | `scripts/deploy-pxd.sh` | референс статической сборки/деплоя qnex-pxd (podman) |
| Документация | `docs/` (algorithms/ru — 5, labs/ru — 6, evidence, build-log) | матобоснование, лабораторные, логи верификации |

## Зависимости третьих сторон (сборка/линковка/рантайм)

| Зависимость | Версия | Лицензия | Область |
|-------------|--------|----------|---------|
| OpenSSL libcrypto | ≥ 3.5 (ML-KEM); собирается и на 3.0–3.4 (KEM → `-ENOSYS`) | Apache-2.0 | единственная runtime-зависимость: ML-KEM, AES-256-GCM, HKDF/HMAC, SHA-256 |
| gcc / g++ | 16.2.1 (devpc000), 14.2 (контейнер верификации) | GPL-3.0+/GCC-RLE | сборка C11/C++20 |
| POSIX threads (pthread) | libc | LGPL/GPL | демоны (pilot, pxd) |
| podman | host | Apache-2.0 | опционально: контейнерная верификация сборки, деплой |

Внешних runtime-зависимостей кроме OpenSSL и libc нет; pqmux — чистый C11 без
зависимостей.

## Контур воспроизводимости

- Команды сборки и гейтов — в `README.md` (Приложение Б) и
  `docs/build-verification-2026-12-30.log` (podman, gcc 14.2 / OpenSSL 3.5.10).
- Манифест sha256 исходников базового коммита — `SBOM-1.0.0.sha256`.
- Происхождение (git HEAD, sha256 архива, дата, тулчейн) —
  `PROVENANCE-1.0.0.json`.
