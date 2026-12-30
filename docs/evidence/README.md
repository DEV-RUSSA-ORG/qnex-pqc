# Evidence logs (pilot run of 2026-12-11)

- `cert-test-ailan.log` — output of the `test_qnex_pqc_cert` unit test run on the
  pilot GPU node (OpenSSL 3.5, ML-KEM-768 active). `CERT-SUMMARY fail=0`.
- `net-results.log` — end-to-end PQC tunnel measurements (4 runs, idle and 99 % CPU
  load, plus WireGuard comparison). **Sanitized for publication:** internal host
  addresses and node names were replaced with RFC 5737 documentation addresses
  and pseudonyms.
- `SHA256SUMS.txt` — SHA-256 manifest of the original pilot artifacts as frozen on
  2026-12-11. It covers the *original* (pre-sanitization) `net-results.log`, so its
  hash no longer matches the sanitized copy above.

The 2026-12-11 artifacts correspond to the sources in `src/cert/` as collected in
the `qnex-pqc-pilot-20261211` snapshot.
