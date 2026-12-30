# src/rtcore — PQC handshake layer (library fragment)

`qnex_pqc.c` is extracted from the QNEX rtcore data plane. It provides three
entry points intended to be linked into a larger program:

- `pqc_selftest()` — keygen/encap/decap round-trip self-check.
- `pqc_client_handshake(fd, psk, psklen, sess)` — client side over a connected fd.
- `pqc_server_handshake(fd, psk, psklen, sess)` — server side over a connected fd.

There is **no `main`** in this directory. Compile it as an object file:

```sh
gcc -std=c11 -O2 -Wall -c qnex_pqc.c -o qnex_pqc.o
```

Link with `-lcrypto` (OpenSSL 3.5+ for ML-KEM-768). The surrounding framing,
tunnel and event-loop code lives outside this repository.
