#!/usr/bin/env bash
# №QNEX-NET-D5-001: build static qnex-pxd on build host (OpenSSL 3.5) and bring up primary PQC order channel.
set -euo pipefail

SRC=/mnt/array/qnex/rt01-minlocal/d5v2/src
OUT=/mnt/array/qnex/rt01-minlocal/pxd
mkdir -p "$OUT"
cp /pkg/qnex_pxd.c "$SRC/qnex_pxd.c"

podman run --rm -v "$SRC:/src:Z" -v "$OUT:/out:Z" localhost/qnex/rtcore-build:0.15 bash -c '
  set -euo pipefail
  cd /src
  gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -static qnex_pxd.c qnex_pqc_cert.c -o /out/qnex-pxd -lcrypto -lpthread -ldl
  /out/qnex-pxd 2>&1 | head -1 || true
'
ls -lh "$OUT/qnex-pxd"
echo "PXD-BUILD-OK"
