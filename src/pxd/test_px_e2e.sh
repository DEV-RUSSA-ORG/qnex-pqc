#!/usr/bin/env bash
# test_px_e2e.sh — NH-242 acceptance probes at binary level (FIX-ORDER 14.12):
#   original(04:33 lineage) <-> v-fixed ONLINE, v-fixed <-> v-fixed ONLINE,
#   plus a negative control: reconstructed v0102-regression build must REJECT.
# Run inside a staging dir containing:
#   qnex_pqc_cert.c qnex_pqc_cert.h   (canon certification sources)
#   pxd_orig.c                        (qnex_pxd_d5v2.c — pre-regression original)
#   pxd_fixed.c                       (qnex_pxd.c — fixed)
# Processes are always terminated by explicit PID (no pattern kills).
set -u
cd "$(dirname "$0")"
CC="gcc -std=gnu11 -O2 -w -static"
fails=0

if [ "${PXE2E_SKIP_BUILD:-0}" != "1" ]; then
echo "[build] original/fixed/broken"
mkdir -p bin
$CC -I. pxd_orig.c   qnex_pqc_cert.c -o bin/pxd_orig   -lcrypto || exit 2
$CC -I. pxd_fixed.c  qnex_pqc_cert.c -o bin/pxd_fixed  -lcrypto || exit 2
# negative control: reconstruct the NH-242 regression (variable-length meta read)
python3 - <<'EOF'
src = open('pxd_fixed.c').read()
src = src.replace(
"""    /* Fixed-size sealed meta (HELLO_META_LEN + tag): the read length must match
     * the client write length exactly; a variable-length read here deadlocks the
     * handshake (AKE regression v0102+, NH-242). */
    if (meta_cap != HELLO_META_LEN || read_full_to(fd, meta_out, HELLO_META_LEN + 16, AKE_TIMEOUT_MS) != 0) return -1;
    size_t mlen = HELLO_META_LEN;""",
"""    if (meta_cap < 16 || read_full_to(fd, meta_out, meta_cap, AKE_TIMEOUT_MS) != 0) return -1;
    size_t mlen = meta_cap - 16;""")
src = src.replace(
"uint8_t meta[HELLO_META_LEN + 16] = {0}, sess[32]; char kid[17];",
"uint8_t meta[256] = {0}, sess[32]; char kid[17];")
src = src.replace(
"int arc = ake_server_fd(cfd, hub.ek, hub.dk, reg_dir, meta, HELLO_META_LEN, kid, sess);",
"int arc = ake_server_fd(cfd, hub.ek, hub.dk, reg_dir, meta, sizeof(meta), kid, sess);")
src = src.replace(
"""        uint8_t meta[HELLO_META_LEN] = {0}, sess[32];
        size_t hl = strlen(hostname);
        if (hl >= HELLO_META_LEN) hl = HELLO_META_LEN - 1;
        memcpy(meta, hostname, hl);
        if (ake_client_fd(fd, node.ek, node.dk, hub_ek, meta, HELLO_META_LEN, sess) != 0) {""",
"""        uint8_t meta[256] = {0}, sess[32];
        size_t hl = strlen(hostname);
        memcpy(meta, hostname, hl);
        if (ake_client_fd(fd, node.ek, node.dk, hub_ek, meta, hl, sess) != 0) {""")
open('pxd_broken.c','w').write(src)
EOF
$CC -I. pxd_broken.c qnex_pqc_cert.c -o bin/pxd_broken -lcrypto || exit 2
else
echo "[build] skipped (PXE2E_SKIP_BUILD=1, using prebuilt bin/)"
fi

echo "[keys] deterministic test-only seeds (fixture, not real node material)"
head -c 32 /dev/urandom > hub.seed
head -c 32 /dev/urandom > node.seed
HUBID=$(./bin/pxd_fixed pubkey hub.seed hub.ek)
NODEID=$(./bin/pxd_fixed pubkey node.seed node.ek)
echo "hub=$HUBID node=$NODEID"

free_port() { # first free port >= $1
    local p=$1
    while ss -ltn 2>/dev/null | grep -q ":$p "; do p=$((p+1)); done
    echo $p
}

run_pair() { # hub_bin node_bin tag expect(ONLINE|REJECT)
    local hub_bin=$1 node_bin=$2 tag=$3 expect=$4
    local port; port=$(free_port $(( (RANDOM % 2000) + 46000 )))
    local d="run_$tag"; rm -rf "$d"; mkdir -p "$d/reg" "$d/exec" "$d/spool"
    cp node.ek "$d/reg/$NODEID.ek"
    "./bin/$hub_bin" hub-server "$port" hub.seed "$d/reg" "$d/exec" "$d/map" >"$d/hub.log" 2>&1 &
    local hp=$!
    local n=0; until grep -q "PXD-HUB-READY" "$d/hub.log" 2>/dev/null || [ $n -ge 50 ]; do sleep 0.1; n=$((n+1)); done
    "./bin/$node_bin" node-agent 127.0.0.1 "$port" node.seed hub.ek "$d/spool" >"$d/node.log" 2>&1 &
    local np=$!
    n=0
    if [ "$expect" = ONLINE ]; then
        until grep -q "PXD-HUB-ONLINE" "$d/hub.log" 2>/dev/null || [ $n -ge 100 ]; do sleep 0.1; n=$((n+1)); done
        if grep -q "PXD-HUB-ONLINE" "$d/hub.log"; then
            echo "PXE2E-PASS $tag (hub=$hub_bin node=$node_bin ONLINE)"
        else
            echo "PXE2E-FAIL $tag (expected ONLINE)"; tail -3 "$d/hub.log" "$d/node.log"; fails=$((fails+1))
        fi
    else
        until { grep -q "PXD-HUB-REJECT" "$d/hub.log" 2>/dev/null && grep -q "PXD-HUB-REJECT" "$d/hub.log"; } || [ $n -ge 100 ]; do sleep 0.1; n=$((n+1)); done
        if grep -q "PXD-HUB-REJECT" "$d/hub.log"; then
            echo "PXE2E-PASS $tag (regression build rejected as expected: $(grep PXD-HUB-REJECT "$d/hub.log" | head -1))"
        else
            echo "PXE2E-FAIL $tag (expected REJECT)"; tail -3 "$d/hub.log" "$d/node.log"; fails=$((fails+1))
        fi
    fi
    kill "$np" 2>/dev/null; kill "$hp" 2>/dev/null
    wait "$np" 2>/dev/null; wait "$hp" 2>/dev/null
}

run_pair pxd_fixed pxd_orig   FIXED-ORIG      ONLINE
run_pair pxd_orig  pxd_fixed  ORIG-FIXED     ONLINE
run_pair pxd_fixed pxd_fixed  FIXED-FIXED    ONLINE
run_pair pxd_broken pxd_fixed BROKEN-FIXED   REJECT

echo "PXE2E-SUMMARY fails=$fails"
[ "$fails" -eq 0 ]
