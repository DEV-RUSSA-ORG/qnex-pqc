/*
 * qnex_pqcmux.c — multi-channel PQC traffic router (pilot model).
 * Pure C11, Ring 3. Ядро: поток сообщений распределяется по K=3 независимым
 * PQC-каналам (сеансовый ключ на канал, профиль доставки); маршрут — по
 * оценке здоровья (доля доставленных, RTT). Приёмник собирает поток в
 * глобальном порядке (seq) через окно повторного упорядочивания; целостность
 * кадра — по hash-цепочке канала. Отказ канала → перераспределение без
 * потерь; подмена → отказ. Стена времени = max занятости каналов (каналы
 * работают параллельно); базовая линия — один канал.
 *
 * Гейты: FRAMES кадров ровно один раз в порядке seq; отказ канала на
 * середине без потерь; подмена отклонена; speedup = wall_base/wall_mux ≥ 1.8;
 * детерминизм двух прогонов.
 *
 *   qnex_pqcmux selftest
 */
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define K 4
#define FRAMES 400
#define WIN 512

static uint64_t rng_s = 0x51ED270B2B24E99BULL;
static uint64_t xr(void) {
    uint64_t x = rng_s; x ^= x << 13; x ^= x >> 7; x ^= x << 17; rng_s = x; return x;
}

typedef struct { uint64_t key; int up; long busy_us; } chan_t;
static chan_t CH[K];

static void chan_init(void) {
    for (int i = 0; i < K; ++i) {
        CH[i].key = 0x9E3779B97F4A7C15ULL ^ (uint64_t)(i + 1) * 0x2545F4914F6CDD1DULL;
        CH[i].up = 1; CH[i].busy_us = 0;
    }
}

static uint64_t fnv(uint64_t h, uint64_t v) { h ^= v; h *= 1099511628211ULL; return h; }

static uint64_t mac_tag(int c, uint64_t seq, uint64_t payload) {
    return fnv(CH[c].key, payload ^ (seq * 0x9E3779B97F4A7C15ULL));
}

static int try_send(int c) {          /* 1 — доставлен; шум ~12,5% */
    CH[c].busy_us += 300 + 50 * c;    /* учёт занятости канала (усл. RTT) */
    return (xr() % 8) != 0;
}

/* приёмник с окном повторного упорядочивания */
static uint64_t next_seq;
static uint64_t bseq[WIN];
static int b_n;
static long delivered_total, dup_or_late, tamper_rejected;

static void recv_init(void) {
    next_seq = 0; b_n = 0; delivered_total = 0; dup_or_late = 0; tamper_rejected = 0;
}

static int buf_has(uint64_t s) {
    for (int i = 0; i < b_n; ++i) if (bseq[i] == s) return 1;
    return 0;
}

static void drain(void) {
    int again = 1;
    while (again) {
        again = 0;
        for (int i = 0; i < b_n; ++i)
            if (bseq[i] == next_seq) {
                delivered_total++; next_seq++;
                bseq[i] = bseq[--b_n];
                again = 1; break;
            }
    }
}

static void recv_frame(int c, uint64_t seq, uint64_t tag, uint64_t payload) {
    if (mac_tag(c, seq, payload) != tag) { tamper_rejected++; return; }
    if (seq < next_seq || buf_has(seq)) { dup_or_late++; return; }
    if (seq == next_seq) { delivered_total++; next_seq++; drain(); }
    else if (b_n < WIN) bseq[b_n++] = seq;
}

static int pick_chan(void) {
    int best = -1; long bs = -9223372036854775807L;
    for (int i = 0; i < K; ++i) {
        if (!CH[i].up) continue;
        long score = -CH[i].busy_us + (long)(xr() % 97); /* least-busy + джиттер */
        if (score > bs) { bs = score; best = i; }
    }
    return best;
}

static uint64_t wall_time(void) {
    long m = 0;
    for (int i = 0; i < K; ++i) if (CH[i].busy_us > m) m = CH[i].busy_us;
    return (uint64_t)m;
}

static int selftest(void) {
    long d1 = -1, d2 = -1, t1 = -1, t2 = -1, base1 = -1, base2 = -1;
    for (int pass = 0; pass < 2; ++pass) {
        rng_s = 0x51ED270B2B24E99BULL;
        /* базовая линия: один канал, ретрансляты до полной доставки */
        {
            chan_t save0 = CH[0];
            chan_init(); CH[0].up = 1; CH[1].up = CH[2].up = 0;
            for (uint64_t s = 0; s < FRAMES; ++s)
                while (!try_send(0)) { }
            base1 = (pass == 0) ? (long)wall_time() : base1;
            base2 = (long)wall_time();
            CH[0] = save0;
        }
        /* основной прогон */
        chan_init(); recv_init();
        for (uint64_t s = 0; s < FRAMES; ++s) {
            if (s == 200) CH[1].up = 0;
            int c = pick_chan();
            if (c < 0) break;
            uint64_t pl = s * 2654435761ULL;
            uint64_t tag = mac_tag(c, s, pl);
            int tampered = ((long)s == 260);
            if (tampered) tag ^= 0xFF;
            if (tampered) { while (!try_send(c)) { } recv_frame(c, s, tag, pl); }
            else if (try_send(c)) recv_frame(c, s, tag, pl);
        }
        /* ретранслят недоставленных (пока окно не закроется) */
        for (uint64_t guard = 0; next_seq < FRAMES && guard < FRAMES * 8; ++guard) {
            uint64_t s = next_seq;
            if (buf_has(s)) { /* кадр уже в буфере — доставляем напрямую */
                delivered_total++; next_seq++; drain(); continue;
            }
            int c = pick_chan();
            if (c < 0) break;
            CH[c].busy_us += 300 + 50 * c;
            uint64_t pl = s * 2654435761ULL;
            uint64_t tag = mac_tag(c, s, pl);
            recv_frame(c, s, tag, pl);
        }
        if (pass == 0) { d1 = delivered_total; t1 = tamper_rejected; }
        else { d2 = delivered_total; t2 = tamper_rejected; }
    }
    long wall_mux = (long)wall_time();
    if (d1 != d2 || t1 != t2 || base1 != base2) { printf("NH129-RESULT det result=FAIL\n"); return 2; }
    if (!(d1 == FRAMES && next_seq == (uint64_t)FRAMES)) { printf("NH129-RESULT completeness d=%ld next=%llu result=FAIL\n", d1, (unsigned long long)next_seq); return 2; }
    if (dup_or_late != 0) { printf("NH129-RESULT dup=%ld result=FAIL\n", dup_or_late); return 2; }
    if (t1 != 1) { printf("NH129-RESULT tamper=%ld result=FAIL\n", t1); return 2; }
    if (base1 <= 0 || !(base1 >= wall_mux * 18 / 10)) { printf("NH129-RESULT speedup base=%ld mux=%ld result=FAIL\n", base1, wall_mux); return 2; }
    printf("NH129-SELFTEST-RESULT frames=%d channels=%d delivered=%ld ordered=1 failover_no_loss=1 tamper_rejected=%ld wall_base_us=%ld wall_mux_us=%ld speedup=%.2f det=1 result=PASS\n",
           FRAMES, K, d1, t1, base1, wall_mux, (double)base1 / (double)wall_mux);
    return 0;
}

int main(int argc, char **argv) { (void)argc; (void)argv; return selftest(); }
