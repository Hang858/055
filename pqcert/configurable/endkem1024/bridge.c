#include "bridge.h"
#include "param.h"
#include "keygen.h"
#include "kem.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/*
 * Private key layout:
 *   h[PKLEN] || f[DIM_N] || g[DIM_N] || F[DIM_N] || G[DIM_N] || k[DIM_N] || w[DIM_N * 2]
 * h is the public key; w is kept because decapsulation needs it.
 */
#define END1024_SK_LEN (PKLEN + 5 * DIM_N + 2 * DIM_N)

static int end1024_keygen_once(uint8_t *pk, uint8_t *sk)
{
    int8_t h[PKLEN];
    int8_t f[DIM_N], g[DIM_N], F[DIM_N], G[DIM_N], k[DIM_N];
    int16_t w[DIM_N];
    void *tmpmalloc;
    void *tmp;

    if (pk == NULL || sk == NULL) return -1;

    tmpmalloc = malloc(22 * DIM_N + 18);
    if (tmpmalloc == NULL) return -1;
    tmp = (void *)(((uintptr_t)tmpmalloc + 7) & ~(uintptr_t)7);

    END_keygen(h, f, g, F, G, w, k, tmp, 22 * DIM_N);

    memcpy(pk, h, PKLEN);
    memcpy(sk, h, PKLEN);
    memcpy(sk + PKLEN, f, DIM_N);
    memcpy(sk + PKLEN + DIM_N, g, DIM_N);
    memcpy(sk + PKLEN + 2 * DIM_N, F, DIM_N);
    memcpy(sk + PKLEN + 3 * DIM_N, G, DIM_N);
    memcpy(sk + PKLEN + 4 * DIM_N, k, DIM_N);
    memcpy(sk + PKLEN + 5 * DIM_N, w, DIM_N * sizeof(int16_t));

    free(tmpmalloc);
    return 0;
}

int end1024_keypair(uint8_t *pk, uint8_t *sk)
{
    return end1024_keygen_once(pk, sk);
}

int end1024_encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk)
{
    if (ct == NULL || ss == NULL || pk == NULL) return -1;
    END_cca_encrypt((int8_t *)pk, (int8_t *)ct, (int8_t *)ss);
    return 0;
}

int end1024_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk)
{
    int8_t h[PKLEN];
    int8_t f[DIM_N], g[DIM_N], F[DIM_N], G[DIM_N], k[DIM_N];
    int16_t w[DIM_N];

    if (ss == NULL || ct == NULL || sk == NULL) return -1;

    memcpy(h, sk, PKLEN);
    memcpy(f, sk + PKLEN, DIM_N);
    memcpy(g, sk + PKLEN + DIM_N, DIM_N);
    memcpy(F, sk + PKLEN + 2 * DIM_N, DIM_N);
    memcpy(G, sk + PKLEN + 3 * DIM_N, DIM_N);
    memcpy(k, sk + PKLEN + 4 * DIM_N, DIM_N);
    memcpy(w, sk + PKLEN + 5 * DIM_N, DIM_N * sizeof(int16_t));

    END_cca_decrypt(h, (int8_t *)ct, (int8_t *)ss, f, g, F, G, k, w);
    return 0;
}
