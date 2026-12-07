/*
 * END-1024 KEM descriptor for the pqc registry.
 *
 * C reference code: https://github.com/Icarid-Liu/Explore_NTRU_Decryption
 * The private-key layout is project-private:
 *   h[PKLEN] || f[DIM_N] || g[DIM_N] || F[DIM_N] || G[DIM_N] || k[DIM_N] || w[2*DIM_N]
 */
#include "include/pq_alg.h"
#include "param.h"
#include "keygen.h"
#include "kem.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define END1024_SK_LEN (PKLEN + 5 * DIM_N + 2 * DIM_N)

static int end1024_keygen(uint8_t *pk, uint8_t *sk)
{
    int8_t h[PKLEN];
    int8_t f[DIM_N], g[DIM_N], F[DIM_N], G[DIM_N], k[DIM_N];
    int16_t w[DIM_N];
    void *tmpmalloc;
    void *tmp;

    if (pk == NULL || sk == NULL) return PQ_ERR_INVALID;

    tmpmalloc = malloc(22 * DIM_N + 18);
    if (tmpmalloc == NULL) return PQ_ERR_NOMEM;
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
    return PQ_OK;
}

static int end1024_pub_from_sk(const uint8_t *sk, uint8_t *pk)
{
    if (sk == NULL || pk == NULL) return PQ_ERR_INVALID;
    memcpy(pk, sk, PKLEN);
    return PQ_OK;
}

static int end1024_encaps(const uint8_t *pk, uint8_t *ct, size_t ct_cap,
                          uint8_t *ss, size_t ss_cap)
{
    if (pk == NULL || ct == NULL || ss == NULL) return PQ_ERR_INVALID;
    if (ct_cap < CIPHLEN || ss_cap < SECRETLEN) return PQ_ERR_BUFFER;
    END_cca_encrypt((int8_t *)pk, (int8_t *)ct, (int8_t *)ss);
    return PQ_OK;
}

static int end1024_decaps(const uint8_t *sk, const uint8_t *ct, size_t ct_len,
                          uint8_t *ss, size_t ss_cap)
{
    int8_t h[PKLEN];
    int8_t f[DIM_N], g[DIM_N], F[DIM_N], G[DIM_N], k[DIM_N];
    int16_t w[DIM_N];

    if (sk == NULL || ct == NULL || ss == NULL) return PQ_ERR_INVALID;
    if (ct_len != CIPHLEN || ss_cap < SECRETLEN) return PQ_ERR_BUFFER;

    memcpy(h, sk, PKLEN);
    memcpy(f, sk + PKLEN, DIM_N);
    memcpy(g, sk + PKLEN + DIM_N, DIM_N);
    memcpy(F, sk + PKLEN + 2 * DIM_N, DIM_N);
    memcpy(G, sk + PKLEN + 3 * DIM_N, DIM_N);
    memcpy(k, sk + PKLEN + 4 * DIM_N, DIM_N);
    memcpy(w, sk + PKLEN + 5 * DIM_N, DIM_N * sizeof(int16_t));

    END_cca_decrypt(h, (int8_t *)ct, (int8_t *)ss, f, g, F, G, k, w);
    return PQ_OK;
}

const pq_alg pq_end1024 = {
    .abi_version = PQ_ALG_ABI_VERSION,
    .kind        = PQ_KIND_KEM,
    .input       = PQ_INPUT_MESSAGE,
    .flags       = 0,
    .name        = "END-1024",
    .oid         = "1.3.6.1.4.1.54321.32.1",
    .tls_code    = 0,
    .version     = "END-1024-257-C",
    .pk_len      = PKLEN,
    .sk_len      = END1024_SK_LEN,
    .sig_len     = 0,
    .ct_len      = CIPHLEN,
    .ss_len      = SECRETLEN,
    .keygen      = end1024_keygen,
    .pub_from_sk = end1024_pub_from_sk,
    .sign        = NULL,
    .verify      = NULL,
    .encaps      = end1024_encaps,
    .decaps      = end1024_decaps,
};
