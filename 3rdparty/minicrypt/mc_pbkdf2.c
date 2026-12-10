/* SPDX-License-Identifier: GPL-2.0-only */
/* PBKDF2 (PKCS#5 v2.0, RFC 2898) with HMAC-SHA1/256/512.
 *
 * The HMAC ipad/opad states are computed once per call and copied for every
 * iteration, so each iteration only performs the two unavoidable compressions
 * (inner and outer) instead of rebuilding the HMAC key schedule each time. */
#include <string.h>
#include "minicrypt.h"

#define MC_HASH_COUNT 3

static const mc_hash_descriptor *mc_pbkdf2_hash(int idx)
{
    if (idx < 0 || idx >= MC_HASH_COUNT) return NULL;
    return &mc_hash_descriptor_table[idx];
}

static void mc_pbkdf2_process(int hash_idx, mc_hash_state *state,
                              const mc_u8 *in, unsigned long inlen)
{
    switch (hash_idx) {
    case 0: mc_sha1_process(&state->sha1, in, inlen); break;
    case 1: mc_sha256_process(&state->sha256, in, inlen); break;
    default: mc_sha512_process(&state->sha512, in, inlen); break;
    }
}

/* finalize without wiping, PBKDF2 reuses the temporary state many times */
static void mc_pbkdf2_final(int hash_idx, mc_hash_state *state, mc_u8 *out)
{
    switch (hash_idx) {
    case 0: mc_sha1_done_raw(&state->sha1, out); break;
    case 1: mc_sha256_done_raw(&state->sha256, out); break;
    default: mc_sha512_done_raw(&state->sha512, out); break;
    }
}

int mc_pbkdf2(const mc_u8 *pass, unsigned long pass_len,
              const mc_u8 *salt, unsigned long salt_len,
              int iterations, int hash_idx,
              mc_u8 *out, unsigned long *outlen)
{
    const mc_hash_descriptor *h;
    mc_hash_state inner_init, outer_init, s, o;
    mc_u8 kpad[MC_MAX_BLOCK_SIZE];
    mc_u8 ipad[MC_MAX_BLOCK_SIZE];
    mc_u8 opad[MC_MAX_BLOCK_SIZE];
    mc_u8 u[MC_MAX_DIGEST_SIZE];
    mc_u8 t[MC_MAX_DIGEST_SIZE];
    mc_u8 counter[4];
    unsigned long hlen, produced, block, i;
    int j;

    if (pass == NULL || salt == NULL || out == NULL || outlen == NULL) return MC_ERROR;
    if (iterations <= 0) return MC_ERROR;

    h = mc_pbkdf2_hash(hash_idx);
    if (h == NULL) return MC_ERROR;

    hlen = h->hashsize;

    memset(kpad, 0, sizeof(kpad));
    if (pass_len > h->blocksize) {
        if (h->init(&s) != MC_OK ||
            h->process(&s, pass, pass_len) != MC_OK ||
            h->done(&s, kpad) != MC_OK) {
            return MC_ERROR;
        }
    } else if (pass_len > 0) {
        memcpy(kpad, pass, (size_t)pass_len);
    }

    for (i = 0; i < h->blocksize; i++) {
        ipad[i] = kpad[i] ^ 0x36;
        opad[i] = kpad[i] ^ 0x5c;
    }
    if (h->init(&inner_init) != MC_OK ||
        h->process(&inner_init, ipad, h->blocksize) != MC_OK ||
        h->init(&outer_init) != MC_OK ||
        h->process(&outer_init, opad, h->blocksize) != MC_OK) {
        mc_zeromem(kpad, sizeof(kpad));
        mc_zeromem(ipad, sizeof(ipad));
        mc_zeromem(opad, sizeof(opad));
        return MC_ERROR;
    }

    produced = 0;
    for (block = 1; produced < *outlen; block++) {
        counter[0] = (mc_u8)(block >> 24);
        counter[1] = (mc_u8)(block >> 16);
        counter[2] = (mc_u8)(block >> 8);
        counter[3] = (mc_u8)block;

        s = inner_init;
        mc_pbkdf2_process(hash_idx, &s, salt, salt_len);
        mc_pbkdf2_process(hash_idx, &s, counter, 4);
        mc_pbkdf2_final(hash_idx, &s, u);

        o = outer_init;
        mc_pbkdf2_process(hash_idx, &o, u, hlen);
        mc_pbkdf2_final(hash_idx, &o, u);

        memcpy(t, u, (size_t)hlen);

        for (j = 1; j < iterations; j++) {
            s = inner_init;
            mc_pbkdf2_process(hash_idx, &s, u, hlen);
            mc_pbkdf2_final(hash_idx, &s, u);

            o = outer_init;
            mc_pbkdf2_process(hash_idx, &o, u, hlen);
            mc_pbkdf2_final(hash_idx, &o, u);

            for (i = 0; i < hlen; i++) t[i] ^= u[i];
        }

        for (i = 0; i < hlen && produced < *outlen; i++, produced++) {
            out[produced] = t[i];
        }
    }

    mc_zeromem(kpad, sizeof(kpad));
    mc_zeromem(ipad, sizeof(ipad));
    mc_zeromem(opad, sizeof(opad));
    mc_zeromem(u, sizeof(u));
    mc_zeromem(t, sizeof(t));
    mc_zeromem(&inner_init, sizeof(inner_init));
    mc_zeromem(&outer_init, sizeof(outer_init));
    mc_zeromem(&s, sizeof(s));
    mc_zeromem(&o, sizeof(o));
    return MC_OK;
}
