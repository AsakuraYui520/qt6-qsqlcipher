/* SPDX-License-Identifier: GPL-2.0-only */
/* HMAC (RFC 2104) over the hashes provided by minicrypt. */
#include <string.h>
#include "minicrypt.h"

#define MC_HASH_COUNT 3

static const mc_hash_descriptor *mc_hash_at(int idx)
{
    if (idx < 0 || idx >= MC_HASH_COUNT) return NULL;
    return &mc_hash_descriptor_table[idx];
}

int mc_hmac_init(mc_hmac_state *hmac, int hash, const mc_u8 *key, unsigned long keylen)
{
    const mc_hash_descriptor *h;
    mc_hash_state tmp;
    mc_u8 kpad[MC_MAX_BLOCK_SIZE];
    mc_u8 digest[MC_MAX_DIGEST_SIZE];
    unsigned long i;

    if (hmac == NULL || key == NULL) return MC_ERROR;
    h = mc_hash_at(hash);
    if (h == NULL) return MC_ERROR;

    memset(kpad, 0, sizeof(kpad));
    if (keylen > h->blocksize) {
        if (h->init(&tmp) != MC_OK ||
            h->process(&tmp, key, keylen) != MC_OK ||
            h->done(&tmp, digest) != MC_OK) {
            mc_zeromem(kpad, sizeof(kpad));
            return MC_ERROR;
        }
        memcpy(kpad, digest, h->hashsize);
        mc_zeromem(digest, sizeof(digest));
    } else {
        memcpy(kpad, key, (size_t)keylen);
    }

    for (i = 0; i < h->blocksize; i++) kpad[i] ^= 0x36;
    if (h->init(&hmac->md) != MC_OK || h->process(&hmac->md, kpad, h->blocksize) != MC_OK) {
        mc_zeromem(kpad, sizeof(kpad));
        return MC_ERROR;
    }

    for (i = 0; i < h->blocksize; i++) kpad[i] ^= (0x36 ^ 0x5c);
    memset(hmac->opad, 0, sizeof(hmac->opad));
    memcpy(hmac->opad, kpad, h->blocksize);
    hmac->hash = hash;

    mc_zeromem(kpad, sizeof(kpad));
    return MC_OK;
}

int mc_hmac_process(mc_hmac_state *hmac, const mc_u8 *in, unsigned long inlen)
{
    const mc_hash_descriptor *h;

    if (hmac == NULL) return MC_ERROR;
    if (in == NULL && inlen != 0) return MC_ERROR;
    h = mc_hash_at(hmac->hash);
    if (h == NULL) return MC_ERROR;
    if (inlen == 0) return MC_OK;
    return h->process(&hmac->md, in, inlen);
}

int mc_hmac_done(mc_hmac_state *hmac, mc_u8 *out, unsigned long *outlen)
{
    const mc_hash_descriptor *h;
    mc_hash_state outer;
    mc_u8 digest[MC_MAX_DIGEST_SIZE];
    mc_u8 result[MC_MAX_DIGEST_SIZE];
    unsigned long n;

    if (hmac == NULL || out == NULL || outlen == NULL) return MC_ERROR;
    h = mc_hash_at(hmac->hash);
    if (h == NULL) return MC_ERROR;

    if (h->done(&hmac->md, digest) != MC_OK) return MC_ERROR;

    if (h->init(&outer) != MC_OK ||
        h->process(&outer, hmac->opad, h->blocksize) != MC_OK ||
        h->process(&outer, digest, h->hashsize) != MC_OK ||
        h->done(&outer, result) != MC_OK) {
        mc_zeromem(digest, sizeof(digest));
        return MC_ERROR;
    }

    n = *outlen;
    if (n > h->hashsize) n = h->hashsize;
    memcpy(out, result, (size_t)n);
    *outlen = h->hashsize;

    mc_zeromem(digest, sizeof(digest));
    mc_zeromem(result, sizeof(result));
    mc_zeromem(hmac, sizeof(*hmac));
    return MC_OK;
}
