/* SPDX-License-Identifier: GPL-2.0-only */
/* Fortuna style CSPRNG: SHA-256 reseeding, AES-256-CTR output. */
#include <string.h>
#include "minicrypt.h"

static void mc_fortuna_iv_inc(mc_prng_state *prng)
{
    int i;

    for (i = 0; i < 16; i++) {
        prng->iv[i] = (mc_u8)(prng->iv[i] + 1);
        if (prng->iv[i] != 0) break;
    }
}

static int mc_fortuna_reseed(mc_prng_state *prng)
{
    mc_u8 pool_digest[32];
    mc_sha256_ctx md;

    mc_sha256_done(&prng->pool, pool_digest);

    /* new key = SHA256(K || SHA256(pool)) */
    mc_sha256_init(&md);
    mc_sha256_process(&md, prng->key, 32);
    mc_sha256_process(&md, pool_digest, 32);
    mc_sha256_done(&md, prng->key);

    if (mc_aes_setup(prng->key, 32, &prng->skey) != MC_OK) {
        mc_zeromem(pool_digest, sizeof(pool_digest));
        return MC_ERROR;
    }

    mc_fortuna_iv_inc(prng);
    prng->pool0_len = 0;
    prng->reset_cnt++;
    mc_sha256_init(&prng->pool);

    mc_zeromem(pool_digest, sizeof(pool_digest));
    return MC_OK;
}

int mc_fortuna_start(mc_prng_state *prng)
{
    if (prng == NULL) return MC_ERROR;

    memset(prng, 0, sizeof(*prng));
    mc_sha256_init(&prng->pool);
    if (mc_aes_setup(prng->key, 32, &prng->skey) != MC_OK) return MC_ERROR;
    prng->inited = 1;
    prng->ready = 0;
    return MC_OK;
}

int mc_fortuna_add_entropy(const mc_u8 *in, unsigned long inlen, mc_prng_state *prng)
{
    mc_u8 header[2];

    if (prng == NULL) return MC_ERROR;
    if (!prng->inited) {
        if (mc_fortuna_start(prng) != MC_OK) return MC_ERROR;
    }
    if (in == NULL || inlen == 0) return MC_ERROR;
    if (inlen > 32) inlen = 32;

    header[0] = 0;
    header[1] = (mc_u8)inlen;
    mc_sha256_process(&prng->pool, header, 2);
    mc_sha256_process(&prng->pool, in, inlen);
    prng->pool0_len += inlen;
    return MC_OK;
}

int mc_fortuna_ready(mc_prng_state *prng)
{
    if (prng == NULL) return MC_ERROR;
    if (!prng->inited) {
        if (mc_fortuna_start(prng) != MC_OK) return MC_ERROR;
    }
    if (mc_fortuna_reseed(prng) != MC_OK) {
        prng->ready = 0;
        return MC_ERROR;
    }
    prng->ready = 1;
    return MC_OK;
}

unsigned long mc_fortuna_read(mc_u8 *out, unsigned long outlen, mc_prng_state *prng)
{
    mc_u8 tmp[MC_AES_BLOCK_SIZE];
    mc_u8 new_key[32];
    unsigned long produced;
    unsigned long remaining;

    if (prng == NULL || out == NULL || outlen == 0) return 0;
    if (!prng->ready) return 0;

    if (prng->pool0_len >= 64) {
        if (mc_fortuna_reseed(prng) != MC_OK) return 0;
    }
    if (prng->reset_cnt == 0) return 0;

    produced = outlen;
    remaining = outlen;

    while (remaining >= MC_AES_BLOCK_SIZE) {
        mc_aes_encrypt_block(prng->iv, out, &prng->skey);
        out += MC_AES_BLOCK_SIZE;
        remaining -= MC_AES_BLOCK_SIZE;
        mc_fortuna_iv_inc(prng);
    }
    if (remaining > 0) {
        mc_aes_encrypt_block(prng->iv, tmp, &prng->skey);
        memcpy(out, tmp, (size_t)remaining);
        mc_fortuna_iv_inc(prng);
    }

    /* rekey the generator after every read */
    mc_aes_encrypt_block(prng->iv, new_key, &prng->skey);
    mc_fortuna_iv_inc(prng);
    mc_aes_encrypt_block(prng->iv, new_key + 16, &prng->skey);
    mc_fortuna_iv_inc(prng);
    memcpy(prng->key, new_key, 32);
    if (mc_aes_setup(prng->key, 32, &prng->skey) != MC_OK) {
        mc_zeromem(tmp, sizeof(tmp));
        mc_zeromem(new_key, sizeof(new_key));
        return 0;
    }

    mc_zeromem(tmp, sizeof(tmp));
    mc_zeromem(new_key, sizeof(new_key));
    return produced;
}

int mc_fortuna_done(mc_prng_state *prng)
{
    if (prng == NULL) return MC_ERROR;
    mc_zeromem(prng, sizeof(*prng));
    return MC_OK;
}

const mc_prng_descriptor mc_fortuna_desc = {
    "fortuna",
    mc_fortuna_start,
    mc_fortuna_add_entropy,
    mc_fortuna_ready,
    mc_fortuna_read,
    mc_fortuna_done
};

int mc_register_prng(const mc_prng_descriptor *prng)
{
    if (prng == NULL || prng->name == NULL) return MC_ERROR;
    if (strcmp(prng->name, "fortuna") != 0) return MC_ERROR;
    if (prng->start != mc_fortuna_start || prng->read != mc_fortuna_read) return MC_ERROR;
    return MC_OK;
}
