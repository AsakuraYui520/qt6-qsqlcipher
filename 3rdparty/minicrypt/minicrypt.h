/* SPDX-License-Identifier: GPL-2.0-only */
/* minicrypt - minimal cryptographic primitives used by SQLCipher
 * Only the algorithms required by the SQLCipher codec provider are provided:
 * AES-256-CBC, SHA-1/SHA-256/SHA-512, HMAC, PBKDF2 and a Fortuna style CSPRNG.
 * All exported symbols use the mc_ prefix so they never clash with libtomcrypt.
 */
#ifndef MINICRYPT_H
#define MINICRYPT_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MC_VERSION_STRING "minicrypt 1.0"

#define MC_OK 0
#define MC_ERROR (-1)

#define MC_AES_BLOCK_SIZE 16
#define MC_AES_MAX_KEY_SIZE 32
#define MC_AES_MAX_ROUNDS 14

#define MC_MAX_DIGEST_SIZE 64
#define MC_MAX_BLOCK_SIZE 128

typedef unsigned char mc_u8;
typedef unsigned int mc_u32;
typedef unsigned long long mc_u64;

/* ------------------------------------------------------------------ */
/* AES                                                                 */
/* ------------------------------------------------------------------ */

typedef struct {
    mc_u32 ek[4 * (MC_AES_MAX_ROUNDS + 1)];
    mc_u32 dk[4 * (MC_AES_MAX_ROUNDS + 1)];
    mc_u8  ekb[MC_AES_MAX_ROUNDS + 1][MC_AES_BLOCK_SIZE];
    mc_u8  dkb[MC_AES_MAX_ROUNDS + 1][MC_AES_BLOCK_SIZE];
    int nr;
} mc_aes_key;

int mc_aes_setup(const mc_u8 *key, int keylen, mc_aes_key *skey);
void mc_aes_encrypt_block(const mc_u8 *in, mc_u8 *out, const mc_aes_key *skey);
void mc_aes_decrypt_block(const mc_u8 *in, mc_u8 *out, const mc_aes_key *skey);
void mc_aes_key_done(mc_aes_key *skey);

/* ------------------------------------------------------------------ */
/* Hash functions                                                      */
/* ------------------------------------------------------------------ */

typedef struct {
    mc_u64 length;
    mc_u32 state[5];
    mc_u32 curlen;
    mc_u8 buf[64];
} mc_sha1_ctx;

typedef struct {
    mc_u64 length;
    mc_u32 state[8];
    mc_u32 curlen;
    mc_u8 buf[64];
} mc_sha256_ctx;

typedef struct {
    mc_u64 length;
    mc_u64 state[8];
    mc_u32 curlen;
    mc_u8 buf[128];
} mc_sha512_ctx;

void mc_sha1_init(mc_sha1_ctx *ctx);
void mc_sha1_process(mc_sha1_ctx *ctx, const mc_u8 *in, unsigned long inlen);
void mc_sha1_done(mc_sha1_ctx *ctx, mc_u8 *out);
void mc_sha1_done_raw(mc_sha1_ctx *ctx, mc_u8 *out);

void mc_sha256_init(mc_sha256_ctx *ctx);
void mc_sha256_process(mc_sha256_ctx *ctx, const mc_u8 *in, unsigned long inlen);
void mc_sha256_done(mc_sha256_ctx *ctx, mc_u8 *out);
void mc_sha256_done_raw(mc_sha256_ctx *ctx, mc_u8 *out);

void mc_sha512_init(mc_sha512_ctx *ctx);
void mc_sha512_process(mc_sha512_ctx *ctx, const mc_u8 *in, unsigned long inlen);
void mc_sha512_done(mc_sha512_ctx *ctx, mc_u8 *out);
void mc_sha512_done_raw(mc_sha512_ctx *ctx, mc_u8 *out);

typedef union {
    mc_sha1_ctx sha1;
    mc_sha256_ctx sha256;
    mc_sha512_ctx sha512;
} mc_hash_state;

typedef struct {
    const char *name;
    mc_u32 hashsize;
    mc_u32 blocksize;
    int (*init)(mc_hash_state *state);
    int (*process)(mc_hash_state *state, const mc_u8 *in, unsigned long inlen);
    int (*done)(mc_hash_state *state, mc_u8 *out);
} mc_hash_descriptor;

extern const mc_hash_descriptor mc_hash_descriptor_table[];
#define mc_sha1_desc mc_hash_descriptor_table[0]
#define mc_sha256_desc mc_hash_descriptor_table[1]
#define mc_sha512_desc mc_hash_descriptor_table[2]

int mc_register_hash(const mc_hash_descriptor *hash);
int mc_find_hash(const char *name);

/* ------------------------------------------------------------------ */
/* HMAC                                                                */
/* ------------------------------------------------------------------ */

typedef struct {
    mc_hash_state md;
    int hash;
    mc_u8 opad[MC_MAX_BLOCK_SIZE];
} mc_hmac_state;

int mc_hmac_init(mc_hmac_state *hmac, int hash, const mc_u8 *key, unsigned long keylen);
int mc_hmac_process(mc_hmac_state *hmac, const mc_u8 *in, unsigned long inlen);
int mc_hmac_done(mc_hmac_state *hmac, mc_u8 *out, unsigned long *outlen);

/* ------------------------------------------------------------------ */
/* PBKDF2 (PKCS#5 v2.0)                                                */
/* ------------------------------------------------------------------ */

int mc_pbkdf2(const mc_u8 *pass, unsigned long pass_len,
              const mc_u8 *salt, unsigned long salt_len,
              int iterations, int hash_idx,
              mc_u8 *out, unsigned long *outlen);

/* ------------------------------------------------------------------ */
/* CBC mode over AES                                                   */
/* ------------------------------------------------------------------ */

typedef struct {
    mc_aes_key key;
    mc_u8 iv[MC_AES_BLOCK_SIZE];
    int cipher;
    int blocklen;
} mc_cbc_state;

typedef struct {
    const char *name;
    int min_key_length;
    int max_key_length;
    int block_length;
} mc_cipher_descriptor;

extern const mc_cipher_descriptor mc_cipher_descriptor_table[];
#define mc_aes_desc mc_cipher_descriptor_table[0]

int mc_register_cipher(const mc_cipher_descriptor *cipher);
int mc_find_cipher(const char *name);

int mc_cbc_start(int cipher, const mc_u8 *iv, const mc_u8 *key, int keylen,
                 int num_rounds, mc_cbc_state *cbc);
int mc_cbc_encrypt(const mc_u8 *pt, mc_u8 *ct, unsigned long len, mc_cbc_state *cbc);
int mc_cbc_decrypt(const mc_u8 *ct, mc_u8 *pt, unsigned long len, mc_cbc_state *cbc);
int mc_cbc_done(mc_cbc_state *cbc);

/* optional AES-NI fast paths; they fall back to no-ops on unsupported CPUs
 * and are only entered when mc_aesni_available() returns non-zero */
int mc_aesni_available(void);
void mc_aesni_encrypt_block(const mc_u8 *in, mc_u8 *out, const mc_aes_key *skey);
void mc_aesni_decrypt_block(const mc_u8 *in, mc_u8 *out, const mc_aes_key *skey);
void mc_aesni_cbc_encrypt(const mc_u8 *pt, mc_u8 *ct, unsigned long len, mc_cbc_state *cbc);
void mc_aesni_cbc_decrypt(const mc_u8 *ct, mc_u8 *pt, unsigned long len, mc_cbc_state *cbc);

/* ------------------------------------------------------------------ */
/* PRNG (Fortuna style, AES-256-CTR generator, SHA-256 reseed)         */
/* ------------------------------------------------------------------ */

typedef struct {
    mc_sha256_ctx pool;
    mc_aes_key skey;
    mc_u8 key[32];
    mc_u8 iv[16];
    unsigned long pool0_len;
    unsigned long wd;
    unsigned long reset_cnt;
    int ready;
    int inited;
} mc_prng_state;

typedef struct {
    const char *name;
    int (*start)(mc_prng_state *prng);
    int (*add_entropy)(const mc_u8 *in, unsigned long inlen, mc_prng_state *prng);
    int (*ready)(mc_prng_state *prng);
    unsigned long (*read)(mc_u8 *out, unsigned long outlen, mc_prng_state *prng);
    int (*done)(mc_prng_state *prng);
} mc_prng_descriptor;

extern const mc_prng_descriptor mc_fortuna_desc;

int mc_register_prng(const mc_prng_descriptor *prng);

int mc_fortuna_start(mc_prng_state *prng);
int mc_fortuna_add_entropy(const mc_u8 *in, unsigned long inlen, mc_prng_state *prng);
int mc_fortuna_ready(mc_prng_state *prng);
unsigned long mc_fortuna_read(mc_u8 *out, unsigned long outlen, mc_prng_state *prng);
int mc_fortuna_done(mc_prng_state *prng);

/* reads entropy from the operating system, returns bytes written */
unsigned long mc_rng_get_bytes(mc_u8 *out, unsigned long outlen, void (*callback)(void));

/* ------------------------------------------------------------------ */
/* internal helpers                                                    */
/* ------------------------------------------------------------------ */

void mc_zeromem(void *ptr, unsigned long len);

#ifdef __cplusplus
}
#endif

#endif /* MINICRYPT_H */
