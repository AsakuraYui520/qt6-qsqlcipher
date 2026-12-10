/* SPDX-License-Identifier: GPL-2.0-only */
/* SHA-1, SHA-256 and SHA-512 (FIPS 180-4). */
#include <string.h>
#include "minicrypt.h"

#define MC_ROL32(x, n) (((x) << (n)) | ((x) >> (32 - (n))))
#define MC_ROR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define MC_ROL64(x, n) (((x) << (n)) | ((x) >> (64 - (n))))
#define MC_ROR64(x, n) (((x) >> (n)) | ((x) << (64 - (n))))

#define MC_LOAD32BE(p) \
    (((mc_u32)(p)[0] << 24) | ((mc_u32)(p)[1] << 16) | \
     ((mc_u32)(p)[2] << 8) | (mc_u32)(p)[3])

#define MC_STORE32BE(p, v) do { \
    (p)[0] = (mc_u8)((v) >> 24); (p)[1] = (mc_u8)((v) >> 16); \
    (p)[2] = (mc_u8)((v) >> 8);  (p)[3] = (mc_u8)(v); \
} while (0)

#define MC_LOAD64BE(p) \
    (((mc_u64)(p)[0] << 56) | ((mc_u64)(p)[1] << 48) | \
     ((mc_u64)(p)[2] << 40) | ((mc_u64)(p)[3] << 32) | \
     ((mc_u64)(p)[4] << 24) | ((mc_u64)(p)[5] << 16) | \
     ((mc_u64)(p)[6] << 8)  | (mc_u64)(p)[7])

#define MC_STORE64BE(p, v) do { \
    (p)[0] = (mc_u8)((v) >> 56); (p)[1] = (mc_u8)((v) >> 48); \
    (p)[2] = (mc_u8)((v) >> 40); (p)[3] = (mc_u8)((v) >> 32); \
    (p)[4] = (mc_u8)((v) >> 24); (p)[5] = (mc_u8)((v) >> 16); \
    (p)[6] = (mc_u8)((v) >> 8);  (p)[7] = (mc_u8)(v); \
} while (0)

/* ------------------------------------------------------------------ */
/* SHA-1                                                               */
/* ------------------------------------------------------------------ */

static void mc_sha1_compress(mc_u32 state[5], const mc_u8 *buf)
{
    mc_u32 w[80];
    mc_u32 a, b, c, d, e, t;
    int i;

    for (i = 0; i < 16; i++) w[i] = MC_LOAD32BE(buf + 4 * i);
    for (i = 16; i < 80; i++) {
        w[i] = MC_ROL32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    }

    a = state[0]; b = state[1]; c = state[2]; d = state[3]; e = state[4];

    for (i = 0; i < 80; i++) {
        if (i < 20) {
            t = ((b & c) | ((~b) & d)) + 0x5a827999u;
        } else if (i < 40) {
            t = (b ^ c ^ d) + 0x6ed9eba1u;
        } else if (i < 60) {
            t = ((b & c) | (b & d) | (c & d)) + 0x8f1bbcdcu;
        } else {
            t = (b ^ c ^ d) + 0xca62c1d6u;
        }
        t += MC_ROL32(a, 5) + e + w[i];
        e = d; d = c; c = MC_ROL32(b, 30); b = a; a = t;
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d; state[4] += e;
}

void mc_sha1_init(mc_sha1_ctx *ctx)
{
    ctx->length = 0;
    ctx->curlen = 0;
    ctx->state[0] = 0x67452301u;
    ctx->state[1] = 0xefcdab89u;
    ctx->state[2] = 0x98badcfeu;
    ctx->state[3] = 0x10325476u;
    ctx->state[4] = 0xc3d2e1f0u;
}

void mc_sha1_process(mc_sha1_ctx *ctx, const mc_u8 *in, unsigned long inlen)
{
    unsigned long n;

    while (inlen > 0) {
        if (ctx->curlen == 0 && inlen >= 64) {
            mc_sha1_compress(ctx->state, in);
            in += 64;
            inlen -= 64;
            ctx->length += 64;
        } else {
            n = 64 - ctx->curlen;
            if (n > inlen) n = inlen;
            memcpy(ctx->buf + ctx->curlen, in, (size_t)n);
            ctx->curlen += (mc_u32)n;
            in += n;
            inlen -= n;
            ctx->length += n;
            if (ctx->curlen == 64) {
                mc_sha1_compress(ctx->state, ctx->buf);
                ctx->curlen = 0;
            }
        }
    }
}

void mc_sha1_done_raw(mc_sha1_ctx *ctx, mc_u8 *out)
{
    mc_u64 bits;
    int i;

    bits = ctx->length << 3;
    ctx->buf[ctx->curlen++] = 0x80;

    if (ctx->curlen > 56) {
        while (ctx->curlen < 64) ctx->buf[ctx->curlen++] = 0;
        mc_sha1_compress(ctx->state, ctx->buf);
        ctx->curlen = 0;
    }
    while (ctx->curlen < 56) ctx->buf[ctx->curlen++] = 0;
    MC_STORE64BE(ctx->buf + 56, bits);
    mc_sha1_compress(ctx->state, ctx->buf);

    for (i = 0; i < 5; i++) MC_STORE32BE(out + 4 * i, ctx->state[i]);
}

void mc_sha1_done(mc_sha1_ctx *ctx, mc_u8 *out)
{
    mc_sha1_done_raw(ctx, out);
    mc_zeromem(ctx, sizeof(*ctx));
}

/* ------------------------------------------------------------------ */
/* SHA-256                                                             */
/* ------------------------------------------------------------------ */

static const mc_u32 mc_sha256_k[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static void mc_sha256_compress(mc_u32 state[8], const mc_u8 *buf)
{
    mc_u32 w[64];
    mc_u32 a, b, c, d, e, f, g, h, t1, t2;
    int i;

    for (i = 0; i < 16; i++) w[i] = MC_LOAD32BE(buf + 4 * i);
    for (i = 16; i < 64; i++) {
        mc_u32 s0 = MC_ROR32(w[i - 15], 7) ^ MC_ROR32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        mc_u32 s1 = MC_ROR32(w[i - 2], 17) ^ MC_ROR32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    a = state[0]; b = state[1]; c = state[2]; d = state[3];
    e = state[4]; f = state[5]; g = state[6]; h = state[7];

    for (i = 0; i < 64; i++) {
        mc_u32 s1 = MC_ROR32(e, 6) ^ MC_ROR32(e, 11) ^ MC_ROR32(e, 25);
        mc_u32 ch = (e & f) ^ ((~e) & g);
        mc_u32 s0 = MC_ROR32(a, 2) ^ MC_ROR32(a, 13) ^ MC_ROR32(a, 22);
        mc_u32 maj = (a & b) ^ (a & c) ^ (b & c);
        t1 = h + s1 + ch + mc_sha256_k[i] + w[i];
        t2 = s0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

void mc_sha256_init(mc_sha256_ctx *ctx)
{
    ctx->length = 0;
    ctx->curlen = 0;
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
}

void mc_sha256_process(mc_sha256_ctx *ctx, const mc_u8 *in, unsigned long inlen)
{
    unsigned long n;

    while (inlen > 0) {
        if (ctx->curlen == 0 && inlen >= 64) {
            mc_sha256_compress(ctx->state, in);
            in += 64;
            inlen -= 64;
            ctx->length += 64;
        } else {
            n = 64 - ctx->curlen;
            if (n > inlen) n = inlen;
            memcpy(ctx->buf + ctx->curlen, in, (size_t)n);
            ctx->curlen += (mc_u32)n;
            in += n;
            inlen -= n;
            ctx->length += n;
            if (ctx->curlen == 64) {
                mc_sha256_compress(ctx->state, ctx->buf);
                ctx->curlen = 0;
            }
        }
    }
}

void mc_sha256_done_raw(mc_sha256_ctx *ctx, mc_u8 *out)
{
    mc_u64 bits;
    int i;

    bits = ctx->length << 3;
    ctx->buf[ctx->curlen++] = 0x80;

    if (ctx->curlen > 56) {
        while (ctx->curlen < 64) ctx->buf[ctx->curlen++] = 0;
        mc_sha256_compress(ctx->state, ctx->buf);
        ctx->curlen = 0;
    }
    while (ctx->curlen < 56) ctx->buf[ctx->curlen++] = 0;
    MC_STORE64BE(ctx->buf + 56, bits);
    mc_sha256_compress(ctx->state, ctx->buf);

    for (i = 0; i < 8; i++) MC_STORE32BE(out + 4 * i, ctx->state[i]);
}

void mc_sha256_done(mc_sha256_ctx *ctx, mc_u8 *out)
{
    mc_sha256_done_raw(ctx, out);
    mc_zeromem(ctx, sizeof(*ctx));
}

/* ------------------------------------------------------------------ */
/* SHA-512                                                             */
/* ------------------------------------------------------------------ */

static const mc_u64 mc_sha512_k[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

static void mc_sha512_compress(mc_u64 state[8], const mc_u8 *buf)
{
    mc_u64 w[80];
    mc_u64 a, b, c, d, e, f, g, h, t1, t2;
    int i;

    for (i = 0; i < 16; i++) w[i] = MC_LOAD64BE(buf + 8 * i);
    for (i = 16; i < 80; i++) {
        mc_u64 s0 = MC_ROR64(w[i - 15], 1) ^ MC_ROR64(w[i - 15], 8) ^ (w[i - 15] >> 7);
        mc_u64 s1 = MC_ROR64(w[i - 2], 19) ^ MC_ROR64(w[i - 2], 61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    a = state[0]; b = state[1]; c = state[2]; d = state[3];
    e = state[4]; f = state[5]; g = state[6]; h = state[7];

    for (i = 0; i < 80; i++) {
        mc_u64 s1 = MC_ROR64(e, 14) ^ MC_ROR64(e, 18) ^ MC_ROR64(e, 41);
        mc_u64 ch = (e & f) ^ ((~e) & g);
        mc_u64 s0 = MC_ROR64(a, 28) ^ MC_ROR64(a, 34) ^ MC_ROR64(a, 39);
        mc_u64 maj = (a & b) ^ (a & c) ^ (b & c);
        t1 = h + s1 + ch + mc_sha512_k[i] + w[i];
        t2 = s0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

void mc_sha512_init(mc_sha512_ctx *ctx)
{
    ctx->length = 0;
    ctx->curlen = 0;
    ctx->state[0] = 0x6a09e667f3bcc908ULL;
    ctx->state[1] = 0xbb67ae8584caa73bULL;
    ctx->state[2] = 0x3c6ef372fe94f82bULL;
    ctx->state[3] = 0xa54ff53a5f1d36f1ULL;
    ctx->state[4] = 0x510e527fade682d1ULL;
    ctx->state[5] = 0x9b05688c2b3e6c1fULL;
    ctx->state[6] = 0x1f83d9abfb41bd6bULL;
    ctx->state[7] = 0x5be0cd19137e2179ULL;
}

void mc_sha512_process(mc_sha512_ctx *ctx, const mc_u8 *in, unsigned long inlen)
{
    unsigned long n;

    while (inlen > 0) {
        if (ctx->curlen == 0 && inlen >= 128) {
            mc_sha512_compress(ctx->state, in);
            in += 128;
            inlen -= 128;
            ctx->length += 128;
        } else {
            n = 128 - ctx->curlen;
            if (n > inlen) n = inlen;
            memcpy(ctx->buf + ctx->curlen, in, (size_t)n);
            ctx->curlen += (mc_u32)n;
            in += n;
            inlen -= n;
            ctx->length += n;
            if (ctx->curlen == 128) {
                mc_sha512_compress(ctx->state, ctx->buf);
                ctx->curlen = 0;
            }
        }
    }
}

void mc_sha512_done_raw(mc_sha512_ctx *ctx, mc_u8 *out)
{
    mc_u64 bits_lo, bits_hi;
    int i;

    bits_lo = ctx->length << 3;
    bits_hi = ctx->length >> 61;
    ctx->buf[ctx->curlen++] = 0x80;

    if (ctx->curlen > 112) {
        while (ctx->curlen < 128) ctx->buf[ctx->curlen++] = 0;
        mc_sha512_compress(ctx->state, ctx->buf);
        ctx->curlen = 0;
    }
    while (ctx->curlen < 112) ctx->buf[ctx->curlen++] = 0;
    MC_STORE64BE(ctx->buf + 112, bits_hi);
    MC_STORE64BE(ctx->buf + 120, bits_lo);
    mc_sha512_compress(ctx->state, ctx->buf);

    for (i = 0; i < 8; i++) MC_STORE64BE(out + 8 * i, ctx->state[i]);
}

void mc_sha512_done(mc_sha512_ctx *ctx, mc_u8 *out)
{
    mc_sha512_done_raw(ctx, out);
    mc_zeromem(ctx, sizeof(*ctx));
}

/* ------------------------------------------------------------------ */
/* hash descriptor table / registry                                    */
/* ------------------------------------------------------------------ */

static int mc_h_sha1_init(mc_hash_state *s) { mc_sha1_init(&s->sha1); return MC_OK; }
static int mc_h_sha1_process(mc_hash_state *s, const mc_u8 *in, unsigned long len)
{ mc_sha1_process(&s->sha1, in, len); return MC_OK; }
static int mc_h_sha1_done(mc_hash_state *s, mc_u8 *out)
{ mc_sha1_done(&s->sha1, out); return MC_OK; }

static int mc_h_sha256_init(mc_hash_state *s) { mc_sha256_init(&s->sha256); return MC_OK; }
static int mc_h_sha256_process(mc_hash_state *s, const mc_u8 *in, unsigned long len)
{ mc_sha256_process(&s->sha256, in, len); return MC_OK; }
static int mc_h_sha256_done(mc_hash_state *s, mc_u8 *out)
{ mc_sha256_done(&s->sha256, out); return MC_OK; }

static int mc_h_sha512_init(mc_hash_state *s) { mc_sha512_init(&s->sha512); return MC_OK; }
static int mc_h_sha512_process(mc_hash_state *s, const mc_u8 *in, unsigned long len)
{ mc_sha512_process(&s->sha512, in, len); return MC_OK; }
static int mc_h_sha512_done(mc_hash_state *s, mc_u8 *out)
{ mc_sha512_done(&s->sha512, out); return MC_OK; }

const mc_hash_descriptor mc_hash_descriptor_table[] = {
    { "sha1",   20, 64,  mc_h_sha1_init,   mc_h_sha1_process,   mc_h_sha1_done   },
    { "sha256", 32, 64,  mc_h_sha256_init, mc_h_sha256_process, mc_h_sha256_done },
    { "sha512", 64, 128, mc_h_sha512_init, mc_h_sha512_process, mc_h_sha512_done },
    { NULL,     0,  0,   NULL,             NULL,                NULL             }
};

int mc_register_hash(const mc_hash_descriptor *hash)
{
    int i;

    if (hash == NULL || hash->name == NULL) return MC_ERROR;
    for (i = 0; mc_hash_descriptor_table[i].name != NULL; i++) {
        if (strcmp(mc_hash_descriptor_table[i].name, hash->name) == 0) return MC_OK;
    }
    return MC_ERROR;
}

int mc_find_hash(const char *name)
{
    int i;

    if (name == NULL) return -1;
    for (i = 0; mc_hash_descriptor_table[i].name != NULL; i++) {
        if (strcmp(mc_hash_descriptor_table[i].name, name) == 0) return i;
    }
    return -1;
}
