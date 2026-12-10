/* SPDX-License-Identifier: GPL-2.0-only */
/* Optional AES-NI implementation.  Selected at run time through CPUID and
 * only used when the CPU reports the AES instruction set; the portable C
 * implementation in mc_aes.c remains the fallback. */
#include "minicrypt.h"

#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
# define MC_HAVE_X86 1
# include <intrin.h>
# include <wmmintrin.h>
#elif (defined(__GNUC__) || defined(__clang__)) && \
      (defined(__x86_64__) || defined(__i386__))
# define MC_HAVE_X86 1
# include <cpuid.h>
# include <wmmintrin.h>
# define MC_TARGET __attribute__((target("aes,sse2")))
#endif

#ifndef MC_TARGET
# define MC_TARGET
#endif

/* on AArch64 the fast path lives in mc_aes_arm64.c; this file then only
 * provides the no-op stubs (or nothing, when the ARM implementation is used) */
#if defined(__aarch64__) || defined(_M_ARM64)
# define MC_HAVE_ARM64 1
#endif

#if defined(MC_HAVE_X86) && !defined(MC_NO_AESNI)

#define MC_LOAD128(p)  _mm_loadu_si128((const __m128i *)(const void *)(p))
#define MC_STORE128(p, v) _mm_storeu_si128((__m128i *)(void *)(p), (v))

static int mc_aesni_state = -1;

int mc_aesni_available(void)
{
    if (mc_aesni_state < 0) {
#if defined(_MSC_VER)
        int regs[4];
        __cpuid(regs, 1);
        mc_aesni_state = (regs[2] & (1 << 25)) != 0;
#else
        unsigned int a, b, c, d;
        if (__get_cpuid_max(0, 0) == 0) {
            mc_aesni_state = 0;
        } else {
            __get_cpuid(1, &a, &b, &c, &d);
            mc_aesni_state = (c & (1u << 25)) != 0;
        }
#endif
    }
    return mc_aesni_state;
}

MC_TARGET static __m128i mc_aesni_enc_rounds(__m128i x, const mc_aes_key *k)
{
    int r;

    x = _mm_xor_si128(x, MC_LOAD128(k->ekb[0]));
    for (r = 1; r < k->nr; r++) {
        x = _mm_aesenc_si128(x, MC_LOAD128(k->ekb[r]));
    }
    return _mm_aesenclast_si128(x, MC_LOAD128(k->ekb[k->nr]));
}

MC_TARGET static __m128i mc_aesni_dec_rounds(__m128i x, const mc_aes_key *k)
{
    int r;

    x = _mm_xor_si128(x, MC_LOAD128(k->dkb[0]));
    for (r = 1; r < k->nr; r++) {
        x = _mm_aesdec_si128(x, MC_LOAD128(k->dkb[r]));
    }
    return _mm_aesdeclast_si128(x, MC_LOAD128(k->dkb[k->nr]));
}

MC_TARGET void mc_aesni_encrypt_block(const mc_u8 *in, mc_u8 *out, const mc_aes_key *skey)
{
    MC_STORE128(out, mc_aesni_enc_rounds(MC_LOAD128(in), skey));
}

MC_TARGET void mc_aesni_decrypt_block(const mc_u8 *in, mc_u8 *out, const mc_aes_key *skey)
{
    MC_STORE128(out, mc_aesni_dec_rounds(MC_LOAD128(in), skey));
}

MC_TARGET void mc_aesni_cbc_encrypt(const mc_u8 *pt, mc_u8 *ct, unsigned long len,
                                    mc_cbc_state *cbc)
{
    const mc_aes_key *k = &cbc->key;
    __m128i iv = MC_LOAD128(cbc->iv);

    while (len >= MC_AES_BLOCK_SIZE) {
        __m128i x = _mm_xor_si128(MC_LOAD128(pt), iv);
        x = mc_aesni_enc_rounds(x, k);
        MC_STORE128(ct, x);
        iv = x;
        pt += MC_AES_BLOCK_SIZE;
        ct += MC_AES_BLOCK_SIZE;
        len -= MC_AES_BLOCK_SIZE;
    }
    MC_STORE128(cbc->iv, iv);
}

MC_TARGET void mc_aesni_cbc_decrypt(const mc_u8 *ct, mc_u8 *pt, unsigned long len,
                                    mc_cbc_state *cbc)
{
    const mc_aes_key *k = &cbc->key;
    __m128i iv = MC_LOAD128(cbc->iv);

    /* eight blocks in parallel; decryption has no chaining dependency */
    while (len >= 8 * MC_AES_BLOCK_SIZE) {
        __m128i c0 = MC_LOAD128(ct + 0 * 16);
        __m128i c1 = MC_LOAD128(ct + 1 * 16);
        __m128i c2 = MC_LOAD128(ct + 2 * 16);
        __m128i c3 = MC_LOAD128(ct + 3 * 16);
        __m128i c4 = MC_LOAD128(ct + 4 * 16);
        __m128i c5 = MC_LOAD128(ct + 5 * 16);
        __m128i c6 = MC_LOAD128(ct + 6 * 16);
        __m128i c7 = MC_LOAD128(ct + 7 * 16);
        __m128i x0, x1, x2, x3, x4, x5, x6, x7;
        int r;

        x0 = _mm_xor_si128(c0, MC_LOAD128(k->dkb[0]));
        x1 = _mm_xor_si128(c1, MC_LOAD128(k->dkb[0]));
        x2 = _mm_xor_si128(c2, MC_LOAD128(k->dkb[0]));
        x3 = _mm_xor_si128(c3, MC_LOAD128(k->dkb[0]));
        x4 = _mm_xor_si128(c4, MC_LOAD128(k->dkb[0]));
        x5 = _mm_xor_si128(c5, MC_LOAD128(k->dkb[0]));
        x6 = _mm_xor_si128(c6, MC_LOAD128(k->dkb[0]));
        x7 = _mm_xor_si128(c7, MC_LOAD128(k->dkb[0]));

        for (r = 1; r < k->nr; r++) {
            __m128i rk = MC_LOAD128(k->dkb[r]);
            x0 = _mm_aesdec_si128(x0, rk);
            x1 = _mm_aesdec_si128(x1, rk);
            x2 = _mm_aesdec_si128(x2, rk);
            x3 = _mm_aesdec_si128(x3, rk);
            x4 = _mm_aesdec_si128(x4, rk);
            x5 = _mm_aesdec_si128(x5, rk);
            x6 = _mm_aesdec_si128(x6, rk);
            x7 = _mm_aesdec_si128(x7, rk);
        }

        x0 = _mm_aesdeclast_si128(x0, MC_LOAD128(k->dkb[k->nr]));
        x1 = _mm_aesdeclast_si128(x1, MC_LOAD128(k->dkb[k->nr]));
        x2 = _mm_aesdeclast_si128(x2, MC_LOAD128(k->dkb[k->nr]));
        x3 = _mm_aesdeclast_si128(x3, MC_LOAD128(k->dkb[k->nr]));
        x4 = _mm_aesdeclast_si128(x4, MC_LOAD128(k->dkb[k->nr]));
        x5 = _mm_aesdeclast_si128(x5, MC_LOAD128(k->dkb[k->nr]));
        x6 = _mm_aesdeclast_si128(x6, MC_LOAD128(k->dkb[k->nr]));
        x7 = _mm_aesdeclast_si128(x7, MC_LOAD128(k->dkb[k->nr]));

        MC_STORE128(pt + 0 * 16, _mm_xor_si128(x0, iv));
        MC_STORE128(pt + 1 * 16, _mm_xor_si128(x1, c0));
        MC_STORE128(pt + 2 * 16, _mm_xor_si128(x2, c1));
        MC_STORE128(pt + 3 * 16, _mm_xor_si128(x3, c2));
        MC_STORE128(pt + 4 * 16, _mm_xor_si128(x4, c3));
        MC_STORE128(pt + 5 * 16, _mm_xor_si128(x5, c4));
        MC_STORE128(pt + 6 * 16, _mm_xor_si128(x6, c5));
        MC_STORE128(pt + 7 * 16, _mm_xor_si128(x7, c6));

        iv = c7;
        ct += 8 * MC_AES_BLOCK_SIZE;
        pt += 8 * MC_AES_BLOCK_SIZE;
        len -= 8 * MC_AES_BLOCK_SIZE;
    }

    while (len >= MC_AES_BLOCK_SIZE) {
        __m128i c = MC_LOAD128(ct);
        __m128i x = mc_aesni_dec_rounds(c, k);
        MC_STORE128(pt, _mm_xor_si128(x, iv));
        iv = c;
        ct += MC_AES_BLOCK_SIZE;
        pt += MC_AES_BLOCK_SIZE;
        len -= MC_AES_BLOCK_SIZE;
    }
    MC_STORE128(cbc->iv, iv);
}

#elif defined(MC_HAVE_ARM64) && !defined(MC_NO_AESNI)

/* fast path implemented in mc_aes_arm64.c */

#else /* no hardware AES available */

int mc_aesni_available(void)
{
    return 0;
}

void mc_aesni_encrypt_block(const mc_u8 *in, mc_u8 *out, const mc_aes_key *skey)
{
    (void)in; (void)out; (void)skey;
}

void mc_aesni_decrypt_block(const mc_u8 *in, mc_u8 *out, const mc_aes_key *skey)
{
    (void)in; (void)out; (void)skey;
}

void mc_aesni_cbc_encrypt(const mc_u8 *pt, mc_u8 *ct, unsigned long len,
                          mc_cbc_state *cbc)
{
    (void)pt; (void)ct; (void)len; (void)cbc;
}

void mc_aesni_cbc_decrypt(const mc_u8 *ct, mc_u8 *pt, unsigned long len,
                          mc_cbc_state *cbc)
{
    (void)ct; (void)pt; (void)len; (void)cbc;
}

#endif
