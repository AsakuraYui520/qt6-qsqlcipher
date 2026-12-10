/* SPDX-License-Identifier: GPL-2.0-only */
/* AES fast path for AArch64 using the ARMv8 Cryptographic Extensions
 * (AESE/AESD/AESMC/AESIMC).  Runtime detection picks the hardware path when
 * the CPU reports the crypto feature; otherwise the portable C code in
 * mc_aes.c is used. */
#include "minicrypt.h"

#if (defined(__aarch64__) || defined(_M_ARM64)) && !defined(MC_NO_AESNI)

# if defined(_MSC_VER)
#  include <intrin.h>
#  include <arm64_neon.h>
#  define MC_ARM64_AES 1
# elif defined(__ARM_FEATURE_CRYPTO)
#  include <arm_neon.h>
#  define MC_ARM64_AES 1
# endif

# if defined(MC_ARM64_AES)

#  if defined(_WIN32)
#   ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#   endif
#   include <windows.h>
#   ifndef PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE
#    define PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE 30
#   endif
#  elif defined(__linux__)
#   include <sys/auxv.h>
#   include <asm/hwcap.h>
#   ifndef HWCAP_AES
#    define HWCAP_AES (1 << 3)
#   endif
#  endif

#  if defined(_MSC_VER)
#   define MC_ARM_INLINE static __forceinline
#  else
#   define MC_ARM_INLINE static inline __attribute__((always_inline))
#  endif

static int mc_arm64_state = -1;

int mc_aesni_available(void)
{
    if (mc_arm64_state < 0) {
#if defined(_WIN32)
        mc_arm64_state =
            IsProcessorFeaturePresent(PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE) ? 1 : 0;
#elif defined(__linux__)
        mc_arm64_state = (getauxval(AT_HWCAP) & HWCAP_AES) ? 1 : 0;
#else
        /* all Apple Silicon and targets built with -march=armv8-a+crypto */
        mc_arm64_state = 1;
#endif
    }
    return mc_arm64_state;
}

/* AESE: AddRoundKey then SubBytes/ShiftRows; AESMC: MixColumns.
 * Because the key is added before SubBytes, the round keys are consumed
 * "one round ahead": after AESE(x, ekb[r]) the state is y[r+1] XOR key[r+1].
 * The final AddRoundKey is therefore a plain XOR with the last round key. */
MC_ARM_INLINE uint8x16_t mc_arm_enc_rounds(uint8x16_t x, const mc_aes_key *k)
{
    int r;

    for (r = 0; r < k->nr - 1; r++) {
        x = vaesmcq_u8(vaeseq_u8(x, vld1q_u8(k->ekb[r])));
    }
    x = vaeseq_u8(x, vld1q_u8(k->ekb[k->nr - 1]));
    return veorq_u8(x, vld1q_u8(k->ekb[k->nr]));
}

/* AESD: AddRoundKey then InvShiftRows/InvSubBytes; AESIMC: InvMixColumns.
 * dkb[] holds the equivalent inverse cipher keys, so the inverse round is
 *   x = InvMixColumns(AESD(x, 0)) XOR dkb[r]
 * which places the key exactly where the equivalent inverse cipher needs it. */
MC_ARM_INLINE uint8x16_t mc_arm_dec_rounds(uint8x16_t x, const mc_aes_key *k)
{
    uint8x16_t zero = vdupq_n_u8(0);
    int r;

    x = veorq_u8(x, vld1q_u8(k->dkb[0]));
    for (r = 1; r < k->nr; r++) {
        x = vaesdq_u8(x, zero);
        x = vaesimcq_u8(x);
        x = veorq_u8(x, vld1q_u8(k->dkb[r]));
    }
    x = vaesdq_u8(x, zero);
    return veorq_u8(x, vld1q_u8(k->dkb[k->nr]));
}

void mc_aesni_encrypt_block(const mc_u8 *in, mc_u8 *out, const mc_aes_key *skey)
{
    vst1q_u8(out, mc_arm_enc_rounds(vld1q_u8(in), skey));
}

void mc_aesni_decrypt_block(const mc_u8 *in, mc_u8 *out, const mc_aes_key *skey)
{
    vst1q_u8(out, mc_arm_dec_rounds(vld1q_u8(in), skey));
}

void mc_aesni_cbc_encrypt(const mc_u8 *pt, mc_u8 *ct, unsigned long len,
                          mc_cbc_state *cbc)
{
    const mc_aes_key *k = &cbc->key;
    uint8x16_t iv = vld1q_u8(cbc->iv);

    while (len >= MC_AES_BLOCK_SIZE) {
        uint8x16_t x = veorq_u8(vld1q_u8(pt), iv);
        x = mc_arm_enc_rounds(x, k);
        vst1q_u8(ct, x);
        iv = x;
        pt += MC_AES_BLOCK_SIZE;
        ct += MC_AES_BLOCK_SIZE;
        len -= MC_AES_BLOCK_SIZE;
    }
    vst1q_u8(cbc->iv, iv);
}

void mc_aesni_cbc_decrypt(const mc_u8 *ct, mc_u8 *pt, unsigned long len,
                          mc_cbc_state *cbc)
{
    const mc_aes_key *k = &cbc->key;
    uint8x16_t zero = vdupq_n_u8(0);
    uint8x16_t iv = vld1q_u8(cbc->iv);

    /* eight blocks in parallel; decryption has no chaining dependency */
    while (len >= 8 * MC_AES_BLOCK_SIZE) {
        uint8x16_t c0 = vld1q_u8(ct + 0 * 16);
        uint8x16_t c1 = vld1q_u8(ct + 1 * 16);
        uint8x16_t c2 = vld1q_u8(ct + 2 * 16);
        uint8x16_t c3 = vld1q_u8(ct + 3 * 16);
        uint8x16_t c4 = vld1q_u8(ct + 4 * 16);
        uint8x16_t c5 = vld1q_u8(ct + 5 * 16);
        uint8x16_t c6 = vld1q_u8(ct + 6 * 16);
        uint8x16_t c7 = vld1q_u8(ct + 7 * 16);
        uint8x16_t x0, x1, x2, x3, x4, x5, x6, x7;
        uint8x16_t rk;
        int r;

        rk = vld1q_u8(k->dkb[0]);
        x0 = veorq_u8(c0, rk);
        x1 = veorq_u8(c1, rk);
        x2 = veorq_u8(c2, rk);
        x3 = veorq_u8(c3, rk);
        x4 = veorq_u8(c4, rk);
        x5 = veorq_u8(c5, rk);
        x6 = veorq_u8(c6, rk);
        x7 = veorq_u8(c7, rk);

        for (r = 1; r < k->nr; r++) {
            rk = vld1q_u8(k->dkb[r]);
            x0 = veorq_u8(vaesimcq_u8(vaesdq_u8(x0, zero)), rk);
            x1 = veorq_u8(vaesimcq_u8(vaesdq_u8(x1, zero)), rk);
            x2 = veorq_u8(vaesimcq_u8(vaesdq_u8(x2, zero)), rk);
            x3 = veorq_u8(vaesimcq_u8(vaesdq_u8(x3, zero)), rk);
            x4 = veorq_u8(vaesimcq_u8(vaesdq_u8(x4, zero)), rk);
            x5 = veorq_u8(vaesimcq_u8(vaesdq_u8(x5, zero)), rk);
            x6 = veorq_u8(vaesimcq_u8(vaesdq_u8(x6, zero)), rk);
            x7 = veorq_u8(vaesimcq_u8(vaesdq_u8(x7, zero)), rk);
        }

        rk = vld1q_u8(k->dkb[k->nr]);
        x0 = veorq_u8(vaesdq_u8(x0, zero), rk);
        x1 = veorq_u8(vaesdq_u8(x1, zero), rk);
        x2 = veorq_u8(vaesdq_u8(x2, zero), rk);
        x3 = veorq_u8(vaesdq_u8(x3, zero), rk);
        x4 = veorq_u8(vaesdq_u8(x4, zero), rk);
        x5 = veorq_u8(vaesdq_u8(x5, zero), rk);
        x6 = veorq_u8(vaesdq_u8(x6, zero), rk);
        x7 = veorq_u8(vaesdq_u8(x7, zero), rk);

        vst1q_u8(pt + 0 * 16, veorq_u8(x0, iv));
        vst1q_u8(pt + 1 * 16, veorq_u8(x1, c0));
        vst1q_u8(pt + 2 * 16, veorq_u8(x2, c1));
        vst1q_u8(pt + 3 * 16, veorq_u8(x3, c2));
        vst1q_u8(pt + 4 * 16, veorq_u8(x4, c3));
        vst1q_u8(pt + 5 * 16, veorq_u8(x5, c4));
        vst1q_u8(pt + 6 * 16, veorq_u8(x6, c5));
        vst1q_u8(pt + 7 * 16, veorq_u8(x7, c6));

        iv = c7;
        ct += 8 * MC_AES_BLOCK_SIZE;
        pt += 8 * MC_AES_BLOCK_SIZE;
        len -= 8 * MC_AES_BLOCK_SIZE;
    }

    while (len >= MC_AES_BLOCK_SIZE) {
        uint8x16_t c = vld1q_u8(ct);
        uint8x16_t x = mc_arm_dec_rounds(c, k);
        vst1q_u8(pt, veorq_u8(x, iv));
        iv = c;
        ct += MC_AES_BLOCK_SIZE;
        pt += MC_AES_BLOCK_SIZE;
        len -= MC_AES_BLOCK_SIZE;
    }
    vst1q_u8(cbc->iv, iv);
}

# else /* AArch64 without the crypto extension at compile time */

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

# endif
#endif
