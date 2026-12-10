/* SPDX-License-Identifier: GPL-2.0-only */
/* AES-128/192/256 block cipher and CBC mode helpers. */
#include "minicrypt.h"
#include "mc_aes_tab.h"

#define MC_GETU32(p) \
    (((mc_u32)(p)[0] << 24) | ((mc_u32)(p)[1] << 16) | \
     ((mc_u32)(p)[2] << 8) | (mc_u32)(p)[3])

#define MC_PUTU32(p, v) do { \
    (p)[0] = (mc_u8)((v) >> 24); (p)[1] = (mc_u8)((v) >> 16); \
    (p)[2] = (mc_u8)((v) >> 8);  (p)[3] = (mc_u8)(v); \
} while (0)

static mc_u32 mc_sub_word(mc_u32 w)
{
    return ((mc_u32)MC_AES_SBOX[w >> 24] << 24) |
           ((mc_u32)MC_AES_SBOX[(w >> 16) & 0xff] << 16) |
           ((mc_u32)MC_AES_SBOX[(w >> 8) & 0xff] << 8) |
           (mc_u32)MC_AES_SBOX[w & 0xff];
}

static mc_u32 mc_rot_word(mc_u32 w)
{
    return (w << 8) | (w >> 24);
}

static const mc_u8 mc_rcon[10] = {
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
};

static void mc_aes_encrypt_block_sw(const mc_u8 *in, mc_u8 *out, const mc_aes_key *skey);
static void mc_aes_decrypt_block_sw(const mc_u8 *in, mc_u8 *out, const mc_aes_key *skey);

int mc_aes_setup(const mc_u8 *key, int keylen, mc_aes_key *skey)
{
    int i, nk, nr, total;
    mc_u32 temp;
    mc_u32 *rk;

    if (key == NULL || skey == NULL) return MC_ERROR;
    if (keylen != 16 && keylen != 24 && keylen != 32) return MC_ERROR;

    nk = keylen / 4;
    nr = nk + 6;
    total = 4 * (nr + 1);
    skey->nr = nr;

    rk = skey->ek;
    for (i = 0; i < nk; i++) {
        rk[i] = MC_GETU32(key + 4 * i);
    }

    for (i = nk; i < total; i++) {
        temp = rk[i - 1];
        if ((i % nk) == 0) {
            temp = mc_sub_word(mc_rot_word(temp)) ^ ((mc_u32)mc_rcon[i / nk - 1] << 24);
        } else if (nk > 6 && (i % nk) == 4) {
            temp = mc_sub_word(temp);
        }
        rk[i] = rk[i - nk] ^ temp;
    }

    /* build the equivalent inverse cipher key schedule */
    for (i = 0; i <= nr; i++) {
        skey->dk[4 * i + 0] = rk[4 * (nr - i) + 0];
        skey->dk[4 * i + 1] = rk[4 * (nr - i) + 1];
        skey->dk[4 * i + 2] = rk[4 * (nr - i) + 2];
        skey->dk[4 * i + 3] = rk[4 * (nr - i) + 3];
    }
    for (i = 1; i < nr; i++) {
        int j;
        for (j = 0; j < 4; j++) {
            mc_u32 w = skey->dk[4 * i + j];
            skey->dk[4 * i + j] =
                MC_AES_TD0[MC_AES_SBOX[w >> 24]] ^
                MC_AES_TD1[MC_AES_SBOX[(w >> 16) & 0xff]] ^
                MC_AES_TD2[MC_AES_SBOX[(w >> 8) & 0xff]] ^
                MC_AES_TD3[MC_AES_SBOX[w & 0xff]];
        }
    }

    /* byte ordered round keys consumed by the AES-NI fast path */
    for (i = 0; i <= nr; i++) {
        int j;
        for (j = 0; j < 4; j++) {
            MC_PUTU32(skey->ekb[i] + 4 * j, skey->ek[i * 4 + j]);
            MC_PUTU32(skey->dkb[i] + 4 * j, skey->dk[i * 4 + j]);
        }
    }

    return MC_OK;
}

static void mc_aes_encrypt_block_sw(const mc_u8 *in, mc_u8 *out, const mc_aes_key *skey)
{
    const mc_u32 *rk = skey->ek;
    mc_u32 s0, s1, s2, s3, t0, t1, t2, t3;
    int r;

    s0 = MC_GETU32(in)     ^ rk[0];
    s1 = MC_GETU32(in + 4) ^ rk[1];
    s2 = MC_GETU32(in + 8) ^ rk[2];
    s3 = MC_GETU32(in + 12) ^ rk[3];
    rk += 4;

    for (r = 1; r < skey->nr; r++) {
        t0 = MC_AES_TE0[s0 >> 24] ^ MC_AES_TE1[(s1 >> 16) & 0xff] ^
             MC_AES_TE2[(s2 >> 8) & 0xff] ^ MC_AES_TE3[s3 & 0xff] ^ rk[0];
        t1 = MC_AES_TE0[s1 >> 24] ^ MC_AES_TE1[(s2 >> 16) & 0xff] ^
             MC_AES_TE2[(s3 >> 8) & 0xff] ^ MC_AES_TE3[s0 & 0xff] ^ rk[1];
        t2 = MC_AES_TE0[s2 >> 24] ^ MC_AES_TE1[(s3 >> 16) & 0xff] ^
             MC_AES_TE2[(s0 >> 8) & 0xff] ^ MC_AES_TE3[s1 & 0xff] ^ rk[2];
        t3 = MC_AES_TE0[s3 >> 24] ^ MC_AES_TE1[(s0 >> 16) & 0xff] ^
             MC_AES_TE2[(s1 >> 8) & 0xff] ^ MC_AES_TE3[s2 & 0xff] ^ rk[3];
        s0 = t0; s1 = t1; s2 = t2; s3 = t3;
        rk += 4;
    }

    t0 = (MC_AES_TE2[s0 >> 24] & 0xff000000u) ^
         (MC_AES_TE3[(s1 >> 16) & 0xff] & 0x00ff0000u) ^
         (MC_AES_TE0[(s2 >> 8) & 0xff] & 0x0000ff00u) ^
         (MC_AES_TE1[s3 & 0xff] & 0x000000ffu) ^ rk[0];
    t1 = (MC_AES_TE2[s1 >> 24] & 0xff000000u) ^
         (MC_AES_TE3[(s2 >> 16) & 0xff] & 0x00ff0000u) ^
         (MC_AES_TE0[(s3 >> 8) & 0xff] & 0x0000ff00u) ^
         (MC_AES_TE1[s0 & 0xff] & 0x000000ffu) ^ rk[1];
    t2 = (MC_AES_TE2[s2 >> 24] & 0xff000000u) ^
         (MC_AES_TE3[(s3 >> 16) & 0xff] & 0x00ff0000u) ^
         (MC_AES_TE0[(s0 >> 8) & 0xff] & 0x0000ff00u) ^
         (MC_AES_TE1[s1 & 0xff] & 0x000000ffu) ^ rk[2];
    t3 = (MC_AES_TE2[s3 >> 24] & 0xff000000u) ^
         (MC_AES_TE3[(s0 >> 16) & 0xff] & 0x00ff0000u) ^
         (MC_AES_TE0[(s1 >> 8) & 0xff] & 0x0000ff00u) ^
         (MC_AES_TE1[s2 & 0xff] & 0x000000ffu) ^ rk[3];

    MC_PUTU32(out, t0);
    MC_PUTU32(out + 4, t1);
    MC_PUTU32(out + 8, t2);
    MC_PUTU32(out + 12, t3);
}

void mc_aes_decrypt_block(const mc_u8 *in, mc_u8 *out, const mc_aes_key *skey)
{
    if (mc_aesni_available()) {
        mc_aesni_decrypt_block(in, out, skey);
        return;
    }
    mc_aes_decrypt_block_sw(in, out, skey);
}

void mc_aes_encrypt_block(const mc_u8 *in, mc_u8 *out, const mc_aes_key *skey)
{
    if (mc_aesni_available()) {
        mc_aesni_encrypt_block(in, out, skey);
        return;
    }
    mc_aes_encrypt_block_sw(in, out, skey);
}

static void mc_aes_decrypt_block_sw(const mc_u8 *in, mc_u8 *out, const mc_aes_key *skey)
{
    const mc_u32 *rk = skey->dk;
    mc_u32 s0, s1, s2, s3, t0, t1, t2, t3;
    int r;

    s0 = MC_GETU32(in)     ^ rk[0];
    s1 = MC_GETU32(in + 4) ^ rk[1];
    s2 = MC_GETU32(in + 8) ^ rk[2];
    s3 = MC_GETU32(in + 12) ^ rk[3];
    rk += 4;

    for (r = 1; r < skey->nr; r++) {
        t0 = MC_AES_TD0[s0 >> 24] ^ MC_AES_TD1[(s3 >> 16) & 0xff] ^
             MC_AES_TD2[(s2 >> 8) & 0xff] ^ MC_AES_TD3[s1 & 0xff] ^ rk[0];
        t1 = MC_AES_TD0[s1 >> 24] ^ MC_AES_TD1[(s0 >> 16) & 0xff] ^
             MC_AES_TD2[(s3 >> 8) & 0xff] ^ MC_AES_TD3[s2 & 0xff] ^ rk[1];
        t2 = MC_AES_TD0[s2 >> 24] ^ MC_AES_TD1[(s1 >> 16) & 0xff] ^
             MC_AES_TD2[(s0 >> 8) & 0xff] ^ MC_AES_TD3[s3 & 0xff] ^ rk[2];
        t3 = MC_AES_TD0[s3 >> 24] ^ MC_AES_TD1[(s2 >> 16) & 0xff] ^
             MC_AES_TD2[(s1 >> 8) & 0xff] ^ MC_AES_TD3[s0 & 0xff] ^ rk[3];
        s0 = t0; s1 = t1; s2 = t2; s3 = t3;
        rk += 4;
    }

    t0 = ((mc_u32)MC_AES_INV_SBOX[s0 >> 24] << 24) ^
         ((mc_u32)MC_AES_INV_SBOX[(s3 >> 16) & 0xff] << 16) ^
         ((mc_u32)MC_AES_INV_SBOX[(s2 >> 8) & 0xff] << 8) ^
         (mc_u32)MC_AES_INV_SBOX[s1 & 0xff] ^ rk[0];
    t1 = ((mc_u32)MC_AES_INV_SBOX[s1 >> 24] << 24) ^
         ((mc_u32)MC_AES_INV_SBOX[(s0 >> 16) & 0xff] << 16) ^
         ((mc_u32)MC_AES_INV_SBOX[(s3 >> 8) & 0xff] << 8) ^
         (mc_u32)MC_AES_INV_SBOX[s2 & 0xff] ^ rk[1];
    t2 = ((mc_u32)MC_AES_INV_SBOX[s2 >> 24] << 24) ^
         ((mc_u32)MC_AES_INV_SBOX[(s1 >> 16) & 0xff] << 16) ^
         ((mc_u32)MC_AES_INV_SBOX[(s0 >> 8) & 0xff] << 8) ^
         (mc_u32)MC_AES_INV_SBOX[s3 & 0xff] ^ rk[2];
    t3 = ((mc_u32)MC_AES_INV_SBOX[s3 >> 24] << 24) ^
         ((mc_u32)MC_AES_INV_SBOX[(s2 >> 16) & 0xff] << 16) ^
         ((mc_u32)MC_AES_INV_SBOX[(s1 >> 8) & 0xff] << 8) ^
         (mc_u32)MC_AES_INV_SBOX[s0 & 0xff] ^ rk[3];

    MC_PUTU32(out, t0);
    MC_PUTU32(out + 4, t1);
    MC_PUTU32(out + 8, t2);
    MC_PUTU32(out + 12, t3);
}

void mc_aes_key_done(mc_aes_key *skey)
{
    mc_zeromem(skey, sizeof(*skey));
}

/* ------------------------------------------------------------------ */
/* CBC mode                                                            */
/* ------------------------------------------------------------------ */

int mc_cbc_start(int cipher, const mc_u8 *iv, const mc_u8 *key, int keylen,
                 int num_rounds, mc_cbc_state *cbc)
{
    int i;

    (void)num_rounds;
    if (cbc == NULL || iv == NULL || key == NULL) return MC_ERROR;
    if (cipher != 0) return MC_ERROR;

    if (mc_aes_setup(key, keylen, &cbc->key) != MC_OK) return MC_ERROR;
    for (i = 0; i < MC_AES_BLOCK_SIZE; i++) cbc->iv[i] = iv[i];
    cbc->cipher = cipher;
    cbc->blocklen = MC_AES_BLOCK_SIZE;
    return MC_OK;
}

int mc_cbc_encrypt(const mc_u8 *pt, mc_u8 *ct, unsigned long len, mc_cbc_state *cbc)
{
    unsigned long off;
    mc_u8 block[MC_AES_BLOCK_SIZE];
    int i;

    if (cbc == NULL || pt == NULL || ct == NULL || len == 0) return MC_ERROR;
    if ((len % MC_AES_BLOCK_SIZE) != 0) return MC_ERROR;

    if (mc_aesni_available()) {
        mc_aesni_cbc_encrypt(pt, ct, len, cbc);
        return MC_OK;
    }

    for (off = 0; off < len; off += MC_AES_BLOCK_SIZE) {
        for (i = 0; i < MC_AES_BLOCK_SIZE; i++) block[i] = pt[off + i] ^ cbc->iv[i];
        mc_aes_encrypt_block_sw(block, ct + off, &cbc->key);
        for (i = 0; i < MC_AES_BLOCK_SIZE; i++) cbc->iv[i] = ct[off + i];
    }
    mc_zeromem(block, sizeof(block));
    return MC_OK;
}

int mc_cbc_decrypt(const mc_u8 *ct, mc_u8 *pt, unsigned long len, mc_cbc_state *cbc)
{
    unsigned long off;
    mc_u8 block[MC_AES_BLOCK_SIZE];
    mc_u8 cin[MC_AES_BLOCK_SIZE];
    int i;

    if (cbc == NULL || pt == NULL || ct == NULL || len == 0) return MC_ERROR;
    if ((len % MC_AES_BLOCK_SIZE) != 0) return MC_ERROR;

    if (mc_aesni_available()) {
        mc_aesni_cbc_decrypt(ct, pt, len, cbc);
        return MC_OK;
    }

    for (off = 0; off < len; off += MC_AES_BLOCK_SIZE) {
        for (i = 0; i < MC_AES_BLOCK_SIZE; i++) cin[i] = ct[off + i];
        mc_aes_decrypt_block_sw(cin, block, &cbc->key);
        for (i = 0; i < MC_AES_BLOCK_SIZE; i++) pt[off + i] = block[i] ^ cbc->iv[i];
        for (i = 0; i < MC_AES_BLOCK_SIZE; i++) cbc->iv[i] = cin[i];
    }
    mc_zeromem(block, sizeof(block));
    mc_zeromem(cin, sizeof(cin));
    return MC_OK;
}

int mc_cbc_done(mc_cbc_state *cbc)
{
    if (cbc == NULL) return MC_ERROR;
    mc_zeromem(cbc, sizeof(*cbc));
    return MC_OK;
}
