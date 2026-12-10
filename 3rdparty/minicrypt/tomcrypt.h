/* SPDX-License-Identifier: GPL-2.0-only */
/* Compatibility header used by SQLCipher's crypto_libtomcrypt.c.
 *
 * minicrypt implements the small subset of the libtomcrypt API that SQLCipher
 * relies on.  The public implementation symbols are all named mc_* so they can
 * never collide with a real static libtomcrypt linked into the same binary;
 * this header is the only place where the libtomcrypt names are mapped onto
 * them.
 */
#ifndef MC_LIBTOMCRYPT_COMPAT_H
#define MC_LIBTOMCRYPT_COMPAT_H

#include "minicrypt.h"

#define CRYPT_OK            MC_OK
#define CRYPT_ERROR         MC_ERROR
#define CRYPT_INVALID_ARG   (-2)

#define MAXBLOCKSIZE        144
#define SCRYPT              MC_VERSION_STRING

typedef mc_prng_state  prng_state;
typedef mc_cbc_state   symmetric_CBC;
typedef mc_hmac_state  hmac_state;
typedef mc_hash_state  hash_state;

#define register_prng       mc_register_prng
#define register_cipher     mc_register_cipher
#define register_hash       mc_register_hash
#define find_cipher         mc_find_cipher
#define find_hash           mc_find_hash

#define cipher_descriptor   mc_cipher_descriptor_table
#define hash_descriptor     mc_hash_descriptor_table

#define aes_desc            mc_aes_desc
#define sha1_desc           mc_sha1_desc
#define sha256_desc         mc_sha256_desc
#define sha512_desc         mc_sha512_desc
#define fortuna_desc        mc_fortuna_desc

#define cbc_start           mc_cbc_start
#define cbc_encrypt         mc_cbc_encrypt
#define cbc_decrypt         mc_cbc_decrypt
#define cbc_done            mc_cbc_done

#define hmac_init           mc_hmac_init
#define hmac_process        mc_hmac_process
#define hmac_done           mc_hmac_done

#define fortuna_start       mc_fortuna_start
#define fortuna_add_entropy mc_fortuna_add_entropy
#define fortuna_ready       mc_fortuna_ready
#define fortuna_read        mc_fortuna_read
#define fortuna_done        mc_fortuna_done

#define pkcs_5_alg2         mc_pbkdf2
#define rng_get_bytes       mc_rng_get_bytes

#endif /* MC_LIBTOMCRYPT_COMPAT_H */
