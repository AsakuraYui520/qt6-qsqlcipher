/* SPDX-License-Identifier: GPL-2.0-only */
/* Cipher descriptor table and registry. */
#include <string.h>
#include "minicrypt.h"

const mc_cipher_descriptor mc_cipher_descriptor_table[] = {
    { "aes", 16, 32, 16 },
    { NULL, 0, 0, 0 }
};

int mc_register_cipher(const mc_cipher_descriptor *cipher)
{
    int i;

    if (cipher == NULL || cipher->name == NULL) return MC_ERROR;
    for (i = 0; mc_cipher_descriptor_table[i].name != NULL; i++) {
        if (strcmp(mc_cipher_descriptor_table[i].name, cipher->name) == 0) return MC_OK;
    }
    return MC_ERROR;
}

int mc_find_cipher(const char *name)
{
    int i;

    if (name == NULL) return -1;
    for (i = 0; mc_cipher_descriptor_table[i].name != NULL; i++) {
        if (strcmp(mc_cipher_descriptor_table[i].name, name) == 0) return i;
    }
    return -1;
}
