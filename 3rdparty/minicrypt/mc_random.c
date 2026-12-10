/* SPDX-License-Identifier: GPL-2.0-only */
/* Operating system entropy source and secure memory wipe. */
#include "minicrypt.h"

#if defined(_WIN32)
# ifndef WIN32_LEAN_AND_MEAN
#  define WIN32_LEAN_AND_MEAN
# endif
# include <windows.h>
# include <bcrypt.h>
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
# include <stdlib.h>
#elif defined(__linux__)
# include <sys/random.h>
# include <errno.h>
# include <fcntl.h>
# include <unistd.h>
#else
# include <stdio.h>
#endif

void mc_zeromem(void *ptr, unsigned long len)
{
    volatile mc_u8 *p = (volatile mc_u8 *)ptr;

    if (p == NULL) return;
    while (len-- > 0) *p++ = 0;
}

#if !defined(_WIN32) && !defined(__APPLE__) && !defined(__FreeBSD__) && \
    !defined(__OpenBSD__) && !defined(__NetBSD__)
static unsigned long mc_rng_urandom(mc_u8 *out, unsigned long outlen)
{
    unsigned long done = 0;

#if defined(__linux__)
    int fd;
#else
    FILE *fp;
#endif

    if (out == NULL || outlen == 0) return 0;

#if defined(__linux__)
    while (done < outlen) {
        ssize_t n = getrandom(out + done, (size_t)(outlen - done), 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        done += (unsigned long)n;
    }
    if (done == outlen) return done;

    fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return done;
    while (done < outlen) {
        ssize_t n = read(fd, out + done, (size_t)(outlen - done));
        if (n <= 0) break;
        done += (unsigned long)n;
    }
    close(fd);
#else
    fp = fopen("/dev/urandom", "rb");
    if (fp == NULL) return 0;
    done = (unsigned long)fread(out, 1, (size_t)outlen, fp);
    fclose(fp);
#endif

    return done;
}
#endif

unsigned long mc_rng_get_bytes(mc_u8 *out, unsigned long outlen, void (*callback)(void))
{
    (void)callback;

    if (out == NULL || outlen == 0) return 0;

#if defined(_WIN32)
    if (BCryptGenRandom(NULL, out, (ULONG)outlen, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        return 0;
    }
    return outlen;
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
    arc4random_buf(out, (size_t)outlen);
    return outlen;
#else
    return mc_rng_urandom(out, outlen);
#endif
}
