/*
 * Copyright (c) 2026, CILogg contributors
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 *  * Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *  * Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *  * Neither the name of the copyright holder nor the names of its
 *    contributors may be used to endorse or promote products derived from
 *    this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

/**
 * \file
 * \brief Database integrity digest, optional at build time.
 *
 * Upstream computes an HMAC-SHA256 (OpenSSL) over each compiled database and
 * checks it before trusting a database. The key is a constant published in
 * hs_db_hmac_key.h, so the digest detects corruption, not forgery.
 *
 * With the CMake option DB_INTEGRITY_HMAC (HS_DB_INTEGRITY_HMAC defined) the
 * OpenSSL HMAC is used, as upstream. Without it the library does not depend
 * on OpenSSL: the digest is a 64-bit FNV-1a checksum of the data (in the
 * first 8 of the 32 bytes, the rest zero). That keeps the corruption check
 * the CRC32 used to provide before upstream replaced it with the HMAC: a
 * changed byte in a database is still rejected. A database serialized by an
 * HMAC-enabled build is rejected too (its digest differs), and every
 * structural validation of a database runs in both builds.
 *
 * hs_db_hmac() has the signature and return convention of OpenSSL's HMAC()
 * with the key arguments bound, so call sites only change by name.
 */

#ifndef HS_DB_HMAC_H
#define HS_DB_HMAC_H

#include <stddef.h>
#include <string.h>

#if defined(HS_DB_INTEGRITY_HMAC)
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include "hs_db_hmac_key.h"
#endif

/** Digest of \a len bytes at \a data into \a out (32 bytes); returns \a out,
 *  or NULL on failure. \a out_len receives 32. */
static inline unsigned char *hs_db_hmac(const void *data, size_t len,
                                        unsigned char *out,
                                        unsigned int *out_len) {
#if defined(HS_DB_INTEGRITY_HMAC)
    return HMAC(EVP_sha256(), HS_DB_HMAC_KEY, sizeof(HS_DB_HMAC_KEY),
                (const unsigned char *)data, len, out, out_len);
#else
    /* 64-bit FNV-1a: detects corruption, not forgery (nor does the upstream
     * HMAC, whose key is published). */
    const unsigned char *p = (const unsigned char *)data;
    unsigned long long hash = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < len; i++) {
        hash ^= p[i];
        hash *= 0x100000001b3ULL;
    }
    memset(out, 0, 32);
    memcpy(out, &hash, sizeof(hash));
    if (out_len) {
        *out_len = 32;
    }
    return out;
#endif
}

/** Compares two digests (constant time when the HMAC is enabled). */
static inline int hs_db_hmac_memcmp(const void *a, const void *b, size_t len) {
#if defined(HS_DB_INTEGRITY_HMAC)
    return CRYPTO_memcmp(a, b, len);
#else
    return memcmp(a, b, len);
#endif
}

#endif /* HS_DB_HMAC_H */
