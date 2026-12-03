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
 * \brief Page-protected storage for compiled databases.
 *
 * Origin: an independent BSD-3 replacement, written for the CILogg fork
 * (dm17ryk/hyperscan), of the file of the same name that intel/hyperscan
 * added in commit ecb5e5b ("security-fix-2", #460). That file carries a
 * proprietary Intel notice instead of the BSD-3 licence of the rest of the
 * repository, so it is not redistributed here. This implementation was
 * written from the interface declared in database.h and its call sites only.
 *
 * Behaviour:
 *  - With the default database allocator, hs_db_alloc() maps whole pages
 *    (mmap on POSIX, VirtualAlloc on Windows) and records the mapping.
 *    hs_db_protect() then makes it read-only, so a stray write into a
 *    compiled database faults instead of corrupting it silently.
 *  - With a custom allocator or free callback (hs_set_database_allocator),
 *    memory comes from that allocator, is released through that callback,
 *    and is never re-protected: it may not be page aligned.
 *  - Protection and unmapping only ever apply to mappings recorded here, so
 *    memory a caller passed in (hs_deserialize_database_at) is never touched,
 *    and changing the allocator between allocation and free is safe.
 */

/* The library is compiled with -std=c99, which hides mmap's MAP_ANONYMOUS
 * in glibc's <sys/mman.h>: ask for the default (BSD and SVID) interfaces
 * before any header is included. */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE 1
#endif

#include "allocator.h"
#include "database.h"
#include "hs_common.h"

#include <stdint.h>
#include <stdlib.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <pthread.h>
#include <sys/mman.h>
#include <unistd.h>
#if !defined(MAP_ANONYMOUS) && defined(MAP_ANON)
#define MAP_ANONYMOUS MAP_ANON
#endif
#endif

/** One page mapping made by hs_db_alloc(). */
struct db_mapping {
    void *base;
    size_t length; /* whole pages */
    struct db_mapping *next;
};

static struct db_mapping *mappings;

#if defined(_WIN32)
static SRWLOCK mappings_lock = SRWLOCK_INIT;
static void lock_mappings(void) { AcquireSRWLockExclusive(&mappings_lock); }
static void unlock_mappings(void) { ReleaseSRWLockExclusive(&mappings_lock); }
#else
static pthread_mutex_t mappings_lock = PTHREAD_MUTEX_INITIALIZER;
static void lock_mappings(void) { pthread_mutex_lock(&mappings_lock); }
static void unlock_mappings(void) { pthread_mutex_unlock(&mappings_lock); }
#endif

static size_t page_size(void) {
#if defined(_WIN32)
    SYSTEM_INFO info;
    GetSystemInfo(&info);
    return info.dwPageSize;
#else
    long size = sysconf(_SC_PAGESIZE);
    return size > 0 ? (size_t)size : 4096;
#endif
}

/** \a size rounded up to whole pages, or 0 on overflow. */
static size_t whole_pages(size_t size) {
    const size_t page = page_size();
    if (size > SIZE_MAX - (page - 1)) {
        return 0;
    }
    return (size + page - 1) / page * page;
}

static void *map_pages(size_t length) {
#if defined(_WIN32)
    return VirtualAlloc(NULL, length, MEM_COMMIT | MEM_RESERVE,
                        PAGE_READWRITE);
#else
    void *p = mmap(NULL, length, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return p == MAP_FAILED ? NULL : p;
#endif
}

static void unmap_pages(void *base, size_t length) {
#if defined(_WIN32)
    (void)length;
    VirtualFree(base, 0, MEM_RELEASE);
#else
    munmap(base, length);
#endif
}

static void set_read_only(void *base, size_t length, int read_only) {
#if defined(_WIN32)
    DWORD previous;
    VirtualProtect(base, length, read_only ? PAGE_READONLY : PAGE_READWRITE,
                   &previous);
#else
    mprotect(base, length, read_only ? PROT_READ : PROT_READ | PROT_WRITE);
#endif
}

/** Length of the recorded mapping at \a ptr, or 0 if \a ptr is not one.
 *  With \a unlink, the record is removed. Call with the lock held. */
static size_t find_mapping(const void *ptr, int unlink) {
    struct db_mapping **link = &mappings;
    for (; *link; link = &(*link)->next) {
        struct db_mapping *m = *link;
        if (m->base == ptr) {
            const size_t length = m->length;
            if (unlink) {
                *link = m->next;
                free(m);
            }
            return length;
        }
    }
    return 0;
}

/** The default allocator pair: a custom alloc or free callback means the
 *  caller manages database memory. */
static int default_allocator(void) {
    return hs_database_alloc == malloc && hs_database_free == free;
}

void *HS_CDECL hs_db_alloc(size_t size) {
    if (!default_allocator()) {
        return hs_database_alloc(size);
    }
    const size_t length = whole_pages(size);
    struct db_mapping *record = malloc(sizeof(*record));
    void *base = length ? map_pages(length) : NULL;
    if (!record || !base) {
        free(record);
        if (base) {
            unmap_pages(base, length);
        }
        return NULL;
    }
    record->base = base;
    record->length = length;
    lock_mappings();
    record->next = mappings;
    mappings = record;
    unlock_mappings();
    return base;
}

void HS_CDECL hs_db_free(void *ptr, size_t size) {
    (void)size; /* the recorded length is authoritative */
    if (!ptr) {
        return;
    }
    lock_mappings();
    const size_t length = find_mapping(ptr, 1);
    unlock_mappings();
    if (length) {
        unmap_pages(ptr, length);
    } else {
        hs_database_free(ptr);
    }
}

void HS_CDECL hs_db_protect(void *ptr, size_t size) {
    (void)size;
    if (!ptr) {
        return;
    }
    lock_mappings();
    const size_t length = find_mapping(ptr, 0);
    if (length) {
        set_read_only(ptr, length, 1);
    }
    unlock_mappings();
}

void HS_CDECL hs_db_unprotect(void *ptr, size_t size) {
    (void)size;
    if (!ptr) {
        return;
    }
    lock_mappings();
    const size_t length = find_mapping(ptr, 0);
    if (length) {
        set_read_only(ptr, length, 0);
    }
    unlock_mappings();
}
