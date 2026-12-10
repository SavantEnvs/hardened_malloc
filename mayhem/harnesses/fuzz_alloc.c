// Fuzz harness for hardened_malloc's C allocation API.
//
// The input is a program: a sequence of allocator operations on a table of live allocations. Every
// operation is valid per the API contract documented in include/h_malloc.h and README.md (exact size
// and alignment on sized frees, each pointer freed once, never touching size-0 allocations, writes
// only within the requested size). hardened_malloc deliberately aborts on API misuse, so the harness
// never misuses it: any abort, canary/write-after-free report, segfault or shadow-model mismatch is
// therefore an allocator bug.
//
// The library is compiled with -DH_MALLOC_PREFIX, so it exports h_malloc/h_free/... alongside the
// libc/ASan allocator instead of replacing it. The same source is built against several compile-time
// configurations (see mayhem/build.sh). Allocator state is process-global by design; every input
// frees all its allocations before returning so the next input starts from an empty live set.
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "h_malloc.h"

#define NSLOTS 64
#define PAGE 4096
#define CHECK_SPAN 64

enum kind {
    K_PLAIN,   // malloc/calloc/realloc/reallocarray: free or free_sized(req)
    K_ALIGNED, // aligned_alloc/posix_memalign/memalign/valloc/pvalloc: free_aligned_sized(align, req)
};

struct slot {
    unsigned char *p;
    size_t req;
    size_t align;
    enum kind kind;
    unsigned char fill;
};

static struct slot slots[NSLOTS];
static const char global_object[32] = "not a heap object";

struct reader {
    const uint8_t *d;
    size_t n;
};

static uint8_t rd8(struct reader *r) {
    if (r->n == 0) {
        return 0;
    }
    r->n--;
    return *r->d++;
}

static uint32_t rd32(struct reader *r) {
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) {
        v = (v << 8) | rd8(r);
    }
    return v;
}

// Sizes biased toward the interesting ranges: tiny slab classes, the larger slab classes up to the
// extended 128KiB limit, and large (mmap region) allocations up to 4MiB.
static size_t rd_size(struct reader *r) {
    uint8_t k = rd8(r);
    uint32_t v = rd32(r);
    switch (k % 6) {
    case 0:
        return v % 129;
    case 1:
        return v % 4097;
    case 2:
        return v % (128 * 1024 + 4097);
    case 3: {
        // exact power-of-two / class boundaries +-1
        size_t base = (size_t)1 << (v % 23);
        return base + (size_t)((int)((v >> 8) % 3) - 1);
    }
    case 4:
        return v % (4u * 1024 * 1024 + 1);
    default:
        return 0;
    }
}

static size_t rd_align(struct reader *r) {
    return (size_t)1 << (rd8(r) % 21); // 1 .. 1MiB
}

static void die(const char *msg, size_t a, size_t b) {
    fprintf(stderr, "fuzz_alloc: %s (%zu, %zu)\n", msg, a, b);
    abort();
}

static void fill_slot(struct slot *s, unsigned char fill) {
    s->fill = fill;
    if (s->req) {
        memset(s->p, fill, s->req);
    }
}

static void check_range(const struct slot *s, size_t len) {
    size_t head = len < CHECK_SPAN ? len : CHECK_SPAN;
    for (size_t i = 0; i < head; i++) {
        if (s->p[i] != s->fill) {
            die("content lost (head)", i, len);
        }
    }
    for (size_t i = len > CHECK_SPAN ? len - CHECK_SPAN : 0; i < len; i++) {
        if (s->p[i] != s->fill) {
            die("content lost (tail)", i, len);
        }
    }
}

static void check_meta(const void *p, size_t req, size_t align) {
    if (align && ((uintptr_t)p % align) != 0) {
        die("misaligned allocation", (uintptr_t)p, align);
    }
    if (req && ((uintptr_t)p % 16) != 0) {
        die("allocation below minimum alignment", (uintptr_t)p, 16);
    }
    size_t usable = h_malloc_usable_size(p);
    if (usable < req) {
        die("usable size below request", usable, req);
    }
}

static void check_slot(const struct slot *s) {
    check_meta(s->p, s->req, s->align);
    check_range(s, s->req);
}

static void set_slot(struct slot *s, void *p, size_t req, size_t align, enum kind kind,
                     unsigned char fill) {
    s->p = p;
    s->req = req;
    s->align = align;
    s->kind = kind;
    check_meta(p, req, align);
    fill_slot(s, fill);
}

static void release(struct slot *s, int how) {
    if (!s->p) {
        return;
    }
    check_range(s, s->req);
    if (s->kind == K_ALIGNED) {
        if (how & 1) {
            h_free_aligned_sized(s->p, s->align, s->req);
        } else {
            h_free(s->p);
        }
    } else {
        switch (how % 3) {
        case 0:
            h_free(s->p);
            break;
        case 1:
            h_free_sized(s->p, s->req);
            break;
        default:
            h_cfree(s->p);
            break;
        }
    }
    s->p = NULL;
    s->req = 0;
}

static void op_object_size(struct reader *r, struct slot *s) {
    char stack_object[16];
    size_t os = h_malloc_object_size(stack_object);
    if (os != SIZE_MAX) {
        die("object size of a stack object", os, SIZE_MAX);
    }
    os = h_malloc_object_size(global_object);
    if (os != SIZE_MAX) {
        die("object size of a global object", os, SIZE_MAX);
    }
    if (h_malloc_object_size(NULL) != 0) {
        die("object size of NULL", 0, 0);
    }
    if (!s->p || s->req == 0) {
        return;
    }
    size_t usable = h_malloc_usable_size(s->p);
    os = h_malloc_object_size(s->p);
    if (os < s->req) {
        die("object size below request", os, s->req);
    }
    size_t fast = h_malloc_object_size_fast(s->p);
    if (fast < s->req) {
        die("fast object size below request", fast, s->req);
    }
    size_t off = rd32(r) % (usable + 1);
    size_t inner = h_malloc_object_size(s->p + off);
    // Interior pointers: a slab allocation reports the bytes left after the offset; a large
    // allocation is looked up by its start only and reports "unknown" (SIZE_MAX).
    if (inner != SIZE_MAX && inner != usable - off) {
        die("interior object size", inner, usable - off);
    }
}

static void op_stats(uint8_t sel) {
    static char buf[1 << 16];
    switch (sel % 4) {
    case 0: {
        FILE *f = fmemopen(buf, sizeof(buf), "w");
        if (f) {
            h_malloc_info(0, f);
            fclose(f);
        }
        break;
    }
    case 1: {
        struct mallinfo2 mi = h_mallinfo2();
        (void)mi;
        struct mallinfo m = h_mallinfo();
        (void)m;
        break;
    }
    case 2:
        h_malloc_trim(0);
        break;
    default:
        h_malloc_stats();
        h_mallopt(0, 0);
        break;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    struct reader r = {data, size};
    unsigned ops = 0;

    while (r.n > 0 && ops++ < 512) {
        uint8_t op = rd8(&r);
        struct slot *s = &slots[rd8(&r) % NSLOTS];
        unsigned char fill = rd8(&r) | 1;

        switch (op % 14) {
        case 0: { // malloc
            release(s, op >> 4);
            size_t n = rd_size(&r);
            void *p = h_malloc(n);
            if (p) {
                set_slot(s, p, n, 0, K_PLAIN, fill);
            }
            break;
        }
        case 1: { // calloc: memory must be zeroed
            release(s, op >> 4);
            size_t nmemb = rd8(&r) + 1;
            size_t n = rd_size(&r) / nmemb;
            if (rd8(&r) == 0xff) {
                nmemb = SIZE_MAX / 2; // overflowing product must fail cleanly
            }
            unsigned char *p = h_calloc(nmemb, n);
            if (nmemb == SIZE_MAX / 2 && n > 2) {
                if (p) {
                    die("calloc overflow returned memory", nmemb, n);
                }
                break;
            }
            if (p) {
                size_t total = nmemb * n;
                for (size_t i = 0; i < total; i++) {
                    if (p[i]) {
                        die("calloc memory not zeroed", i, total);
                    }
                }
                set_slot(s, p, total, 0, K_PLAIN, fill);
            }
            break;
        }
        case 2:
        case 3: { // realloc: the common prefix must survive
            size_t n = rd_size(&r);
            unsigned char *p = h_realloc(s->p, n);
            if (!p) {
                break; // old allocation (if any) is untouched
            }
            size_t keep = s->req < n ? s->req : n;
            s->p = p;
            check_range(s, keep);
            s->req = n;
            s->align = 0;
            s->kind = K_PLAIN;
            check_meta(p, n, 0);
            fill_slot(s, fill);
            break;
        }
        case 4: { // reallocarray
            size_t nmemb = rd8(&r) + 1;
            size_t n = rd_size(&r) / nmemb;
            unsigned char *p = h_reallocarray(s->p, nmemb, n);
            if (!p) {
                break;
            }
            size_t total = nmemb * n;
            size_t keep = s->req < total ? s->req : total;
            s->p = p;
            check_range(s, keep);
            s->req = total;
            s->align = 0;
            s->kind = K_PLAIN;
            fill_slot(s, fill);
            break;
        }
        case 5: { // aligned_alloc / memalign
            release(s, op >> 4);
            size_t a = rd_align(&r);
            size_t n = rd_size(&r);
            void *p = (op & 0x10) ? h_memalign(a, n) : h_aligned_alloc(a, n);
            if (p) {
                set_slot(s, p, n, a, K_ALIGNED, fill);
            }
            break;
        }
        case 6: { // posix_memalign: EINVAL for alignments below sizeof(void *)
            release(s, op >> 4);
            size_t a = rd_align(&r);
            size_t n = rd_size(&r);
            void *p = NULL;
            int ret = h_posix_memalign(&p, a, n);
            if (a < sizeof(void *)) {
                if (ret != EINVAL) {
                    die("posix_memalign accepted a small alignment", a, ret);
                }
                break;
            }
            if (ret == 0) {
                set_slot(s, p, n, a, K_ALIGNED, fill);
            }
            break;
        }
        case 7: { // valloc / pvalloc
            release(s, op >> 4);
            size_t n = rd_size(&r);
            void *p;
            size_t req = n;
            if (op & 0x10) {
                p = h_pvalloc(n);
                req = (n + PAGE - 1) & ~(size_t)(PAGE - 1);
            } else {
                p = h_valloc(n);
            }
            if (p) {
                set_slot(s, p, req, PAGE, K_ALIGNED, fill);
            }
            break;
        }
        case 8:
        case 9: // free (plain, sized or aligned-sized)
            release(s, op >> 4);
            break;
        case 10: // rewrite contents
            if (s->p) {
                check_range(s, s->req);
                fill_slot(s, fill);
            }
            break;
        case 11: // usable size / alignment / contents
            if (s->p) {
                check_slot(s);
            }
            break;
        case 12:
            op_object_size(&r, s);
            break;
        default:
            op_stats(op >> 4);
            break;
        }
    }

    for (size_t i = 0; i < NSLOTS; i++) {
        release(&slots[i], (int)i);
    }
    return 0;
}
