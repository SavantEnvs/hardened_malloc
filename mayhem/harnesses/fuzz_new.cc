// Fuzz harness for hardened_malloc's C++ allocator front end (new.cc).
//
// new.cc defines the global operator new/delete family (plain, array, nothrow, sized, aligned and
// sized+aligned), routed to hardened_malloc. Linked into this binary it replaces the global
// operators, so the harness calls them directly through ::operator new / ::operator delete. The input
// is a sequence of operations on a table of live allocations; every operation follows the C++
// contract (a pointer from an aligned form is deleted with the same alignment, a sized delete passes
// the size given to new, the array/scalar forms are matched), so any abort, segfault or shadow-model
// mismatch is an allocator bug. Every input frees all its allocations before returning.
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>

#define NSLOTS 64
#define CHECK_SPAN 64

struct Slot {
    unsigned char *p;
    size_t req;
    size_t align; // 0 = default-aligned form
    bool array;
    unsigned char fill;
};

static Slot slots[NSLOTS];

struct Reader {
    const uint8_t *d;
    size_t n;
    uint8_t u8() {
        if (n == 0) {
            return 0;
        }
        n--;
        return *d++;
    }
    uint32_t u32() {
        uint32_t v = 0;
        for (int i = 0; i < 4; i++) {
            v = (v << 8) | u8();
        }
        return v;
    }
    size_t size() {
        uint8_t k = u8();
        uint32_t v = u32();
        switch (k % 5) {
        case 0:
            return v % 129;
        case 1:
            return v % 4097;
        case 2:
            return v % (128 * 1024 + 4097);
        case 3:
            return ((size_t)1 << (v % 23)) + (size_t)((int)((v >> 8) % 3) - 1);
        default:
            return v % (4u * 1024 * 1024 + 1);
        }
    }
};

[[noreturn]] static void die(const char *msg, size_t a, size_t b) {
    fprintf(stderr, "fuzz_new: %s (%zu, %zu)\n", msg, a, b);
    abort();
}

static void check(const Slot &s) {
    size_t a = s.align ? s.align : __STDCPP_DEFAULT_NEW_ALIGNMENT__;
    if (s.req && (uintptr_t)s.p % a != 0) {
        die("misaligned allocation", (uintptr_t)s.p, a);
    }
    size_t head = s.req < CHECK_SPAN ? s.req : CHECK_SPAN;
    for (size_t i = 0; i < head; i++) {
        if (s.p[i] != s.fill) {
            die("content lost (head)", i, s.req);
        }
    }
    for (size_t i = s.req > CHECK_SPAN ? s.req - CHECK_SPAN : 0; i < s.req; i++) {
        if (s.p[i] != s.fill) {
            die("content lost (tail)", i, s.req);
        }
    }
}

static void release(Slot &s, unsigned how) {
    if (!s.p) {
        return;
    }
    check(s);
    void *p = s.p;
    if (s.align) {
        std::align_val_t al{s.align};
        switch (how % 3) {
        case 0:
            if (s.array) {
                ::operator delete[](p, al);
            } else {
                ::operator delete(p, al);
            }
            break;
        case 1:
            if (s.array) {
                ::operator delete[](p, s.req, al);
            } else {
                ::operator delete(p, s.req, al);
            }
            break;
        default:
            if (s.array) {
                ::operator delete[](p, al, std::nothrow);
            } else {
                ::operator delete(p, al, std::nothrow);
            }
            break;
        }
    } else {
        switch (how % 3) {
        case 0:
            if (s.array) {
                ::operator delete[](p);
            } else {
                ::operator delete(p);
            }
            break;
        case 1:
            if (s.array) {
                ::operator delete[](p, s.req);
            } else {
                ::operator delete(p, s.req);
            }
            break;
        default:
            if (s.array) {
                ::operator delete[](p, std::nothrow);
            } else {
                ::operator delete(p, std::nothrow);
            }
            break;
        }
    }
    s.p = nullptr;
    s.req = 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    Reader r{data, size};
    unsigned ops = 0;
    while (r.n > 0 && ops++ < 512) {
        uint8_t op = r.u8();
        Slot &s = slots[r.u8() % NSLOTS];
        unsigned char fill = r.u8() | 1;
        bool array = op & 0x10;
        bool nothrow = op & 0x20;

        switch (op % 5) {
        case 0: { // plain / array / nothrow new
            release(s, op >> 6);
            size_t n = r.size();
            void *p;
            try {
                if (nothrow) {
                    if (array) {
                        p = ::operator new[](n, std::nothrow);
                    } else {
                        p = ::operator new(n, std::nothrow);
                    }
                } else {
                    if (array) {
                        p = ::operator new[](n);
                    } else {
                        p = ::operator new(n);
                    }
                }
            } catch (const std::bad_alloc &) {
                p = nullptr;
            }
            if (p) {
                s = Slot{(unsigned char *)p, n, 0, array, fill};
                memset(p, fill, n);
                check(s);
            }
            break;
        }
        case 1: { // aligned new
            release(s, op >> 6);
            size_t a = (size_t)1 << (r.u8() % 21);
            size_t n = r.size();
            std::align_val_t al{a};
            void *p;
            try {
                if (nothrow) {
                    if (array) {
                        p = ::operator new[](n, al, std::nothrow);
                    } else {
                        p = ::operator new(n, al, std::nothrow);
                    }
                } else {
                    if (array) {
                        p = ::operator new[](n, al);
                    } else {
                        p = ::operator new(n, al);
                    }
                }
            } catch (const std::bad_alloc &) {
                p = nullptr;
            }
            if (p) {
                s = Slot{(unsigned char *)p, n, a, array, fill};
                memset(p, fill, n);
                check(s);
            }
            break;
        }
        case 2:
        case 3:
            release(s, op >> 6);
            break;
        default:
            if (s.p) {
                check(s);
                s.fill = fill;
                memset(s.p, fill, s.req);
            }
            break;
        }
    }
    for (size_t i = 0; i < NSLOTS; i++) {
        release(slots[i], (unsigned)i);
    }
    return 0;
}
