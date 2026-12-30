#ifndef HB_ARCH_SYSCALL_HPP
#define HB_ARCH_SYSCALL_HPP

#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(__arm__)
/* Implemented in hb_syscall_arm32.S to preserve Thumb-2 frame pointer r7 safely. */
long hb_arm32_raw_syscall6(long nr, long a0, long a1, long a2, long a3, long a4, long a5);
#endif

/* ============================================================================
 * 1. Architecture-Specific Minimal Inline Assembly & Fallback Layer
 *    - ARM64 (__aarch64__): inline `svc #0`, `cntvct_el0`/`cntfrq_el0`/`midr_el1`,
 *      ARMv8.3 `XPACLRI` hint (0xd50320ff) + TBI mask, `dmb ish`.
 *    - ARM32 (__arm__): EABI trampoline `hb_arm32_raw_syscall6` (`svc #0` with
 *      Thumb-2-safe `r7` save/restore), `dmb ish`, Thumb bit-0 code-ptr strip.
 *    - x86_64 (__x86_64__): inline `syscall` (`rax`, `rdi/rsi/rdx/r10/r8/r9`,
 *      clobbers `rcx,r11,memory,cc`) for raw bypass parity on official Android AVDs.
 *    - Fallback (other ABIs): POSIX `syscall()` normalized to `-errno`.
 * ============================================================================ */

#if defined(__aarch64__)

#define HB_ARCH_NAME "arm64-v8a"
#define HB_ARCH_IS_64BIT 1
#define HB_ARCH_ELF_CLASS ELFCLASS64
#define HB_ARCH_ELF_MACHINE EM_AARCH64

static inline long hb_raw_syscall6(
    long nr, long a0, long a1, long a2, long a3, long a4, long a5
) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    __asm__ volatile(
        "svc #0"
        : "+r"(x0)
        : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
        : "memory", "cc"
    );
    return x0;
}

static inline void hb_arch_mem_barrier(void) {
    __asm__ volatile("dmb ish" ::: "memory");
}

static inline uint64_t hb_read_cntvct(void) {
    uint64_t val = 0;
    __asm__ volatile("isb; mrs %0, cntvct_el0" : "=r"(val) :: "memory");
    return val;
}

static inline uint64_t hb_read_cntfrq(void) {
    uint64_t val = 0;
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(val));
    return val;
}

static inline uint64_t hb_read_midr_el1(void) {
    uint64_t val = 0;
    __asm__ volatile("mrs %0, midr_el1" : "=r"(val));
    return val;
}

/* ARMv8.3 XPACLRI in hint space (0xd50320ff -> NOP on ARMv8.0-v8.2, zero SIGILL).
 * Operates strictly on x30 (LR), so bind ptr to x30 and strip TBI/MTE bits [63:56]. */
static inline uintptr_t hb_strip_code_ptr(uintptr_t ptr) {
    register uintptr_t x30 __asm__("x30") = ptr;
    __asm__ volatile(".inst 0xd50320ff" : "+r"(x30));
    return x30 & 0x00FFFFFFFFFFFFFFULL;
}

static inline uintptr_t hb_strip_data_ptr(uintptr_t ptr) {
    return ptr & 0x00FFFFFFFFFFFFFFULL;
}

#elif defined(__arm__)

#define HB_ARCH_NAME "armeabi-v7a"
#define HB_ARCH_IS_64BIT 0
#define HB_ARCH_ELF_CLASS ELFCLASS32
#define HB_ARCH_ELF_MACHINE EM_ARM

static inline long hb_raw_syscall6(
    long nr, long a0, long a1, long a2, long a3, long a4, long a5
) {
    return hb_arm32_raw_syscall6(nr, a0, a1, a2, a3, a4, a5);
}

static inline void hb_arch_mem_barrier(void) {
    __asm__ volatile("dmb ish" ::: "memory");
}

static inline uint64_t hb_read_cntvct(void) {
    struct timespec ts = {0, 0};
    if (clock_gettime(CLOCK_MONOTONIC_RAW, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static inline uint64_t hb_read_cntfrq(void) {
    return 1000000000ULL;
}

/* ARM32 CP15 MIDR is PL1-only (SIGILL in EL0); return 0 to indicate unavailable. */
static inline uint64_t hb_read_midr_el1(void) {
    return 0ULL;
}

/* Clear Thumb-2 ISA selector bit 0 so code address matches ELF symbol/VMA ranges. */
static inline uintptr_t hb_strip_code_ptr(uintptr_t ptr) {
    return ptr & ~(uintptr_t)1u;
}

static inline uintptr_t hb_strip_data_ptr(uintptr_t ptr) {
    return ptr;
}

#elif defined(__x86_64__)

#define HB_ARCH_NAME "x86_64"
#define HB_ARCH_IS_64BIT 1
#define HB_ARCH_ELF_CLASS ELFCLASS64
#define HB_ARCH_ELF_MACHINE EM_X86_64

static inline long hb_raw_syscall6(
    long nr, long a0, long a1, long a2, long a3, long a4, long a5
) {
    long ret;
    register long r10 __asm__("r10") = a3;
    register long r8  __asm__("r8")  = a4;
    register long r9  __asm__("r9")  = a5;
    __asm__ volatile(
        "syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory", "cc"
    );
    return ret;
}

static inline void hb_arch_mem_barrier(void) {
    __asm__ volatile("mfence" ::: "memory");
}

static inline uint64_t hb_read_cntvct(void) {
    struct timespec ts = {0, 0};
    if (clock_gettime(CLOCK_MONOTONIC_RAW, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static inline uint64_t hb_read_cntfrq(void) {
    return 1000000000ULL;
}

static inline uint64_t hb_read_midr_el1(void) {
    return 0ULL;
}

static inline uintptr_t hb_strip_code_ptr(uintptr_t ptr) {
    return ptr;
}

static inline uintptr_t hb_strip_data_ptr(uintptr_t ptr) {
    return ptr;
}

#else

#define HB_ARCH_NAME "generic"
#define HB_ARCH_IS_64BIT (sizeof(void *) == 8)
#if defined(__LP64__)
#define HB_ARCH_ELF_CLASS ELFCLASS64
#else
#define HB_ARCH_ELF_CLASS ELFCLASS32
#endif
#define HB_ARCH_ELF_MACHINE EM_NONE

static inline long hb_raw_syscall6(
    long nr, long a0, long a1, long a2, long a3, long a4, long a5
) {
    errno = 0;
    long r = syscall(nr, a0, a1, a2, a3, a4, a5);
    if (r == -1 && errno != 0) return -(long)errno;
    return r;
}

static inline void hb_arch_mem_barrier(void) {
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
}

static inline uint64_t hb_read_cntvct(void) {
    struct timespec ts = {0, 0};
    if (clock_gettime(CLOCK_MONOTONIC_RAW, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static inline uint64_t hb_read_cntfrq(void) {
    return 1000000000ULL;
}

static inline uint64_t hb_read_midr_el1(void) {
    return 0ULL;
}

static inline uintptr_t hb_strip_code_ptr(uintptr_t ptr) {
    return ptr;
}

static inline uintptr_t hb_strip_data_ptr(uintptr_t ptr) {
    return ptr;
}

#endif

/* ============================================================================
 * 2. Architecture-Safe Missing Syscall Number Fallbacks (older NDK sysroots)
 *    Always prefer <sys/syscall.h> first; only define if missing.
 * ============================================================================ */
#if defined(__aarch64__)
#ifndef __NR_statx
#define __NR_statx 291
#endif
#ifndef __NR_renameat2
#define __NR_renameat2 276
#endif
#ifndef __NR_execveat
#define __NR_execveat 281
#endif
#elif defined(__arm__)
#ifndef __NR_statx
#define __NR_statx 397
#endif
#ifndef __NR_renameat2
#define __NR_renameat2 382
#endif
#ifndef __NR_execveat
#define __NR_execveat 387
#endif
#ifndef __NR_mmap2
#define __NR_mmap2 192
#endif
#ifndef __NR_truncate64
#define __NR_truncate64 193
#endif
#ifndef __NR__llseek
#define __NR__llseek 140
#endif
#ifndef __NR_fstatat64
#define __NR_fstatat64 327
#endif
#elif defined(__x86_64__)
#ifndef __NR_statx
#define __NR_statx 332
#endif
#ifndef __NR_renameat2
#define __NR_renameat2 316
#endif
#ifndef __NR_execveat
#define __NR_execveat 322
#endif
#endif

/* ============================================================================
 * 3. ELF32 / ELF64 Unified Type & Relocation Helpers
 * ============================================================================ */
#ifndef ElfW
#if HB_ARCH_IS_64BIT
#define ElfW(type) Elf64_##type
#else
#define ElfW(type) Elf32_##type
#endif
#endif

#if HB_ARCH_IS_64BIT
#define HB_ELF_R_SYM(i)  ELF64_R_SYM(i)
#define HB_ELF_R_TYPE(i) ELF64_R_TYPE(i)
#define HB_ELF_ST_TYPE(i) ELF64_ST_TYPE(i)
#else
#define HB_ELF_R_SYM(i)  ELF32_R_SYM(i)
#define HB_ELF_R_TYPE(i) ELF32_R_TYPE(i)
#define HB_ELF_ST_TYPE(i) ELF32_ST_TYPE(i)
#endif

#if defined(__aarch64__)
#ifndef R_AARCH64_GLOB_DAT
#define R_AARCH64_GLOB_DAT  1025
#endif
#ifndef R_AARCH64_JUMP_SLOT
#define R_AARCH64_JUMP_SLOT 1026
#endif
#define HB_R_JUMP_SLOT R_AARCH64_JUMP_SLOT
#define HB_R_GLOB_DAT  R_AARCH64_GLOB_DAT
#elif defined(__arm__)
#ifndef R_ARM_GLOB_DAT
#define R_ARM_GLOB_DAT  21
#endif
#ifndef R_ARM_JUMP_SLOT
#define R_ARM_JUMP_SLOT 22
#endif
#define HB_R_JUMP_SLOT R_ARM_JUMP_SLOT
#define HB_R_GLOB_DAT  R_ARM_GLOB_DAT
#elif defined(__x86_64__)
#ifndef R_X86_64_GLOB_DAT
#define R_X86_64_GLOB_DAT  6
#endif
#ifndef R_X86_64_JUMP_SLOT
#define R_X86_64_JUMP_SLOT 7
#endif
#define HB_R_JUMP_SLOT R_X86_64_JUMP_SLOT
#define HB_R_GLOB_DAT  R_X86_64_GLOB_DAT
#else
#define HB_R_JUMP_SLOT 0
#define HB_R_GLOB_DAT  0
#endif

/* ============================================================================
 * 4. ABI-Normalized Raw Syscall Wrappers (C + C++ compatible)
 *    Handles ARM32 EABI 64-bit register alignment, mmap2, _llseek, truncate64,
 *    fstatat64, and raw kernel rt_sigaction (8-byte kernel sigset_t).
 * ============================================================================ */

/* Linux kernel rt_sigaction ABI layout across ARM64 (32B), ARM32 (20B), x86_64 (32B).
 * sa_mask uses uint32_t[2] so ARM32 EABI places it at offset 12 (not 16). */
typedef struct {
    void         *sa_handler_fn;
    unsigned long sa_flags;
    void         (*sa_restorer)(void);
    uint32_t      sa_mask[2];
} hb_kernel_sigaction_t;
#ifdef __cplusplus
static_assert(sizeof(hb_kernel_sigaction_t) == (HB_ARCH_IS_64BIT ? 32u : 20u),
              "hb_kernel_sigaction_t must match Linux kernel rt_sigaction ABI");
#endif

#if defined(__x86_64__)
#ifndef HB_SA_RESTORER
#define HB_SA_RESTORER 0x04000000UL
#endif
__attribute__((naked)) static void hb_x86_64_rt_sigreturn_trampoline(void) {
    __asm__ volatile("movq $15, %%rax\n\tsyscall\n\t" ::: "memory");
}
#endif

static inline long hb_sys_rt_sigaction_raw(
    int sig,
    const hb_kernel_sigaction_t *act,
    hb_kernel_sigaction_t *oldact
) {
#if defined(__x86_64__)
    /* Linux arch/x86/kernel/signal.c:x64_setup_rt_frame() mandates SA_RESTORER
     * for raw rt_sigaction; omitting it causes force_sigsegv(SI_KERNEL) on signal delivery. */
    hb_kernel_sigaction_t patched;
    if (act != NULL && act->sa_restorer == NULL &&
        act->sa_handler_fn != (void *)SIG_DFL && act->sa_handler_fn != (void *)SIG_IGN) {
        patched = *act;
        patched.sa_flags |= HB_SA_RESTORER;
        patched.sa_restorer = hb_x86_64_rt_sigreturn_trampoline;
        act = &patched;
    }
#endif
    return hb_raw_syscall6(
        __NR_rt_sigaction,
        (long)sig,
        (long)(uintptr_t)act,
        (long)(uintptr_t)oldact,
        (long)sizeof(uint64_t), /* Linux kernel sigsetsize is strictly 8 bytes */
        0, 0
    );
}

static inline long hb_sys_openat(int dirfd, const char *path, int flags, mode_t mode) {
    return hb_raw_syscall6(__NR_openat, (long)dirfd, (long)(uintptr_t)path,
                           (long)flags, (long)mode, 0, 0);
}

static inline long hb_sys_close(int fd) {
    return hb_raw_syscall6(__NR_close, (long)fd, 0, 0, 0, 0, 0);
}

static inline long hb_sys_read(int fd, void *buf, size_t count) {
    return hb_raw_syscall6(__NR_read, (long)fd, (long)(uintptr_t)buf, (long)count, 0, 0, 0);
}

static inline long hb_sys_write(int fd, const void *buf, size_t count) {
    return hb_raw_syscall6(__NR_write, (long)fd, (long)(uintptr_t)buf, (long)count, 0, 0, 0);
}

static inline long hb_sys_pread64(int fd, void *buf, size_t count, int64_t offset) {
#if defined(__arm__)
    /* ARM32 EABI: 64-bit loff_t must be passed in an even-odd register pair (r4, r5);
     * r3 is zero-padding (little-endian: r4 = low32, r5 = high32). */
    uint64_t uoff = (uint64_t)offset;
    long lo = (long)(uint32_t)(uoff & 0xFFFFFFFFULL);
    long hi = (long)(uint32_t)(uoff >> 32);
    return hb_raw_syscall6(__NR_pread64, (long)fd, (long)(uintptr_t)buf, (long)count, 0, lo, hi);
#else
    return hb_raw_syscall6(__NR_pread64, (long)fd, (long)(uintptr_t)buf, (long)count,
                           (long)offset, 0, 0);
#endif
}

static inline int64_t hb_sys_lseek64(int fd, int64_t offset, int whence) {
#if defined(__arm__)
    uint64_t uoff = (uint64_t)offset;
    long hi = (long)(uint32_t)(uoff >> 32);
    long lo = (long)(uint32_t)(uoff & 0xFFFFFFFFULL);
    int64_t res = 0;
    long r = hb_raw_syscall6(__NR__llseek, (long)fd, hi, lo,
                             (long)(uintptr_t)&res, (long)whence, 0);
    return (r < 0) ? (int64_t)r : res;
#else
    return (int64_t)hb_raw_syscall6(__NR_lseek, (long)fd, (long)offset, (long)whence, 0, 0, 0);
#endif
}

static inline long hb_sys_mmap(void *addr, size_t len, int prot, int flags, int fd, int64_t offset) {
#if defined(__arm__)
    if (offset < 0 || (offset & 4095LL) != 0 || ((uint64_t)offset >> 44) != 0ULL) return -EINVAL;
    long pgoff = (long)((uint64_t)offset >> 12);
    return hb_raw_syscall6(__NR_mmap2, (long)(uintptr_t)addr, (long)len,
                           (long)prot, (long)flags, (long)fd, pgoff);
#else
    return hb_raw_syscall6(__NR_mmap, (long)(uintptr_t)addr, (long)len,
                           (long)prot, (long)flags, (long)fd, (long)offset);
#endif
}

static inline long hb_sys_munmap(void *addr, size_t len) {
    return hb_raw_syscall6(__NR_munmap, (long)(uintptr_t)addr, (long)len, 0, 0, 0, 0);
}

static inline long hb_sys_mincore(void *addr, size_t len, unsigned char *vec) {
    return hb_raw_syscall6(__NR_mincore, (long)(uintptr_t)addr, (long)len,
                           (long)(uintptr_t)vec, 0, 0, 0);
}

static inline long hb_sys_getdents64(int fd, void *dirp, size_t count) {
    return hb_raw_syscall6(__NR_getdents64, (long)fd, (long)(uintptr_t)dirp, (long)count, 0, 0, 0);
}

static inline long hb_sys_readlinkat(int dirfd, const char *path, char *buf, size_t bufsiz) {
    return hb_raw_syscall6(__NR_readlinkat, (long)dirfd, (long)(uintptr_t)path,
                           (long)(uintptr_t)buf, (long)bufsiz, 0, 0);
}

static inline long hb_sys_faccessat(int dirfd, const char *path, int mode) {
    return hb_raw_syscall6(__NR_faccessat, (long)dirfd, (long)(uintptr_t)path,
                           (long)mode, 0, 0, 0);
}

static inline long hb_sys_renameat2(int olddirfd, const char *oldpath,
                                    int newdirfd, const char *newpath, unsigned int flags) {
    return hb_raw_syscall6(__NR_renameat2, (long)olddirfd, (long)(uintptr_t)oldpath,
                           (long)newdirfd, (long)(uintptr_t)newpath, (long)flags, 0);
}

static inline long hb_sys_pipe2(int pipefd[2], int flags) {
    return hb_raw_syscall6(__NR_pipe2, (long)(uintptr_t)pipefd, (long)flags, 0, 0, 0, 0);
}

static inline long hb_sys_getpriority(int which, int who) {
    return hb_raw_syscall6(__NR_getpriority, (long)which, (long)who, 0, 0, 0, 0);
}

static inline long hb_sys_setpriority(int which, int who, int prio) {
    return hb_raw_syscall6(__NR_setpriority, (long)which, (long)who, (long)prio, 0, 0, 0);
}

static inline long hb_sys_fstatat_nr(void) {
#if defined(__NR_newfstatat)
    return __NR_newfstatat;
#elif defined(__NR_fstatat64)
    return __NR_fstatat64;
#else
    return -1;
#endif
}

static inline long hb_sys_truncate64(const char *path, int64_t length) {
#if defined(__arm__)
    uint64_t ulen = (uint64_t)length;
    long lo = (long)(uint32_t)(ulen & 0xFFFFFFFFULL);
    long hi = (long)(uint32_t)(ulen >> 32);
    return hb_raw_syscall6(__NR_truncate64, (long)(uintptr_t)path, 0, lo, hi, 0, 0);
#else
    return hb_raw_syscall6(__NR_truncate, (long)(uintptr_t)path, (long)length, 0, 0, 0, 0);
#endif
}

static inline pid_t hb_sys_waitpid_eintr(pid_t pid, int *status, int options) {
    pid_t r;
    do {
        r = waitpid(pid, status, options);
    } while (r < 0 && errno == EINTR);
    return r;
}

static inline uint64_t hb_sys_mono_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ULL;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static inline pid_t hb_sys_waitpid_timeout_ms(pid_t pid, int *status, uint32_t timeout_ms) {
    if (pid <= 0) return -1;
    uint64_t start_ms = hb_sys_mono_ms();
    long sleep_ns = 100000L; /* 0.1ms -> 0.5ms -> 2ms backoff */
    for (;;) {
        int st = 0;
        pid_t r = hb_sys_waitpid_eintr(pid, &st, WNOHANG);
        if (r == pid) {
            if (status) *status = st;
            return pid;
        }
        if (r < 0) {
            return r;
        }
        uint64_t now_ms = hb_sys_mono_ms();
        if (start_ms > 0ULL && now_ms >= start_ms && (now_ms - start_ms) >= (uint64_t)timeout_ms) {
            (void)kill(pid, SIGKILL);
            int kst = 0;
            (void)hb_sys_waitpid_eintr(pid, &kst, 0);
            if (status) *status = kst;
            errno = ETIMEDOUT;
            return -1;
        }
        struct timespec req;
        req.tv_sec = 0;
        req.tv_nsec = sleep_ns;
        (void)nanosleep(&req, NULL);
        if (sleep_ns < 2000000L) sleep_ns = (sleep_ns < 500000L) ? 500000L : 2000000L;
    }
}

static inline ssize_t hb_sys_read_full_timeout_ms(int fd, void *buf, size_t len, uint32_t timeout_ms) {
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    uint64_t start_ms = hb_sys_mono_ms();
    while (got < len) {
        uint64_t now_ms = hb_sys_mono_ms();
        int rem = (int)timeout_ms;
        if (start_ms > 0ULL && now_ms >= start_ms) {
            uint64_t elapsed = now_ms - start_ms;
            if (elapsed >= (uint64_t)timeout_ms) break;
            rem = (int)((uint64_t)timeout_ms - elapsed);
        }
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN | POLLHUP | POLLERR;
        pfd.revents = 0;
        int pr;
        do {
            pr = poll(&pfd, 1, rem);
        } while (pr < 0 && errno == EINTR);
        if (pr <= 0) break;
        long nr = hb_sys_read(fd, p + got, len - got);
        if (nr == -EINTR) continue;
        if (nr <= 0) break;
        got += (size_t)nr;
    }
    return (ssize_t)got;
}

static inline ssize_t hb_sys_read_full_eintr(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    while (got < len) {
        long nr = hb_sys_read(fd, p + got, len - got);
        if (nr == -EINTR) continue;
        if (nr <= 0) break;
        got += (size_t)nr;
    }
    return (ssize_t)got;
}

static inline ssize_t hb_sys_write_full_eintr(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < len) {
        long nw = hb_sys_write(fd, p + sent, len - sent);
        if (nw == -EINTR) continue;
        if (nw <= 0) break;
        sent += (size_t)nw;
    }
    return (ssize_t)sent;
}

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
namespace hb {
namespace arch {
    inline constexpr const char *kAbiName = HB_ARCH_NAME;
    inline constexpr bool kIs64Bit = (HB_ARCH_IS_64BIT != 0);
    inline constexpr uint8_t kElfClass = HB_ARCH_ELF_CLASS;
    inline constexpr uint16_t kElfMachine = HB_ARCH_ELF_MACHINE;

    inline uintptr_t strip_code_ptr(uintptr_t p) noexcept { return hb_strip_code_ptr(p); }
    inline uintptr_t strip_data_ptr(uintptr_t p) noexcept { return hb_strip_data_ptr(p); }
    inline void mem_barrier() noexcept { hb_arch_mem_barrier(); }
    inline uint64_t read_cntvct() noexcept { return hb_read_cntvct(); }
    inline uint64_t read_cntfrq() noexcept { return hb_read_cntfrq(); }
    inline uint64_t read_midr_el1() noexcept { return hb_read_midr_el1(); }
} // namespace arch

namespace sys {
    inline long raw6(long nr, long a0 = 0, long a1 = 0, long a2 = 0,
                     long a3 = 0, long a4 = 0, long a5 = 0) noexcept {
        return hb_raw_syscall6(nr, a0, a1, a2, a3, a4, a5);
    }
    inline long openat(int dirfd, const char *path, int flags, mode_t mode = 0) noexcept {
        return hb_sys_openat(dirfd, path, flags, mode);
    }
    inline long close(int fd) noexcept { return hb_sys_close(fd); }
    inline long read(int fd, void *buf, size_t n) noexcept { return hb_sys_read(fd, buf, n); }
    inline long write(int fd, const void *buf, size_t n) noexcept { return hb_sys_write(fd, buf, n); }
    inline long pread64(int fd, void *buf, size_t n, int64_t off) noexcept {
        return hb_sys_pread64(fd, buf, n, off);
    }
    inline int64_t lseek64(int fd, int64_t off, int whence) noexcept {
        return hb_sys_lseek64(fd, off, whence);
    }
    inline long mmap(void *addr, size_t len, int prot, int flags, int fd, int64_t off) noexcept {
        return hb_sys_mmap(addr, len, prot, flags, fd, off);
    }
    inline long munmap(void *addr, size_t len) noexcept { return hb_sys_munmap(addr, len); }
    inline long mincore(void *addr, size_t len, unsigned char *vec) noexcept {
        return hb_sys_mincore(addr, len, vec);
    }
    inline long getdents64(int fd, void *dirp, size_t n) noexcept {
        return hb_sys_getdents64(fd, dirp, n);
    }
    inline long readlinkat(int dirfd, const char *p, char *buf, size_t n) noexcept {
        return hb_sys_readlinkat(dirfd, p, buf, n);
    }
    inline long faccessat(int dirfd, const char *p, int mode) noexcept {
        return hb_sys_faccessat(dirfd, p, mode);
    }
    inline long renameat2(int olddirfd, const char *oldp, int newdirfd, const char *newp,
                          unsigned int flags = 0) noexcept {
        return hb_sys_renameat2(olddirfd, oldp, newdirfd, newp, flags);
    }
    inline long pipe2(int pfd[2], int flags) noexcept { return hb_sys_pipe2(pfd, flags); }
    inline long getpriority(int which, int who) noexcept { return hb_sys_getpriority(which, who); }
    inline long setpriority(int which, int who, int prio) noexcept {
        return hb_sys_setpriority(which, who, prio);
    }
    inline long truncate64(const char *p, int64_t len) noexcept { return hb_sys_truncate64(p, len); }
    inline long rt_sigaction_raw(int sig, const hb_kernel_sigaction_t *act,
                                 hb_kernel_sigaction_t *oldact) noexcept {
        return hb_sys_rt_sigaction_raw(sig, act, oldact);
    }
    inline pid_t waitpid_eintr(pid_t pid, int *st, int opts = 0) noexcept {
        return hb_sys_waitpid_eintr(pid, st, opts);
    }
    inline pid_t waitpid_timeout_ms(pid_t pid, int *st, uint32_t timeout_ms) noexcept {
        return hb_sys_waitpid_timeout_ms(pid, st, timeout_ms);
    }
    inline ssize_t read_full_eintr(int fd, void *buf, size_t n) noexcept {
        return hb_sys_read_full_eintr(fd, buf, n);
    }
    inline ssize_t read_full_timeout_ms(int fd, void *buf, size_t n, uint32_t timeout_ms) noexcept {
        return hb_sys_read_full_timeout_ms(fd, buf, n, timeout_ms);
    }
    inline ssize_t write_full_eintr(int fd, const void *buf, size_t n) noexcept {
        return hb_sys_write_full_eintr(fd, buf, n);
    }
} // namespace sys
} // namespace hb
#endif /* __cplusplus */

#endif /* HB_ARCH_SYSCALL_HPP */
