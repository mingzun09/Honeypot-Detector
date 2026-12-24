#ifndef HB_SYSCALL_ARM64_H
#define HB_SYSCALL_ARM64_H

#include <stdint.h>

#if defined(__aarch64__)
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

/* ARMv8.3 XPACLRI in hint space (0xd50320ff -> NOP on ARMv8.0-v8.2, safe zero-SIGILL).
 * XPACLRI operates strictly on x30 (LR), so bind ptr to x30 so Clang preserves LR
 * and actually strips the PAC signature from ptr before stripping TBI/MTE bits [63:56]. */
static inline uintptr_t hb_strip_code_ptr(uintptr_t ptr) {
    register uintptr_t x30 __asm__("x30") = ptr;
    __asm__ volatile(".inst 0xd50320ff" : "+r"(x30));
    return x30 & 0x00FFFFFFFFFFFFFFULL;
}

static inline uintptr_t hb_strip_data_ptr(uintptr_t ptr) {
    return ptr & 0x00FFFFFFFFFFFFFFULL;
}

/* Raw ARM64 syscall numbers (asm-generic) */
#ifndef __NR_lgetxattr
#define __NR_lgetxattr   9
#endif
#ifndef __NR_fgetxattr
#define __NR_fgetxattr   10
#endif
#ifndef __NR_llistxattr
#define __NR_llistxattr  12
#endif
#ifndef __NR_flistxattr
#define __NR_flistxattr  13
#endif
#ifndef __NR_fcntl
#define __NR_fcntl       25
#endif
#ifndef __NR_inotify_init1
#define __NR_inotify_init1 26
#endif
#ifndef __NR_inotify_add_watch
#define __NR_inotify_add_watch 27
#endif
#ifndef __NR_statfs
#define __NR_statfs      43
#endif
#ifndef __NR_fstatfs
#define __NR_fstatfs     44
#endif
#ifndef __NR_truncate
#define __NR_truncate    45
#endif
#ifndef __NR_faccessat
#define __NR_faccessat   48
#endif
#ifndef __NR_openat
#define __NR_openat      56
#endif
#ifndef __NR_close
#define __NR_close       57
#endif
#ifndef __NR_pipe2
#define __NR_pipe2       59
#endif
#ifndef __NR_getdents64
#define __NR_getdents64  61
#endif
#ifndef __NR_lseek
#define __NR_lseek       62
#endif
#ifndef __NR_read
#define __NR_read        63
#endif
#ifndef __NR_write
#define __NR_write       64
#endif
#ifndef __NR_pread64
#define __NR_pread64     67
#endif
#ifndef __NR_readlinkat
#define __NR_readlinkat  78
#endif
#ifndef __NR_newfstatat
#define __NR_newfstatat  79
#endif
#ifndef __NR_fstat
#define __NR_fstat       80
#endif
#ifndef __NR_exit_group
#define __NR_exit_group  94
#endif
#ifndef __NR_rt_sigaction
#define __NR_rt_sigaction 134
#endif
#ifndef __NR_setpriority
#define __NR_setpriority 140
#endif
#ifndef __NR_getpriority
#define __NR_getpriority 141
#endif
#ifndef __NR_reboot
#define __NR_reboot      142
#endif
#ifndef __NR_prctl
#define __NR_prctl       167
#endif
#ifndef __NR_getpid
#define __NR_getpid      172
#endif
#ifndef __NR_mmap
#define __NR_mmap        222
#endif
#ifndef __NR_munmap
#define __NR_munmap      215
#endif
#ifndef __NR_mincore
#define __NR_mincore     232
#endif
#ifndef __NR_renameat2
#define __NR_renameat2   276
#endif
#ifndef __NR_execveat
#define __NR_execveat    281
#endif
#ifndef __NR_statx
#define __NR_statx       291
#endif

#else
#error "HoneyBadger native-core requires AArch64 (ARM64)"
#endif

#endif /* HB_SYSCALL_ARM64_H */
