/* ArmBox 0.4 low-level shim: KVM capability probe and CPU affinity.
 * Optional: build.rs compiles this when a C compiler is present; src/sys.rs has an equivalent
 * pure-Rust implementation that is used otherwise (and is cross-checked against this one in tests).
 * KVM ioctl numbers are _IO(0xAE, n) and identical on every architecture. */
#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#define KVM_GET_API_VERSION 0xAE00
#define KVM_CREATE_VM 0xAE01
#define KVM_CHECK_EXTENSION 0xAE03

typedef struct {
    int32_t open_errno;      /* 0 if /dev/kvm opened read-write */
    int32_t api_version;     /* -1 if the ioctl failed */
    int32_t create_vm_ok;    /* 1 if KVM_CREATE_VM succeeded (then closed again) */
    int32_t create_vm_errno;
    int32_t user_memory;     /* KVM_CAP_USER_MEMORY */
    int32_t nr_vcpus;        /* KVM_CAP_NR_VCPUS (recommended) */
    int32_t max_vcpus;       /* KVM_CAP_MAX_VCPUS */
    int32_t el1_32bit;       /* KVM_CAP_ARM_EL1_32BIT (arm64 only; meaningless elsewhere) */
    int32_t ipa_size;        /* KVM_CAP_ARM_VM_IPA_SIZE */
    int32_t pmu_v3;          /* KVM_CAP_ARM_PMU_V3 */
    int32_t sve;             /* KVM_CAP_ARM_SVE */
} armbox_kvm_caps;

int armbox_kvm_probe(const char *dev, armbox_kvm_caps *o) {
    memset(o, 0, sizeof *o);
    o->api_version = o->nr_vcpus = o->max_vcpus = o->el1_32bit = o->ipa_size = o->pmu_v3 = o->sve = o->user_memory = -1;
    int fd = open(dev, O_RDWR | O_CLOEXEC);
    if (fd < 0) { o->open_errno = errno; return -1; }
    o->api_version = ioctl(fd, KVM_GET_API_VERSION, 0);
    if (o->api_version == 12) {
        o->user_memory = ioctl(fd, KVM_CHECK_EXTENSION, 3);
        o->nr_vcpus = ioctl(fd, KVM_CHECK_EXTENSION, 9);
        o->max_vcpus = ioctl(fd, KVM_CHECK_EXTENSION, 66);
        o->el1_32bit = ioctl(fd, KVM_CHECK_EXTENSION, 93);
        o->ipa_size = ioctl(fd, KVM_CHECK_EXTENSION, 165);
        o->pmu_v3 = ioctl(fd, KVM_CHECK_EXTENSION, 126);
        o->sve = ioctl(fd, KVM_CHECK_EXTENSION, 170);
        int vm = ioctl(fd, KVM_CREATE_VM, 0);
        if (vm >= 0) { o->create_vm_ok = 1; close(vm); } else { o->create_vm_errno = errno; }
    }
    close(fd);
    return 0;
}

/* pid 0 = calling thread. Returns 0 or -errno. */
int armbox_set_affinity(int tid, const int *cpus, int n) {
    cpu_set_t set; CPU_ZERO(&set);
    for (int i = 0; i < n; i++) if (cpus[i] >= 0 && cpus[i] < CPU_SETSIZE) CPU_SET(cpus[i], &set);
    return sched_setaffinity(tid, sizeof set, &set) == 0 ? 0 : -errno;
}

/* Fills cpus[] (capacity cap) with allowed CPU ids; returns the count or -errno. */
int armbox_get_affinity(int tid, int *cpus, int cap) {
    cpu_set_t set; CPU_ZERO(&set);
    if (sched_getaffinity(tid, sizeof set, &set) != 0) return -errno;
    int n = 0;
    for (int i = 0; i < CPU_SETSIZE && n < cap; i++) if (CPU_ISSET(i, &set)) cpus[n++] = i;
    return n;
}

/* Asks the kernel to drop the cached pages of a file (benchmarks must read from the device, not RAM).
 * Done here because posix_fadvise's off_t width differs between 32-bit and 64-bit ARM libcs. Returns 0 or -errno. */
int armbox_drop_cache(int fd) {
    int r = posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
    return r == 0 ? 0 : -r;
}
