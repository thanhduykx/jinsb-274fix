/* Local harness: run krw_kernel_layout_resolve on a kernelcache file. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include "kernel_layout.h"

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s kernelcache.bin\n", argv[0]); return 2; }
    int fd = open(argv[1], O_RDONLY);
    if (fd < 0) { perror("open"); return 2; }
    struct stat st;
    if (fstat(fd, &st)) { perror("fstat"); return 2; }
    size_t len = (size_t)st.st_size;
    void *bytes = mmap(NULL, len, PROT_READ, MAP_PRIVATE, fd, 0);
    if (bytes == MAP_FAILED) { perror("mmap"); return 2; }

    KRWKernelLayout layout;
    char reason[512] = {0};
    int rc = krw_kernel_layout_resolve(bytes, len, &layout, reason, sizeof reason);
    printf("rc=%d\n", rc);
    if (rc != 0 && reason[0]) printf("reason: %s\n", reason);
    if (rc == 0) {
        printf("staticKernelBase=0x%llx imageSize=0x%llx\n",
               (unsigned long long)layout.staticKernelBase,
               (unsigned long long)layout.imageSize);
    }
    return rc == 0 ? 0 : 1;
}
