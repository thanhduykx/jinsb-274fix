/* Minimal mach-o/loader.h subset for building kernel_layout.c off-Darwin. */
#ifndef MACH_O_LOADER_H
#define MACH_O_LOADER_H

#include <stdint.h>

struct mach_header_64 {
    uint32_t magic;
    int32_t cputype;
    int32_t cpusubtype;
    uint32_t filetype;
    uint32_t ncmds;
    uint32_t sizeofcmds;
    uint32_t flags;
    uint32_t reserved;
};
#define MH_MAGIC_64 0xfeedfacf
#define MH_CIGAM_64 0xcffaedfe
#define MH_FILESET  12

struct section_64 {
    char sectname[16];
    char segname[16];
    uint64_t addr;
    uint64_t size;
    uint32_t offset;
    uint32_t align;
    uint32_t reloff;
    uint32_t nreloc;
    uint32_t flags;
    uint32_t reserved1;
    uint32_t reserved2;
    uint32_t reserved3;
};

struct segment_command_64 {
    uint32_t cmd;
    uint32_t cmdsize;
    char segname[16];
    uint64_t vmaddr;
    uint64_t vmsize;
    uint64_t fileoff;
    uint64_t filesize;
    int32_t maxprot;
    int32_t initprot;
    uint32_t nsects;
    uint32_t flags;
};

#define LC_SEGMENT_64 0x19
#define LC_UUID 0x1b
#define SG_READ_ONLY 0x00

struct load_command {
    uint32_t cmd;
    uint32_t cmdsize;
};

#define VM_PROT_READ  1
#define VM_PROT_WRITE 2
#define VM_PROT_EXECUTE 4

struct linkedit_data_command {
    uint32_t cmd;
    uint32_t cmdsize;
    uint32_t dataoff;
    uint32_t datasize;
};

#endif
