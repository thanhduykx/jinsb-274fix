# Off-Darwin layout harness (iOS 27.4 beta 24D5036l)

Reproduces the `krw_kernel_layout_resolve` failure on a PC, no device needed.

Contents:
- `main.c` — harness: mmaps a decompressed kernelcache and calls `krw_kernel_layout_resolve`
- `mach-o/loader.h` — minimal Mach-O headers for building off-Darwin
- `decode.py` — turns the im4p from the IPSW into the Mach-O fileset the harness eats
- `../extras/kernelcache-24D5036l-v6xpandia.im4p` — the exact kernelcache `kernelcache.release.v6x-pandia` from the official iPhone19,2/3/7 27.4 24D5036l IPSW (24,404,294 bytes im4p)

## Build & run

```
python3 decode.py ../extras/kernelcache-24D5036l-v6xpandia.im4p kc.bin   # needs pip install pyliblzfse
gcc -O1 -o layouttest main.c ../terminus/kaslr/kernel_layout.c -I. -Imach-o
./layouttest kc.bin
```

## Observed result with the 24D5036l kernelcache

```
rc=-1
reason: ANE carrier data flow changed
```

The kernelcache itself loads, parses, and validates fine (the same binary passed
`kc_load` on the device); the failure is in the ANE carrier data-flow
recognition for xnu-13432.80.42~40.
