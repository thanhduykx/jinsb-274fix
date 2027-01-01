import sys, zlib
try:
    import liblzfse
except ImportError:
    print('pip install pyliblzfse'); sys.exit(1)

im4p = open(sys.argv[1], 'rb').read()
i = im4p.find(b'bvx1')
if i == -1:
    i = im4p.find(b'bvx2')
kern = liblzfse.decompress(im4p[i:])
open(sys.argv[2], 'wb').write(kern)
print('wrote', len(kern), 'bytes')
