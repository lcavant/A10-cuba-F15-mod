# mdmp.py -- read exception + registers from a Windows minidump (32-bit target).
import struct, sys
p = sys.argv[1]
d = open(p, 'rb')
hdr = d.read(32)
sig, ver, nstreams, dirrva, csum, tds, flags = struct.unpack('<IIIIIIQ', hdr[:32])
print('sig=%08X streams=%d dir=0x%X' % (sig, nstreams, dirrva))
d.seek(dirrva)
for i in range(nstreams):
    st, size, rva = struct.unpack('<III', d.read(12))
    if st == 6:  # ExceptionStream
        d.seek(rva)
        buf = d.read(176)
        tid, _ = struct.unpack_from('<II', buf, 0)
        code, eflags2, erec, eaddr, nparams, _pad = struct.unpack_from('<IIQQII', buf, 8)
        print('thread=%d code=0x%08X address=0x%016X params=%d' % (tid, code, eaddr, nparams))
        base = 8 + 4 + 4 + 8 + 8 + 4 + 4
        for k in range(nparams):
            v = struct.unpack_from('<Q', buf, base + 8*k)[0]
            print('   param[%d]=0x%X' % (k, v))
        csize, crva = struct.unpack_from('<II', buf, 160)
        print('context size=%d rva=0x%X' % (csize, crva))
        d.seek(crva)
        c = d.read(csize)
        def u32(off): return struct.unpack_from('<I', c, off)[0]
        print('  EAX=0x%08X ECX=0x%08X EDX=0x%08X EBX=0x%08X' % (u32(0xB0), u32(0xAC), u32(0xA8), u32(0xA4)))
        print('  ESI=0x%08X EDI=0x%08X EBP=0x%08X ESP=0x%08X EIP=0x%08X' % (u32(0xA0), u32(0x9C), u32(0xB4), u32(0xC4), u32(0xB8)))
