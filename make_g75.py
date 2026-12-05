# make_g75.py -- g74 + free logger for the use-after-free hunt.
#
# operator delete @ 0x1008C7B0:
#   mov eax,[esp+4]; push eax; call 0x1008C8B0; add esp,4; ret
# Hook the 5-byte prologue; log (ptr, return address, seq) when the block address
# ends in 0x9BFC (the holder object seen in all sessions). Reuses g73's logger at
# 0x10277D8A (writes 0x14 bytes from BUF at 0x10277E40 to guard.log).
import struct, hashlib

D = r'<dbwork>'
SRC = D + r'\A10SIM.DLL.g74'
OUT = D + r'\A10SIM.DLL.g75'
SRC_SHA = '05D9265EAEDA8C341AD899DE46C3C970A0D5081AE6B61A56B30A43E908F62323'

b = bytearray(open(SRC, 'rb').read())
assert hashlib.sha256(bytes(b)).hexdigest().upper() == SRC_SHA

pe = struct.unpack_from('<I', b, 0x3C)[0]
nsec = struct.unpack_from('<H', b, pe + 6)[0]
osz = struct.unpack_from('<H', b, pe + 20)[0]
opt = pe + 24; sec = opt + osz
S = []
for i in range(nsec):
    o = sec + i * 40
    nm = bytes(b[o:o + 8]).rstrip(b'\x00').decode()
    vsz, va, rsz, raw = struct.unpack_from('<IIII', b, o + 8)
    S.append(dict(o=o, nm=nm, va=va, vsz=vsz, rsz=rsz, raw=raw))

def r2f(r):
    for s in S:
        if s['va'] <= r < s['va'] + s['rsz']:
            return s['raw'] + (r - s['va'])
    raise SystemExit('rva 0x%X' % r)

fix = [s for s in S if s['nm'] == '.fix'][0]
CAVE = 0x10278100
BUF  = 0x10277E40
LOG  = 0x10277D8A
CNT  = 0x10277E38
SITE, RESUME = 0x1008C7B0, 0x1008C7B5

u32 = lambda x: struct.pack('<I', x)
code = bytearray(); lab = {}; fx = []
def L(n): lab[n] = CAVE + len(code)
def e(x): code.extend(x)
def j(op, t):
    e(op); f = len(code); e(b'\x00' * 4); fx.append((f, CAVE + f + 4, t))

e(b'\x60')                                  # pushad
e(b'\xBE' + u32(BUF))                       # mov esi,BUF
e(b'\x8B\x44\x24\x24')                      # mov eax,[esp+0x24]  (arg1 = ptr)
e(b'\x89\xC2')                              # mov edx,eax
e(b'\x81\xE2\xFF\xFF\x00\x00')              # and edx,0xFFFF
e(b'\x81\xFA\xFC\x9B\x00\x00')              # cmp edx,0x9BFC
j(b'\x0F\x85', 'skip')
e(b'\xC7\x06' + b'FRE4')
e(b'\x89\x46\x04')                          # [BUF+4]=ptr
e(b'\x8B\x44\x24\x20'); e(b'\x89\x46\x08')  # [BUF+8]=ret
e(b'\xFF\x05' + u32(CNT))
e(b'\xA1' + u32(CNT)); e(b'\x89\x46\x0C')   # seq
e(b'\xC7\x46\x10\x00\x00\x00\x00')
j(b'\xE8', LOG)
L('skip')
e(b'\x61')                                  # popad
e(b'\x8B\x44\x24\x04')                      # mov eax,[esp+4]
e(b'\x50')                                  # push eax
j(b'\xE9', RESUME)

for f, eva, t in fx:
    tgt = lab[t] if isinstance(t, str) else t
    struct.pack_into('<i', code, f, tgt - eva)
print('cave len 0x%X' % len(code))
assert len(code) < 0x100

co = fix['raw'] + ((CAVE - 0x10000000) - fix['va'])
b[co:co + len(code)] = code

so = r2f(SITE - 0x10000000)
orig = bytes(b[so:so + 5])
assert orig == bytes.fromhex('8B 44 24 04 50'), orig.hex(' ')
b[so:so + 5] = b'\xE9' + struct.pack('<i', CAVE - (SITE + 5))

out = bytes(b)
open(OUT, 'wb').write(out)
print('wrote', OUT, len(out))
print('sha', hashlib.sha256(out).hexdigest().upper())
