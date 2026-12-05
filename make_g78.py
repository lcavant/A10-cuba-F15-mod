# make_g78.py -- g77 + F-15 tone patch + turn off flaps/stall(over-G) sounds.
#
# 1. F-15 class main vtable +0x74 (0x1009B290 + 0x74 = 0x1009B304):
#      0x1005F3B0 (silent updater) -> 0x10058110 (A-10 tone/RWR updater)
#    Same recipe that fixed the MiG-29.  The F-15 hybrid already has the A-10
#    interior block, and the A-10 updater calls 0x1005F3B0 first.
#
# 2. Sound state machine FUN_10023C00:
#    a) stall / over-G field +0x0A branch: 0x10023DEF  je -> jmp  (always the
#       "zero" stop path)  => A-10Stall / A-10StallIntermitent never play.
#    b) flaps field +0x1C branch: 0x10023EA1  5 bytes -> jmp 0x10023EF9
#       (skip the whole +0x1C handling; gear +0x0C branch still runs)
#       => A-10FlapsDown / A-10FlapsUp never play.
import struct, hashlib
D = r"<dbwork>"
SRC = D + r"\A10SIM.DLL.g77"
OUT = D + r"\A10SIM.DLL.g78"
SRC_SHA = "7517F53FAAE634570A87E2897398D6F79625F83E6B2F36942F59835EB79EAD36"
d = bytearray(open(SRC, "rb").read())
assert hashlib.sha256(bytes(d)).hexdigest().upper() == SRC_SHA

pe = struct.unpack_from("<I", d, 0x3C)[0]
nsec = struct.unpack_from("<H", d, pe + 6)[0]
optsz = struct.unpack_from("<H", d, pe + 20)[0]
opt = pe + 24
base = struct.unpack_from("<I", d, opt + 28)[0]
sec = opt + optsz
def va2off(va):
    r = va - base
    for i in range(nsec):
        o = sec + i * 40
        vsz, sva, rsz, raw = struct.unpack_from("<IIII", d, o + 8)
        if sva <= r < sva + rsz:
            return raw + (r - sva)
    raise SystemExit("unmapped %X" % va)

def patch(va, old, new, label):
    o = va2off(va)
    cur = bytes(d[o:o+len(old)])
    print("%-34s VA 0x%08X file 0x%06X  %s" % (label, va, o, cur.hex(" ")))
    assert cur == bytes(old), "site mismatch: %s (got %s)" % (label, cur.hex(" "))
    d[o:o+len(new)] = bytes(new)

# 1. F-15 vtable slot +0x74
o = va2off(0x1009B304)
cur = struct.unpack_from("<I", d, o)[0]
print("F-15 vtable +0x74 @0x1009B304: 0x%08X" % cur)
assert cur == 0x1005F3B0, hex(cur)
struct.pack_into("<I", d, o, 0x10058110)

# 2a. stall/over-G (+0x0A) branch -> always zero path
patch(0x10023DEF, b"\x74\x2E", b"\xEB\x2E", "stall/over-G je->jmp")
# 2b. flaps (+0x1C) block -> skip to +0x0C check at 0x10023EF9
rel = 0x10023EF9 - (0x10023EA1 + 5)
patch(0x10023EA1, struct.pack("<B", 0x66) + b"\x3D\x01\x00\x75\x26",
      b"\xE9" + struct.pack("<i", rel), "flaps block -> jmp 0x10023EF9")

out = bytes(d)
open(OUT, "wb").write(out)
print("wrote", OUT, len(out))
print("sha", hashlib.sha256(out).hexdigest().upper())
