# make_g77.py -- g76 + route the MiG-29 per-frame sound/avionics updater
# (vtable slot +0x74) to the A-10's implementation.
#
# Why: the missile-seeker growl tones (A-10Growl1/2/3 = MissileLockLow/Medium/HI)
# and the radar-lock warning (A-10RadarLocking/Locked) are driven by the global
# sound-state object [0x100A45A0] fields +0x30 / +0x2E.  Only the A-10 class
# updater (0x10058110, A-10 vtable +0x74) and one other aircraft class updater
# (0x10054090) write those fields.  The MiG-29 vtable +0x74 points at
# 0x1005F3B0, which never touches them -> no growl tones, even though the HUD
# SHOOT label (separate path) works.
#
# The A-10 updater begins by calling 0x1005F3B0, so routing the MiG slot keeps
# the MiG's own per-frame logic and appends the A-10 tone logic.  g76 already
# gives the MiG the A-10 interior block (+0x4B4..) that the A-10 updater needs.
import struct, hashlib
D = r"<dbwork>"
SRC = D + r"\A10SIM.DLL.g76"
OUT = D + r"\A10SIM.DLL.g77"
SRC_SHA = "88CB138B0DE0BCF6F7113CFE3A5D18E15C2ADD94710CF448D8B47B72B9E41968"
SLOT_VA = 0x10099CF0 + 0x74
OLD = 0x1005F3B0
NEW = 0x10058110
d = bytearray(open(SRC, "rb").read())
assert hashlib.sha256(bytes(d)).hexdigest().upper() == SRC_SHA
# map VA -> file offset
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
o = va2off(SLOT_VA)
cur = struct.unpack_from("<I", d, o)[0]
print("slot VA 0x%08X file 0x%06X: 0x%08X" % (SLOT_VA, o, cur))
assert cur == OLD, hex(cur)
struct.pack_into("<I", d, o, NEW)
out = bytes(d)
open(OUT, "wb").write(out)
print("patched -> 0x%08X" % NEW)
print("wrote", OUT, len(out))
print("sha", hashlib.sha256(out).hexdigest().upper())
