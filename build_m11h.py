# build_m11h.py -- m11g + full 6xAIM9L (stations 1..6) on both MiG clones.
# The donor stream has AIM9L at 1,2,5,6 and two AIM9L3/AIM9L4 entries (pylon props).
# Add AIM9L at stations 3 and 4 to each clone's private stream.
import struct, hashlib

D = r"<dbwork>"
CUR = D + r"\CubaModels.db.m11g"
OUT = D + r"\CubaModels.db.m11h"
SHA = "2EC2DFE34190FA834510892426B1E116885D8AFB75B338DC810B76561A1D7EAF"
b = bytearray(open(CUR, "rb").read())
assert hashlib.sha256(bytes(b)).hexdigest().upper() == SHA
BASE = 0x136894

def nid(name):
    i = bytes(b).find(name.encode() + b"\x00", BASE)
    if i < 0: raise SystemExit("missing " + name)
    return i - BASE

AIM9L = nid("AIM9L")
print("AIM9L nid=0x%X" % AIM9L)

CLONES = [0x06059C, 0x05E2DC]
for rec in CLONES:
    pc = struct.unpack_from("<H", b, rec + 6)[0]
    st = struct.unpack_from("<I", b, rec + 0x10)[0]
    props = []
    q = st
    for _ in range(pc):
        n, k = struct.unpack_from("<HH", b, q)
        vals = [struct.unpack_from("<I", b, q + 4 + 4 * i)[0] for i in range(k)]
        props.append((n, k, vals, q))
        q += 4 + 4 * k

    out = bytearray()
    inserted = False
    for n, k, vals, _ in props:
        out += struct.pack("<HH", n, k)
        for v in vals: out += struct.pack("<I", v)
        # insert AIM9L[3], AIM9L[4] right after the AIM9L[2] entry
        if n == AIM9L and vals == [2] and not inserted:
            out += struct.pack("<HHII", AIM9L, 1, 3, 0)[:0]
            out += struct.pack("<HHI", AIM9L, 1, 3)
            out += struct.pack("<HHI", AIM9L, 1, 4)
            inserted = True
    if not inserted:
        out += struct.pack("<HH", AIM9L, 1) + struct.pack("<I", 3)
        out += struct.pack("<HH", AIM9L, 1) + struct.pack("<I", 4)

    new_off = len(b)
    b += out
    struct.pack_into("<I", b, rec + 0x10, new_off)
    struct.pack_into("<H", b, rec + 6, pc + 2)
    print("clone %06X: props %d -> %d, stream 0x%06X -> 0x%06X" % (rec, pc, pc + 2, st, new_off))

outb = bytes(b)
open(OUT, "wb").write(outb)
print("wrote", OUT, len(outb))
print("sha", hashlib.sha256(outb).hexdigest().upper())
