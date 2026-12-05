# build_m11d.py -- m11c with the two new MiGs moved onto the stock pair's world position.
# The CITIES group base measured live (world = entry/256 + base):
#   base_units = (-562971, 11560, 178571)   (1/256 m)
# Desired world = stock pair live positions (from the in-mission probe), +/- 5 m in X.
import struct, hashlib

D = r"<dbwork>"
CUR = D + r"\CubaModels.db.m11c"
OUT = D + r"\CubaModels.db.m11e"
SHA = "1F4A5AAA8B8D41E61293262C29F8D94300F9C0C81473600B653D19D4BDD0DF6D"
b = bytearray(open(CUR, "rb").read())
assert hashlib.sha256(bytes(b)).hexdigest().upper() == SHA

# measured CITIES group base (units of 1/256 m), averaged from the two live clones
BASE = (-562971, 11560, 178571)

# live world positions of the stock pair (1/256 m)
G28 = (0x0016AEFA, 0x0000276D, 0xFFF23A2A)
G29 = (0x0016B4BE, 0x0000276D, 0xFFF219BA)

s32 = lambda x: x - 0x100000000 if x & 0x80000000 else x

TARGETS = [
    dict(entry=0x041494, world=(G28[0] - 0x600, G28[1], G28[2]), label="wingman A"),
    dict(entry=0x04144C, world=(G29[0] + 0x600, G29[1], G29[2]), label="wingman B"),
]

for t in TARGETS:
    e = t["entry"]
    for off, w, base in zip((0x14, 0x18, 0x1C), t["world"], BASE):
        v = s32(w) - base
        struct.pack_into("<i", b, e + off, v)
    print("%s entry=%06X -> entry units %s" % (
        t["label"], e, [struct.unpack_from("<i", b, e + o)[0] for o in (0x14, 0x18, 0x1C)]))

out = bytes(b)
open(OUT, "wb").write(out)
for t in TARGETS:
    print("  %s: %s" % (t["label"], " ".join("%08X" % x for x in struct.unpack_from("<9I", out, t["entry"]))))
print("wrote", OUT, len(out))
print("sha", hashlib.sha256(out).hexdigest().upper())

