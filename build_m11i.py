# build_m11i.py -- m11h + remove the A-10 wreck/debris cluster children.
#
# What the debris is:
#   The A-10 is the only aircraft with separate wing part records (a10lw~ / a10rw~ /
#   a10lr~ / a10rr~).  Its destruction path spawns the composite node "a10Deb"
#   at DB offset 0xDE1BC:  type=1, name=0x0BB0 (a10Deb), child count=4 at +0x04,
#   followed by a 4-entry array (+0x20, 0x24 stride) whose last dword points at
#   the four debris class records a10rwDe/a10lwDe/a10rrDe/a10lrDe (the A-10-shaped
#   wing/body pieces).  With the A-10 flying on an F-15 exterior those A-10 pieces
#   break the illusion, so this build sets the child count to 0.
#
# Edit: 0xDE1C0 (dword) 4 -> 0.  Single dword, data stays in place.
import struct, hashlib

D = r"<dbwork>"
CUR = D + r"\CubaModels.db.m11h"
OUT = D + r"\CubaModels.db.m11i"
SHA = "FC50D44D831B0D2A7B94663E2482834707AAC847E56BB2F324E47977F7996609"
b = bytearray(open(CUR, "rb").read())
assert hashlib.sha256(bytes(b)).hexdigest().upper() == SHA

A10DEB = 0xDE1BC
COUNT = A10DEB + 4

# sanity: the node really is the a10Deb composite
hdr = struct.unpack_from("<I", b, A10DEB)[0]
assert hdr == 0x0BB00001, hex(hdr)          # type 1, name 0x0BB0
assert struct.unpack_from("<I", b, COUNT)[0] == 4
# the four child pointers must be the four *De records
kids = []
for i in range(4):
    p = struct.unpack_from("<I", b, A10DEB + 0x20 + 0x24 * i + 0x20)[0]
    kids.append(p)
print("a10Deb children:", [hex(x) for x in kids])
assert len(set(kids)) == 4

struct.pack_into("<I", b, COUNT, 0)

out = bytes(b)
open(OUT, "wb").write(out)
print("a10Deb child count: 4 -> 0  @0x%06X" % COUNT)
print("wrote", OUT, len(out))
print("sha", hashlib.sha256(out).hexdigest().upper())
