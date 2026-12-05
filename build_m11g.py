# build_m11g.py -- m11f + give the player's A-10 record (cuba1g5, 0x08C272) a pilot.
# In the enemy-side accident the player is the MiG, so the A-10 stays parked because
# its record has no `pilot`. Adding it should make the A-10 an AI aircraft with the
# same (pre-mission chosen) loadout - an enemy from the MiG player's perspective.
import struct, hashlib

D = r"<dbwork>"
CUR = D + r"\CubaModels.db.m11f"
OUT = D + r"\CubaModels.db.m11g"
SHA = "59A5A01C9A35D256E56A987F9F3E2846CA312F3F793852B15CD5206111545052"
b = bytearray(open(CUR, "rb").read())
assert hashlib.sha256(bytes(b)).hexdigest().upper() == SHA
BASE = 0x136894

def nid(name):
    i = bytes(b).find(name.encode() + b"\x00", BASE)
    if i < 0: raise SystemExit("missing name " + name)
    return i - BASE

PILOT = nid("pilot")
REC = 0x08C272
pc = struct.unpack_from("<H", b, REC + 6)[0]
st = struct.unpack_from("<I", b, REC + 0x10)[0]

# parse existing props
props = []
q = st
for _ in range(pc):
    n, k = struct.unpack_from("<HH", b, q)
    vals = bytes(b[q + 4: q + 4 + 4 * k])
    props.append((n, k, vals))
    q += 4 + 4 * k
print("A-10 cuba1g5 props before:", pc)
raw = bytearray()
for n, k, vals in props:
    raw += struct.pack("<HH", n, k) + vals

# insert (pilot,0) after the two a10 flags (index 2), like the AI A-10 records
ins = struct.pack("<HH", PILOT, 0)
out_stream = bytearray()
for i, (n, k, vals) in enumerate(props):
    if i == 2:
        out_stream += ins
    out_stream += struct.pack("<HH", n, k) + vals
if len(props) <= 2:
    out_stream += ins

# append the new stream at EOF and repoint
new_off = len(b)
b += out_stream
struct.pack_into("<I", b, REC + 0x10, new_off)
struct.pack_into("<H", b, REC + 6, pc + 1)

out = bytes(b)
open(OUT, "wb").write(out)
print("pilot nid=0x%X  new stream @0x%06X  props=%d" % (PILOT, new_off, pc + 1))
print("wrote", OUT, len(out))
print("sha", hashlib.sha256(out).hexdigest().upper())
