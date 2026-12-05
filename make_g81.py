# make_g81.py -- g79 + initialise the MiG contact-list fields at creation.
#
# g80 (running the full A-10 init tail on MiG objects) crashed at mission load
# with wild-jump EIPs (0xFFFFF5EA / 0x00006DEA) - the A-10 init raised inside
# the emulated SEH frame and unwound off the rails.  Reverted.
#
# The actual crash when fighting was the AI MiG's uninitialised +0x4D4/+0x4D8
# list being walked by the engine (0x100462A0 -> 0x10045DFF).  Instead of the
# full A-10 init, just zero those two fields for every object created by the
# MiG factory, in the cave's existing fail path (which already restores
# +0x174 = FAM-MIG).  The contact-add method later fills the list normally.
import struct, hashlib
D = r"<dbwork>"
SRC = D + r"\A10SIM.DLL.g79"
OUT = D + r"\A10SIM.DLL.g81"
SRC_SHA = "6AB9A92C034E251E42ACDA6E724C862C463445E7C7FF1DB343F71CE2102A6380"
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

CAVE = 0x10277940
o = va2off(CAVE)
assert all(x == 0 for x in d[o:o+0x40]), "cave not free"

cave = bytearray()
def emit(b): cave.extend(b)
def here(): return CAVE + len(cave)
emit(bytes.fromhex("8b45f0"))              # mov eax,[ebp-0x10]
emit(bytes.fromhex("85c0"))                # test eax,eax
je = here(); emit(b"\x74\x00")             # je skip
emit(bytes.fromhex("c780d404000000000000"))# mov dword [eax+0x4D4],0
emit(bytes.fromhex("c680d804000000"))      # mov byte [eax+0x4D8],0
emit(bytes.fromhex("c78074010000e8940b10"))# mov dword [eax+0x174],FAM-MIG
skip = here()
# patch the short je
d_off = va2off(je) + 1
# cave is not yet copied; patch cave buffer
cave[je - CAVE + 1] = (skip - (je + 2)) & 0xFF
emit(bytes.fromhex("5b"))                  # pop ebx
emit(bytes.fromhex("c745fcffffffff"))      # mov [ebp-4],-1
emit(b"\xE9" + struct.pack("<i", 0x1002E5A8 - (here() + 5)))
assert len(cave) < 0x40, len(cave)

# site: fail jump at 0x10058778 -> new cave
o = va2off(0x10058778)
assert bytes(d[o:o+5]) == bytes.fromhex("e960e82100"), d[o:o+5].hex(" ")
d[o:o+5] = b"\xE9" + struct.pack("<i", CAVE - (0x10058778 + 5))
o = va2off(CAVE)
d[o:o+len(cave)] = bytes(cave)

out = bytes(d)
open(OUT, "wb").write(out)
print("cave %d bytes @0x%X; fail jmp rel=%d" % (len(cave), CAVE, CAVE - (0x10058778 + 5)))
print("wrote", OUT, len(out))
print("sha", hashlib.sha256(out).hexdigest().upper())
