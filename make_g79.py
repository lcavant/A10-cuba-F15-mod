# make_g79.py -- g78 + guard the A-10 tone updater's +0x4D4 contact scan.
#
# Crash (spectating the AI MiG clone): EIP 0x10058139, the A-10 updater
# (routed into the MiG vtable by g77) doing `test byte [edx+9],1` with
#   edx = [aircraft+0x4D4] = 0 or 0x37396F61 (AI clone's uninitialised block)
# while [aircraft+0x4D8] is a garbage count -> null/wild read.
# The player MiG got the A-10 interior block from g76's one-time init; the
# second (AI) MiG did not, so its +0x4D4/+0x4D8 are heap garbage.
#
# Fix: replace the scan setup at 0x10058121 with a jump to a cave that
# validates the list pointer/count before entering the scan.  On failure it
# sets cx=0 and rejoins at 0x1005815E (the normal empty-list path), so the
# +0x2E radar field becomes 0 and the +0x30 growl path is unaffected.
#
# Checks: ptr != NULL, ptr in the same 256 MB arena as the object
# (high nibble match), count <= 0x40 (unsigned).
import struct, hashlib
D = r"<dbwork>"
SRC = D + r"\A10SIM.DLL.g78"
OUT = D + r"\A10SIM.DLL.g79"
SRC_SHA = "357B07E744C0E2D9D3DA307A43C613B21D1DC598A992B89401EBBD3EA8D82355"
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

SITE = 0x10058121
CAVE = 0x102778EB
o = va2off(SITE)
assert bytes(d[o:o+6]) == bytes.fromhex("8b96d4040000"), d[o:o+6].hex(" ")
o = va2off(CAVE)
assert all(x == 0 for x in d[o:o+0x40]), "cave not free"

cave = bytearray()
def emit(b): cave.extend(b)
def here(): return CAVE + len(cave)
def jcc(op, target_va):
    # short jump; offset patched after the target offset is known
    emit(bytes([op, 0]))
    return here() - 2
def patch_jcc(p_va, target_va):
    off = target_va - (p_va + 2)
    assert -128 <= off <= 127, (hex(p_va), off)
    cave[p_va - CAVE + 1] = off & 0xFF
def jmp(target_va):
    emit(b"\xE9" + struct.pack("<i", target_va - (here() + 5)))

emit(bytes.fromhex("8b96d4040000"))          # mov edx,[esi+0x4D4]
emit(bytes.fromhex("85d2"))                  # test edx,edx
je1 = jcc(0x74, None)                        # je zero
emit(bytes.fromhex("f6c203"))                # test dl,3   (heap alignment)
jne0 = jcc(0x75, None)                       # jne zero
emit(bytes.fromhex("8bc2"))                  # mov eax,edx
emit(bytes.fromhex("31f0"))                  # xor eax,esi
emit(bytes.fromhex("a9000000f0"))            # test eax,0xF0000000
jne1 = jcc(0x75, None)                       # jne zero
emit(bytes.fromhex("660fbebed8040000"))      # movsx di, byte [esi+0x4D8]
emit(bytes.fromhex("6683ff40"))              # cmp di,0x40
ja1 = jcc(0x77, None)                        # ja zero
emit(bytes.fromhex("668bc7"))                # mov ax,di
emit(bytes.fromhex("664f"))                  # dec di
emit(bytes.fromhex("6685c0"))                # test ax,ax
je2 = jcc(0x74, None)                        # je zero
jmp(0x10058139)                              # valid -> rejoin scan
zero = here()
emit(bytes.fromhex("6633c9"))                # xor cx,cx
jmp(0x1005815E)                              # rejoin empty-list path
for p in (je1, jne0, jne1, ja1, je2):
    patch_jcc(p, zero)
assert len(cave) < 0x80, len(cave)

# site -> jmp cave; nop the 6th byte
d[va2off(SITE):va2off(SITE)+6] = b"\xE9" + struct.pack("<i", CAVE - (SITE + 5)) + b"\x90"
o = va2off(CAVE)
d[o:o+len(cave)] = bytes(cave)

out = bytes(d)
open(OUT, "wb").write(out)
print("cave %d bytes @0x%X; site jmp rel=%d" % (len(cave), CAVE, CAVE - (SITE + 5)))
print("wrote", OUT, len(out))
print("sha", hashlib.sha256(out).hexdigest().upper())
