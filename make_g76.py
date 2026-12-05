# make_g76.py -- g75 + MiG-29 interior restoration (A-10 cockpit/systems on MiG objects).
#
# Adapted from make_gearfix17.py (the proven F-15 hybrid interior fix):
#   * MiG class factory: 0x1002E55C allocates 0x4B4 and calls ctor 0x1002D7D0
#     (vtable 0x10099CF0, family 0x100B94E8).
#   * The MiG object is 0x4B4; the A-10 interior block lives at +0x4B4..+0x4E0
#     (outside) -> the weapon walker reads [this+0x4D4] wild and crashes at
#     0x10056731 (exact gearfix16 failure).
#
# Sites:
#   1. 0x1002E56C  push 0x4b4 -> push 0x4e4            (1 byte)
#   2. 0x1002E5A1  mov [ebp-4],-1 (7 B) -> jmp cave; nop; nop
#   3. CAVE at the dead A-10 wrapper 0x10058720 (93 B): gate [obj]==0x10099CF0,
#      build the A-10 ctor pre-state (esi=record, edi=0, eax=obj, [ebp-0x14]=obj),
#      jmp fragment.
#   4. FRAGMENT at 0x10276FD8: jmp 0x1005703B (complete A-10 init); on return
#      restore [obj+0x174] = FAM-MIG 0x100B94E8; pop ebx; mov [ebp-4],-1;
#      jmp 0x1002E5A8.
import struct, hashlib, sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

D = r'<dbwork>'
SRC = D + r'\A10SIM.DLL.g75'
OUT = D + r'\A10SIM.DLL.g76'
SRC_SHA = 'BD32E84877FAF01255EA2A48FB927B1FF630D8BEDFFF74E876DA9C9C01661FC9'

SIZE_VA = 0x1002E56C
HOOK_VA = 0x1002E5A1
RESUME_VA = 0x1002E5A8
CAVE_VA = 0x10058720
CAVE_LEN = 93
A10_RET_VA = 0x10058786
FRAG_VA = 0x10276FD8
FRAG_LEN = 35
TAIL_ENTRY = 0x1005703B
SEH_HANDLER = 0x10057906
FAM_MIG = 0x100B94E8
MIG_VTABLE = 0x10099CF0
FAIL_OFF = 88
RESTORE_OFF = 5

src = open(SRC, 'rb').read()
assert hashlib.sha256(src).hexdigest().upper() == SRC_SHA, 'source SHA mismatch'
dll = bytearray(src)

pe = struct.unpack_from('<I', dll, 0x3C)[0]
nsec = struct.unpack_from('<H', dll, pe + 6)[0]
optsz = struct.unpack_from('<H', dll, pe + 20)[0]
opt = pe + 24
ib = struct.unpack_from('<I', dll, opt + 28)[0]
sec = opt + optsz
S = []
for i in range(nsec):
    o = sec + i * 40
    nm = bytes(dll[o:o + 8]).rstrip(b'\x00').decode()
    vsz, va, rsz, raw = struct.unpack_from('<IIII', dll, o + 8)
    S.append((nm, va, vsz, raw, rsz))

def fo(va):
    r = va - ib
    for n, v, vsz, raw, rsz in S:
        if v <= r < v + max(vsz, rsz) and raw:
            return raw + (r - v)
    raise SystemExit('unmapped 0x%X' % va)

md = Cs(CS_ARCH_X86, CS_MODE_32)

# ---- preconditions ----
f = fo(SIZE_VA)
assert bytes(dll[f:f + 5]) == bytes.fromhex('68 b4 04 00 00'), dll[f:f + 5].hex(' ')
f = fo(HOOK_VA)
assert bytes(dll[f:f + 7]) == bytes.fromhex('c7 45 fc ff ff ff ff'), dll[f:f + 7].hex(' ')
assert len(list(md.disasm(bytes(dll[fo(RESUME_VA):fo(RESUME_VA) + 8]), RESUME_VA))) > 0
# cave site: must be the dead A-10 wrapper prologue, untouched
f = fo(CAVE_VA)
print('cave site bytes:', dll[f:f + 8].hex(' '))
assert CAVE_VA + CAVE_LEN <= A10_RET_VA
# fragment region: free zero run
f = fo(FRAG_VA)
assert all(x == 0 for x in dll[f:f + FRAG_LEN]), 'fragment region not zero'
# A-10 init entry check
f = fo(TAIL_ENTRY)
assert bytes(dll[f:f + 10]) == bytes.fromhex('c7 83 f8 00 00 00 88 b2 09 10'), dll[f:f + 10].hex(' ')

# ---- cave ----
restore_va = FRAG_VA + RESTORE_OFF
fail_va = CAVE_VA + FAIL_OFF
cave = bytearray()
def here(): return CAVE_VA + len(cave)
cave += bytes.fromhex('53')                                   # push ebx
cave += bytes.fromhex('837DF000')                             # cmp dword [ebp-0x10],0
cave += bytes.fromhex('74') + struct.pack('b', fail_va - (here() + 2))
cave += bytes.fromhex('8B45F0')                               # mov eax,[ebp-0x10]
cave += bytes.fromhex('3D') + struct.pack('<I', MIG_VTABLE)   # cmp eax, 0x10099CF0
cave += bytes.fromhex('0F85') + struct.pack('<i', fail_va - (here() + 6))  # jne .fail
cave += bytes.fromhex('8B7508')                               # mov esi,[ebp+8]  (record)
cave += bytes.fromhex('31FF')                                 # xor edi,edi
cave += bytes.fromhex('8B45F0')                               # mov eax,[ebp-0x10]
cave += bytes.fromhex('83EC0C')                               # sub esp,0xC
cave += bytes.fromhex('68') + struct.pack('<I', restore_va)   # push restore
cave += bytes.fromhex('55')                                   # push ebp
cave += bytes.fromhex('8BEC')                                 # mov ebp,esp
cave += bytes.fromhex('6A00')                                 # push 0
cave += bytes.fromhex('68') + struct.pack('<I', SEH_HANDLER)  # push handler
cave += bytes.fromhex('64FF3500000000')                       # push dword fs:[0]
cave += bytes.fromhex('64892500000000')                       # mov fs:[0],esp
cave += bytes.fromhex('83EC0C')                               # sub esp,0xC
cave += bytes.fromhex('8945EC')                               # mov [ebp-0x14],eax
cave += bytes.fromhex('89C3')                                 # mov ebx,eax
cave += bytes.fromhex('53')                                   # push ebx
cave += bytes.fromhex('56')                                   # push esi
cave += bytes.fromhex('57')                                   # push edi
cave += bytes.fromhex('E9') + struct.pack('<i', FRAG_VA - (here() + 5))
# pad to the .fail offset (unreachable nops)
while len(cave) < FAIL_OFF:
    cave += b'\x90'
assert len(cave) == FAIL_OFF, len(cave)
cave += bytes.fromhex('E9') + struct.pack('<i', restore_va - (here() + 5))
assert len(cave) == CAVE_LEN, len(cave)

# ---- fragment ----
frag = bytearray()
frag += bytes.fromhex('E9') + struct.pack('<i', TAIL_ENTRY - (FRAG_VA + 5))
assert len(frag) == RESTORE_OFF
frag += bytes.fromhex('8B45F0')                               # mov eax,[ebp-0x10]
frag += bytes.fromhex('85C0')                                 # test eax,eax
frag += bytes.fromhex('74') + struct.pack('b', 10)            # je .skip
frag += bytes.fromhex('C78074010000') + struct.pack('<I', FAM_MIG)  # mov [eax+0x174],FAM_MIG
frag += bytes.fromhex('5B')                                   # pop ebx
frag += bytes.fromhex('C745FCFFFFFFFF')                       # mov [ebp-4],-1
frag += bytes.fromhex('E9') + struct.pack('<i', RESUME_VA - (FRAG_VA + len(frag) + 5))
assert len(frag) == FRAG_LEN, len(frag)

# ---- verify decode ----
ins = list(md.disasm(bytes(cave), CAVE_VA))
assert sum(i.size for i in ins) == CAVE_LEN and ins[-1].mnemonic == 'jmp'
assert any(i.mnemonic == 'cmp' and i.op_str.startswith('eax, 0x10099cf0') for i in ins)
jcc = [i for i in ins if i.mnemonic in ('je', 'jne')]
assert len(jcc) == 2 and all(i.op_str == hex(fail_va) for i in jcc)
ins = list(md.disasm(bytes(frag), FRAG_VA))
assert sum(i.size for i in ins) == FRAG_LEN and ins[-1].mnemonic == 'jmp'
assert ins[0].op_str == hex(TAIL_ENTRY)
assert any('0x100b94e8' in i.op_str for i in ins)
assert any(i.mnemonic == 'pop' and i.op_str == 'ebx' for i in ins)

# ---- write ----
f = fo(SIZE_VA)
dll[f + 1] = 0xE4
f = fo(HOOK_VA)
dll[f:f + 7] = b'\xE9' + struct.pack('<i', CAVE_VA - (HOOK_VA + 5)) + b'\x90\x90'
f = fo(CAVE_VA)
dll[f:f + CAVE_LEN] = bytes(cave)
f = fo(FRAG_VA)
dll[f:f + FRAG_LEN] = bytes(frag)

out = bytes(dll)
open(OUT, 'wb').write(out)
print('cave 0x%X B, fragment 0x%X B' % (len(cave), len(frag)))
print('wrote', OUT, len(out))
print('sha', hashlib.sha256(out).hexdigest().upper())
