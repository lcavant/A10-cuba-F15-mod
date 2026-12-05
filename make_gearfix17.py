# make_gearfix17.py -- THE FULL A10 INIT (gearfix16's lesson applied).
#
# WHY gearfix16 crashed at mission load (root cause, confirmed by the WER timeline
#   + static evidence):
#   * It entered the A10 ctor at 0x100572FE, SKIPPING 0x1005703B..0x100572FE --
#     which contains the [0x100BA86C] ONE-TIME-INIT guard.  That word is written
#     ONLY at 0x1005721C (inside the block) and the A10 class-init never creates
#     the systems either, so on gearfix16 the block never ran: the A10's 7
#     avionics systems (call 0x10055280 x7) were NEVER CREATED.  The init tail's
#     setup calls then dereferenced them -> an exception.
#   * The exception unwound through the cave's emulated frame, whose [ebp-0x14]
#     was NEVER INITIALIZED (the real ctor sets it at 0x1005701F -- also skipped).
#     The A10 ctor's SEH local-unwind helper (0x10057910: mov ecx,[ebp-0x14]) read
#     the garbage -> a wild jump to 0xfffebb60 ("unknown module" in the WER report)
#     -> the crash dialog.
#
# WHAT THIS BUILD DOES (4 sites, ~166 changed bytes, on top of gearfix15):
#   1. SIZE: F15 wrapper 0x1006B17C `push 0x4b4` -> `push 0x4e4` (1 byte).
#   2. HOOK: F15 wrapper 0x1006B1B1 (the 7-B `mov [ebp-4],-1`) -> `jmp cave; nop; nop`.
#   3. CAVE (93 B) in the DEAD A10 wrapper 0x10058720:
#        a) GATE (vanilla F-15s untouched): the object != 0, [record+6] != 0,
#           word [[record+0x20]] == word [0x100BAA8C] (the A10 id cache).
#        b) PRE-STATE for the region: esi = the record (0x1005705F stores it to the
#           A10 global 0x100BA898 and the region reads record+0x14), edi = 0 (the
#           [0x100BA86C] guard compares `di`), eax = the object (matching the
#           common ctor's return that the real flow has at 0x1005703B).
#        c) FRAME: the A10 ctor's exact SEH layout INCLUDING [ebp-0x14] = the object
#           (THE HOLE FIXED), [ebp-4] = 0 (the tail byte-writes 1), the handler
#           0x10057906, `push dword fs:[0]`, the locals region, and a
#           `sub esp,0xC` that the ctor's `ret 0xC` cleans.
#        d) jmp fragment_init.
#   4. FRAGMENT (35 B) in the free .fix run 0x10276FD8..0x10277000:
#        init:   jmp 0x1005703B   -- THE COMPLETE A10 INIT: the vtable stores, the
#                [0x100BA86C] guard, the ONE-TIME INIT (7 scene registrations +
#                the 7 avionics systems 0x10055280 + the guard word), the
#                +0x174 = FAM-A10 write, the 0x100BAA98 rate, the interior block,
#                the +0x170 avionics controller, the element array -- everything a
#                real A10 gets.
#        restore: eax = [ebp-0x10]; if the object: mov [eax+0x174], FAM-F15
#                (0x100BAC48) -- RESTORE THE ACCEPTED FLIGHT MODEL (over-g,
#                600-650 kt) right after construction; pop the preserved ebx;
#                re-emit `mov [ebp-4],-1`; jmp 0x1006B1B8.
#
# WHY THE FAMILY RESTORE IS SAFE: the flight engine reads obj+0x174 at RUNTIME
#   (20+ readers), and the A10 init's own WRITES are confined to +0x21E,
#   +0x32E..+0x45A (the element array), +0x4B4.. (the interior), +0x170 and
#   globals (verified by a full region+tail write scan) -- no physics member is
#   touched.  The region runs with FAM-F15 present (valid) and the tail with
#   FAM-A10 (exactly gearfix14's proven state).
#
# BASE: A10SIM.DLL.gearfix15 (0EB32990) -- the only delta vs gearfix15 = these
#   four sites (gearfix16 was built on the same base and is superseded).
# Rollback is one command (-> gearfix15, the last build that starts).
import sys, struct, hashlib, os
sys.stdout.reconfigure(encoding='utf-8', errors='replace')
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

DBW = r'<dbwork>'
SRC = os.path.join(DBW, 'A10SIM.DLL.gearfix15')
OUT = os.path.join(DBW, 'A10SIM.DLL.gearfix17')
SRC_SHA = '0EB32990C722083FD9A1F9158680DFBB12028A51C7ED2C379B1FB0BD4DBDAE3E'

SIZE_VA    = 0x1006B17C     # push 0x4b4 -> push 0x4e4   (1 byte)
HOOK_VA    = 0x1006B1B1     # mov [ebp-4],-1 (7 B) -> jmp cave; nop; nop
HOOK_ORIG  = bytes.fromhex('c745fcffffffff')
CAVE_VA    = 0x10058720     # the dead A10 wrapper's body (102 usable)
CAVE_LEN   = 93
A10_RET_VA = 0x10058786     # the A10 wrapper's ret 0xc -- the cave must stay below
FRAG_VA    = 0x10276FD8     # the free .fix run (40 B, right after gearfix15's cave)
FRAG_LEN   = 35
TAIL_ENTRY = 0x1005703B     # the COMPLETE A10 init (the guard + the one-time block)
RESUME_VA  = 0x1006B1B8     # the F15 wrapper's next instruction
A10_ID_ADDR = 0x100BAA8C    # the A10 class slot's cached id (word)
SEH_HANDLER = 0x10057906    # the A10 ctor's SEH handler
FAM_F15     = 0x100BAC48    # the family to RESTORE after the init
FAIL_OFF    = 88            # the `.fail` trampoline's offset within the cave
RESTORE_OFF = 5             # the `restore` label's offset within the fragment

md = Cs(CS_ARCH_X86, CS_MODE_32)
ok = True
def check(cond, msg):
    global ok
    print(('  OK   ' if cond else '  FAIL ') + msg)
    if not cond: ok = False

def sections(buf):
    e = struct.unpack_from('<I', buf, 0x3C)[0]
    nsec = struct.unpack_from('<H', buf, e + 6)[0]
    optsz = struct.unpack_from('<H', buf, e + 20)[0]
    opt = e + 24
    ib = struct.unpack_from('<I', buf, opt + 28)[0]
    sec = opt + optsz
    out = []
    for i in range(nsec):
        o = sec + i * 40
        name = buf[o:o+8].split(b'\0')[0].decode('latin1')
        vsz, va, rsz, raw = struct.unpack_from('<IIII', buf, o + 8)
        ch = struct.unpack_from('<I', buf, o + 36)[0]
        out.append((name, va, vsz, raw, rsz, ch))
    return ib, out

ib_global = None
def va2fo(buf, secs, va):
    r = va - ib_global
    for n, v, vsz, raw, rsz, c in secs:
        if v <= r < v + max(vsz, rsz) and raw:
            return raw + (r - v)
    return None

src = open(SRC, 'rb').read()
dll = bytearray(src)
ib, secs = sections(src)
ib_global = ib
print('source: A10SIM.DLL.gearfix15 (%d B, sha %s...)' % (len(src), hashlib.sha256(src).hexdigest().upper()[:16]))
check(hashlib.sha256(src).hexdigest().upper() == SRC_SHA, 'the source SHA == gearfix15 (0EB32990)')

def fo(va): return va2fo(dll, secs, va)

# ---- 1. the sites' preconditions ----------------------------------------
f = fo(SIZE_VA)
check(bytes(dll[f:f+5]) == bytes.fromhex('68b4040000'),
      '0x1006B17C == 68 b4 04 00 00 (push 0x4b4) (%s)' % dll[f:f+5].hex(' '))
f = fo(HOOK_VA)
check(bytes(dll[f:f+7]) == HOOK_ORIG,
      '0x1006B1B1 == c7 45 fc ff ff ff ff (one complete instruction) (%s)' % dll[f:f+7].hex(' '))
ins = list(md.disasm(HOOK_ORIG, HOOK_VA))
check(len(ins) == 1 and ins[0].mnemonic == 'mov',
      'the hook span decodes as exactly 1 complete instruction')
nxt = list(md.disasm(bytes(dll[fo(RESUME_VA):fo(RESUME_VA)+3]), RESUME_VA, count=1))
check(bool(nxt) and nxt[0].mnemonic == 'mov',
      '0x1006B1B8 is an instruction start: %s %s' % (nxt[0].mnemonic, nxt[0].op_str))
f = fo(CAVE_VA)
check(bytes(dll[f:f+16]) == bytes.fromhex('64a100000000558bec6aff6889870510'),
      'the cave site starts with the A10 wrapper prologue')
check(CAVE_VA + CAVE_LEN <= A10_RET_VA,
      'the cave (%d B) stays below the A10 wrapper ret 0x%X' % (CAVE_LEN, A10_RET_VA))
# the fragment site: the free zero run 0x10276FD8..0x10277000
f = fo(FRAG_VA)
check(all(b == 0 for b in dll[f:f+FRAG_LEN]),
      'the fragment site (VA 0x%X, file 0x%X) is zero for %d B' % (FRAG_VA, f, FRAG_LEN))
check(FRAG_VA + FRAG_LEN <= 0x10277000,
      'the fragment stays below cave1@0x10277000 (end 0x%X)' % (FRAG_VA + FRAG_LEN))

# ---- 2. no external branches into the hooked spans -----------------------
txt = [s for s in secs if s[0] == '.text'][0]
_, tva, tvsz, traw, trsz, _ = txt
def external_branches(lo, hi):
    hits = []
    p = traw
    while p < traw + trsz - 6:
        b = dll[p]
        if b in (0xE8, 0xE9):
            rel = struct.unpack_from('<i', dll, p + 1)[0]; aa = ib + tva + (p - traw)
            if lo <= aa + 5 + rel < hi and not (lo <= aa < hi): hits.append((hex(aa), 'call/jmp'))
            p += 5
        elif b == 0xEB:
            rel = struct.unpack_from('<b', dll, p + 1)[0]; aa = ib + tva + (p - traw)
            if lo <= aa + 2 + rel < hi and not (lo <= aa < hi): hits.append((hex(aa), 'short'))
            p += 2
        elif b == 0x0F and 0x80 <= dll[p+1] <= 0x8F:
            rel = struct.unpack_from('<i', dll, p + 2)[0]; aa = ib + tva + (p - traw)
            if lo <= aa + 6 + rel < hi and not (lo <= aa < hi): hits.append((hex(aa), 'jcc'))
            p += 6
        else:
            p += 1
    return hits
check(not external_branches(CAVE_VA, CAVE_VA + CAVE_LEN),
      'no external branch into the cave 0x%X..0x%X' % (CAVE_VA, CAVE_VA + CAVE_LEN))
check(not external_branches(HOOK_VA, HOOK_VA + 7),
      'no external branch into the hook span')
check(not external_branches(FRAG_VA, FRAG_VA + FRAG_LEN),
      'no external branch into the fragment 0x%X..0x%X' % (FRAG_VA, FRAG_VA + FRAG_LEN))
# no absolute value in the image points into the fragment (it is .fix data space)
frag_lo, frag_hi = FRAG_VA, FRAG_VA + FRAG_LEN
val_hits = []
for off in range(0, len(src) - 3):
    v = struct.unpack_from('<I', src, off)[0]
    if frag_lo <= v < frag_hi:
        val_hits.append((hex(off), hex(v)))
check(not val_hits, 'no absolute value in the image points into the fragment (%s)'
      % (val_hits or 'none'))

# the tail entry must be the real instruction
f = fo(TAIL_ENTRY)
check(bytes(dll[f:f+10]) == bytes.fromhex('c783f800000088b20910'),
      '0x1005703B == c7 83 f8 00 00 00 88 b2 09 10 (mov [ebx+0xf8], 0x1009B288)')
# the guard we rely on
f = fo(0x1005704B)
check(bytes(dll[f:f+7]) == bytes.fromhex('66393d6ca80b10'),
      '0x1005704B == cmp word [0x100BA86C], di (the one-time-init guard)')
# and its skip target
f = fo(0x10057052)
check(bytes(dll[f:f+6]) == bytes.fromhex('0f859c020000'),
      '0x10057052 == jne 0x100572F4 (the guard skips to the family write)')

# ---- 3. build the cave (93 B) -------------------------------------------
restore_va = FRAG_VA + RESTORE_OFF
frag_init_va = FRAG_VA
fail_va = CAVE_VA + FAIL_OFF
cave = bytearray()
def here(): return CAVE_VA + len(cave)
cave += bytes.fromhex('53')                                  # push ebx
cave += bytes.fromhex('837DF000')                            # cmp dword [ebp-0x10], 0
cave += bytes.fromhex('74') + struct.pack('b', fail_va - (here() + 2))    # je .fail
cave += bytes.fromhex('8B4508')                              # mov eax, [ebp+8]  (the record)
cave += bytes.fromhex('6683780600')                          # cmp word [eax+6], 0
cave += bytes.fromhex('74') + struct.pack('b', fail_va - (here() + 2))    # je .fail
cave += bytes.fromhex('8B4020')                              # mov eax, [eax+0x20]
cave += bytes.fromhex('668B00')                              # mov ax, [eax]
cave += bytes.fromhex('663B05') + struct.pack('<I', A10_ID_ADDR)          # cmp ax, word [0x100BAA8C]
cave += bytes.fromhex('75') + struct.pack('b', fail_va - (here() + 2))    # jne .fail
cave += bytes.fromhex('8B7508')                              # mov esi, [ebp+8]  (PRE-STATE: the record)
cave += bytes.fromhex('31FF')                                # xor edi, edi       (PRE-STATE: the guard's di)
cave += bytes.fromhex('8B45F0')                              # mov eax, [ebp-0x10] (the object)
cave += bytes.fromhex('83EC0C')                              # sub esp, 0xC  (ret 0xC cleans these)
cave += bytes.fromhex('68') + struct.pack('<I', restore_va)  # push <restore>  (the synthetic retaddr)
cave += bytes.fromhex('55')                                  # push ebp
cave += bytes.fromhex('8BEC')                                # mov ebp, esp
cave += bytes.fromhex('6A00')                                # push 0  -> [ebp-4] = 0 (REQUIRED)
cave += bytes.fromhex('68') + struct.pack('<I', SEH_HANDLER) # push 0x10057906
cave += bytes.fromhex('64FF3500000000')                      # push dword fs:[0]  (the old head)
cave += bytes.fromhex('64892500000000')                      # mov fs:[0], esp
cave += bytes.fromhex('83EC0C')                              # sub esp, 0xC  (the locals region)
cave += bytes.fromhex('8945EC')                              # mov [ebp-0x14], eax  (THE HOLE FIXED)
cave += bytes.fromhex('89C3')                                # mov ebx, eax  (the object)
cave += bytes.fromhex('53')                                  # push ebx
cave += bytes.fromhex('56')                                  # push esi
cave += bytes.fromhex('57')                                  # push edi
cave += bytes.fromhex('E9') + struct.pack('<i', frag_init_va - (here() + 5))  # jmp fragment_init
check(len(cave) == FAIL_OFF, 'the pre-fail code is exactly %d B (%d)' % (FAIL_OFF, len(cave)))
cave += bytes.fromhex('E9') + struct.pack('<i', restore_va - (here() + 5))    # .fail: jmp restore
check(len(cave) == CAVE_LEN, 'the cave is exactly %d B (%d)' % (CAVE_LEN, len(cave)))

# ---- 4. build the fragment (35 B) ---------------------------------------
frag = bytearray()
frag += bytes.fromhex('E9') + struct.pack('<i', TAIL_ENTRY - (FRAG_VA + 5))  # jmp 0x1005703B
check(len(frag) == RESTORE_OFF, 'the init jmp is exactly %d B (%d)' % (RESTORE_OFF, len(frag)))
frag += bytes.fromhex('8B45F0')                              # restore: mov eax, [ebp-0x10]
frag += bytes.fromhex('85C0')                                # test eax, eax
frag += bytes.fromhex('74') + struct.pack('b', 10)           # je .skip (over the 10-B store)
frag += bytes.fromhex('C78074010000') + struct.pack('<I', FAM_F15)  # mov [eax+0x174], 0x100BAC48
frag += bytes.fromhex('5B')                                  # .skip: pop ebx
frag += bytes.fromhex('C745FCFFFFFFFF')                      # mov [ebp-4], -1  (the re-emit)
frag += bytes.fromhex('E9') + struct.pack('<i', RESUME_VA - (FRAG_VA + len(frag) + 5))  # jmp 0x1006B1B8
check(len(frag) == FRAG_LEN, 'the fragment is exactly %d B (%d)' % (FRAG_LEN, len(frag)))

# ---- 5. decode both pieces and verify the semantics ----------------------
ins = list(md.disasm(bytes(cave), CAVE_VA))
check(sum(i.size for i in ins) == CAVE_LEN and ins[-1].mnemonic == 'jmp',
      'the cave decodes cleanly to the final jmp (%d ins, %d B)' % (len(ins), sum(i.size for i in ins)))
check(any(i.mnemonic == 'cmp' and i.op_str == 'dword ptr [ebp - 0x10], 0' for i in ins),
      'the gate checks the object != 0')
check(any(i.mnemonic == 'cmp' and i.op_str.startswith('word ptr [eax + 6], 0') for i in ins),
      'the gate replicates the dispatcher [record+6] check')
check(any(i.mnemonic == 'cmp' and i.op_str == 'ax, word ptr [0x100baa8c]' for i in ins),
      'the gate compares against the A10 cached id at 0x100BAA8C')
jcc = [i for i in ins if i.mnemonic in ('je', 'jne')]
check(len(jcc) == 3 and all(i.op_str == hex(fail_va) for i in jcc),
      'all three conditional branches go to .fail (0x%X)' % fail_va)
check(any(i.mnemonic == 'mov' and i.op_str == 'esi, dword ptr [ebp + 8]' for i in ins),
      'PRE-STATE: esi = the record')
check(any(i.mnemonic == 'xor' and i.op_str == 'edi, edi' for i in ins),
      'PRE-STATE: edi = 0 (the guard compares di)')
check(any(i.mnemonic == 'push' and i.op_str == hex(restore_va) for i in ins),
      'the synthetic return address is the fragment restore (0x%X)' % restore_va)
check(any(i.mnemonic == 'push' and i.op_str == '0x10057906' for i in ins),
      'the A10 ctor SEH handler is installed')
check(any(i.mnemonic == 'push' and 'fs:' in i.op_str for i in ins),
      'the old fs head is pushed (push dword fs:[0])')
check(any(i.mnemonic == 'push' and i.op_str == '0' for i in ins),
      '[ebp-4] starts at 0 (the tail byte-writes 1 there)')
m14 = [i for i in ins if 'ptr [ebp - 0x14]' in i.op_str]
check(len(m14) == 1 and m14[0].mnemonic == 'mov' and m14[0].op_str.startswith('dword ptr [ebp - 0x14], eax'),
      'THE HOLE FIXED: [ebp-0x14] = the object (the unwind helper reads it)')
check(any(i.mnemonic == 'jmp' and i.op_str == hex(FRAG_VA) for i in ins),
      'the cave jumps to the fragment init (jmp 0x%X)' % FRAG_VA)
check(not any('-0x' in i.op_str and 'ptr [' in i.op_str for i in ins),
      'no [reg - disp] sign-extended accesses in the cave')
mem = [i.op_str for i in ins if 'ptr [' in i.op_str]
check(all(('ebp' in m or 'fs:' in m or '0x100baa8c' in m or 'eax' in m) for m in mem),
      'the cave only touches its frame, fs:[0], the id cache and the record chain')

ins = list(md.disasm(bytes(frag), FRAG_VA))
check(sum(i.size for i in ins) == FRAG_LEN and ins[-1].mnemonic == 'jmp',
      'the fragment decodes cleanly (%d ins, %d B)' % (len(ins), sum(i.size for i in ins)))
check(ins[0].mnemonic == 'jmp' and ins[0].op_str == hex(TAIL_ENTRY),
      'the fragment jumps into the COMPLETE A10 init at 0x%X' % TAIL_ENTRY)
check(any(i.mnemonic == 'mov' and i.op_str == 'dword ptr [eax + 0x174], 0x100bac48' for i in ins),
      'the restore writes FAM-F15 (0x100BAC48) to +0x174')
check(any(i.mnemonic == 'test' and i.op_str == 'eax, eax' for i in ins),
      'the restore guards the null object before the family store')
check(any(i.mnemonic == 'pop' and i.op_str == 'ebx' for i in ins),
      'the preserved ebx is popped')
check(ins[-1].mnemonic == 'jmp' and ins[-1].op_str == hex(RESUME_VA),
      'the fragment ends with jmp 0x%X' % RESUME_VA)

# ---- 6. write the four sites --------------------------------------------
f = fo(SIZE_VA)
dll[f+1] = 0xE4                                          # push 0x4b4 -> push 0x4e4
f = fo(HOOK_VA)
hook_rel = CAVE_VA - (HOOK_VA + 5)
dll[f:f+7] = bytes.fromhex('E9') + struct.pack('<i', hook_rel) + bytes.fromhex('9090')
f = fo(CAVE_VA)
dll[f:f+CAVE_LEN] = cave
f = fo(FRAG_VA)
dll[f:f+FRAG_LEN] = frag

# ---- 7. post-conditions --------------------------------------------------
f = fo(SIZE_VA)
check(bytes(dll[f:f+5]) == bytes.fromhex('68e4040000'), 'after: push 0x4e4')
f = fo(HOOK_VA)
ins = list(md.disasm(bytes(dll[f:f+7]), HOOK_VA))
check(len(ins) == 3 and ins[0].mnemonic == 'jmp' and ins[0].op_str == hex(CAVE_VA)
      and ins[1].mnemonic == 'nop' and ins[2].mnemonic == 'nop',
      'the patched hook decodes as jmp 0x%X; nop; nop' % CAVE_VA)
f = fo(CAVE_VA)
ins = list(md.disasm(bytes(dll[f:f+CAVE_LEN]), CAVE_VA))
check(ins and ins[0].mnemonic == 'push' and ins[-1].mnemonic == 'jmp',
      'the cave starts with push ebx and ends with a jmp')
f = fo(FRAG_VA)
ins = list(md.disasm(bytes(dll[f:f+FRAG_LEN]), FRAG_VA))
check(ins and ins[0].mnemonic == 'jmp' and ins[-1].mnemonic == 'jmp',
      'the fragment starts and ends with a jmp')
# the bytes around the sites must be untouched
check(bytes(dll[fo(CAVE_VA)+CAVE_LEN:fo(CAVE_VA)+CAVE_LEN+4]) == src[fo(CAVE_VA)+CAVE_LEN:fo(CAVE_VA)+CAVE_LEN+4],
      'the residue after the cave is untouched')
check(bytes(dll[fo(FRAG_VA)+FRAG_LEN:fo(FRAG_VA)+FRAG_LEN+8]) == src[fo(FRAG_VA)+FRAG_LEN:fo(FRAG_VA)+FRAG_LEN+8],
      'the bytes after the fragment are untouched (cave1 starts at 0x10277000)')

# ---- 8. diff scope -------------------------------------------------------
expect = set(range(fo(SIZE_VA), fo(SIZE_VA) + 5)) \
       | set(range(fo(HOOK_VA), fo(HOOK_VA) + 7)) \
       | set(range(fo(CAVE_VA), fo(CAVE_VA) + CAVE_LEN)) \
       | set(range(fo(FRAG_VA), fo(FRAG_VA) + FRAG_LEN))
diffs = set(i for i in range(len(src)) if src[i] != dll[i])
check(diffs <= expect, 'no byte outside the four sites changed (%d B changed)' % len(diffs))
check(len(diffs) >= 120, 'the change is substantive (%d B)' % len(diffs))
check(len(dll) == len(src), 'the DLL size unchanged (%d == %d)' % (len(dll), len(src)))

# ---- 9. structural PE pass ----------------------------------------------
e = struct.unpack_from('<I', dll, 0x3C)[0]
check(bytes(dll[e:e+4]) == b'PE\0\0', 'PE signature at 0x%X' % e)
nsec = struct.unpack_from('<H', dll, e + 6)[0]
optsz = struct.unpack_from('<H', dll, e + 20)[0]
opt = e + 24
check(optsz == 0xE0, 'SizeOfOptionalHeader == 0xE0')
check(struct.unpack_from('<H', dll, opt)[0] == 0x10B, 'Optional magic == 0x10B (PE32)')
check(struct.unpack_from('<I', dll, opt + 28)[0] == 0x10000000, 'ImageBase == 0x10000000')
soi = struct.unpack_from('<I', dll, opt + 56)[0]
check(soi == 0x278000, 'SizeOfImage == 0x278000')
so = opt + optsz
last = 0
for i in range(nsec):
    o = so + i * 40
    nm = dll[o:o+8].split(b'\0')[0].decode('latin1')
    vsz, va, rsz, praw = struct.unpack_from('<IIII', dll, o + 8)
    check(praw + rsz <= len(dll), 'section %-8s extent ok' % nm)
    last = max(last, va + max(vsz, rsz))
check(last <= soi, 'max(section end) 0x%X <= SizeOfImage 0x%X' % (last, soi))
fix = [i for i in range(nsec) if dll[so+i*40:so+i*40+8].split(b'\0')[0] == b'.fix']
check(len(fix) == 1, 'exactly one .fix section')
o = so + fix[0] * 40
vsz, va, rsz, praw = struct.unpack_from('<IIII', dll, o + 8)
check((vsz, va, rsz, praw) == (0x11FF, 0x276000, 0x1200, 0x260C00),
      '.fix header untouched: vsz=0x%X rva=0x%X rsz=0x%X raw=0x%X' % (vsz, va, rsz, praw))
check(fo(CAVE_VA) in range(0x400, 0x400 + 0x96200), 'the cave is inside .text raw data')
check(fo(FRAG_VA) in range(0x260C00, 0x260C00 + 0x1200), 'the fragment is inside .fix raw data')

# ---- 10. the gearfix15 redirect must still be present --------------------
f = fo(0x1001F2F5)
check(bytes(dll[f:f+5])[:1] == bytes.fromhex('e9'),
      'the gearfix15 dispatcher hook at 0x1001F2F5 is still a jmp (the class redirect lives)')
f = fo(0x10276FC0)
check(bytes(dll[f:f+23]) == src[f:f+23] and bytes(dll[f:f+23]) != bytes(23),
      'the gearfix15 redirect cave at 0x10276FC0 is untouched and non-empty')

if ok:
    open(OUT, 'wb').write(bytes(dll))
    print()
    print('WROTE %s' % OUT)
    print('DLL ARTIFACT SHA256 = %s' % hashlib.sha256(bytes(dll)).hexdigest().upper())
    print('size  VA 0x%X: push 0x4b4 -> push 0x4e4' % SIZE_VA)
    print('hook  VA 0x%X: -> jmp 0x%X' % (HOOK_VA, CAVE_VA))
    print('cave  VA 0x%X (%d B): gate -> pre-state(esi=rec, edi=0) -> frame([ebp-0x14]=obj) -> jmp 0x%X'
          % (CAVE_VA, CAVE_LEN, FRAG_VA))
    print('frag  VA 0x%X (%d B): jmp 0x%X (the full A10 init) ; restore(FAM-F15) -> jmp 0x%X'
          % (FRAG_VA, FRAG_LEN, TAIL_ENTRY, RESUME_VA))
else:
    print(); print('NOT WRITTEN (verification failed)'); sys.exit(1)
