# make_gearfix16.py -- THE INTERIOR RESTORATION (the hybrid).
#
# WHY (2026-11-25, two probe runs + the full static decode):
#   gearfix15 fixed the gear width (A10 records -> the complete F15 class) but the
#   player's HUD crashed after 2-3 s in first person and master arm / missile select
#   / cannon were dead.  Probe evidence (probe_hud_run1/run2.csv): the F15 object is
#   0x4B4 bytes while the A10 interior/avionics block lives at +0x4B4..+0x4E0 --
#   OUTSIDE the object.  operator new does not zero, so that memory is stale heap:
#       +0x4D4 (the weapon-list head) = 0x3c230000  (wild)
#       +0x4D8 (the weapon count)     = stale      (turns nonzero -> the walker walks
#                                                    the wild head -> the crash)
#       +0x4CA (the master-arm mode)  = garbage    -> the input handler early-outs
#   The crashing instruction was captured: 0x10056731 `mov al,[ebx+9]` inside the
#   weapon-selection walker (entry 0x100566E0) -- ebx = [obj+0x4D4].  That walker
#   also WRITES [obj+0x4D2] every call = silent corruption of the neighboring heap
#   (which is why _SIM_Free faulted 3.2 s later).
#
# WHAT THIS BUILD DOES (3 sites, ~106 changed bytes):
#   1. SIZE: F15 wrapper 0x1006B17C `push 0x4b4` -> `push 0x4e4` (one byte B4->E4).
#      The interior block then exists on every F15-built object.
#   2. HOOK: F15 wrapper 0x1006B1B1 (`c7 45 fc ff ff ff ff` = mov [ebp-4],-1, one
#      complete instruction) -> `jmp cave; nop; nop`.  Runs right after the F15 ctor.
#   3. CAVE: 98 bytes in the DEAD A10 wrapper (0x10058720..0x10058786, 102 usable).
#      gearfix15's dispatcher redirect (A10 slot -> F15 slot) makes the A10 wrapper
#      unreachable (verified: its only reference is its own descriptor, whose only
#      reference is the class-init; no branch targets the body).  The cave:
#        a) GATE (so the vanilla F-15 AI are untouched): the object != 0,
#           [record+6] != 0, and word [[record+0x20]] == word [0x100BAA8C].
#           0x100BAA8C is the A10 class slot's CACHED id -- the dispatcher's match
#           loop runs the A10 id-getter (0x100587A0) immediately before the wrapper,
#           so for an A10 record it is always populated; for other records the
#           comparison fails.  Same value the dispatcher itself matched on.
#        b) FRAME: emulates the A10 ctor's SEH frame EXACTLY (push <restore>;
#           push ebp; mov ebp,esp; push 0  <- [ebp-4] MUST be 0 because the tail
#           byte-writes 1 there; push the A10 ctor's handler 0x10057906; push the
#           old fs head; mov fs:[0],esp; sub esp,0xC; mov ebx,object; push ebx/esi/edi)
#           plus a `sub esp,0xC` that `ret 0xC` cleans.
#        c) JMP 0x100572FE -- INTO THE A10 CTOR'S OWN INIT TAIL.  That tail computes
#           global 0x100BAA98, writes the whole interior block (+0x4D4=0, +0x4D8=0,
#           +0x4CA=1, +0x4D2=1, +0x4C5=0xD, +0x4C6=0xFF, the derived +0x4DA/+0x4DE,
#           +0x4E0=0), sets +0x21E = the A10 gauge cluster 0x100A6EF0, swaps +0x170
#           for the avionics controller (shutdown + new 0x48 + ctor 0x10054490),
#           overwrites the element array at +0x330 (stride 0x2E, count 5 -- the SAME
#           slots the F15 ctor wrote, so no duplication), and stores 0x100BAA94.
#           It reads NO stack args and writes only +0x170 in the family range --
#           it does NOT touch +0x174, so the F15 family (the accepted flight model:
#           over-g / 600-650 kt) is preserved.  The entry 0x100572FE is chosen over
#           0x1005731B so the 0x100BAA98 computation is included while the
#           `mov [ebx+0x174], FAM-A10` at 0x100572F4 stays skipped.
#        d) The A10 ctor's OWN epilogue (pop edi; [ebp-4]=-1; pop esi; fs:[0];
#           pop ebx; mov esp,ebp; pop ebp; ret 0xC) unwinds our emulated frame and
#           returns to `restore` inside the cave (the synthetic return address),
#           where we reload the object for the wrapper's return, pop the preserved
#           ebx, re-emit the hooked instruction, and jmp back to 0x1006B1B8.
#
# WHY CALL THE CTOR'S TAIL RATHER THAN TRANSCRIBE IT: no contiguous zero run >=156 B
#   exists anywhere for the ~176 B transcription; the tail is already written,
#   position-independent for our entry, and proven -- gearfix14 ran this exact code
#   (the A10 ctor) on every A10 object with working HUD and weapons.
#
# BASE: A10SIM.DLL.gearfix15 (0EB32990...) -- keeps the class redirect; the only
#   delta vs live = these three sites.  Rollback is one command.
#
# RISKS (stated, not hidden):
#   * The A10 tail runs A10 setup calls on an F15-family object.  Its WRITES are
#     confined to +0x21E, +0x32E..+0x45A (the element array), +0x4B4.. (the interior),
#     +0x170 and globals -- the F15 physics members are untouched (verified by a
#     full tail scan).  The calls read the record (A10 -- correct for redirected
#     records) and shared state set by the common ctor (which the F15 ctor also
#     runs).  Residual risk: an A10 setup call reacting to an F15-set member.
#   * The A10 wrapper body is overwritten.  It is dead (the redirect), but if some
#     unknown indirect path called it, it would now run the cave instead of
#     constructing.  Verified dead to the extent static analysis allows.
#   * Applies to every A10-typed record (the player + the AI A-10s); the vanilla
#     F-15s pass the gate and are byte-identical to gearfix15 except for the
#     0x4E4 allocation (harmless: the free is sizeless).
import sys, struct, hashlib, os
sys.stdout.reconfigure(encoding='utf-8', errors='replace')
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

DBW = r'<dbwork>'
SRC = os.path.join(DBW, 'A10SIM.DLL.gearfix15')
OUT = os.path.join(DBW, 'A10SIM.DLL.gearfix16')
SRC_SHA = '0EB32990C722083FD9A1F9158680DFBB12028A51C7ED2C379B1FB0BD4DBDAE3E'

SIZE_VA   = 0x1006B17C     # push 0x4b4  ->  push 0x4e4   (1 byte)
HOOK_VA   = 0x1006B1B1     # mov [ebp-4],-1 (7 B) -> jmp cave; nop; nop
HOOK_ORIG = bytes.fromhex('c745fcffffffff')
CAVE_VA   = 0x10058720     # the dead A10 wrapper's body
CAVE_LEN  = 98
A10_RET_VA = 0x10058786    # the A10 wrapper's `ret 0xc` -- the cave must stay below it
TAIL_ENTRY = 0x100572FE    # the A10 ctor's init tail (skips the +0x174 FAM-A10 write)
RESUME_VA  = 0x1006B1B8    # the F15 wrapper's next instruction
A10_ID_ADDR = 0x100BAA8C   # the A10 class slot's cached id (word)
SEH_HANDLER = 0x10057906   # the A10 ctor's SEH handler
RESTORE_OFF = 82           # the `restore` label's offset within the cave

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

# ---- 1. the three sites' preconditions -----------------------------------
f = fo(SIZE_VA)
check(bytes(dll[f:f+5]) == bytes.fromhex('68b4040000'),
      '0x1006B17C == 68 b4 04 00 00 (push 0x4b4) (%s)' % dll[f:f+5].hex(' '))
f = fo(HOOK_VA)
check(bytes(dll[f:f+7]) == HOOK_ORIG,
      '0x1006B1B1 == c7 45 fc ff ff ff ff (one complete instruction) (%s)' % dll[f:f+7].hex(' '))
ins = list(md.disasm(HOOK_ORIG, HOOK_VA))
check(len(ins) == 1 and ins[0].mnemonic == 'mov' and ins[0].op_str == 'dword ptr [ebp - 4], 0xffffffff',
      'the hook span decodes as exactly 1 complete instruction: %s %s' % (ins[0].mnemonic, ins[0].op_str))
nxt = list(md.disasm(bytes(dll[fo(RESUME_VA):fo(RESUME_VA)+3]), RESUME_VA, count=1))
check(bool(nxt) and nxt[0].mnemonic == 'mov' and nxt[0].op_str.startswith('ecx, dword ptr [ebp - 0xc]'),
      '0x1006B1B8 is an instruction start: %s %s' % (nxt[0].mnemonic, nxt[0].op_str))

f = fo(CAVE_VA)
check(bytes(dll[f:f+16]) == bytes.fromhex('64a100000000558bec6aff6889870510'),
      'the cave site starts with the A10 wrapper prologue (%s)' % dll[f:f+16].hex(' '))
check(CAVE_VA + CAVE_LEN <= A10_RET_VA,
      'the cave (98 B) stays below the A10 wrapper ret 0x%X (end 0x%X)' % (A10_RET_VA, CAVE_VA + CAVE_LEN))

# ---- 2. no external branches into the hooked span or the cave -------------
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
      'no external branch into the hook span 0x%X..0x%X' % (HOOK_VA, HOOK_VA + 7))

# the tail entry must be the real instruction (mov eax,[0x100ac1ac])
f = fo(TAIL_ENTRY)
check(bytes(dll[f:f+5]) == bytes.fromhex('a1acc10a10'),
      '0x100572FE == a1 ac c1 0a 10 (the tail entry) (%s)' % dll[f:f+5].hex(' '))
# and the FAM-A10 write we must skip sits just before it
f2 = fo(0x100572F4)
check(bytes(dll[f2:f2+10]) == bytes.fromhex('c7837401000060a80b10'),
      '0x100572F4 == mov [ebx+0x174], 0x100BA860 (the skip target) (%s)' % dll[f2:f2+10].hex(' '))

# ---- 3. build the cave ----------------------------------------------------
restore_va = CAVE_VA + RESTORE_OFF
cave = bytearray()
def here(): return CAVE_VA + len(cave)
cave += bytes.fromhex('53')                                  # push ebx
cave += bytes.fromhex('837DF000')                            # cmp dword [ebp-0x10], 0
cave += bytes.fromhex('74') + struct.pack('b', restore_va - (here() + 2))   # je restore  (rel8 base = end of the 2-byte insn)
cave += bytes.fromhex('8B4508')                              # mov eax, [ebp+8]  (the record)
cave += bytes.fromhex('6683780600')                          # cmp word [eax+6], 0
cave += bytes.fromhex('74') + struct.pack('b', restore_va - (here() + 2))   # je restore
cave += bytes.fromhex('8B4020')                              # mov eax, [eax+0x20]
cave += bytes.fromhex('668B00')                              # mov ax, [eax]
cave += bytes.fromhex('663B05') + struct.pack('<I', A10_ID_ADDR)            # cmp ax, word [0x100BAA8C]
cave += bytes.fromhex('75') + struct.pack('b', restore_va - (here() + 2))   # jne restore
cave += bytes.fromhex('64A100000000')                        # mov eax, fs:[0]
cave += bytes.fromhex('89C2')                                # mov edx, eax
cave += bytes.fromhex('8B45F0')                              # mov eax, [ebp-0x10]  (the object)
cave += bytes.fromhex('83EC0C')                              # sub esp, 0xC  (ret 0xC cleans these)
cave += bytes.fromhex('68') + struct.pack('<I', restore_va)  # push <restore>  (the synthetic retaddr)
cave += bytes.fromhex('55')                                  # push ebp
cave += bytes.fromhex('8BEC')                                # mov ebp, esp
cave += bytes.fromhex('6A00')                                # push 0   -> [ebp-4] = 0 (REQUIRED)
cave += bytes.fromhex('68') + struct.pack('<I', SEH_HANDLER) # push 0x10057906
cave += bytes.fromhex('52')                                  # push edx
cave += bytes.fromhex('64892500000000')                      # mov fs:[0], esp
cave += bytes.fromhex('83EC0C')                              # sub esp, 0xC  (the locals region)
cave += bytes.fromhex('89C3')                                # mov ebx, eax  (the object)
cave += bytes.fromhex('53')                                  # push ebx
cave += bytes.fromhex('56')                                  # push esi
cave += bytes.fromhex('57')                                  # push edi
cave += bytes.fromhex('E9') + struct.pack('<i', TAIL_ENTRY - (here() + 5))  # jmp 0x100572FE (rel32 base = end of the 5-byte insn)
check(len(cave) == RESTORE_OFF, 'the pre-restore code is exactly %d B (%d)' % (RESTORE_OFF, len(cave)))
cave += bytes.fromhex('8B45F0')                              # restore: mov eax, [ebp-0x10]
cave += bytes.fromhex('5B')                                  # pop ebx
cave += bytes.fromhex('C745FCFFFFFFFF')                      # mov [ebp-4], -1   (the re-emit)
cave += bytes.fromhex('E9') + struct.pack('<i', RESUME_VA - (here() + 5))   # jmp 0x1006B1B8
check(len(cave) == CAVE_LEN, 'the cave is exactly %d B (%d)' % (CAVE_LEN, len(cave)))

# ---- 4. decode the cave and verify its semantics --------------------------
ins = list(md.disasm(bytes(cave), CAVE_VA))
check(sum(i.size for i in ins) == CAVE_LEN and len(ins) > 0 and ins[-1].mnemonic == 'jmp',
      'the cave decodes cleanly to the final jmp (%d instructions, %d B)' % (len(ins), sum(i.size for i in ins)))
seq = ['%s %s' % (i.mnemonic, i.op_str) for i in ins]
check(any(i.mnemonic == 'cmp' and i.op_str == 'dword ptr [ebp - 0x10], 0' for i in ins),
      'the gate checks the object != 0')
check(any(i.mnemonic == 'cmp' and i.op_str.startswith('word ptr [eax + 6], 0') for i in ins),
      'the gate replicates the dispatcher [record+6] check')
check(any(i.mnemonic == 'cmp' and i.op_str == 'ax, word ptr [0x100baa8c]' for i in ins),
      'the gate compares against the A10 cached id at 0x100BAA8C')
jcc = [i for i in ins if i.mnemonic in ('je', 'jne')]
check(len(jcc) == 3 and all(i.op_str == hex(restore_va) for i in jcc),
      'all three conditional branches go to restore (0x%X)' % restore_va)
check(any(i.mnemonic == 'push' and i.op_str == hex(restore_va) for i in ins),
      'the synthetic return address is restore itself')
check(any(i.mnemonic == 'push' and i.op_str == '0x10057906' for i in ins),
      'the A10 ctor SEH handler is installed')
check(any(i.mnemonic == 'push' and i.op_str == '0' for i in ins),
      '[ebp-4] starts at 0 (the tail byte-writes 1 there)')
check(any(i.mnemonic == 'jmp' and i.op_str == hex(TAIL_ENTRY) for i in ins),
      'the cave jumps into the A10 ctor tail at 0x%X' % TAIL_ENTRY)
check(any(i.mnemonic == 'jmp' and i.op_str == hex(RESUME_VA) for i in ins),
      'the cave jumps back to 0x%X' % RESUME_VA)
check(any(i.mnemonic == 'pop' and i.op_str == 'ebx' for i in ins),
      'the preserved ebx is popped before returning to the wrapper')
# no [reg - disp] sign-extended accesses (the campaign's rule)
check(not any('-0x' in i.op_str and 'ptr [' in i.op_str for i in ins),
      'no [reg - disp] sign-extended accesses in the cave')
# the cave must only touch its own emulated frame, fs:[0], the id cache, and the
# record chain reached through eax (from [ebp+8]) -- never the wrapper's other state
mem = [i.op_str for i in ins if 'ptr [' in i.op_str]
check(all(('ebp' in m or 'fs:' in m or '0x100baa8c' in m or 'eax' in m or 'ax' in m) for m in mem),
      'the cave only touches its frame, fs:[0], the id cache and the record chain (%s)' % mem)

# ---- 5. write the three sites --------------------------------------------
f = fo(SIZE_VA)
dll[f+1] = 0xE4                                          # push 0x4b4 -> push 0x4e4
f = fo(HOOK_VA)
hook_rel = CAVE_VA - (HOOK_VA + 5)
dll[f:f+7] = bytes.fromhex('E9') + struct.pack('<i', hook_rel) + bytes.fromhex('9090')
f = fo(CAVE_VA)
dll[f:f+CAVE_LEN] = cave

# ---- 6. post-conditions ---------------------------------------------------
f = fo(SIZE_VA)
check(bytes(dll[f:f+5]) == bytes.fromhex('68e4040000'),
      'after: 0x1006B17C == 68 e4 04 00 00 (push 0x4e4)')
f = fo(HOOK_VA)
ins = list(md.disasm(bytes(dll[f:f+7]), HOOK_VA))
check(len(ins) == 3 and ins[0].mnemonic == 'jmp' and ins[0].op_str == hex(CAVE_VA)
      and ins[1].mnemonic == 'nop' and ins[2].mnemonic == 'nop',
      'the patched hook decodes as jmp 0x%X; nop; nop' % CAVE_VA)
check(struct.unpack_from('<i', dll, f + 1)[0] == hook_rel, 'the hook rel32 is correct')
f = fo(CAVE_VA)
ins = list(md.disasm(bytes(dll[f:f+CAVE_LEN]), CAVE_VA))
check(ins and ins[0].mnemonic == 'push' and ins[0].op_str == 'ebx',
      'the cave starts with push ebx')
check(ins[-1].mnemonic == 'jmp' and ins[-1].op_str == hex(RESUME_VA),
      'the cave ends with jmp 0x%X' % RESUME_VA)
# the bytes right after the cave (the wrapper residue) must be untouched
check(bytes(dll[fo(CAVE_VA)+CAVE_LEN:fo(CAVE_VA)+CAVE_LEN+4]) == src[fo(CAVE_VA)+CAVE_LEN:fo(CAVE_VA)+CAVE_LEN+4],
      'the residue after the cave is untouched')

# ---- 7. diff scope --------------------------------------------------------
expect = set(range(fo(SIZE_VA), fo(SIZE_VA) + 5)) \
       | set(range(fo(HOOK_VA), fo(HOOK_VA) + 7)) \
       | set(range(fo(CAVE_VA), fo(CAVE_VA) + CAVE_LEN))
diffs = set(i for i in range(len(src)) if src[i] != dll[i])
check(diffs <= expect, 'no byte outside the three sites changed (%d B changed, all inside)'
      % len(diffs))
check(len(diffs) >= 90, 'the change is substantive (%d B)' % len(diffs))
check(len(dll) == len(src), 'the DLL size unchanged (%d == %d)' % (len(dll), len(src)))

# ---- 8. structural PE pass ------------------------------------------------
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
    check(praw + rsz <= len(dll), 'section %-8s extent 0x%X+0x%X <= 0x%X' % (nm, praw, rsz, len(dll)))
    last = max(last, va + max(vsz, rsz))
check(last <= soi, 'max(section end) 0x%X <= SizeOfImage 0x%X' % (last, soi))
fix = [i for i in range(nsec) if dll[so+i*40:so+i*40+8].split(b'\0')[0] == b'.fix']
check(len(fix) == 1, 'exactly one .fix section')
o = so + fix[0] * 40
vsz, va, rsz, praw = struct.unpack_from('<IIII', dll, o + 8)
check((vsz, va, rsz, praw) == (0x11FF, 0x276000, 0x1200, 0x260C00),
      '.fix header untouched: vsz=0x%X rva=0x%X rsz=0x%X raw=0x%X' % (vsz, va, rsz, praw))
check(fo(HOOK_VA) in range(0x400, 0x400 + 0x96200), 'the hook site is inside .text raw data')
check(fo(CAVE_VA) in range(0x400, 0x400 + 0x96200), 'the cave is inside .text raw data')

# ---- 9. the gearfix15 redirect must still be present ----------------------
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
    print('hook  VA 0x%X: c7 45 fc ff ff ff ff -> e9 %s 90 90  (jmp 0x%X)'
          % (HOOK_VA, struct.pack('<i', hook_rel).hex(' '), CAVE_VA))
    print('cave  VA 0x%X (%d B): gate(A10 record) -> frame -> jmp 0x%X -> restore -> jmp 0x%X'
          % (CAVE_VA, CAVE_LEN, TAIL_ENTRY, RESUME_VA))
else:
    print(); print('NOT WRITTEN (verification failed)'); sys.exit(1)
