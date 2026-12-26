"""Conservative Windows AMD64 caller recovery from mapped PE unwind metadata."""
from __future__ import annotations

import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM, X86_REG_RSP
from .modules import PEImage, PEError
from .rsp import RspError

REG_NAMES = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
             "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")


def _fail(message):
    raise RspError("Step out: " + message)


def _reg(regs, name):
    value = regs.get(name)
    if value is None:
        _fail(f"register {name} unavailable")
    return value


def _runtime_function(image, rva):
    """Look up the sorted PE exception directory without reading it all."""
    table, size = image.directory(3)
    if not table:
        return None
    if size % 12:
        _fail("invalid exception directory")
    lo, hi = 0, size // 12
    while lo < hi:
        mid = (lo + hi) // 2
        begin, end, unwind = struct.unpack("<III", image.read(table + mid * 12, 12))
        if not 0 < begin < end <= image.size or not 0 < unwind < image.size:
            _fail("invalid runtime function record")
        if rva < begin:
            hi = mid
        elif rva >= end:
            lo = mid + 1
        else:
            return begin, end, unwind
    return None


def _epilogue_slot(image, rva, begin, end, regs, rsp, frame_reg):
    """Recognize the remaining standard x64 add/lea, pop*, ret epilogue."""
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    # Max 15 instructions is enough for stack adjust, nonvolatile pops, RET.
    data = image.read(rva, min(96, end - rva))
    instructions = list(decoder.disasm(data, image.base + rva))
    for i, ins in enumerate(instructions[:15]):
        ops = ins.operands
        if ins.mnemonic == "ret" and not ops:
            return rsp
        if ins.mnemonic.startswith("ret") or (ins.mnemonic == "jmp" and
                (i > 0 or not ops or ops[0].type != X86_OP_IMM
                 or not image.base + begin <= ops[0].imm < image.base + end)):
            # A tail jump or nonstandard return can be in an already partially
            # restored frame. Do not apply the full prologue unwind blindly.
            _fail("unsupported tail-jump or nonstandard epilogue")
        if (i == 0 and ins.mnemonic == "add" and len(ops) == 2
                and ops[0].type == X86_OP_REG and ops[0].reg == X86_REG_RSP
                and ops[1].type == X86_OP_IMM and ops[1].imm >= 0):
            rsp += ops[1].imm
        elif (i == 0 and frame_reg and ins.mnemonic == "lea" and len(ops) == 2
              and ops[0].type == X86_OP_REG and ops[0].reg == X86_REG_RSP
              and ops[1].type == X86_OP_MEM and not ops[1].mem.index
              and ins.reg_name(ops[1].mem.base) == REG_NAMES[frame_reg]):
            rsp = _reg(regs, REG_NAMES[frame_reg]) + ops[1].mem.disp
        elif (ins.mnemonic == "pop" and len(ops) == 1 and ops[0].type == X86_OP_REG
              and ins.reg_name(ops[0].reg) in {"rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15"}):
            rsp += 8
        else:
            return None
    return None


def _unwind_slot(image, function, rva, regs, rsp):
    begin, end, unwind = function
    info = image.read(unwind, 4)
    version, flags = info[0] & 7, info[0] >> 3
    prologue, count, frame_reg, frame_off = info[1], info[2], info[3] & 15, info[3] >> 4
    if version != 1 or flags & 4:
        _fail("unsupported unwind version or chained unwind record")
    if rva - begin >= prologue:
        epilogue = _epilogue_slot(image, rva, begin, end, regs, rsp, frame_reg)
        if epilogue is not None:
            return epilogue
    codes = image.read(unwind + 4, count * 2)
    i = 0
    while i < count:
        offset, opbyte = codes[i * 2:i * 2 + 2]
        op, detail = opbyte & 15, opbyte >> 4
        if op in (0, 2, 3):
            extra = 0
        elif op == 1 and detail in (0, 1):
            extra = 1 if detail == 0 else 2
        elif op in (4, 8):
            extra = 1
        elif op in (5, 9):
            extra = 2
        else:
            _fail(f"unsupported unwind opcode {op}")
        if i + extra >= count:
            _fail("truncated unwind codes")
        # During the prologue, only undo instructions already executed.
        if offset <= rva - begin:
            if op == 0:  # UWOP_PUSH_NONVOL
                rsp += 8
            elif op == 1:  # UWOP_ALLOC_LARGE
                raw = codes[2*(i+1):2*(i+1+extra)]
                rsp += int.from_bytes(raw, "little") * (8 if detail == 0 else 1)
            elif op == 2:  # UWOP_ALLOC_SMALL
                rsp += detail * 8 + 8
            elif op == 3:  # UWOP_SET_FPREG (undo dynamic stack allocation)
                if not frame_reg:
                    _fail("invalid frame register")
                rsp = _reg(regs, REG_NAMES[frame_reg]) - frame_off * 16
            # SAVE_NONVOL/XMM restore registers but do not change the stack slot.
        i += 1 + extra
    return rsp


def caller_return(read_memory, modules, regs):
    """Return (return RIP, expected caller RSP), or fail without guessing."""
    ip, rsp = _reg(regs, "rip"), _reg(regs, "rsp")
    candidates = sorted((m for m in modules if m.base <= ip), key=lambda m: m.base, reverse=True)
    if not candidates:
        _fail("RIP is not inside a reported PE image")
    try:
        image = PEImage(read_memory, candidates[0].base)
        rva = ip - image.base
        if rva >= image.size:
            _fail("RIP is not inside a reported PE image")
        function = _runtime_function(image, rva)
        # Per Windows x64 ABI, a function without a runtime-function record
        # is treated as a leaf (return address at RSP).
        slot = _unwind_slot(image, function, rva, regs, rsp) if function else rsp
        if not rsp <= slot < (1 << 47) or slot - rsp > 64 * 1024 * 1024 or slot % 8:
            _fail("implausible caller stack slot")
        raw = read_memory(slot, 8)
        if len(raw) != 8:
            _fail("short return-address read")
        target = int.from_bytes(raw, "little")
        if not 0x1000 <= target < (1 << 47) or target == ip:
            _fail("implausible return address")
        if len(read_memory(target, 1)) != 1:
            _fail("unreadable return address")
        return target, slot + 8
    except PEError as exc:
        raise RspError(f"Step out: {exc}") from exc


def caller_return_x86(read_memory, regs, observed=None):
    """Recover x86 frame-based and near-RET returns, without guessing FPO frames.

    For a frame body require a CALL to a recognizable EBP prologue (including a
    single static import thunk) and a straight-line prefix preserving EBP.
    Unlike AMD64, PE32 has no universal unwind metadata.
    """
    from capstone import CS_MODE_32, CS_GRP_CALL, CS_GRP_JUMP, CS_GRP_RET
    from capstone.x86 import X86_REG_EBP

    ip, sp = _reg(regs, "eip"), _reg(regs, "esp")
    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    decoder.detail = True

    def read(address, length):
        if not 0x1000 <= address < 2**32 or address + length > 2**32:
            raise RspError("Invalid x86 address")
        raw = read_memory(address, length)
        if len(raw) != length:
            raise RspError("Short x86 read")
        return raw

    def word(address):
        return int.from_bytes(read(address, 4), "little")

    def insn(address):
        for count in (15, 6, 3, 2, 1):
            try:
                return next(decoder.disasm(read(address, count), address), None)
            except RspError:
                continue
        return None

    def static_target(instruction):
        if not instruction.operands:
            return None
        op = instruction.operands[0]
        if op.type == X86_OP_IMM:
            return op.imm & 0xffffffff
        if op.type == X86_OP_MEM and not (op.mem.base or op.mem.index or op.mem.segment):
            return word(op.mem.disp & 0xffffffff)
        return None

    def call_targets(ret, slot):
        for n in range(2, 16):
            address = ret - n
            try:
                call = next(decoder.disasm(read(address, n), address), None)
                if not call or call.size != n or not call.group(CS_GRP_CALL):
                    continue
                start = static_target(call)
                # Register-indirect calls cannot be reconstructed from the
                # callee's volatile registers. Use the entry actually observed
                # during single-step, with the same original stack slot.
                if start is None and observed is not None and observed[1:] == (slot, ret):
                    yield observed[0]
                if start is not None:
                    yield start
                    thunk = insn(start)
                    if thunk and thunk.mnemonic == "jmp":
                        dest = static_target(thunk)
                        if dest is not None:
                            yield dest
            except RspError:
                continue

    current = insn(ip)
    if not current:
        _fail("cannot decode current x86 instruction")
    if current.mnemonic == "ret":
        # At a near RET, ESP identifies the slot even in an FPO function.
        cleanup = current.operands[0].imm if current.operands else 0
        if not 0 <= cleanup <= 0xffff:
            _fail("invalid x86 RET cleanup")
        target = word(sp)
        read(target, 1)
        if target == ip or sp + 4 + cleanup >= 2**32:
            _fail("implausible x86 return")
        return target, sp + 4 + cleanup, False

    # At the beginning of the prologue the frame has not yet been established.
    slots = []
    if current.mnemonic == "push" and current.op_str == "ebp":
        slots.append((sp, ip, False))
    if current.mnemonic == "mov" and current.op_str == "ebp, esp":
        slots.append((sp + 4, ip - 1, False))
    bp = regs.get("ebp")
    if bp is not None and sp <= bp <= sp + 1024 * 1024 and bp % 4 == 0:
        slots.append((bp + 4, None, True))
    for slot, entry, frame in slots:
        if slot % 4 or slot + 4 >= 2**32:
            continue
        try:
            target = word(slot)
            if target == ip:
                continue
            read(target, 1)
            for start in call_targets(target, slot):
                if entry is not None and start != entry:
                    continue
                if not 0 <= ip - start <= 4096:
                    continue
                prefix = read(start, 3)
                if prefix not in (b"\x55\x89\xe5", b"\x55\x8b\xec"):
                    continue
                if frame:
                    if ip < start + 3:
                        continue
                    data = read(start + 3, ip - start - 3)
                    end = start + 3
                    for instruction in decoder.disasm(data, end):
                        # Branches, frame-pointer writes and epilogues make
                        # this simple frame proof insufficient.
                        if (instruction.group(CS_GRP_JUMP)
                                or instruction.group(CS_GRP_RET)
                                or instruction.mnemonic in ("leave", "enter")
                                or X86_REG_EBP in instruction.regs_access()[1]):
                            break
                        end = instruction.address + instruction.size
                    if end != ip:
                        continue
                return target, slot + 4, True
        except RspError:
            continue
    _fail("cannot verify x86 caller frame (FPO, dynamic/indirect call or nonstandard frame); step to RET or set a breakpoint manually")
