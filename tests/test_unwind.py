"""AMD64 PE unwind fixtures use synthetic mapped data, not guest execution."""
import struct

import pytest

from sogen_dbg.modules import Module
from sogen_dbg.rsp import RspError
from sogen_dbg.unwind import caller_return
from test_modules import pe_image

BASE = 0x4000
STACK = 0x10000
RETURN = BASE + 0x2500


def memory_with_unwind(info=None):
    image = pe_image()
    image[0x2000:0x2040] = b"\x90" * 0x40
    image[0x2500] = 0x90
    if info:
        struct.pack_into("<II", image, 0x98 + 112 + 3 * 8, 0x1000, 12)
        struct.pack_into("<III", image, 0x1000, 0x2000, 0x2040, 0x1100)
        image[0x1100:0x1100 + len(info)] = info
    memory = bytearray(0x20000)
    memory[BASE:BASE+len(image)] = image

    def read(addr, size):
        if not 0 <= addr <= addr + size <= len(memory):
            raise RspError("unmapped")
        return bytes(memory[addr:addr+size])

    return memory, read


def recover(reader, rip, rsp, **regs):
    return caller_return(reader, [Module("test.exe", BASE, True)],
                         {"rip": BASE + rip, "rsp": rsp, **regs})


# push rbp; sub rsp, 0x30; lea rbp,[rsp+0x20]. Codes are in reverse order.
FRAME = bytes([1, 10, 3, 0x25, 10, 3, 5, 0x52, 1, 0x50, 0, 0])


def test_body_frame_register_and_dynamic_stack():
    memory, read = memory_with_unwind(FRAME)
    struct.pack_into("<Q", memory, STACK, RETURN)
    rsp = STACK - 0x38
    assert recover(read, 0x2010, rsp - 0x80, rbp=rsp + 0x20) == (RETURN, STACK + 8)


def test_partial_prologue_and_leaf():
    memory, read = memory_with_unwind(FRAME)
    struct.pack_into("<Q", memory, STACK, RETURN)
    assert recover(read, 0x2000, STACK) == (RETURN, STACK + 8)
    assert recover(read, 0x2001, STACK - 8) == (RETURN, STACK + 8)
    assert recover(read, 0x2005, STACK - 0x38) == (RETURN, STACK + 8)
    # No function record covers this ABI leaf.
    assert recover(read, 0x2501, STACK) == (RETURN, STACK + 8)


def test_standard_epilogue():
    memory, read = memory_with_unwind(FRAME)
    struct.pack_into("<Q", memory, STACK, RETURN)
    # add rsp, 0x30; pop rbp; ret
    memory[BASE+0x203a:BASE+0x2040] = bytes.fromhex("4883c4305dc3")
    assert recover(read, 0x203a, STACK - 0x38) == (RETURN, STACK + 8)
    assert recover(read, 0x203e, STACK - 8) == (RETURN, STACK + 8)
    assert recover(read, 0x203f, STACK) == (RETURN, STACK + 8)


def test_large_allocation_save_nonvol():
    # alloc_large (0x200 bytes), save_nonvol consumes an extra slot, not stack space.
    info = bytes([1, 12, 4, 0, 12, 0x34, 2, 0, 7, 1, 0x40, 0])
    memory, read = memory_with_unwind(info)
    struct.pack_into("<Q", memory, STACK, RETURN)
    assert recover(read, 0x2010, STACK - 0x200) == (RETURN, STACK + 8)


def test_unsupported_and_invalid_frames_fail():
    memory, read = memory_with_unwind(bytes([0x21, 1, 0, 0]))
    struct.pack_into("<Q", memory, STACK, RETURN)
    with pytest.raises(RspError, match="chained"):
        recover(read, 0x2010, STACK)
    memory, read = memory_with_unwind()
    with pytest.raises(RspError, match="implausible return"):
        recover(read, 0x2010, STACK)
    with pytest.raises(RspError, match="not inside"):
        caller_return(read, [], {"rip": BASE, "rsp": STACK})
