"""Synthetic x86 RSP and mapped PE32 tests; actual Sogen is tested separately."""
import struct
from pathlib import Path
import pytest

from sogen_dbg.arch import X86
from sogen_dbg.cli import DebugCommands
from sogen_dbg.modules import PEImage
from sogen_dbg.rsp import RspError
from sogen_dbg.session import DebugSession, disassemble, guest_executable
from sogen_dbg.unwind import caller_return_x86
from test_modules import FakeModulesRsp, EXE_BASE, DLL_BASE, pe_image


NAMES = ("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
         "eip", "eflags", "cs", "ss", "ds", "es", "fs", "gs")


def pe32(*, imports=False, exports=False):
    data = pe_image(imports=imports, exports=exports)
    opt = 0x98
    struct.pack_into("<H", data, 0x84, 0x14c)
    struct.pack_into("<H", data, 0x94, 0xe0)
    struct.pack_into("<H", data, opt, 0x10b)
    dirs = data[opt+112:opt+112+128]
    data[opt+96:opt+96+128] = dirs
    struct.pack_into("<I", data, opt+92, 16)
    if imports:
        struct.pack_into("<3I", data, 0x1900, 0x1b00, 0x80000003, 0)
        struct.pack_into("<3I", data, 0x1a00, DLL_BASE+0x2000, DLL_BASE+0x2010, 0)
    return data


class FakeX86(FakeModulesRsp):
    def __init__(self):
        super().__init__()
        self.registers = [0] * len(NAMES)
        self.registers[4] = 0x2000
        self.registers[8] = 0x1000
        self.memory[EXE_BASE:EXE_BASE+0x4000] = pe32(imports=True)
        self.memory[DLL_BASE:DLL_BASE+0x4000] = pe32(exports=True)
        self.cleanup = 0

    def reply(self, cmd):
        if cmd == "qSupported":
            return super().reply(cmd) + ";qXfer:features:read+"
        if cmd.startswith("qXfer:features:read:"):
            name, span = cmd.rsplit(":", 2)[1:]
            offset, length = (int(x, 16) for x in span.split(","))
            xml = (b'<target><architecture>i386</architecture><xi:include href="core.xml"/></target>'
                   if name == "target.xml" else ("<feature>" + "".join(
                       f'<reg name="{n}" bitsize="32"/>' for n in NAMES) + "</feature>").encode())
            data = xml[offset:offset+length]
            return (b"l" if offset+len(data) >= len(xml) else b"m") + data
        if cmd == "g":
            return "".join(n.to_bytes(4, "little").hex() for n in self.registers)
        if cmd == "s":
            self.registers[8] += 5 if self.memory[self.registers[8]] == 0xe8 else 1
            return "T05"
        if cmd == "c":
            self.registers[8] = min(self.breakpoints or {self.registers[8]+1})
            self.registers[4] += self.cleanup
            return "T05"
        return super().reply(cmd)


def test_x86_pe_launch_validation(tmp_path):
    c = tmp_path / "filesys/c"
    c.mkdir(parents=True)
    (tmp_path / "api-set.bin").touch()
    sample = c / "x86.exe"
    sample.write_bytes(pe32())
    assert guest_executable(tmp_path, sample) == "c:/x86.exe"


def test_x86_cli_register_disassembly_and_imports():
    server, session = FakeX86(), DebugSession()
    try:
        session.attach(server.port)
        cli = DebugCommands(session)
        assert session.architecture == X86
        status = cli.status()
        assert (status["architecture"], status["bits"], status["ip"], status["eip"], status["rip"]) == (
            "x86", 32, "0x1000", "0x1000", None)
        session.set_register("eax", 0xffffffff)
        assert session.registers()["eax"] == 0xffffffff
        with pytest.raises(ValueError):
            session.set_register("eax", 1 << 32)
        with pytest.raises(ValueError):
            session.set_breakpoint(1 << 32, True)
        with pytest.raises(ValueError):
            session.read_memory(0xffffffff, 2)
        assert disassemble(b"\x40\x90", 0x1000, X86)[0].mnemonic == "inc"
        data = session.inspect()
        assert data["bits"] == 32 and data["code"][0].call and len(data["stack"]) == 128
        modules = session.modules()["items"]
        items = session.module_apis(modules[0])["imports"]
        assert [(i.name, i.iat_address, i.target) for i in items] == [
            ("ExampleApi", EXE_BASE+0x1a00, DLL_BASE+0x2000),
            ("#3", EXE_BASE+0x1a04, DLL_BASE+0x2010)]
        assert len(session.module_apis(modules[1])["exports"]) == 5
        # stdcall RET imm16 advances ESP, unlike cdecl.
        server.cleanup = 8
        session.set_breakpoint(0x1005, True)
        session.run("over")
        assert session.last_execution["completed"] and session.registers()["esp"] == 0x2008
        assert server.breakpoints == {0x1005}
    finally:
        session.disconnect()
        server.close()


def test_x86_step_out_direct_observed_indirect_and_ret():
    mem = bytearray(0x5000)
    # CALL 0x1100; function has standard prologue and allocated stack.
    mem[0x1000:0x1005] = b"\xe8\xfb\x00\x00\x00"
    mem[0x1100:0x1108] = b"\x55\x89\xe5\x83\xec\x20\x90\xc3"
    struct.pack_into("<II", mem, 0x2000, 0x2100, 0x1005)
    read = lambda a, n: bytes(mem[a:a+n])
    regs = {"eip": 0x1106, "esp": 0x1fe0, "ebp": 0x2000}
    assert caller_return_x86(read, regs) == (0x1005, 0x2008, True)
    # Indirect CALL EAX: only accept frame if the entry was actually observed.
    mem[0x1000:0x1005] = b"\x90\x90\x90\xff\xd0"
    with pytest.raises(RspError, match="cannot verify"):
        caller_return_x86(read, regs)
    assert caller_return_x86(read, regs, (0x1100, 0x2004, 0x1005)) == (0x1005, 0x2008, True)
    # FPO or overwritten frame: no guessed returns.
    with pytest.raises(RspError):
        caller_return_x86(read, {**regs, "ebp": 0x123})
    mem[0x1107:0x110a] = b"\xc2\x08\x00"
    assert caller_return_x86(read, {"eip": 0x1107, "esp": 0x2004}) == (0x1005, 0x2010, False)
