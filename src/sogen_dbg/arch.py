"""Supported Windows guest architectures and their debugger conventions."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Architecture:
    name: str
    bits: int
    ip: str
    sp: str
    registers: tuple[str, ...]
    machine: int
    pe_magic: int

    @property
    def pointer_size(self):
        return self.bits // 8

    @property
    def hex_width(self):
        return self.bits // 4


AMD64 = Architecture("x64", 64, "rip", "rsp", (
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
    "rip", "eflags", "cs", "ss", "ds", "es", "fs", "gs",
), 0x8664, 0x20b)
X86 = Architecture("x86", 32, "eip", "esp", (
    "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp",
    "eip", "eflags", "cs", "ss", "ds", "es", "fs", "gs",
), 0x14c, 0x10b)


def pe_architecture(machine, magic):
    for arch in (AMD64, X86):
        if (machine, magic) == (arch.machine, arch.pe_magic):
            return arch
    raise ValueError("Expected an x86 PE32 or AMD64 PE32+ image")
