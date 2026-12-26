"""Debugger operations independent of Qt."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import socket
import struct
import subprocess
import time

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_CALL
from .rsp import RspClient, RspError
from .modules import Module, loaded_modules, inspect_module

REGISTERS = [
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
    "rip", "eflags", "cs", "ss", "ds", "es", "fs", "gs",
]


@dataclass(frozen=True)
class Instruction:
    address: int
    raw: bytes
    mnemonic: str
    operands: str
    call: bool


def disassemble(data: bytes, address: int) -> list[Instruction]:
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    decoder.skipdata = True
    return [
        Instruction(i.address, bytes(i.bytes), i.mnemonic, i.op_str,
                    i.id != 0 and i.group(CS_GRP_CALL))
        for i in decoder.disasm(data, address)
    ]


def address_value(text: str) -> int:
    address = int(text.strip(), 16)
    if not 0 <= address < 2**64:
        raise ValueError("Expected an unsigned 64-bit hexadecimal value")
    return address


def guest_executable(root: Path, sample: Path) -> str:
    """Require a PE32+ AMD64 EXE already placed inside a disposable root."""
    root = root.resolve()
    filesys = (root / "filesys" / "c").resolve()
    filesys.relative_to(root)
    sample = sample.resolve()
    relative = sample.relative_to(filesys)
    with sample.open("rb") as stream:
        dos = stream.read(64)
        if len(dos) != 64 or dos[:2] != b"MZ":
            raise ValueError("Expected a Windows PE executable")
        stream.seek(struct.unpack_from("<I", dos, 60)[0])
        header = stream.read(26)
        if len(header) != 26 or header[:4] != b"PE\0\0":
            raise ValueError("Invalid PE header")
        machine = struct.unpack_from("<H", header, 4)[0]
        characteristics = struct.unpack_from("<H", header, 22)[0]
        magic = struct.unpack_from("<H", header, 24)[0]
        if machine != 0x8664 or magic != 0x20B or characteristics & 0x2000:
            raise ValueError("Initial release supports x86-64 EXEs only, not DLLs")
    # Current Sogen loads the API-set map from the real system DLL.
    # Older emulation roots stored a separate binary map.
    schema = root / "filesys/c/windows/system32/apisetschema.dll"
    if not schema.is_file() and not (root / "api-set.bin").is_file():
        raise ValueError("Invalid emulation root: missing apisetschema.dll or legacy api-set.bin")
    return "c:/" + relative.as_posix()


class DebugSession:
    def __init__(self, console=None):
        self.client: RspClient | None = None
        self.process: subprocess.Popen | None = None
        self.breakpoints: set[int] = set()
        self.console = console or (lambda _data: None)
        self.stop_reason = ""
        self.exited = False
        self._module_revision = 0
        self._module_state = None

    def attach(self, port: int):
        if self.client:
            raise RspError("Disconnect the existing session first")
        self.client = RspClient.connect(port, self.console)
        try:
            self._stop(self.client.request("?"))
        except Exception:
            self.disconnect()
            raise
        self.breakpoints.clear()

    def launch(self, analyzer: str, root: Path, sample: Path):
        guest = guest_executable(root, sample)
        # Bind only loopback. A narrow race between allocating and listening
        # remains; never run this in a shared/untrusted host environment.
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        self.process = subprocess.Popen(
            [analyzer, "-d", "--bind", "127.0.0.1", "--port", str(port),
             "-e", str(root.resolve()), guest],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        try:
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                if self.process.poll() is not None:
                    raise RspError(f"Sogen exited with code {self.process.returncode}")
                try:
                    self.attach(port)
                    return
                except ConnectionRefusedError:
                    time.sleep(0.1)
            raise RspError("Timed out waiting for Sogen's debug listener")
        except Exception:
            self.disconnect()
            raise

    def disconnect(self):
        if self.client:
            self.client.close()
            self.client = None
        if self.process:
            if self.process.poll() is None:
                self.process.terminate()
                try:
                    self.process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait(timeout=3)
            self.process = None
        self.breakpoints.clear()
        self.stop_reason = ""
        self.exited = False
        self._module_state = None

    def _client(self) -> RspClient:
        if not self.client or self.exited:
            raise RspError("No stopped target")
        return self.client

    def _stop(self, reply: str):
        if not reply or reply[0] not in "STWX":
            raise RspError(f"Unexpected stop reply: {reply!r}")
        self.stop_reason = reply
        self.exited = reply[0] in "WX"
        # Every stop can follow a module load or unload. Sogen also clears its
        # library-stop flag when the client fetches the library list.
        self._module_state = None
        return reply

    def registers(self):
        return self._client().registers()

    def set_register(self, name: str, value: int):
        self._client().set_register(name, value)

    def read_memory(self, address: int, size: int) -> bytes:
        return self._client().read_memory(address, size)

    def write_memory(self, address: int, data: bytes):
        self._client().write_memory(address, data)

    def set_breakpoint(self, address: int, enabled: bool) -> bool:
        """Idempotently set or remove an execution breakpoint; return changed."""
        client = self._client()
        if not 0 <= address < 2**64:
            raise ValueError("Invalid breakpoint address")
        if (address in self.breakpoints) == enabled:
            return False
        client.breakpoint(address, enabled)
        if enabled:
            self.breakpoints.add(address)
        else:
            self.breakpoints.remove(address)
        return True

    def toggle_breakpoint(self, address: int):
        self.set_breakpoint(address, address not in self.breakpoints)

    def read_window(self, address: int, size: int) -> bytes:
        # Avoid all-or-nothing reads across an unmapped page boundary.
        client = self._client()
        result = bytearray()
        while len(result) < size:
            start = address + len(result)
            count = min(size - len(result), 0x1000 - (start & 0xfff))
            try:
                result.extend(client.read_memory(start, count))
            except RspError:
                if not result:
                    # Some targets have smaller readable windows than a page.
                    for n in (16, 8, 1):
                        try:
                            return client.read_memory(start, min(n, count))
                        except RspError:
                            pass
                    raise
                break
        return bytes(result)

    def _step(self):
        client = self._client()
        ip = client.registers()["rip"]
        had_breakpoint = ip in self.breakpoints
        if had_breakpoint:
            client.breakpoint(ip, False)
        try:
            return self._stop(client.request("s", resume=True))
        finally:
            if had_breakpoint and not self.exited:
                client.breakpoint(ip, True)

    @staticmethod
    def _is_trap(reply: str):
        return reply.startswith(("S05", "T05"))

    def _continue(self):
        client = self._client()
        if client.registers()["rip"] in self.breakpoints:
            reply = self._step()
            if self.exited or not self._is_trap(reply):
                return reply
            if client.registers()["rip"] in self.breakpoints:
                return reply
        return self._stop(client.request("c", resume=True))

    def run(self, mode: str):
        if mode == "step":
            return self._step()
        if mode == "continue":
            return self._continue()
        if mode != "over":
            raise ValueError("Unknown execution mode")
        client = self._client()
        ip = client.registers()["rip"]
        insns = disassemble(self.read_window(ip, 15), ip)
        if not insns or not insns[0].call:
            return self._step()
        next_ip = ip + len(insns[0].raw)
        temporary = next_ip not in self.breakpoints
        if temporary:
            client.breakpoint(next_ip, True)
        try:
            # If currently at a breakpoint, execute the call once first.
            if ip in self.breakpoints:
                reply = self._step()
                if self.exited or not self._is_trap(reply):
                    return reply
                if client.registers()["rip"] in self.breakpoints | {next_ip}:
                    return reply
            return self._stop(client.request("c", resume=True))
        finally:
            if temporary and not self.exited:
                client.breakpoint(next_ip, False)

    def pause(self) -> bool:
        return bool(self.client and self.client.interrupt())

    def modules(self, *, force=False):
        if self._module_state is not None and not force:
            return self._module_state
        client = self._client()
        self._module_revision += 1
        try:
            modules = loaded_modules(client)
            available = True
            message = f"{len(modules)} loaded images" if modules else "No images reported by Sogen"
        except RspError as exc:
            modules = []
            available = False
            message = str(exc)
        self._module_state = {
            "revision": self._module_revision, "items": modules, "message": message,
            "available": available,
        }
        return self._module_state

    def module_apis(self, module: Module):
        if module not in self.modules()["items"]:
            raise RspError("Module is no longer in the loaded image list")
        return inspect_module(self._client(), module)

    def inspect(self, code_address: int | None = None, dump_address: int | None = None):
        regs = self._client().registers()
        rip = regs["rip"]
        rsp = regs.get("rsp")
        code = rip if code_address is None else code_address
        dump = rip if dump_address is None else dump_address
        errors = []
        windows = {}
        for label, address, size in (("code", code, 192), ("dump", dump, 256), ("stack", rsp, 128)):
            try:
                windows[label] = self.read_window(address, size) if address is not None else b""
            except RspError as exc:
                windows[label] = b""
                errors.append(f"{label}: {exc}")
        return {
            "registers": regs, "code": disassemble(windows["code"], code),
            "dump_address": dump, "dump": windows["dump"], "stack": windows["stack"],
            "breakpoints": sorted(self.breakpoints), "errors": errors,
            "stop_reason": self.stop_reason,
            "module_state": self.modules(),
        }
