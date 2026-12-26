"""Debugger operations independent of Qt."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import socket
import struct
import subprocess
import time
import threading

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_MODE_32, CS_GRP_CALL
from .rsp import RspClient, RspError, ResumeCancelled
from .modules import Module, loaded_modules, inspect_module
from .unwind import caller_return, caller_return_x86
from .arch import AMD64, X86, pe_architecture

REGISTERS = list(AMD64.registers)


@dataclass(frozen=True)
class Instruction:
    address: int
    raw: bytes
    mnemonic: str
    operands: str
    call: bool


def disassemble(data: bytes, address: int, architecture=AMD64) -> list[Instruction]:
    decoder = Cs(CS_ARCH_X86, CS_MODE_32 if architecture == X86 else CS_MODE_64)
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


def _guest_target(root: Path, sample: Path):
    """Require a supported EXE already placed inside a disposable root."""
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
        if characteristics & 0x2000:
            raise ValueError("Expected an EXE, not a DLL")
        arch = pe_architecture(machine, magic)
    # Current Sogen loads the API-set map from the real system DLL.
    # Older emulation roots stored a separate binary map.
    schema = root / "filesys/c/windows/system32/apisetschema.dll"
    if not schema.is_file() and not (root / "api-set.bin").is_file():
        raise ValueError("Invalid emulation root: missing apisetschema.dll or legacy api-set.bin")
    return "c:/" + relative.as_posix(), arch


def guest_executable(root: Path, sample: Path) -> str:
    return _guest_target(root, sample)[0]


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
        self._execution_lock = threading.Lock()
        self._pause_requested = threading.Event()
        self._executing = False
        self.last_execution = None
        self._x86_entry = None

    @property
    def architecture(self):
        return getattr(self.client, "architecture", AMD64)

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
        guest, arch = _guest_target(root, sample)
        # Bind only loopback. A narrow race between allocating and listening
        # remains; never run this in a shared/untrusted host environment.
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        self.process = subprocess.Popen(
            [analyzer, "-d", "--bind", "127.0.0.1", "--port", str(port),
             *(["--gdb-arch", "32bits"] if arch == X86 else []),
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
                    if self.architecture != arch:
                        raise RspError(f"PE is {arch.name}, but Sogen exposes {self.architecture.name} registers")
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
        self.last_execution = None
        self._x86_entry = None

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
        if not 0 <= address < 1 << self.architecture.bits:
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
        if not 0 <= address < 1 << self.architecture.bits or size < 0:
            raise ValueError("Invalid memory window")
        size = min(size, (1 << self.architecture.bits) - address)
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

    def begin_execution(self):
        """Reserve the run before scheduling a worker, so early Pause is not lost."""
        with self._execution_lock:
            if self._executing:
                raise RspError("Execution already in progress")
            self._client()
            self._pause_requested.clear()
            self._executing = True
            self.last_execution = None

    def end_execution(self):
        with self._execution_lock:
            self._executing = False

    def _resume(self, command):
        return self._stop(self._client().request(command, resume=True,
                                                 cancel=self._pause_requested))

    def _step(self):
        client = self._client()
        regs = client.registers()
        ip = regs[self.architecture.ip]
        if self.architecture == X86:
            # Capture an actually observed function entry before executing its
            # frame prologue; needed for register-indirect x86 calls.
            try:
                if client.read_memory(ip, 3) in (b"\x55\x89\xe5", b"\x55\x8b\xec"):
                    sp = regs[self.architecture.sp]
                    ret = int.from_bytes(client.read_memory(sp, 4), "little")
                    self._x86_entry = (self._thread(self.stop_reason), (ip, sp, ret))
            except (RspError, ValueError):
                pass
        had_breakpoint = ip in self.breakpoints
        if had_breakpoint:
            client.breakpoint(ip, False)
        try:
            return self._resume("s")
        finally:
            if had_breakpoint and not self.exited:
                self._restore_breakpoint(client, ip, True)

    def _restore_breakpoint(self, client, address, enabled):
        # An unknown remote breakpoint state must not be silently retained.
        try:
            client.breakpoint(address, enabled)
        except (OSError, RspError):
            self.disconnect()
            raise RspError("Breakpoint cleanup failed; debugger disconnected") from None

    @staticmethod
    def _is_trap(reply: str):
        return reply.startswith(("S05", "T05")) and "library:" not in reply

    @staticmethod
    def _thread(reply):
        return next((field[7:] for field in reply[3:].split(";") if field.startswith("thread:")), None)

    def _continue(self):
        client = self._client()
        if client.registers()[self.architecture.ip] in self.breakpoints:
            reply = self._step()
            if self.exited or not self._is_trap(reply) or self._pause_requested.is_set():
                return reply
            if client.registers()[self.architecture.ip] in self.breakpoints:
                return reply
        return self._resume("c")

    def _run_to(self, target, expected_rsp, thread, allow_cleanup=False):
        """Use an ephemeral breakpoint; respect intervening user/library stops."""
        client = self._client()
        temporary = target not in self.breakpoints
        if temporary:
            client.breakpoint(target, True)
        try:
            if client.registers()[self.architecture.ip] in self.breakpoints:
                reply = self._step()
                if self.exited or not self._is_trap(reply) or self._pause_requested.is_set():
                    return reply, False
                if client.registers()[self.architecture.ip] in self.breakpoints | {target}:
                    return reply, self._at_target(target, expected_rsp, thread, allow_cleanup)
            reply = self._resume("c")
            return reply, self._at_target(target, expected_rsp, thread, allow_cleanup)
        finally:
            if temporary and not self.exited and self.client is client:
                self._restore_breakpoint(client, target, False)

    def _at_target(self, target, expected_rsp, thread, allow_cleanup=False):
        if self.exited or not self._is_trap(self.stop_reason):
            return False
        regs = self.registers()
        current_thread = self._thread(self.stop_reason)
        sp = regs.get(self.architecture.sp)
        # stdcall/fastcall may pop arguments with RET imm16; x64 requires
        # the exact pre-CALL or unwound stack pointer.
        stack_matches = sp == expected_rsp or (
            allow_cleanup and sp is not None and 0 < sp - expected_rsp <= 0xffff
            and (sp - expected_rsp) % 4 == 0)
        return (regs[self.architecture.ip] == target and stack_matches
                and (thread is None or current_thread == thread))

    def run(self, mode: str, *, prepared=False):
        if not prepared:
            self.begin_execution()
        target = None
        completed = False
        try:
            if mode == "step":
                reply = self._step()
                completed = self._is_trap(reply)
            elif mode == "continue":
                self._x86_entry = None
                reply = self._continue()
            elif mode in ("over", "out"):
                regs = self.registers()
                thread = self._thread(self.stop_reason)
                allow_cleanup = self.architecture == X86
                if mode == "over":
                    self._x86_entry = None
                    ip = regs[self.architecture.ip]
                    insns = disassemble(self.read_window(ip, 15), ip, self.architecture)
                    if not insns or not insns[0].call:
                        reply = self._step()
                        completed = self._is_trap(reply)
                        return reply
                    target, expected_rsp = ip + len(insns[0].raw), regs[self.architecture.sp]
                else:
                    if self.architecture == X86:
                        observed = self._x86_entry[1] if self._x86_entry and self._x86_entry[0] == thread else None
                        target, expected_rsp, allow_cleanup = caller_return_x86(self.read_memory, regs, observed)
                    else:
                        modules = self.modules()
                        if not modules["available"]:
                            raise RspError("Step out: loaded PE images unavailable")
                        target, expected_rsp = caller_return(self.read_memory, modules["items"], regs)
                self._x86_entry = None
                reply, completed = self._run_to(target, expected_rsp, thread, allow_cleanup)
            else:
                raise ValueError("Unknown execution mode")
            return reply
        except ResumeCancelled:
            # No resume was sent; retain the last real stop reply.
            return self.stop_reason
        finally:
            with self._execution_lock:
                paused = self._pause_requested.is_set()
                self.last_execution = {"mode": mode, "target": target,
                                       "completed": completed and not paused,
                                       "pause_requested": paused}
                self._executing = False

    def pause(self) -> bool:
        with self._execution_lock:
            if not self._executing or not self.client:
                return False
            self._pause_requested.set()
            # If no resume packet is in flight, its send path sees this event.
            self.client.interrupt()
            return True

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
        ip = regs[self.architecture.ip]
        sp = regs.get(self.architecture.sp)
        code = ip if code_address is None else code_address
        dump = ip if dump_address is None else dump_address
        errors = []
        windows = {}
        for label, address, size in (("code", code, 192), ("dump", dump, 256), ("stack", sp, 128)):
            try:
                windows[label] = self.read_window(address, size) if address is not None else b""
            except RspError as exc:
                windows[label] = b""
                errors.append(f"{label}: {exc}")
        return {
            "architecture": self.architecture.name, "bits": self.architecture.bits,
            "registers": regs, "code": disassemble(windows["code"], code, self.architecture),
            "dump_address": dump, "dump": windows["dump"], "stack": windows["stack"],
            "breakpoints": sorted(self.breakpoints), "errors": errors,
            "stop_reason": self.stop_reason,
            "module_state": self.modules(),
        }
