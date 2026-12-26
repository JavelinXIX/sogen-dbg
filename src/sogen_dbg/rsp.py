"""Minimal all-stop GDB RSP client. One request at a time; interrupt is separate."""
from __future__ import annotations

from dataclasses import dataclass
import re
import socket
import threading
import xml.etree.ElementTree as ET
from .arch import AMD64, X86


class RspError(RuntimeError):
    pass


class ResumeCancelled(RspError):
    """A pause was requested before the resume packet was sent."""


def frame(payload: bytes) -> bytes:
    return b"$" + payload + b"#" + f"{sum(payload) & 255:02x}".encode()


def decode_payload(payload: bytes) -> bytes:
    result = bytearray()
    i = 0
    while i < len(payload):
        byte = payload[i]
        i += 1
        if byte == 125:  # escaped byte
            if i == len(payload):
                raise RspError("Truncated RSP escape")
            result.append(payload[i] ^ 32)
            i += 1
        elif byte == 42:  # run length: repeat previous byte count-29 times
            if not result or i == len(payload) or payload[i] < 29:
                raise RspError("Invalid RSP run length")
            result.extend(bytes([result[-1]]) * (payload[i] - 29))
            i += 1
        else:
            result.append(byte)
    return bytes(result)


@dataclass(frozen=True)
class Register:
    name: str
    number: int
    size: int
    offset: int


AMD64_NAMES = AMD64.registers

def amd64_registers() -> list[Register]:
    regs = []
    offset = 0
    for n, name in enumerate(AMD64_NAMES):
        size = 8 if n < 17 else 4
        regs.append(Register(name, n, size, offset))
        offset += size
    return regs


def xml_registers(read_xml) -> list[Register]:
    """Honor the register ordering and sizes advertised by the remote target."""
    regs: list[Register] = []
    seen: set[str] = set()
    number = offset = 0
    architecture = None

    def visit(name: str):
        nonlocal number, offset, architecture
        if name in seen:
            raise RspError("Recursive target XML")
        seen.add(name)
        data = read_xml(name)
        try:
            root = ET.fromstring(data)
        except ET.ParseError as exc:
            # GDB's target DTD declares the xi namespace. Sogen ships
            # target.xml with xi:include but without an explicit declaration;
            # ElementTree deliberately does not load external DTDs.
            if "unbound prefix" not in str(exc) or b"<xi:include" not in data:
                raise RspError(f"Invalid target XML {name}: {exc}") from exc
            fixed = re.sub(rb"<(target|feature)(?=[\s>])",
                           rb'<\1 xmlns:xi="http://www.w3.org/2001/XInclude"',
                           data, count=1)
            try:
                root = ET.fromstring(fixed)
            except ET.ParseError as nested:
                raise RspError(f"Invalid target XML {name}: {nested}") from nested
        for node in root.iter():
            tag = node.tag.split("}")[-1]
            if tag == "architecture":
                architecture = (node.text or "").strip()
            elif tag == "include":
                visit(node.attrib["href"])
            elif tag == "reg":
                number = int(node.get("regnum", number))
                bits = int(node.attrib["bitsize"])
                if bits <= 0 or bits % 8:
                    raise RspError("Unsupported register width")
                size = bits // 8
                regs.append(Register(node.attrib["name"], number, size, offset))
                number += 1
                offset += size

    visit("target.xml")
    actual = register_architecture(regs)
    if architecture and architecture not in (
            ("i386",) if actual == X86 else ("i386:x86-64", "amd64", "x86-64")):
        raise RspError(f"Unsupported or inconsistent target architecture: {architecture}")
    return regs


def register_architecture(regs):
    widths = {reg.name: reg.size for reg in regs}
    matches = [arch for arch in (AMD64, X86)
               if widths.get(arch.ip) == widths.get(arch.sp) == arch.pointer_size]
    if len(matches) != 1:
        raise RspError("Remote does not expose a supported x86/x64 IP and SP layout")
    return matches[0]


class RspClient:
    def __init__(self, sock: socket.socket, console=None):
        self.sock = sock
        self.sock.settimeout(5)
        self.console = console or (lambda _data: None)
        self.buffer = bytearray()
        self.regs = amd64_registers()
        self.architecture = AMD64
        self.packet_size = 1024
        self.features: set[str] = set()
        self._send_lock = threading.Lock()
        self._running = False
        self._interrupt_sent = False

    @classmethod
    def connect(cls, port: int, console=None) -> RspClient:
        # RSP has no authentication. Never accept a non-loopback address.
        client = cls(socket.create_connection(("127.0.0.1", port), timeout=5), console)
        try:
            client.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            client.negotiate()
        except Exception:
            client.close()
            raise
        return client

    def close(self):
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()

    def _byte(self) -> int:
        if not self.buffer:
            data = self.sock.recv(4096)
            if not data:
                raise RspError("Sogen disconnected")
            self.buffer.extend(data)
        value = self.buffer[0]
        del self.buffer[0]
        return value

    def _send(self, data: bytes):
        with self._send_lock:
            self.sock.sendall(data)

    def _receive(self) -> bytes:
        while True:
            if self._byte() != 36:
                continue
            payload = bytearray()
            while (byte := self._byte()) != 35:
                if len(payload) >= 8 * 1024 * 1024:
                    raise RspError("Oversize RSP packet")
                payload.append(byte)
            checksum = bytes([self._byte(), self._byte()])
            if checksum.lower() != f"{sum(payload) & 255:02x}".encode():
                self._send(b"-")
                continue
            self._send(b"+")
            return decode_payload(payload)

    def request(self, command: str, *, resume: bool = False, cancel=None) -> str:
        try:
            return self.request_bytes(command, resume=resume, cancel=cancel).decode("ascii")
        except UnicodeError as exc:
            raise RspError(str(exc)) from exc

    def request_bytes(self, command: str, *, resume: bool = False, cancel=None) -> bytes:
        data = frame(command.encode("ascii"))
        self.sock.settimeout(None if resume else 5)
        try:
            for _ in range(3):
                with self._send_lock:
                    if resume and cancel is not None and cancel.is_set():
                        raise ResumeCancelled("Pause before resume")
                    self.sock.sendall(data)
                    self._running = resume
                    self._interrupt_sent = False
                while (ack := self._byte()) not in (43, 45):
                    # A reply without ACK is not valid in the negotiated ACK mode.
                    if ack == 36:
                        raise RspError("Remote did not acknowledge the RSP command")
                if ack == 43:
                    break
            else:
                raise RspError("Remote rejected packet checksum")
            while True:
                packet = self._receive()
                if (packet.startswith(b"O") and len(packet) > 1
                        and len(packet[1:]) % 2 == 0
                        and re.fullmatch(b"[0-9A-Fa-f]+", packet[1:])):
                    self.console(bytes.fromhex(packet[1:].decode()))
                    continue
                return packet
        except (OSError, UnicodeError) as exc:
            raise RspError(str(exc)) from exc
        finally:
            with self._send_lock:
                self._running = False

    def interrupt(self) -> bool:
        with self._send_lock:
            if not self._running:
                return False
            if not self._interrupt_sent:
                self.sock.sendall(b"\x03")
                self._interrupt_sent = True
            return True

    def negotiate(self):
        supported = self.request("qSupported")
        self.features = set(supported.split(";"))
        for item in self.features:
            if item.startswith("PacketSize="):
                self.packet_size = max(64, min(int(item.split("=")[1], 16), 65536))
        if "qXfer:features:read+" in self.features:
            self.regs = xml_registers(self.read_xml)
            self.architecture = register_architecture(self.regs)

    def read_xml(self, name: str) -> bytes:
        return self.read_xfer("features", name)

    def read_xfer(self, object_name: str, annex: str = "") -> bytes:
        """Read a chunked qXfer object without corrupting UTF-8 across chunks."""
        if f"qXfer:{object_name}:read+" not in self.features:
            raise RspError(f"Remote does not advertise qXfer:{object_name}:read")
        data = bytearray()
        while True:
            length = min(0x800, self.packet_size // 2)
            reply = self.request_bytes(
                f"qXfer:{object_name}:read:{annex}:{len(data):x},{length:x}"
            )
            if reply[:1] not in (b"l", b"m"):
                raise RspError(f"Cannot read remote {object_name}: {reply[:40]!r}")
            data.extend(reply[1:])
            if len(data) > 4 * 1024 * 1024:
                raise RspError(f"Oversized remote {object_name}")
            if reply[:1] == b"l":
                return bytes(data)
            if len(reply) == 1:
                raise RspError(f"Incomplete remote {object_name}")

    def registers(self) -> dict[str, int | None]:
        reply = self.request("g")
        if not reply or re.fullmatch(r"(?:[0-9a-fA-Fx]{2})+", reply) is None:
            raise RspError(f"Failed to read registers: {reply}")
        values = {}
        for reg in self.regs:
            text = reply[reg.offset * 2:(reg.offset + reg.size) * 2]
            values[reg.name] = (
                int.from_bytes(bytes.fromhex(text), "little")
                if len(text) == reg.size * 2 and "x" not in text else None
            )
        if values.get(self.architecture.ip) is None or values.get(self.architecture.sp) is None:
            raise RspError(f"IP/SP unavailable; expected {self.architecture.name} register layout")
        return values

    def set_register(self, name: str, value: int):
        reg = next((r for r in self.regs if r.name == name), None)
        if reg is None or not 0 <= value < 1 << (reg.size * 8):
            raise ValueError("Unknown register or out-of-range value")
        raw = value.to_bytes(reg.size, "little").hex()
        reply = self.request(f"P{reg.number:x}={raw}")
        if reply == "":
            block = self.request("g")
            start, end = reg.offset * 2, (reg.offset + reg.size) * 2
            if len(block) < end or re.fullmatch("[0-9a-fA-F]+", block) is None:
                raise RspError("Cannot safely modify register block")
            reply = self.request("G" + block[:start] + raw + block[end:])
        self._ok(reply)

    @staticmethod
    def _ok(reply: str):
        if reply != "OK":
            raise RspError(f"Remote operation failed or unsupported: {reply!r}")

    def read_memory(self, address: int, size: int) -> bytes:
        if not 0 <= address < (1 << self.architecture.bits) or not 0 <= size <= 65536 or address + size > (1 << self.architecture.bits):
            raise ValueError("Invalid memory read")
        data = bytearray()
        while len(data) < size:
            count = min(size - len(data), max(1, self.packet_size // 2 - 16), 512)
            reply = self.request(f"m{address + len(data):x},{count:x}")
            if len(reply) != count * 2 or re.fullmatch("[0-9a-fA-F]+", reply) is None:
                raise RspError(f"Unreadable memory at 0x{address + len(data):x}: {reply[:20]}")
            data.extend(bytes.fromhex(reply))
        return bytes(data)

    def write_memory(self, address: int, data: bytes):
        if not 0 <= address < (1 << self.architecture.bits) or not 0 < len(data) <= 256 or address + len(data) > (1 << self.architecture.bits):
            raise ValueError("Invalid memory write")
        if len(data) * 2 + 32 > self.packet_size:
            raise ValueError("Write exceeds remote packet size")
        self._ok(self.request(f"M{address:x},{len(data):x}:{data.hex()}"))

    def breakpoint(self, address: int, enabled: bool):
        self._ok(self.request(f"{'Z' if enabled else 'z'}0,{address:x},1"))
