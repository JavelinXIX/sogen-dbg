"""Loaded Windows images and bounded PE import/export inspection in guest memory."""
from __future__ import annotations

from dataclasses import dataclass
import ntpath
import struct
import xml.etree.ElementTree as ET

from .rsp import RspClient, RspError
from .arch import pe_architecture


class PEError(ValueError):
    pass


@dataclass(frozen=True)
class Module:
    path: str
    base: int
    executable: bool = False

    @property
    def name(self) -> str:
        return ntpath.basename(self.path) or self.path


@dataclass(frozen=True)
class Export:
    name: str
    ordinal: int
    address: int | None
    forwarder: str | None = None


@dataclass(frozen=True)
class Import:
    dll: str
    name: str
    ordinal: int | None
    iat_address: int
    iat_value: int
    target: int | None


def loaded_modules(client: RspClient) -> list[Module]:
    """Use Sogen's Windows library-list: its segments are image base + 0x1000.

    See src/windows-gdb-stub/win_gdb_stub_handler.hpp::get_libraries.
    Read exec-file separately to identify the main image (not by guessing from
    the extension). Never open the reported guest paths on the host.
    """
    data = client.read_xfer("libraries")
    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        raise RspError(f"Invalid remote library list: {exc}") from exc
    if root.tag != "library-list":
        raise RspError("Unexpected remote library list")
    executable = ""
    if "qXfer:exec-file:read+" in client.features:
        try:
            executable = ntpath.normcase(client.read_xfer("exec-file").decode("utf-8"))
        except (RspError, UnicodeError):
            # Listing modules is still useful if the optional path query fails.
            pass
    modules = []
    seen = set()
    for library in root.findall("library"):
        path = library.get("name", "")
        segment = library.find("segment")
        if not path or segment is None:
            continue
        try:
            address = int(segment.attrib["address"], 16)
        except (KeyError, ValueError):
            continue
        if not 0x1000 <= address < 2**64:
            continue
        base = address - 0x1000
        if base in seen:
            continue
        seen.add(base)
        modules.append(Module(path, base, bool(executable and ntpath.normcase(path) == executable)))
        if len(modules) >= 4096:
            raise RspError("Remote library list exceeds the supported module limit")
    return sorted(modules, key=lambda m: (not m.executable, m.name.casefold(), m.base))


class PEImage:
    """Parser of mapped PE32/PE32+ images, where RVA is directly relative to image base.

    All reads are bounded to the declared image and a per-inspection budget.
    Pages are cached only for the duration of a stopped-target inspection.
    """
    PAGE = 0x1000
    MAX_BYTES = 8 * 1024 * 1024
    MAX_SYMBOLS = 32768
    MAX_IMPORT_DESCRIPTORS = 1024

    def __init__(self, read_memory, base: int):
        self.read_memory = read_memory
        self.base = base
        self.size = None
        self.pages = {}
        self.read_bytes = 0
        dos = self._raw(0, 64)
        if dos[:2] != b"MZ":
            raise PEError("No MZ header at mapped image base")
        pe_offset = struct.unpack_from("<I", dos, 0x3c)[0]
        if not 64 <= pe_offset <= 0x100000:
            raise PEError("Invalid PE header offset")
        coff = self._raw(pe_offset, 24)
        if coff[:4] != b"PE\0\0":
            raise PEError("Invalid mapped PE signature")
        machine = struct.unpack_from("<H", coff, 4)[0]
        opt_size = struct.unpack_from("<H", coff, 20)[0]
        if not 96 <= opt_size <= 4096:
            raise PEError("Invalid mapped PE optional header size")
        optional = self._raw(pe_offset + 24, opt_size)
        try:
            self.architecture = pe_architecture(machine, struct.unpack_from("<H", optional)[0])
        except ValueError as exc:
            raise PEError(str(exc)) from exc
        self.directory_offset = 112 if self.architecture.bits == 64 else 96
        if opt_size < self.directory_offset:
            raise PEError("Truncated optional header")
        self.size = struct.unpack_from("<I", optional, 56)[0]
        if not pe_offset + 24 + opt_size <= self.size <= 0x80000000 or base + self.size > 1 << self.architecture.bits:
            raise PEError("Invalid SizeOfImage")
        self.directory_count = min(struct.unpack_from("<I", optional, self.directory_offset - 4)[0],
                                   (len(optional) - self.directory_offset) // 8)
        self.optional = optional

    def _bounds(self, rva: int, size: int):
        if rva < 0 or size < 0 or self.base + rva + size > 2**64:
            raise PEError("Invalid mapped PE read")
        if self.size is not None and rva + size > self.size:
            raise PEError(f"RVA 0x{rva:x} lies outside the mapped image")

    def _raw(self, rva: int, size: int) -> bytes:
        self._bounds(rva, size)
        self.read_bytes += size
        if self.read_bytes > self.MAX_BYTES:
            raise PEError("PE inspection read budget exceeded")
        data = bytearray()
        while len(data) < size:
            count = min(65536, size - len(data))
            chunk = self.read_memory(self.base + rva + len(data), count)
            if len(chunk) != count:
                raise PEError("Short mapped PE read")
            data.extend(chunk)
        return bytes(data)

    def read(self, rva: int, size: int) -> bytes:
        self._bounds(rva, size)
        data = bytearray()
        while len(data) < size:
            pos = rva + len(data)
            start = pos & ~(self.PAGE - 1)
            offset = pos - start
            count = min(size - len(data), self.PAGE - offset)
            if start not in self.pages:
                self.pages[start] = self._raw(start, min(self.PAGE, self.size - start))
            data.extend(self.pages[start][offset:offset + count])
        return bytes(data)

    def string(self, rva: int, *, end: int | None = None) -> str:
        limit = min(self.size, rva + 4096, self.size if end is None else end)
        if not 0 < rva < limit:
            raise PEError("Invalid PE name RVA")
        data = bytearray()
        while rva + len(data) < limit:
            pos = rva + len(data)
            chunk = self.read(pos, min(128, limit - pos, self.PAGE - (pos % self.PAGE)))
            if b"\0" in chunk:
                data.extend(chunk.split(b"\0", 1)[0])
                return data.decode("ascii", errors="replace")
            data.extend(chunk)
        raise PEError("Unterminated PE name")

    def directory(self, index: int) -> tuple[int, int]:
        if index >= self.directory_count:
            return 0, 0
        rva, size = struct.unpack_from("<II", self.optional, self.directory_offset + index * 8)
        if not rva or not size:
            return 0, 0
        self._bounds(rva, size)
        return rva, size

    def exports(self) -> list[Export]:
        rva, size = self.directory(0)
        if not rva:
            return []
        if size < 40:
            raise PEError("Truncated export directory")
        base_ord, nfunc, nnames, func_rva, name_rva, ord_rva = struct.unpack_from(
            "<IIIIII", self.read(rva, 40), 16)
        if nfunc > self.MAX_SYMBOLS or nnames > self.MAX_SYMBOLS:
            raise PEError("Export count exceeds the supported limit")
        if not nfunc:
            if nnames:
                raise PEError("Names listed without export addresses")
            return []
        if not func_rva or (nnames and (not name_rva or not ord_rva)):
            raise PEError("Invalid export table RVA")
        functions = struct.unpack(f"<{nfunc}I", self.read(func_rva, nfunc * 4))
        names = struct.unpack(f"<{nnames}I", self.read(name_rva, nnames * 4)) if nnames else ()
        ordinals = struct.unpack(f"<{nnames}H", self.read(ord_rva, nnames * 2)) if nnames else ()
        aliases: dict[int, list[str]] = {}
        for name, index in zip(names, ordinals):
            if index >= nfunc:
                raise PEError("Export ordinal index exceeds the address table")
            aliases.setdefault(index, []).append(self.string(name))
        exports = []
        for index, function in enumerate(functions):
            if not function:
                continue
            self._bounds(function, 1)
            ordinal = base_ord + index
            forwarded = rva <= function < rva + size
            forwarder = self.string(function, end=rva + size) if forwarded else None
            for name in aliases.get(index, [f"#{ordinal}"]):
                exports.append(Export(name, ordinal, None if forwarded else self.base + function, forwarder))
        return sorted(exports, key=lambda e: (e.name.casefold(), e.ordinal))

    def imports(self) -> list[Import]:
        rva, size = self.directory(1)
        if not rva:
            return []
        imports = []
        for index in range(min(size // 20, self.MAX_IMPORT_DESCRIPTORS)):
            lookup, stamp, chain, name_rva, iat = struct.unpack("<IIIII", self.read(rva + index * 20, 20))
            if not any((lookup, stamp, chain, name_rva, iat)):
                return imports
            if not name_rva or not iat:
                raise PEError("Invalid import descriptor")
            dll = self.string(name_rva)
            for slot in range(self.MAX_SYMBOLS):
                if len(imports) >= self.MAX_SYMBOLS:
                    raise PEError("Import count exceeds the supported limit")
                width = self.architecture.pointer_size
                iat_rva = iat + slot * width
                value = int.from_bytes(self.read(iat_rva, width), "little")
                original = int.from_bytes(self.read((lookup or iat) + slot * width, width), "little")
                if not original:
                    break
                ordinal = None
                ordinal_bit = 1 << (self.architecture.bits - 1)
                if original & ordinal_bit and (lookup or (original & ~(ordinal_bit | 0xffff)) == 0):
                    ordinal = original & 0xffff
                    name = f"#{ordinal}"
                elif original < self.size and original:
                    name = self.string(original + 2)
                elif not lookup:
                    name = f"IAT[{slot}] (name unavailable)"
                else:
                    raise PEError("Invalid import name RVA")
                # Preserve the exact IAT value, but only offer a navigation
                # target when it is not an unresolved RVA/ordinal thunk.
                known_bound = (value != original if lookup else original >= self.size and ordinal is None)
                target = value if known_bound and self.size <= value < 1 << (63 if width == 8 else 32) else None
                imports.append(Import(dll, name, ordinal, self.base + iat_rva, value, target))
            else:
                raise PEError("Unterminated import thunk table")
        raise PEError("Unterminated import descriptor table")


def inspect_module(client: RspClient, module: Module) -> dict:
    image = PEImage(client.read_memory, module.base)
    data = {"module": module, "exports": [], "imports": [], "errors": {}}
    for key, read in (("exports", image.exports), ("imports", image.imports)):
        try:
            data[key] = read()
        except (RspError, PEError) as exc:
            data["errors"][key] = str(exc)
    return data
