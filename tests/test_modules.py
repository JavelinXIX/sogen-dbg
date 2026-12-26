"""Synthetic mapped PE fixtures; no real binary or malware is executed."""
import struct
import unittest

from sogen_dbg.modules import PEError, PEImage, inspect_module, loaded_modules
from sogen_dbg.rsp import RspClient, RspError
from sogen_dbg.session import DebugSession
from test_rsp import FakeRsp


EXE_BASE = 0x4000
DLL_BASE = 0x8000
NATIVE_BASE = 0xc000


def pe_image(*, exports=False, imports=False):
    image = bytearray(0x4000)
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 0x3c, 0x80)
    image[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<H", image, 0x84, 0x8664)
    struct.pack_into("<H", image, 0x94, 0xf0)
    opt = 0x98
    struct.pack_into("<H", image, opt, 0x20b)
    struct.pack_into("<I", image, opt + 56, len(image))
    struct.pack_into("<I", image, opt + 108, 16)

    def name(rva, value):
        image[rva:rva+len(value)+1] = value + b"\0"

    if exports:
        struct.pack_into("<II", image, opt + 112, 0x1000, 0x300)
        struct.pack_into("<IIIIII", image, 0x1010,
                         1, 4, 3, 0x1050, 0x1070, 0x1080)
        struct.pack_into("<4I", image, 0x1050, 0x2000, 0x1100, 0x2010, 0x2020)
        struct.pack_into("<3I", image, 0x1070, 0x1150, 0x1160, 0x1170)
        struct.pack_into("<3H", image, 0x1080, 0, 1, 0)
        name(0x1100, b"ntdll.RtlTest")
        name(0x1150, b"ExampleApi")
        name(0x1160, b"ForwardedApi")
        name(0x1170, b"AliasApi")
        for rva in (0x2000, 0x2010, 0x2020):
            image[rva:rva+2] = b"\x90\xc3"

    if imports:
        struct.pack_into("<II", image, opt + 120, 0x1800, 40)
        struct.pack_into("<5I", image, 0x1800, 0x1900, 0, 0, 0x1850, 0x1a00)
        name(0x1850, b"example.dll")
        struct.pack_into("<3Q", image, 0x1900, 0x1b00, (1 << 63) | 3, 0)
        struct.pack_into("<3Q", image, 0x1a00, DLL_BASE + 0x2000, DLL_BASE + 0x2010, 0)
        struct.pack_into("<H", image, 0x1b00, 0)
        name(0x1b02, b"ExampleApi")
    return image


class FakeModulesRsp(FakeRsp):
    def __init__(self):
        super().__init__()
        self.memory.extend(b"\0" * (0x10000 - len(self.memory)))
        self.memory[EXE_BASE:EXE_BASE+0x4000] = pe_image(imports=True)
        self.memory[DLL_BASE:DLL_BASE+0x4000] = pe_image(exports=True)
        self.memory[NATIVE_BASE:NATIVE_BASE+0x4000] = pe_image()
        self.library_queries = 0
        self.include_native = True

    def reply(self, cmd):
        if cmd == "qSupported":
            return "PacketSize=1000;qXfer:libraries:read+;qXfer:exec-file:read+"
        if cmd.startswith("qXfer:"):
            key = cmd.split(":")[1]
            offset, length = (int(x, 16) for x in cmd.rsplit(":", 1)[1].split(","))
            if key == "libraries":
                self.library_queries += int(offset == 0)
                native = ('<library name="C:/windows/system32/ntdll.dll">'
                          '<segment address="0xd000"/></library>' if self.include_native else "")
                data = ('<library-list version="1.0">'
                        '<library name="C:/解析/hello.exe"><segment address="0x5000"/></library>'
                        '<library name="C:/windows/example.dll"><segment address="0x9000"/></library>'
                        + native + '</library-list>').encode()
            elif key == "exec-file":
                data = "C:/解析/hello.exe".encode()
            else:
                return ""
            # Split on arbitrary byte boundaries, including a UTF-8 character.
            chunk = data[offset:offset + min(length, 23)]
            return (b"l" if offset + len(chunk) >= len(data) else b"m") + chunk
        return super().reply(cmd)


class ModuleTests(unittest.TestCase):
    def test_loaded_images_and_apis(self):
        server = FakeModulesRsp()
        session = DebugSession()
        try:
            session.attach(server.port)
            state = session.inspect()["module_state"]
            mods = state["items"]
            self.assertEqual([(m.name, m.base, m.executable) for m in mods],
                             [("hello.exe", EXE_BASE, True),
                              ("example.dll", DLL_BASE, False),
                              ("ntdll.dll", NATIVE_BASE, False)])
            self.assertIn("解析", mods[0].path)
            exe = session.module_apis(mods[0])
            self.assertEqual(exe["exports"], [])
            imported = exe["imports"]
            self.assertEqual([i.name for i in imported], ["ExampleApi", "#3"])
            self.assertEqual(imported[0].target, DLL_BASE + 0x2000)
            self.assertEqual(imported[0].iat_address, EXE_BASE + 0x1a00)
            dll = session.module_apis(mods[1])
            exports = {e.name: e for e in dll["exports"]}
            self.assertEqual(exports["ExampleApi"].address, DLL_BASE + 0x2000)
            self.assertEqual(exports["AliasApi"].address, exports["ExampleApi"].address)
            self.assertEqual(exports["#3"].ordinal, 3)
            self.assertEqual(exports["ForwardedApi"].forwarder, "ntdll.RtlTest")
            self.assertIsNone(exports["ForwardedApi"].address)
            self.assertFalse(dll["errors"])
            self.assertEqual(server.library_queries, 1)
            self.assertEqual(session.modules()["revision"], state["revision"])
            server.include_native = False
            session.run("step")
            refreshed = session.inspect()["module_state"]
            self.assertNotEqual(refreshed["revision"], state["revision"])
            self.assertEqual(len(refreshed["items"]), 2)
            with self.assertRaises(RspError):
                session.module_apis(mods[2])
        finally:
            session.disconnect()
            server.close()

    def test_malformed_export_and_unresolved_import(self):
        image = pe_image(exports=True, imports=True)
        struct.pack_into("<I", image, 0x1014, 0xffffffff)
        struct.pack_into("<Q", image, 0x1a00, 0x1b00)  # still unbound
        pe = PEImage(lambda address, size: bytes(image[address:address+size]), 0)
        with self.assertRaises(PEError):
            pe.exports()
        self.assertIsNone(pe.imports()[0].target)

    def test_unsupported_library_protocol(self):
        server = FakeRsp()
        client = RspClient.connect(server.port)
        try:
            with self.assertRaises(RspError):
                loaded_modules(client)
        finally:
            client.close()
            server.close()
