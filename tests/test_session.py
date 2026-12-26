import struct
import tempfile
from pathlib import Path
import unittest

from sogen_dbg.session import DebugSession, address_value, disassemble, guest_executable
from test_rsp import FakeRsp


class SessionTests(unittest.TestCase):
    def test_disassembly_and_input(self):
        self.assertTrue(disassemble(b"\xe8\x00\x00\x00\x00", 0x1000)[0].call)
        self.assertEqual(address_value("0x140001000"), 0x140001000)
        with self.assertRaises(ValueError):
            address_value("-1")

    def test_launch_path_validation(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "api-set.bin").touch()
            path = root / "filesys/c/hello.exe"
            path.parent.mkdir(parents=True)
            header = bytearray(128)
            header[:2] = b"MZ"
            struct.pack_into("<I", header, 60, 64)
            header[64:68] = b"PE\0\0"
            struct.pack_into("<H", header, 68, 0x8664)
            struct.pack_into("<H", header, 88, 0x20b)
            path.write_bytes(header)
            self.assertEqual(guest_executable(root, path), "c:/hello.exe")
            (root / "api-set.bin").unlink()
            with self.assertRaisesRegex(ValueError, "apisetschema.dll"):
                guest_executable(root, path)
            schema = root / "filesys/c/windows/system32/apisetschema.dll"
            schema.parent.mkdir(parents=True)
            schema.touch()
            self.assertEqual(guest_executable(root, path), "c:/hello.exe")
            with self.assertRaises(ValueError):
                guest_executable(root, root / "outside.exe")
            header[68:70] = b"\x4c\x01"
            path.write_bytes(header)
            with self.assertRaises(ValueError):
                guest_executable(root, path)

    def test_step_over_preserves_existing_target_and_reports_early_stop(self):
        server = FakeRsp()
        session = DebugSession()
        try:
            session.attach(server.port)
            session.set_breakpoint(0x1005, True)
            session.run("over")
            self.assertEqual(session.last_execution["target"], 0x1005)
            self.assertTrue(session.last_execution["completed"])
            self.assertEqual(server.breakpoints, {0x1005})
            session.set_breakpoint(0x1005, False)
            server.registers[16] = 0x1000
            session.set_breakpoint(0x1002, True)
            session.run("over")
            self.assertFalse(session.last_execution["completed"])
            self.assertEqual(server.breakpoints, {0x1002})
        finally:
            session.disconnect()
            server.close()

    def test_pause_before_execution_packet(self):
        server = FakeRsp()
        session = DebugSession()
        try:
            session.attach(server.port)
            session.begin_execution()
            self.assertTrue(session.pause())
            self.assertEqual(session.run("over", prepared=True), "T05")
            self.assertEqual(session.registers()["rip"], 0x1000)
            self.assertTrue(session.last_execution["pause_requested"])
            self.assertFalse(session.last_execution["completed"])
            self.assertEqual(server.breakpoints, set())
            self.assertFalse(session.pause())
        finally:
            session.disconnect()
            server.close()

    def test_session(self):
        server = FakeRsp()
        session = DebugSession()
        try:
            session.attach(server.port)
            view = session.inspect()
            self.assertEqual(view["registers"]["rip"], 0x1000)
            self.assertEqual(view["code"][0].mnemonic, "call")
            self.assertEqual(len(view["stack"]), 128)
            session.toggle_breakpoint(0x1000)
            session.run("over")
            self.assertEqual(session.inspect()["registers"]["rip"], 0x1005)
            self.assertEqual(server.breakpoints, {0x1000})
            session.toggle_breakpoint(0x1000)
            session.run("step")
            self.assertEqual(session.inspect()["registers"]["rip"], 0x1006)
        finally:
            session.disconnect()
            server.close()
