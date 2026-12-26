import socket
import threading
import unittest

from sogen_dbg.rsp import RspClient, RspError, decode_payload, frame, xml_registers


class FakeRsp:
    """ACK-mode x64 RSP fixture; never executes native or guest programs."""
    def __init__(self, port=0):
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", port))
        self.listener.listen(1)
        self.port = self.listener.getsockname()[1]
        self.registers = [0] * 24
        self.registers[7] = 0x2000
        self.registers[16] = 0x1000
        self.breakpoints = set()
        self.memory = bytearray(0x4000)
        # A call at the first instruction, followed by a nop and ret.
        self.memory[0x1000:0x1007] = b"\xe8\x10\x00\x00\x00\x90\xc3"
        self.connection = None
        self.hold_continue = False
        self.ignore_interrupt = False
        self.resumed = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def close(self):
        if self.connection:
            self.connection.close()
        self.listener.close()
        self.thread.join(timeout=2)

    def run(self):
        try:
            conn, _ = self.listener.accept()
            self.connection = conn
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            with conn:
                reader = conn.makefile("rb")
                while True:
                    c = reader.read(1)
                    if not c:
                        break
                    if c != b"$":
                        continue
                    data = bytearray()
                    while (c := reader.read(1)) != b"#":
                        if not c:
                            return
                        data.extend(c)
                    checksum = reader.read(2)
                    assert checksum == f"{sum(data) & 255:02x}".encode()
                    conn.sendall(b"+")
                    if data == b"c" and self.hold_continue:
                        self.resumed.set()
                        if reader.read(1) != b"\x03":
                            return
                        if self.ignore_interrupt:
                            # Simulate an unresponsive stub until the client closes.
                            reader.read(1)
                            return
                        reply = "T02"
                    else:
                        reply = self.reply(data.decode())
                    raw = reply.encode() if isinstance(reply, str) else reply
                    encoded = bytearray()
                    for byte in raw:
                        if byte in b"$#}*":
                            encoded.extend((125, byte ^ 32))
                        else:
                            encoded.append(byte)
                    conn.sendall(frame(bytes(encoded)))
        except OSError:
            return

    def reply(self, cmd):
        if cmd == "qSupported":
            return "PacketSize=1000"
        if cmd == "?":
            return "T05"
        if cmd == "g":
            return "".join(n.to_bytes(8 if i < 17 else 4, "little").hex()
                           for i, n in enumerate(self.registers))
        if cmd.startswith("P"):
            reg, value = cmd[1:].split("=")
            self.registers[int(reg, 16)] = int.from_bytes(bytes.fromhex(value), "little")
            return "OK"
        if cmd.startswith("m"):
            address, size = (int(x, 16) for x in cmd[1:].split(","))
            if address + size > len(self.memory):
                return "E01"
            return self.memory[address:address+size].hex()
        if cmd.startswith("M"):
            header, data = cmd[1:].split(":")
            address, size = (int(x, 16) for x in header.split(","))
            self.memory[address:address+size] = bytes.fromhex(data)
            return "OK"
        if cmd.startswith(("Z0,", "z0,")):
            address = int(cmd.split(",")[1], 16)
            if cmd.startswith("Z"):
                self.breakpoints.add(address)
            else:
                self.breakpoints.discard(address)
            return "OK"
        if cmd == "s":
            pc = self.registers[16]
            self.registers[16] = pc + (5 if self.memory[pc] == 0xe8 else 1)
            return "T05"
        if cmd == "c":
            self.registers[16] = min(self.breakpoints or {self.registers[16]+1})
            return "T05"
        return ""


class RspTests(unittest.TestCase):
    def test_packet_and_rle(self):
        self.assertEqual(frame(b"g"), b"$g#67")
        self.assertEqual(decode_payload(b"0* "), b"0000")
        self.assertEqual(decode_payload(b"}\x03"), b"#")
        with self.assertRaises(RspError):
            decode_payload(b"}")

    def test_xml_registers(self):
        docs = {
            "target.xml": b'<target xmlns:xi="http://www.w3.org/2001/XInclude"><architecture>i386:x86-64</architecture><xi:include href="core.xml"/></target>',
            "core.xml": b'<feature><reg name="rax" bitsize="64" regnum="0"/><reg name="rsp" bitsize="64" regnum="7"/><reg name="rip" bitsize="64" regnum="16"/></feature>',
        }
        regs = xml_registers(docs.__getitem__)
        self.assertEqual((regs[2].name, regs[2].number, regs[2].offset), ("rip", 16, 16))

    def test_xml_registers_sogen_dtd_namespace(self):
        docs = {
            "target.xml": b'<?xml version="1.0"?><!DOCTYPE target SYSTEM "gdb-target.dtd"><target><architecture>i386:x86-64</architecture><xi:include href="core.xml"/><xi:include href="segments.xml"/></target>',
            "core.xml": b'<feature><reg name="rax" bitsize="64"/><reg name="rsp" bitsize="64" regnum="7"/><reg name="rip" bitsize="64" regnum="16"/></feature>',
            "segments.xml": b'<feature><reg name="fs_base" bitsize="64"/></feature>',
        }
        regs = xml_registers(docs.__getitem__)
        self.assertEqual([(r.name, r.number, r.offset) for r in regs],
                         [("rax", 0, 0), ("rsp", 7, 8), ("rip", 16, 16), ("fs_base", 17, 24)])
        docs["target.xml"] = b"<target><bad:include/></target>"
        with self.assertRaises(RspError):
            xml_registers(docs.__getitem__)

    def test_roundtrip(self):
        server = FakeRsp()
        client = RspClient.connect(server.port)
        try:
            self.assertEqual(client.registers()["rip"], 0x1000)
            self.assertEqual(client.read_memory(0x1000, 2), b"\xe8\x10")
            client.write_memory(0x3000, b"test")
            self.assertEqual(client.read_memory(0x3000, 4), b"test")
            client.set_register("rax", 0x1337)
            self.assertEqual(client.registers()["rax"], 0x1337)
            client.breakpoint(0x1005, True)
            self.assertEqual(client.request("c", resume=True), "T05")
            self.assertEqual(client.registers()["rip"], 0x1005)
            client.breakpoint(0x1005, False)
            with self.assertRaises(RspError):
                client.read_memory(0x5000, 8)
        finally:
            client.close()
            server.close()

    def test_interrupt(self):
        server = FakeRsp()
        server.hold_continue = True
        client = RspClient.connect(server.port)
        result = []
        run = threading.Thread(target=lambda: result.append(client.request("c", resume=True)))
        try:
            run.start()
            self.assertTrue(server.resumed.wait(2))
            self.assertTrue(client.interrupt())
            run.join(timeout=2)
            self.assertEqual(result, ["T02"])
            self.assertFalse(client.interrupt())
        finally:
            client.close()
            server.close()
