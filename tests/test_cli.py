"""Headless subprocess integration tests using only benign synthetic RSP fixtures."""
import json
import os
import select
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from test_modules import FakeModulesRsp, DLL_BASE, pe_image
from test_rsp import FakeRsp


def cli_args(*args):
    return [sys.executable, "-m", "sogen_dbg.cli", *args]


def parse_output(completed):
    return [json.loads(line) for line in completed.stdout.splitlines()]


class CliTests(unittest.TestCase):
    def test_describe_without_connection(self):
        completed = subprocess.run(cli_args("--describe"), text=True, capture_output=True, timeout=5)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        schema = json.loads(completed.stdout)
        self.assertEqual(schema["protocol_version"], 1)
        operations = {item["op"] for item in schema["operations"]}
        self.assertIn("breakpoint_add", operations)
        self.assertIn("apis", operations)
        self.assertIn("run", operations)

    def test_launch_and_cleanup_with_mock_analyzer(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "root"
            sample = root / "filesys/c/hello.exe"
            sample.parent.mkdir(parents=True)
            (root / "api-set.bin").touch()
            sample.write_bytes(pe_image())
            analyzer = Path(folder) / "mock-analyzer"
            pidfile = Path(folder) / "pid"
            analyzer.write_text(
                f"#!{sys.executable}\n"
                "import os, sys\n"
                f"sys.path.insert(0, {str(Path(__file__).resolve().parent)!r})\n"
                "from test_rsp import FakeRsp\n"
                "assert sys.argv[-1] == 'c:/hello.exe'\n"
                "assert sys.argv[sys.argv.index('--bind')+1] == '127.0.0.1'\n"
                f"open({str(pidfile)!r}, 'w').write(str(os.getpid()))\n"
                "server = FakeRsp(int(sys.argv[sys.argv.index('--port')+1]))\n"
                "server.thread.join()\n"
                "server.close()\n",
                encoding="utf-8",
            )
            analyzer.chmod(0o700)
            completed = subprocess.run(
                cli_args("--analyzer", str(analyzer), "--root", str(root), "--exe", str(sample),
                         "--request", '{"op":"status"}', "--request", '{"op":"quit"}'),
                text=True, capture_output=True, timeout=20)
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            self.assertEqual(parse_output(completed)[0]["result"]["rip"], "0x1000")
            pid = int(pidfile.read_text())
            with self.assertRaises(ProcessLookupError):
                os.kill(pid, 0)

    def test_persistent_requests(self):
        server = FakeModulesRsp()
        requests = [
            {"id": "start", "op": "status"},
            {"id": 1, "op": "modules"},
            {"id": 2, "op": "apis", "module": "hello.exe"},
            {"id": 3, "op": "apis", "module": hex(DLL_BASE)},
            {"id": 4, "op": "breakpoint_add", "address": "0x1005"},
            {"id": 5, "op": "breakpoint_add", "address": 0x1005},
            {"id": 6, "op": "breakpoints"},
            {"id": 7, "op": "run", "timeout_ms": 2000},
            {"id": 8, "op": "set_register", "name": "rax", "value": "0xfedcba9876543210"},
            {"id": 9, "op": "registers"},
            {"id": 10, "op": "write_memory", "address": "0x3000", "data": "DE AD BE EF"},
            {"id": 11, "op": "read_memory", "address": "0x3000", "size": 4},
            {"id": 12, "op": "disassemble", "address": "0x1000", "size": 7},
            {"id": 13, "op": "context"},
            {"id": 14, "op": "breakpoint_remove", "address": "0x1005"},
            {"id": 15, "op": "breakpoint_remove", "address": "0x1005"},
            {"id": 16, "op": "step"},
            {"id": 17, "op": "quit"},
        ]
        try:
            completed = subprocess.run(cli_args("--connect", str(server.port)),
                                       input="\n".join(map(json.dumps, requests)) + "\n",
                                       text=True, capture_output=True, timeout=15)
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            replies = parse_output(completed)
            self.assertEqual([r["id"] for r in replies], [r["id"] for r in requests])
            self.assertTrue(all(r["ok"] for r in replies), replies)
            results = {r["id"]: r["result"] for r in replies}
            self.assertEqual(results["start"]["rip"], "0x1000")
            self.assertTrue(results[1]["available"])
            self.assertEqual(len(results[1]["modules"]), 3)
            self.assertEqual(results[2]["imports"][0]["target"], hex(DLL_BASE + 0x2000))
            self.assertTrue(any(e["name"] == "ExampleApi" for e in results[3]["exports"]))
            self.assertTrue(results[4]["changed"])
            self.assertFalse(results[5]["changed"])
            self.assertEqual(results[6]["addresses"], ["0x1005"])
            self.assertEqual(results[7]["rip"], "0x1005")
            self.assertFalse(results[7]["timed_out"])
            self.assertEqual(results[9]["registers"]["rax"], "0xfedcba9876543210")
            self.assertEqual(results[11]["data"], "deadbeef")
            self.assertEqual(results[12]["instructions"][0]["mnemonic"], "call")
            self.assertEqual(results[13]["stack_address"], "0x2000")
            self.assertTrue(results[14]["changed"])
            self.assertFalse(results[15]["changed"])
            self.assertEqual(results[16]["rip"], "0x1006")
            self.assertEqual(server.breakpoints, set())
        finally:
            server.close()

    def test_script_fail_fast_and_invalid_input(self):
        server = FakeRsp()
        try:
            with tempfile.TemporaryDirectory() as folder:
                script = Path(folder) / "requests.jsonl"
                script.write_text(
                    '{"id":1,"op":"read_memory","address":true,"size":1}\n'
                    '{"id":2,"op":"status"}\n', encoding="utf-8")
                completed = subprocess.run(
                    cli_args("--connect", str(server.port), "--script", str(script), "--fail-fast"),
                    text=True, capture_output=True, timeout=10)
            self.assertEqual(completed.returncode, 1)
            replies = parse_output(completed)
            self.assertEqual(len(replies), 1)
            self.assertEqual(replies[0]["id"], 1)
            self.assertEqual(replies[0]["error"]["code"], "invalid_request")
        finally:
            server.close()

    def test_repeat_requests_and_continue_after_error(self):
        server = FakeRsp()
        try:
            completed = subprocess.run(
                cli_args("--connect", str(server.port),
                         "--request", '{"id":1,"op":"disassemble","bogus":1}',
                         "--request", '{"id":2,"op":"step_over"}',
                         "--request", '{"id":3,"op":"status"}'),
                text=True, capture_output=True, timeout=10)
            self.assertEqual(completed.returncode, 1)
            replies = parse_output(completed)
            self.assertFalse(replies[0]["ok"])
            self.assertTrue(replies[1]["ok"], replies)
            self.assertEqual(replies[2]["result"]["rip"], "0x1005")
        finally:
            server.close()

    def test_timeout_interrupt(self):
        server = FakeRsp()
        server.hold_continue = True
        try:
            completed = subprocess.run(
                cli_args("--connect", str(server.port),
                         "--request", '{"id":1,"op":"run","timeout_ms":100}',
                         "--request", '{"id":2,"op":"status"}'),
                text=True, capture_output=True, timeout=10)
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            first, second = parse_output(completed)
            self.assertTrue(first["result"]["timed_out"])
            self.assertEqual(first["result"]["stop_reason"], "T02")
            self.assertTrue(second["result"]["connected"])
        finally:
            server.close()

    def test_timeout_disconnects_unresponsive_stub(self):
        server = FakeRsp()
        server.hold_continue = True
        server.ignore_interrupt = True
        try:
            completed = subprocess.run(
                cli_args("--connect", str(server.port),
                         "--request", '{"id":1,"op":"run","timeout_ms":100}',
                         "--request", '{"id":2,"op":"status"}'),
                text=True, capture_output=True, timeout=10)
            self.assertEqual(completed.returncode, 1, completed.stdout + completed.stderr)
            first, second = parse_output(completed)
            self.assertEqual(first["error"]["code"], "execution_timeout")
            self.assertFalse(second["result"]["connected"])
        finally:
            server.close()

    def test_async_pause_and_wait(self):
        server = FakeRsp()
        server.hold_continue = True
        process = subprocess.Popen(cli_args("--connect", str(server.port)),
                                   text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE)
        try:
            def req(op, **kwargs):
                process.stdin.write(json.dumps({"op": op, **kwargs}) + "\n")
                process.stdin.flush()
                self.assertTrue(select.select([process.stdout], [], [], 6)[0], op)
                return json.loads(process.stdout.readline())

            self.assertTrue(req("run_async")["result"]["running"])
            self.assertTrue(server.resumed.wait(2))
            self.assertTrue(req("status")["result"]["running"])
            self.assertTrue(req("wait", timeout_ms=0)["result"]["running"])
            self.assertFalse(req("registers")["ok"])  # No RSP traffic while running.
            paused = req("pause")["result"]
            self.assertTrue(paused["pause_requested"])
            self.assertFalse(paused["running"])
            self.assertEqual(paused["stop_reason"], "T02")
            self.assertTrue(req("registers")["ok"])
            self.assertFalse(req("pause")["result"]["pause_requested"])
            self.assertTrue(req("quit")["ok"])
            self.assertEqual(process.wait(timeout=5), 1)  # Expected rejected read above.
        finally:
            if process.poll() is None:
                process.kill()
            process.communicate(timeout=5)
            server.close()

    def test_async_immediate_pause(self):
        server = FakeRsp()
        server.hold_continue = True
        try:
            completed = subprocess.run(cli_args("--connect", str(server.port),
                         "--request", '{"op":"run_async"}',
                         "--request", '{"op":"pause"}',
                         "--request", '{"op":"status"}'),
                         text=True, capture_output=True, timeout=10)
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            replies = parse_output(completed)
            self.assertTrue(replies[1]["result"]["pause_requested"])
            self.assertFalse(replies[2]["result"]["running"])
        finally:
            server.close()

    def test_interactive_process_stream(self):
        server = FakeRsp()
        try:
            process = subprocess.Popen(cli_args("--connect", str(server.port)),
                                       text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE)
            try:
                # Feed commands one at a time and consume each reply before the next.
                for op in ("status", "step", "status", "quit"):
                    process.stdin.write(json.dumps({"id": op, "op": op}) + "\n")
                    process.stdin.flush()
                    self.assertTrue(select.select([process.stdout], [], [], 5)[0],
                                    f"Timed out awaiting {op} response")
                    reply = json.loads(process.stdout.readline())
                    self.assertEqual(reply["id"], op)
                    self.assertTrue(reply["ok"], reply)
                self.assertEqual(process.wait(timeout=5), 0)
            finally:
                if process.poll() is None:
                    process.kill()
                process.communicate(timeout=5)
        finally:
            server.close()

