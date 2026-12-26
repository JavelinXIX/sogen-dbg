"""Real Sogen integration; execute only the two locally built benign PE fixtures."""
import json
import os
from pathlib import Path
import select
import shutil
import subprocess
import sys
import tempfile
import time

import pytest

EXE = "sogen_dbg_fixture.exe"
DLL = "sogen_dbg_fixture.dll"
REQUIRED = ("SOGEN_ANALYZER", "SOGEN_ROOT", "SOGEN_FIXTURES")


class LiveCli:
    def __init__(self, analyzer, root, exe, stderr):
        self.process = subprocess.Popen(
            [sys.executable, "-m", "sogen_dbg.cli", "--analyzer", str(analyzer),
             "--root", str(root), "--exe", str(exe)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr,
            text=True, bufsize=1,
        )
        self.counter = 0

    def call(self, op, **kwargs):
        self.counter += 1
        request = {"id": self.counter, "op": op, **kwargs}
        self.process.stdin.write(json.dumps(request) + "\n")
        self.process.stdin.flush()
        assert select.select([self.process.stdout], [], [], 60)[0], f"Timed out: {request}"
        line = self.process.stdout.readline()
        assert line, f"CLI stopped before responding: {request}"
        reply = json.loads(line)
        assert reply["id"] == self.counter and reply["ok"], (request, reply)
        result = reply["result"]
        if op in {"status", "run", "step", "step_over", "step_out", "run_async", "pause", "wait", "breakpoint_add", "breakpoint_remove"}:
            print(f"{op}: {result}", flush=True)
        return result

    def close(self):
        if self.process.stdin and not self.process.stdin.closed:
            self.process.stdin.close()  # CLI's finally block terminates its owned analyzer.
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=5)
        if self.process.stdout:
            self.process.stdout.close()

    def reach(self, address=None):
        """Sogen may stop on library load/unload in addition to user breakpoints."""
        deadline = time.monotonic() + 150
        for _ in range(128):
            assert time.monotonic() < deadline, f"Deadline reaching {address}"
            state = self.call("status")
            if address is None and state["exited"]:
                return state
            assert not state["exited"], f"Exited before breakpoint {address}: {state}"
            if address is not None and state["ip"] == address:
                return state
            state = self.call("run", timeout_ms=15_000)
            assert not state["timed_out"], state
        pytest.fail(f"Too many unexpected stops reaching {address}")


def export_address(api, name):
    matches = [e for e in api["exports"] if e["name"] == name]
    assert len(matches) == 1 and matches[0]["address"] and not matches[0]["forwarder"], (name, api)
    return matches[0]["address"]


def read_u64(cli, address):
    data = cli.call("read_memory", address=address, size=8)["data"]
    return int.from_bytes(bytes.fromhex(data), "little")


@pytest.mark.skipif(not any(os.environ.get(v) for v in REQUIRED),
                    reason="Real Sogen requires SOGEN_ANALYZER, SOGEN_ROOT and SOGEN_FIXTURES")
def test_real_sogen_exe_dll_debugging():
    assert all(os.environ.get(v) for v in REQUIRED), f"Set all of {REQUIRED}"
    bits = 32 if os.environ.get("SOGEN_TEST_ARCH", "x64") == "x86" else 64
    ip, sp, ax = ("eip", "esp", "eax") if bits == 32 else ("rip", "rsp", "rax")
    width = bits // 8
    analyzer, root, fixture_dir = (Path(os.environ[v]).resolve() for v in REQUIRED)
    assert analyzer.is_file() and os.access(analyzer, os.X_OK), analyzer
    assert (root / "filesys/c/windows/system32/apisetschema.dll").is_file(), root
    assert (root / "filesys/c").is_dir(), root
    assert all((fixture_dir / name).is_file() for name in (EXE, DLL)), fixture_dir

    # The supplied root must be disposable and isolated; only copy our own PE
    # fixtures into a temporary guest directory. Never use a user sample.
    with tempfile.TemporaryDirectory(prefix="sogen-dbg-live-", dir=root / "filesys/c") as work, \
            tempfile.TemporaryFile(mode="w+") as stderr:
        for name in (EXE, DLL):
            shutil.copy2(fixture_dir / name, Path(work) / name)
        cli = LiveCli(analyzer, root, Path(work) / EXE, stderr)
        try:
            initial = cli.call("status")
            assert initial["connected"] and not initial["exited"] and initial["ip"]
            assert initial["bits"] == bits and initial["architecture"] == ("x86" if bits == 32 else "x64")
            modules = cli.call("modules")
            assert modules["available"], modules
            assert any(m["name"].lower() == EXE for m in modules["modules"]), modules
            exe_api = cli.call("apis", module=EXE)
            entry = export_address(exe_api, "fixture_entry")
            marker = export_address(exe_api, "fixture_marker")
            result_address = export_address(exe_api, "fixture_result")
            gate = export_address(exe_api, "fixture_gate")
            spin = export_address(exe_api, "fixture_spin")
            assert cli.call("breakpoint_add", address=entry)["changed"]
            assert not cli.call("breakpoint_add", address=entry)["changed"]
            cli.reach(entry)
            assert cli.call("breakpoint_remove", address=entry)["changed"]
            assert not cli.call("breakpoint_remove", address=entry)["changed"]

            modules = cli.call("modules", refresh=True)
            assert modules["available"], modules
            names = {m["name"].lower() for m in modules["modules"]}
            assert {EXE, DLL, "ntdll.dll"} <= names, names
            print(f"Loaded modules: {sorted(names)}", flush=True)
            dll_api = cli.call("apis", module=DLL)
            add = export_address(dll_api, "fixture_add")
            exe_api = cli.call("apis", module=EXE)
            imports = [i for i in exe_api["imports"]
                       if i["dll"].lower() == DLL and i["name"] == "fixture_add"]
            assert len(imports) == 1 and imports[0]["target"] == add, (imports, dll_api)
            print(f"Resolved IAT target: {imports[0]}", flush=True)
            assert read_u64(cli, result_address) == 0xfeedface
            # Real register/memory reads and writes on this known fixture only.
            regs = cli.call("registers")["registers"]
            assert regs[ip] == entry
            assert cli.call("set_register", name=ax, value="0x123456")["value"] == "0x123456"
            cli.call("set_register", name=ax, value=regs[ax])
            cli.call("write_memory", address=result_address, data="1122334455667788")
            assert read_u64(cli, result_address) == 0x8877665544332211
            cli.call("write_memory", address=result_address, data=(0xfeedface).to_bytes(8, "little").hex())

            # First DLL call: stop on the call instruction itself and Step Over.
            entry_code = cli.call("disassemble", address=entry, size=128)["instructions"]
            first_call = next(i for i in entry_code if i["is_call"])
            call_address = first_call["address"]
            fallthrough = hex(int(call_address, 16) + len(bytes.fromhex(first_call["bytes"])))
            assert cli.call("breakpoint_add", address=call_address)["changed"]
            cli.reach(call_address)
            before_over = cli.call("registers")["registers"]
            over = cli.call("step_over", timeout_ms=15_000)
            assert over["execution"]["completed"] and over["ip"] == fallthrough, over
            assert cli.call("registers")["registers"][sp] == before_over[sp]
            assert cli.call("registers")["registers"][ax] == "0x1118"
            assert cli.call("breakpoints")["addresses"] == [call_address]
            assert cli.call("breakpoint_remove", address=call_address)["changed"]
            print("Step Over completed at exact fallthrough; user breakpoint preserved", flush=True)

            # Second DLL call: stop at the export and Step Out from its body.
            assert cli.call("breakpoint_add", address=add)["changed"]
            assert cli.call("breakpoint_add", address=marker)["changed"]
            cli.reach(add)
            if bits == 64:
                assert cli.call("registers")["registers"]["rcx"] == "0x1234"
            else:
                esp = int(cli.call("registers")["registers"][sp], 16)
                assert read_u64(cli, hex(esp + 4)) == 0x1234
            code = cli.call("disassemble", address=add, size=32)["instructions"]
            assert code and code[0]["address"] == add and code[0]["bytes"], code
            assert cli.call("breakpoint_remove", address=add)["changed"]
            entry_rsp = int(cli.call("registers")["registers"][sp], 16)
            return_address = hex(int.from_bytes(bytes.fromhex(cli.call("read_memory", address=hex(entry_rsp), size=width)["data"]), "little"))
            # Ensure the callee actually allocates stack before Step Out.
            for step_index in range(10):
                stepped = cli.call("step", timeout_ms=15_000)
                assert not stepped["timed_out"] and not stepped["exited"] and stepped["ip"] != add, stepped
                if step_index >= 2 and int(cli.call("registers")["registers"][sp], 16) <= entry_rsp - 32:
                    break
            else:
                pytest.fail("fixture_add did not allocate a stack frame")
            out = cli.call("step_out", timeout_ms=15_000)
            assert out["execution"]["completed"] and out["ip"] == return_address, out
            assert int(cli.call("registers")["registers"][sp], 16) == entry_rsp + width
            assert cli.call("registers")["registers"][ax] == "0x123b"
            assert cli.call("breakpoints")["addresses"] == [marker]
            print("Step Out recovered caller IP/SP from a nonempty stack frame", flush=True)
            cli.reach(marker)
            assert read_u64(cli, result_address) == 0x123b
            print("DLL result verified: 0x123b", flush=True)
            assert cli.call("breakpoint_remove", address=marker)["changed"]
            assert cli.call("breakpoints")["addresses"] == []
            assert cli.call("breakpoint_add", address=spin)["changed"]
            cli.reach(spin)
            assert cli.call("breakpoint_remove", address=spin)["changed"]
            assert read_u64(cli, gate) == 0
            started = cli.call("run_async", timeout_ms=15_000)
            assert started["running"]
            # Let the real CPU engine enter the volatile busy loop. The gate
            # prevents normal completion even on a very fast runner.
            time.sleep(0.25)
            assert cli.call("status")["running"]
            paused = cli.call("pause")
            assert paused["pause_requested"] and not paused["running"], paused
            assert not paused["exited"] and not paused["timed_out"], paused
            assert paused["execution"]["pause_requested"] and paused["ip"], paused
            assert int(spin, 16) <= int(paused["ip"], 16) < int(spin, 16) + 64, paused
            assert cli.call("registers")["registers"][ip] == paused["ip"]
            assert read_u64(cli, gate) == 0
            cli.call("write_memory", address=gate, data=(1).to_bytes(8, "little").hex())
            print("Pause confirmed real Sogen stopped inside the loop; resumed after gate release", flush=True)
            state = cli.reach()
            assert state["stop_reason"].startswith("W00"), state
            assert cli.call("quit")["closed"]
            assert cli.process.wait(timeout=10) == 0
        finally:
            cli.close()
            stderr.seek(0)
            print("CLI stderr:", stderr.read(), flush=True)
