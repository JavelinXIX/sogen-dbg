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
        if op in {"status", "run", "step", "step_over", "breakpoint_add", "breakpoint_remove"}:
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
            if address is not None and state["rip"] == address:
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
            assert initial["connected"] and not initial["exited"] and initial["rip"]
            modules = cli.call("modules")
            assert modules["available"], modules
            assert any(m["name"].lower() == EXE for m in modules["modules"]), modules
            exe_api = cli.call("apis", module=EXE)
            entry = export_address(exe_api, "fixture_entry")
            marker = export_address(exe_api, "fixture_marker")
            result_address = export_address(exe_api, "fixture_result")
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
            assert regs["rip"] == entry
            assert cli.call("set_register", name="rax", value="0x123456")["value"] == "0x123456"
            cli.call("set_register", name="rax", value=regs["rax"])
            cli.call("write_memory", address=result_address, data="1122334455667788")
            assert read_u64(cli, result_address) == 0x8877665544332211
            cli.call("write_memory", address=result_address, data=(0xfeedface).to_bytes(8, "little").hex())

            assert cli.call("breakpoint_add", address=add)["changed"]
            assert cli.call("breakpoint_add", address=marker)["changed"]
            cli.reach(add)
            assert cli.call("registers")["registers"]["rcx"] == "0x1234"
            code = cli.call("disassemble", address=add, size=32)["instructions"]
            assert code and code[0]["address"] == add and code[0]["bytes"], code
            assert cli.call("breakpoint_remove", address=add)["changed"]
            stepped = cli.call("step", timeout_ms=15_000)
            assert not stepped["timed_out"] and not stepped["exited"] and stepped["rip"] != add, stepped
            cli.reach(marker)
            assert read_u64(cli, result_address) == 0x123b
            print("DLL result verified: 0x123b", flush=True)
            assert cli.call("breakpoint_remove", address=marker)["changed"]
            assert cli.call("breakpoints")["addresses"] == []
            state = cli.reach()
            assert state["stop_reason"].startswith("W00"), state
            assert cli.call("quit")["closed"]
            assert cli.process.wait(timeout=10) == 0
        finally:
            cli.close()
            stderr.seek(0)
            print("CLI stderr:", stderr.read(), flush=True)
