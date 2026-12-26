"""Headless, stateful JSON Lines interface to the same DebugSession as the GUI."""
from __future__ import annotations

import argparse
import json
import ntpath
from pathlib import Path
import sys
import threading
import time

from . import __version__
from .rsp import RspError
from .modules import PEError
from .session import DebugSession, disassemble


PROTOCOL_VERSION = 1
MAX_LINE = 1024 * 1024
DEFAULT_TIMEOUT_MS = 10_000
ABORT_GRACE_SECONDS = 2.0


class RequestError(ValueError):
    pass


class ExecutionTimeout(RspError):
    pass


def addr(value, *, bits=64) -> int:
    """Addresses and register values use lossless hexadecimal strings in JSON."""
    try:
        if isinstance(value, str):
            result = int(value, 16)
        elif type(value) is int:
            result = value
        else:
            raise ValueError
    except ValueError as exc:
        raise RequestError("Expected a hexadecimal string or unsigned integer") from exc
    if not 0 <= result < 1 << bits:
        raise RequestError(f"Value does not fit in {bits} unsigned bits")
    return result


def integer(value, *, minimum, maximum, label):
    if type(value) is not int or not minimum <= value <= maximum:
        raise RequestError(f"{label} must be an integer in {minimum}..{maximum}")
    return value


def boolean(value, label):
    if type(value) is not bool:
        raise RequestError(f"{label} must be a boolean")
    return value


def string(value, label):
    if not isinstance(value, str) or not value.strip():
        raise RequestError(f"{label} must be a non-empty string")
    return value


def hx(value):
    return None if value is None else hex(value)


def registers_json(regs):
    return {name: hx(value) for name, value in regs.items()}


def instructions_json(instructions):
    return [{"address": hx(i.address), "bytes": i.raw.hex(), "mnemonic": i.mnemonic,
             "operands": i.operands, "is_call": i.call} for i in instructions]


def module_json(module):
    return {"name": module.name, "path": module.path, "base": hx(module.base),
            "executable": module.executable}


def modules_json(state):
    return {"available": state["available"], "message": state["message"],
            "revision": state["revision"], "modules": [module_json(m) for m in state["items"]]}


def api_json(data):
    return {
        "module": module_json(data["module"]),
        "exports": [{"name": e.name, "ordinal": e.ordinal, "address": hx(e.address),
                     "forwarder": e.forwarder} for e in data["exports"]],
        "imports": [{"dll": i.dll, "name": i.name, "ordinal": i.ordinal,
                     "iat_address": hx(i.iat_address), "iat_value": hx(i.iat_value),
                     "target": hx(i.target)} for i in data["imports"]],
        "errors": data["errors"],
    }


# One source of truth for command documentation and validation. A future
# MCP transport can expose these operations without duplicating debugger logic.
OPERATIONS = {
    "describe": ((), (), "Describe the protocol and operations."),
    "status": ((), (), "Return connection/stop state and current RIP."),
    "context": ((), ("code_address", "dump_address"), "Read CPU-view state, memory, stack and modules."),
    "registers": ((), (), "Read all available registers."),
    "set_register": (("name", "value"), (), "Write a register."),
    "read_memory": (("address", "size"), (), "Read size bytes (1..65536); return hex data."),
    "write_memory": (("address", "data"), (), "Write hexadecimal bytes (1..256)."),
    "disassemble": ((), ("address", "size"), "Disassemble up to size bytes (default 192, max 4096); defaults to RIP."),
    "modules": ((), ("refresh",), "List Sogen's loaded executable and DLLs; refresh is a boolean."),
    "apis": (("module",), (), "Read PE imports/exports by module base, exact name or path."),
    "breakpoints": ((), (), "List execution breakpoints set in this session."),
    "breakpoint_add": (("address",), (), "Idempotently set an execution breakpoint."),
    "breakpoint_remove": (("address",), (), "Idempotently remove an execution breakpoint."),
    "run": ((), ("timeout_ms",), "Continue until a stop; interrupt on deadline."),
    "step": ((), ("timeout_ms",), "Execute one instruction; interrupt on deadline."),
    "step_over": ((), ("timeout_ms",), "Step over call or execute one instruction; interrupt on deadline."),
    "step_out": ((), ("timeout_ms",), "Run to the caller using AMD64 PE unwind metadata."),
    "run_async": ((), ("mode", "timeout_ms"), "Start run/step/step_over/step_out without blocking; use pause or wait."),
    "pause": ((), (), "Interrupt an asynchronous execution and return its confirmed stop."),
    "wait": ((), ("timeout_ms",), "Wait for an asynchronous execution; running=true if still pending."),
    "quit": ((), (), "Close the CLI session."),
}


def describe():
    return {
        "protocol_version": PROTOCOL_VERSION,
        "version": __version__,
        "transport": "JSON Lines over stdin/stdout",
        "address_format": "0x-prefixed hex strings in responses; hex strings or integers in requests",
        "timeout_ms_default": DEFAULT_TIMEOUT_MS,
        "timeout_ms_range": [1, 600_000],
        "operations": [
            {"op": operation, "required": list(required), "optional": list(optional),
             "description": description}
            for operation, (required, optional, description) in OPERATIONS.items()
        ],
    }


def timed_run(session: DebugSession, mode: str, timeout_ms: int, *, prepared=False):
    """Keep all-stop execution bounded. Only the interrupt/close crosses threads."""
    if not prepared:
        session.begin_execution()
    done = threading.Event()
    timed_out = threading.Event()
    aborted = threading.Event()
    client = session.client

    def watchdog():
        if done.wait(timeout_ms / 1000):
            return
        timed_out.set()
        deadline = time.monotonic() + ABORT_GRACE_SECONDS
        sent = False
        while not done.is_set() and time.monotonic() < deadline:
            if not sent:
                try:
                    sent = session.pause()
                except OSError:
                    break
            done.wait(0.02)
        if not done.is_set():
            aborted.set()
            # Wake a blocking RSP recv. The main thread owns session cleanup.
            if client:
                client.close()

    worker = threading.Thread(target=watchdog, name="sogen-cli-deadline", daemon=True)
    worker.start()
    try:
        try:
            reply = session.run(mode, prepared=True)
        finally:
            done.set()
            worker.join()
    except Exception:
        if aborted.is_set():
            session.disconnect()
            raise ExecutionTimeout("No stop reply after interrupt; session closed") from None
        raise
    if aborted.is_set():
        session.disconnect()
        raise ExecutionTimeout("No stop reply after interrupt; session closed")
    return reply, timed_out.is_set()


class DebugCommands:
    """Transport-independent command handler, shared by batch and interactive CLI."""
    def __init__(self, session: DebugSession):
        self.session = session
        self.quitting = False
        self._job = None

    def _status_stopped(self):
        s = self.session
        connected = s.client is not None
        arch = s.architecture
        ip = hx(s.registers().get(arch.ip)) if connected and not s.exited else None
        return {"connected": connected, "exited": s.exited, "stop_reason": s.stop_reason or None,
                "running": False, "architecture": arch.name if connected else None,
                "bits": arch.bits if connected else None, "ip": ip,
                "rip": ip if arch.bits == 64 else None, "eip": ip if arch.bits == 32 else None,
                "breakpoints": [hx(x) for x in sorted(s.breakpoints)]}

    def status(self):
        if self._job is not None:
            if self._job["done"].is_set() and self._job["result"] is not None:
                return self._job["result"]
            return {**self._job["initial"], "running": not self._job["done"].is_set(),
                    "ip": None, "rip": None, "eip": None, "stop_reason": None, "pending_result": True}
        return self._status_stopped()

    def require_stopped(self):
        if self._job is not None:
            raise RspError("An asynchronous execution result is pending; call wait or pause")
        if not self.session.client or self.session.exited:
            raise RspError("No stopped target")

    def _execute_run(self, mode, timeout, *, prepared=False):
        s = self.session
        # Acknowledge initial library stop before resume.
        try:
            s.modules()
        except Exception:
            if prepared:
                s.end_execution()
            raise
        _, timed_out = timed_run(s, mode, timeout, prepared=prepared)
        if not s.exited:
            s.modules()
        detail = s.last_execution or {}
        return {**self._status_stopped(), "timed_out": timed_out,
                "execution": {**detail, "target": hx(detail.get("target"))}}

    def _start_async(self, mode, timeout):
        initial = self._status_stopped()
        self.session.begin_execution()
        job = {"initial": initial, "done": threading.Event(), "result": None,
               "error": None, "thread": None}
        self._job = job

        def worker():
            try:
                job["result"] = self._execute_run(mode, timeout, prepared=True)
            except Exception as exc:
                job["error"] = exc
            finally:
                job["done"].set()

        job["thread"] = threading.Thread(target=worker, name="sogen-cli-run", daemon=True)
        try:
            job["thread"].start()
        except Exception:
            self.session.end_execution()
            self._job = None
            raise
        return {**initial, "running": True, "ip": None, "rip": None, "eip": None, "stop_reason": None,
                "pending_result": True}

    def _wait(self, timeout):
        if self._job is None:
            return {**self._status_stopped(), "pending_result": False}
        job = self._job
        if not job["done"].wait(timeout / 1000):
            return self.status()
        job["thread"].join()
        self._job = None
        if job["error"] is not None:
            exc = job["error"]
            if isinstance(exc, (RspError, OSError, ValueError)):
                raise exc
            raise RspError(str(exc))
        return job["result"]

    def _pause(self):
        if self._job is None:
            return {**self._status_stopped(), "pause_requested": False}
        requested = self.session.pause()
        result = self._wait(5000)
        if self._job is not None:
            self.close()
            raise ExecutionTimeout("No confirmed stop after Pause; session closed")
        return {**result, "pause_requested": requested}

    def close(self):
        """Stop/join the worker before session teardown (also on EOF)."""
        job = self._job
        if job is None:
            return
        try:
            self.session.pause()
        except OSError:
            pass
        if not job["done"].wait(2):
            client = self.session.client
            if client:
                client.close()
            job["done"].wait(10)
        job["thread"].join()
        self._job = None

    def select_module(self, identifier):
        state = self.session.modules()
        if not state["available"]:
            raise RspError(state["message"])
        mods = state["items"]
        if type(identifier) is int:
            matches = [m for m in mods if m.base == addr(identifier)]
        else:
            value = string(identifier, "module")
            if value.lower().startswith("0x"):
                matches = [m for m in mods if m.base == addr(value)]
            else:
                normalized = ntpath.normcase(value)
                matches = [m for m in mods if ntpath.normcase(m.name) == normalized or
                           ntpath.normcase(m.path) == normalized]
        if len(matches) != 1:
            raise RequestError("Module not found" if not matches else "Ambiguous module; use its base address")
        return matches[0]

    def execute(self, request):
        if not isinstance(request, dict):
            raise RequestError("Request must be a JSON object")
        op = request.get("op")
        if not isinstance(op, str) or op not in OPERATIONS:
            raise RequestError("Unknown or missing op; use describe")
        required, optional, _ = OPERATIONS[op]
        missing = set(required) - set(request)
        unknown = set(request) - {"op", "id", *required, *optional}
        if missing or unknown:
            raise RequestError(f"Invalid parameters; missing={sorted(missing)}, unexpected={sorted(unknown)}")
        if op == "describe":
            return describe()
        if op == "status":
            return self.status()
        if op == "quit":
            self.close()
            self.quitting = True
            return {"closed": True}

        if op == "wait":
            return self._wait(integer(request.get("timeout_ms", DEFAULT_TIMEOUT_MS),
                                      minimum=0, maximum=600_000, label="timeout_ms"))
        if op == "pause":
            return self._pause()

        self.require_stopped()
        s = self.session
        if op == "registers":
            return {"registers": registers_json(s.registers())}
        if op == "set_register":
            name = string(request["name"], "name").lower()
            # RSP validates the exact width of the target register.
            value = addr(request["value"], bits=512)
            s.set_register(name, value)
            return {"name": name, "value": hx(s.registers().get(name))}
        if op == "read_memory":
            address = addr(request["address"])
            size = integer(request["size"], minimum=1, maximum=65536, label="size")
            return {"address": hx(address), "size": size, "data": s.read_memory(address, size).hex()}
        if op == "write_memory":
            address = addr(request["address"])
            text = string(request["data"], "data")
            if len(text) > 1024:
                raise RequestError("Write exceeds the supported size")
            try:
                data = bytes.fromhex(text)
            except ValueError as exc:
                raise RequestError("data must contain hexadecimal bytes") from exc
            if not 1 <= len(data) <= 256:
                raise RequestError("Write size must be 1..256 bytes")
            s.write_memory(address, data)
            return {"address": hx(address), "size": len(data)}
        if op == "disassemble":
            address = addr(request["address"]) if "address" in request else s.registers()[s.architecture.ip]
            size = integer(request.get("size", 192), minimum=1, maximum=4096, label="size")
            data = s.read_window(address, size)
            return {"address": hx(address), "requested_size": size, "read_size": len(data),
                    "instructions": instructions_json(disassemble(data, address, s.architecture))}
        if op == "context":
            code_address = addr(request["code_address"]) if "code_address" in request else None
            dump_address = addr(request["dump_address"]) if "dump_address" in request else None
            data = s.inspect(code_address, dump_address)
            return {"architecture": s.architecture.name, "bits": s.architecture.bits,
                    "registers": registers_json(data["registers"]),
                    "instructions": instructions_json(data["code"]),
                    "dump_address": hx(data["dump_address"]), "dump": data["dump"].hex(),
                    "stack_address": hx(data["registers"].get(s.architecture.sp)), "stack": data["stack"].hex(),
                    "breakpoints": [hx(x) for x in data["breakpoints"]],
                    "modules": modules_json(data["module_state"]),
                    "stop_reason": data["stop_reason"], "errors": data["errors"]}
        if op == "modules":
            return modules_json(s.modules(force=boolean(request.get("refresh", False), "refresh")))
        if op == "apis":
            try:
                return api_json(s.module_apis(self.select_module(request["module"])))
            except PEError as exc:
                raise RspError(f"Cannot inspect mapped image: {exc}") from exc
        if op == "breakpoints":
            return {"addresses": [hx(x) for x in sorted(s.breakpoints)]}
        if op in ("breakpoint_add", "breakpoint_remove"):
            address = addr(request["address"])
            enabled = op == "breakpoint_add"
            changed = s.set_breakpoint(address, enabled)
            return {"address": hx(address), "enabled": enabled, "changed": changed}
        if op in ("run", "step", "step_over", "step_out", "run_async"):
            timeout = integer(request.get("timeout_ms", DEFAULT_TIMEOUT_MS), minimum=1,
                              maximum=600_000, label="timeout_ms")
            modes = {"run": "continue", "step": "step", "step_over": "over", "step_out": "out"}
            if op == "run_async":
                mode = string(request.get("mode", "run"), "mode")
                if mode not in modes:
                    raise RequestError("mode must be run, step, step_over or step_out")
                return self._start_async(modes[mode], timeout)
            return self._execute_run(modes[op], timeout)
        raise AssertionError("Unimplemented operation")


def response(request_id, *, result=None, error=None, code=None):
    if error is None:
        return {"id": request_id, "ok": True, "result": result}
    return {"id": request_id, "ok": False, "error": {"code": code, "message": str(error)}}


def emit(output, value):
    output.write(json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(",", ":")) + "\n")
    output.flush()


def reject_json_constant(value):
    raise RequestError(f"Invalid JSON constant {value}")


def run_jsonl(commands, lines, output, *, fail_fast=False):
    """Execute a persistent stream; every nonempty line receives one response."""
    failed = False
    for line in lines:
        if not line.strip():
            continue
        request_id = None
        try:
            if len(line) > MAX_LINE:
                raise RequestError("Request line too large")
            request = json.loads(line, parse_constant=reject_json_constant)
            if isinstance(request, dict):
                request_id = request.get("id")
                if type(request_id) not in (int, str, type(None)):
                    request_id = None
                    raise RequestError("id must be a string, integer, or null")
            result = commands.execute(request)
            emit(output, response(request_id, result=result))
        except (json.JSONDecodeError, ValueError) as exc:
            failed = True
            emit(output, response(request_id, error=exc, code="invalid_request"))
        except ExecutionTimeout as exc:
            failed = True
            emit(output, response(request_id, error=exc, code="execution_timeout"))
        except (RspError, OSError) as exc:
            failed = True
            emit(output, response(request_id, error=exc, code="backend_error"))
        if commands.quitting or (failed and fail_fast):
            break
    return int(failed)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Headless Sogen debugger (JSON Lines on stdout; diagnostics on stderr)")
    parser.add_argument("--describe", action="store_true", help="Print command schema without connecting")
    parser.add_argument("--connect", type=int, metavar="PORT", help="Attach to a local Sogen RSP listener")
    parser.add_argument("--analyzer", default="analyzer", help="Sogen analyzer executable for launch")
    parser.add_argument("--root", type=Path, help="Disposable Sogen emulation root")
    parser.add_argument("--exe", type=Path, help="x86/x64 EXE already inside root/filesys/c")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--request", action="append", help="JSON request; repeat for one persistent session")
    source.add_argument("--script", type=Path, help="JSONL script file (default: read requests from stdin)")
    parser.add_argument("--fail-fast", action="store_true", help="Stop after the first failed request")
    args = parser.parse_args(argv)
    if args.describe:
        emit(sys.stdout, describe())
        return 0
    if args.connect is not None:
        if not 1 <= args.connect <= 65535 or args.root or args.exe:
            parser.error("--connect requires a valid local port and cannot be combined with --root/--exe")
    elif args.root is None or args.exe is None:
        parser.error("Specify --connect PORT or both --root and --exe")
    session = DebugSession(lambda data: sys.stderr.write(data.decode("utf-8", errors="replace")))
    script = None
    commands = DebugCommands(session)
    try:
        if args.script:
            script = args.script.open("r", encoding="utf-8")
        lines = args.request if args.request is not None else script if script is not None else sys.stdin
        if args.connect is not None:
            session.attach(args.connect)
        else:
            print("Launch only in a disposable, network-isolated analysis VM.", file=sys.stderr)
            session.launch(args.analyzer, args.root, args.exe)
        return run_jsonl(commands, lines, sys.stdout, fail_fast=args.fail_fast)
    except KeyboardInterrupt:
        return 130
    except (RspError, OSError, ValueError) as exc:
        emit(sys.stdout, response(None, error=exc, code="startup_error"))
        return 2
    finally:
        commands.close()
        if script is not None:
            script.close()
        session.disconnect()


if __name__ == "__main__":
    raise SystemExit(main())
