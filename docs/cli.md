# Headless debugger CLI

`sogen-dbg-cli` is a persistent JSON Lines interface for AI agents, scripts and
CI. It shares the same `DebugSession`, RSP transport and mapped PE parser as the
Qt frontend. No display server or Qt libraries are required.

## Installation and discovery

```sh
python -m venv .venv
source .venv/bin/activate
pip install -e .
sogen-dbg-cli --describe
```

For the GUI, use `pip install -e '.[gui]'`. From the Nix development shell use
`PYTHONPATH=src python -m sogen_dbg.cli` instead of the installed command.

`--describe` returns a versioned machine-readable list of all operations,
required/optional fields and descriptions without starting or contacting Sogen.

## Start a session

Start in a disposable, network-isolated Linux analysis VM. Prepare a disposable
[Sogen emulation root](https://github.com/momo5502/sogen/wiki/Run-The-Emulator)
with a **benign** AMD64 PE already inside `root/filesys/c`. Sogen is not a
security boundary. The CLI never executes the PE as a native Linux program.

Launch Sogen through the CLI (the CLI owns and terminates its analyzer process):

```sh
sogen-dbg-cli --analyzer /path/to/analyzer \
  --root /path/to/root --exe /path/to/root/filesys/c/hello.exe
```

Or connect to an already running analyzer:

```sh
analyzer -d --bind 127.0.0.1 --port 28960 -e /path/to/root c:/hello.exe
sogen-dbg-cli --connect 28960
```

Only use loopback for unauthenticated GDB RSP. The GUI and CLI use exclusive
all-stop debug connections; do not try to control one target concurrently.
When the CLI exits, it closes the connection and terminates only an analyzer it
launched. Externally launched analyzer lifecycle remains under your control.

## JSON Lines protocol (v1)

Send one JSON request per line on stdin; read one JSON response per nonempty line
on stdout. Optional `id` (string, integer or null) is echoed in the reply.
All addresses, register values and pointer-like results are hexadecimal strings,
so JavaScript and other JSON consumers do not lose 64-bit precision.

Example requests (enter them in the same running session):

```jsonl
{"id":"1","op":"status"}
{"id":"2","op":"modules"}
{"id":"3","op":"apis","module":"kernel32.dll"}
{"id":"4","op":"disassemble","size":64}
{"id":"5","op":"registers"}
{"id":"6","op":"step","timeout_ms":2000}
{"id":"7","op":"quit"}
```

A successful response has `{"id":"1","ok":true,"result":{...}}`.
An unsuccessful response has `{"id":"1","ok":false,"error":{"code":"...","message":"..."}}`.
Error codes include `invalid_request`, `backend_error`, `execution_timeout`,
and `startup_error`. Console output is sent to stderr, not stdout.

| Operation | Arguments | Result |
| --- | --- | --- |
| describe | none | Version and operations |
| status | none | Stop reason, architecture, IP, connection and breakpoints |
| context | optional code_address, dump_address | Current CPU state, disassembly, dump, stack, modules |
| registers | none | Register name → hexadecimal value |
| set_register | name, value | Register readback |
| read_memory | address, size | Raw hexadecimal bytes |
| write_memory | address, data | Address and size written; data is hexadecimal |
| disassemble | optional address, size | Structured instructions, bytes, address |
| modules | optional refresh (boolean) | Loaded images and capability status |
| apis | module (name, path or 0x-prefixed base) | Imports and exports, including resolved addresses/forwarders |
| breakpoints | none | Execution breakpoint addresses |
| breakpoint_add | address | Idempotent set; changed flag |
| breakpoint_remove | address | Idempotent remove; changed flag |
| run | optional timeout_ms | Continue, report stopped/exited state |
| step | optional timeout_ms | Single-step |
| step_over | optional timeout_ms | Step-over call |
| step_out | optional timeout_ms | Step out using mapped AMD64 PE unwind data |
| run_async | optional mode, timeout_ms | Start execution without blocking |
| wait | optional timeout_ms | Collect the pending stop; running=true when still executing |
| pause | none | Request interrupt and wait for confirmed stop |
| quit | none | Close this CLI process |

Execution timeout defaults to 10,000 ms and is configurable from 1 to 600,000
ms. On deadline the CLI sends Ctrl-C to the emulator. A successful pause returns
`timed_out:true` with the actual stop reason; an unresponsive stub is disconnected
after a short grace period and returns `execution_timeout`. This deadline applies
to the execution operation, not startup or module/other read operations.

Forwarded exports and unresolved imports have no direct code address in the API
result. Use the actual resolved execution address when setting a breakpoint, not
an IAT slot. Unsupported module-list queries return `available:false` rather than
fabricated results. No protected symbol servers or live Windows process attach
are required.

## Asynchronous execution and Pause

The synchronous `run`, `step`, `step_over`, and `step_out` commands remain
available. For interactive AI control, send `run_async` on a persistent JSONL
stream; the reply indicates that execution was started, with `running:true` and
no current IP. The optional `mode` is one of `run` (default), `step`,
`step_over`, or `step_out`.

Send these requests one at a time, reading each reply:

```jsonl
{"id":1,"op":"run_async","mode":"run","timeout_ms":30000}
{"id":2,"op":"status"}
{"id":3,"op":"pause"}
{"id":4,"op":"registers"}
```

`pause` requests an interrupt and returns the actual confirmed stop state (or
an explicit error and closes an unresponsive session). If Pause arrives before
the resume packet is sent, the target stays at its previous stop. `wait` may be
used instead to collect the result; `timeout_ms:0` polls without waiting.
`status`, `wait`, `pause`, `describe`, and `quit` are the only operations
allowed until an asynchronous result is collected with Pause or Wait. This
prevents concurrent ordinary RSP requests.

Execution results include an `execution` object: `mode` (internal run mode),
`target` (hex address or null), `completed` (true for a completed step),
and `pause_requested`. Step Over/Out stop early on other breakpoints,
library events, exceptions or an interrupt rather than skipping them.
A return-address hit only counts as complete when the expected caller stack
pointer and, if reported, the thread match. x86 also allows aligned RET imm16
argument cleanup. No temporary breakpoint is added to the user breakpoint list.
Step Out uses x64 PE unwind metadata or a verified x86 EBP frame/near RET;
unverifiable frames fail explicitly.

`status`, execution results and `context` include `architecture` (`x86` or
`x64`) and `bits`. Use `ip` in status/execution results for architecture-neutral
automation. `rip` is retained for x64; `eip` is provided for x86, with the other
key null. All are null while running. `registers` exposes the actual target
register names; use ESP/EIP/EAX and 4-byte pointers on x86, RSP/RIP/RAX and
8-byte pointers on x64. Launch auto-detects PE32 versus PE32+; for external
32-bit sessions use Sogen `--gdb-arch 32bits`.

## Batch and AI automation

Repeat `--request` to keep a sequence in one session:

```sh
sogen-dbg-cli --connect 28960 \
  --request '{"id":1,"op":"status"}' \
  --request '{"id":2,"op":"step","timeout_ms":2000}' \
  --request '{"id":3,"op":"context"}'
```

Alternatively, put JSON objects in a file and run:

```sh
sogen-dbg-cli --connect 28960 --script requests.jsonl --fail-fast
```

Requests normally continue after errors; `--fail-fast` stops at the first one.
Exit status is 0 if every request succeeded, 1 if a request failed, 2 for startup
or argument errors, and 130 on Ctrl-C. A timed but successful pause is not a
request failure; test the `timed_out` field when appropriate.

For iterative agents, keep the subprocess open rather than restarting it for
each request. For example:

```python
import json
import subprocess

with subprocess.Popen(
    ["sogen-dbg-cli", "--connect", "28960"],
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    text=True,
) as proc:
    def request(op, **params):
        proc.stdin.write(json.dumps({"op": op, **params}) + "\n")
        proc.stdin.flush()
        line = proc.stdout.readline()
        if not line:
            raise RuntimeError("Debugger closed")
        reply = json.loads(line)
        if not reply["ok"]:
            raise RuntimeError(reply["error"])
        return reply["result"]

    try:
        print(request("registers"))
        print(request("step", timeout_ms=2000))
        print(request("context"))
    finally:
        if proc.poll() is None:
            request("quit")
```

The Python example inherits stderr. If an agent redirects stderr to a pipe,
consume it concurrently to avoid blocking on console output. An MCP adapter can
call the transport-independent `DebugCommands` handler in the future; this
release intentionally uses local CLI/JSONL instead of an MCP service.

## Tests

```sh
pip install -e '.[test]'
pytest -q tests/test_cli.py tests/test_rsp.py tests/test_session.py tests/test_modules.py tests/test_unwind.py tests/test_x86.py
```

These tests start benign synthetic RSP servers and exercise the public CLI in a
real subprocess: request IDs and output framing, module/API queries, run control,
memory/register editing, idempotent breakpoints and timeout recovery. The
GitHub Actions headless job runs without PySide6.

For a real-engine integration test, build the repository's own benign EXE/DLL
and run the procedure in [README.md](../README.md#real-sogen-integration-generated-exe--dll).
No external sample is required. The live test uses the same CLI rather than a mock RSP server.
