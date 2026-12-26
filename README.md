# sogen-dbg

A Linux-native Windows user-mode debugger powered by
[Sogen](https://github.com/momo5502/sogen). A Qt 6 CPU workspace inspired by
the practical layout and shortcuts used by x64dbg, with its own implementation.

**Status:** v0.1.0 development MVP. The GDB RSP transport, Qt workflow and headless CLI
support x86 and x64 Windows targets. The live integration workflow tests self-built
Windows binaries against a pinned Sogen revision. Do not use this as a production malware sandbox.

## Install

Requires Python 3.10+ and a separately installed Sogen `analyzer` executable
for launching targets. The GUI additionally requires a graphical Linux session
and the `gui` extra. The frontend uses Sogen's
native GDB remote server; the Python Sogen package by itself is not sufficient.

```sh
python -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[gui,test]'
sogen-dbg
```

### Headless CLI (AI agents / CI)

```sh
python -m pip install -e .
sogen-dbg-cli --describe
sogen-dbg-cli --connect 28960 \
  --request '{"id":1,"op":"status"}' \
  --request '{"id":2,"op":"step","timeout_ms":2000}' \
  --request '{"id":3,"op":"context"}'
```

The CLI shares the debugger core, supports persistent JSON Lines over stdin and
stdout, bounded run control, register/memory access, module/API queries and
idempotent breakpoints. No Qt installation or display server is required.
See [CLI protocol, examples and smoke tests](docs/cli.md).

### NixOS development

```sh
nix develop
PYTHONPATH=src python -m sogen_dbg
```

The initial flake supplies frontend dependencies only. Install Sogen separately
(e.g. through Malnix once integrated). The flake has not been exercised on NixOS yet.

## Launch a sample

1. Prepare a **disposable** Sogen emulation root in an isolated Linux VM
   using [upstream setup instructions](https://github.com/momo5502/sogen/wiki/Run-The-Emulator).
2. Place a benign x86 or x64 Windows executable at, for example,
   `root/filesys/c/hello.exe`. The first release does not launch DLLs.
3. Select **File → Open EXE**, choose the analyzer executable, root and EXE.
4. The frontend launches the emulator with a loopback-only RSP listener and
   connects to it. For PE32 EXEs, it passes `--gdb-arch 32bits` to Sogen and
   uses the WoW64 32-bit view. Run or step using the toolbar.

You may instead launch Sogen yourself and connect the frontend:

```sh
analyzer -d --bind 127.0.0.1 --port 28960 -e /path/to/root c:/hello.exe
sogen-dbg --connect 28960
```

For manual x86 attach, add `--gdb-arch 32bits` to the analyzer command.
Use a Sogen release with WoW64 support and an emulation root containing the
32-bit system DLLs (SysWOW64). The debugger selects its view from RSP target XML.

Start with a benign sample. No external services, host path mappings or sample
uploads are configured by the frontend. Run an untrusted target only inside a
network-isolated VM with a disposable root and no host-sensitive mounts or
credentials. Sogen is an emulator, not a guaranteed security boundary. RSP
has no authentication; never expose it on a public or shared network.

## CPU workspace

![CPU workspace with a simulated target](docs/cpu-workspace.png)

Screenshot from the automated Qt test with a simulated GDB target. A gray dot marks an available breakpoint location; a red dot marks an active execution breakpoint.

- Compact icon toolbar grouped by session, execution, stepping, breakpoints and navigation; hover for command names and shortcuts
- CPU, Log, Breakpoints and Modules tabs with icons, accessible from the View menu as well
- Options → Show toolbar labels switches icons to icons with text
- Disassembly, register state, hexdump and stack in one resizable workspace
- Clickable breakpoint gutter on every disassembly row: gray dot to set, red dot to remove; synchronized with F2 and the breakpoint list
- Red execution breakpoint addresses and highlighted current instruction
- Changed register values marked in amber
- Run, pause, step into, call-aware step over and PE-aware step out
- Set/remove breakpoints, go to virtual address, follow IP (EIP/RIP)
- Register and memory editing via double-click
- Right-click register values to follow pointers in disassembly or memory dump
- Breakpoint list, RSP console/error log, command bar

| Shortcut | Operation |
| --- | --- |
| Ctrl+O | Launch EXE |
| Ctrl+Shift+O | Connect to a local Sogen debug server |
| F2 | Toggle execution breakpoint |
| F7 | Step into |
| F8 | Step over |
| Ctrl+F9 | Step out |
| F9 | Run |
| F12 | Pause |
| Ctrl+G | Go to disassembly address |
| Ctrl+D | Go to dump address |
| Ctrl+Home | Follow IP |
| Ctrl+F2 | Disconnect |

Command bar examples (hexadecimal addresses): `go 140001000`,
`dump 140003000`, `bp 140001000`, `step`, `over`, `out`, `run`.

The launcher owns and terminates its analyzer process on disconnect. An
externally started analyzer is not terminated by the frontend. The initial
implementation switches to the current instruction after an execution stop;
memory and register editing depend on the remote stub implementing the
corresponding RSP operations.

### Execution control

Step Over runs to the instruction following a CALL, or single-steps a
non-CALL instruction. Step Out recovers the caller return address and expected
stack pointer using mapped Windows AMD64 PE exception/unwind metadata
(including partial prologues and standard RET epilogues). ABI-conforming leaf
functions without an exception entry use the stack return address. Unknown
images, chained/version-2 unwind records, machine frames and unsupported
epilogues fail explicitly; handwritten or malformed code that does not follow
the ABI cannot be unwound reliably. Dynamic/JIT unwind tables are not supported.

For x86, Step Out supports near RET (including RET imm16) and verified standard
EBP frames. The frame prefix must be straight-line and preserve EBP; the caller
CALL must be statically resolvable or its entry actually observed while stepping.
Frame-pointer omission, arbitrary control flow, and unverified frames may fail
explicitly; single-step to RET or set a manual breakpoint instead. x86 Step
Over/Out accept aligned callee argument cleanup (stdcall/fastcall), within the
RET imm16 range. x64 retains exact stack-pointer matching.

Over/Out use temporary execution breakpoints, preserve user breakpoints and
stop on intervening breakpoints, library events, exceptions or Pause rather
than silently continuing. Ctrl+F9 invokes Step Out; F12 interrupts a running
operation, even when the worker has not yet sent its resume packet.
See [CLI asynchronous execution](docs/cli.md#asynchronous-execution-and-pause)
for programmatic Pause.

## Modules and APIs

![Modules workspace with synthetic PE images](docs/modules-workspace.png)

While paused, open **Modules** to see the main executable and DLL images
reported by Sogen. The list refreshes on each execution stop and via Refresh.
Click an image to inspect its ordinary PE imports and exports directly from
mapped guest memory (no access to the corresponding Linux host paths).

- Exports: name, ordinal, runtime address or forwarded target; ordinal-only
  exports and aliases are included.
- Imports: DLL and API name/ordinal, IAT slot address and current IAT value.
  EXEs default to the Imports tab; DLLs default to Exports.
- Right-click a direct export or a resolved import and choose **Set breakpoint** or **Remove breakpoint**. The operation targets the runtime code address, not the IAT slot. Red markers are synchronized with the CPU view and Breakpoints tab; forwarded and unresolved APIs have disabled actions.\n  ![API breakpoint context menu](docs/api-breakpoint-menu.png)\n- Filter by name, DLL or address. Double-click a direct export or a resolved
  import to follow its address in the CPU disassembly. Forwarders and
  unresolved import slots do not have a direct code address.
- Uses the Windows Sogen GDB server's `qXfer:libraries:read` and optional
  `qXfer:exec-file:read`. Sogen reports the segment at image base + 0x1000;
  the frontend uses the corresponding mapped PE base. Older servers without
  this feature show an explicit unsupported status rather than invented images.
- The parser currently targets x86 PE32 and AMD64 PE32+ images, ordinary import tables
  and export tables. Delay-loaded imports and dynamically resolved APIs
  (e.g. runtime GetProcAddress calls) are not enumerated as imports.

## Architecture

```text
Qt CPU / breakpoints / log / modules  |  CLI JSONL
            |
 single serialized worker for debugger requests
            |
 DebugSession (run control, breakpoint policy, snapshots of the visible state)
            |
 RspClient (GDB RSP, register layout, register/memory read/write, stop replies)
            |
 Sogen analyzer --debug (Windows user-mode emulation)
```

The execution engine runs separately from the GUI. Capstone decodes x86 or x64 instructions; the GUI uses the matching registers,
address width and four/eight-byte stack slots. RSP target XML is used when advertised; otherwise the client
assumes the standard AMD64 GDB general-register layout. Only local all-stop x86/x64
sessions are supported. 32-bit attach requires advertised target XML.

The next backend extension can use Sogen's Python bindings for Windows-specific
metadata, hooks and actual emulator snapshots that standard RSP does not expose.

## Development and tests

```sh
python -m pip install -e '.[gui,test]'
QT_QPA_PLATFORM=offscreen python -m pytest -q
```

Tests cover RSP framing, register XML, register/memory operations, breakpoint
and step-over logic, executable path validation, qXfer module enumeration,
PE imports/exports, the Qt connect/run and modules navigation workflows, and
headless CLI subprocess/timeout tests. The unit-test target is simulated; the separate live integration executes only our own benign Windows binaries.

### Real Sogen integration (generated EXE + DLL)

The live test builds a benign EXE and DLL for each of x86 PE32 and AMD64 PE32+ from
`tests/fixtures/sogen_live/`. The EXE imports `fixture_add` from the DLL,
calls it twice, stores `0x123b` from the second call, waits in a benign volatile
loop until the debugger releases a memory flag, then exits with status zero.
It does not access the network, files, registry or subprocesses.

On Linux, install a matching MinGW-w64 cross-compiler (or use the Zig alternative) and
prepare a **disposable, network-isolated Sogen root** containing `filesys/c/windows/system32/apisetschema.dll`
(the current Sogen format). The test stages its own fixture binaries into a temporary
guest directory.

```sh
python -m pip install -e '.[test]'
python scripts/build_live_fixtures.py --output /tmp/sogen-dbg-fixtures
SOGEN_ANALYZER=/path/to/analyzer \
SOGEN_ROOT=/path/to/disposable/root \
SOGEN_FIXTURES=/tmp/sogen-dbg-fixtures \
python -m pytest -v -s tests/test_live_sogen.py
```

Without MinGW-w64 (x64 shown):

```sh
python -m pip install ziglang==0.14.1
python scripts/build_live_fixtures.py \
  --cc 'python -m ziglang cc -target x86_64-windows-gnu' \
  --output /tmp/sogen-dbg-fixtures
```

For x86, build with `--arch x86 --cc 'python -m ziglang cc -target x86-windows-gnu'`
and set `SOGEN_TEST_ARCH=x86` when running the test. Default is x64.

The live test uses the actual JSONL CLI and real Sogen GDB server:
initial stop, executable/DLL enumeration, PE exports and resolved IAT,
idempotent breakpoints, register and memory reads/writes, disassembly,
breakpoint hits at the EXE entry and DLL export, single-step, Step Over at
a real DLL call, Step Out inside a frame with allocated stack, asynchronous
Pause inside a volatile loop, return value, and clean process exit. Normal unit tests skip this integration if none of
the three environment variables is provided; partial configuration fails.

The **Live Sogen integration** GitHub Actions workflow compiles these fixtures
and runs the test against a pinned upstream Sogen revision. It tries upstream
CI artifacts first (an optional `SOGEN_ARTIFACT_TOKEN` can grant read access);
when they expire or cannot be accessed, it builds the pinned source and
downloads the official published Windows root. The fallback root may track a
newer upstream revision. The job uploads only the self-built test EXE/DLL,
test results, and analyzer diagnostics, not the Windows root.

## Roadmap

- Extend real Sogen integration coverage across upstream versions.
- Add DLL loader support (explicit export/arguments), Windows thread views,
  PEB/TEB, memory map, API and syscall trace using native Sogen capabilities.
- Run to selection, improved disassembly navigation and symbol names.
- Snapshot and restore, reverse stepping by checkpoint/replay.
- Python scripting, Ghidra integration and Malnix packaging.
