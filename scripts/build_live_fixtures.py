#!/usr/bin/env python3
"""Cross-compile a small benign PE32+ EXE and DLL without a Windows host."""
import argparse
from pathlib import Path
import shlex
import struct
import subprocess

SOURCE = Path(__file__).resolve().parents[1] / "tests/fixtures/sogen_live"
BASENAME = "sogen_dbg_fixture"


def check_pe(path: Path, *, dll: bool) -> None:
    data = path.read_bytes()
    assert data[:2] == b"MZ", path
    pe = struct.unpack_from("<I", data, 0x3c)[0]
    assert data[pe:pe + 4] == b"PE\0\0", path
    assert struct.unpack_from("<H", data, pe + 4)[0] == 0x8664, path
    assert struct.unpack_from("<H", data, pe + 24)[0] == 0x20b, path
    assert bool(struct.unpack_from("<H", data, pe + 22)[0] & 0x2000) == dll, path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cc", default="x86_64-w64-mingw32-gcc",
                        help="Cross-compiler command (can include arguments)")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    dest = args.output.resolve()
    dest.mkdir(parents=True, exist_ok=True)
    cc = shlex.split(args.cc)
    common = ["-O0", "-ffreestanding", "-funwind-tables", "-fno-sanitize=all", "-fno-stack-protector", "-nostdlib"]
    dll = dest / f"{BASENAME}.dll"
    exe = dest / f"{BASENAME}.exe"
    implib = dest / f"lib{BASENAME}.a"
    subprocess.run([*cc, *common, "-shared", "-Wl,--entry,DllMain",
                    f"-Wl,--out-implib,{implib}", str(SOURCE / "fixture_dll.c"),
                    "-o", str(dll)], check=True)
    subprocess.run([*cc, *common, "-Wl,--entry,fixture_entry", "-Wl,--subsystem,console",
                    str(SOURCE / "fixture_exe.c"), str(implib), "-lkernel32", "-o", str(exe)], check=True)
    check_pe(dll, dll=True)
    check_pe(exe, dll=False)
    print(f"Built {exe} and {dll} (AMD64 PE32+)")


if __name__ == "__main__":
    main()
