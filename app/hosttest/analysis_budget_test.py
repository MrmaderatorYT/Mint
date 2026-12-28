"""Drive low ceilings on small local data and parse the resulting diagnostics."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import zipfile
import zlib


def elf_fixture(folder, wide):
    """One text byte, two symbol rows and one RELA entry for each ELF class."""
    header, program, section, symbol, rela = (64, 56, 64, 24, 24) if wide else (52, 32, 40, 16, 12)
    data = bytearray(0x200 + 6 * section)
    data[:7] = b"\x7fELF" + bytes((2 if wide else 1, 1, 1))
    struct.pack_into("<HHIQQQIHHHHHH" if wide else "<HHIIIIIHHHHHH", data, 16,
                     2, 62 if wide else 3, 1, 0x1100, header, 0x200, 0, header, program, 1, section, 6, 5)
    if wide:
        struct.pack_into("<IIQQQQQQ", data, header, 1, 5, 0, 0x1000, 0x1000, len(data), len(data), 0x1000)
        struct.pack_into("<IBBHQQ", data, 0x120 + symbol, 1, 0x12, 0, 1, 0x1100, 1)
    else:
        struct.pack_into("<8I", data, header, 1, 0, 0x1000, 0x1000, len(data), len(data), 5, 0x1000)
        struct.pack_into("<IIIBBH", data, 0x120 + symbol, 1, 0x1100, 1, 0x12, 0, 1)
    data[0x100] = 0xc3
    data[0x108:0x10b] = b"\0f\0"
    struct.pack_into("<QQq" if wide else "<IIi", data, 0x160, 0x1120, 8, 0)
    names = b"\0.text\0.strtab\0.dynsym\0.rela.dyn\0.shstrtab\0"
    data[0x180:0x180+len(names)] = names
    rows = [
        (b".text", 1, 6, 0x1100, 0x100, 1, 0, 0, 1, 0),
        (b".strtab", 3, 0, 0, 0x108, 3, 0, 0, 1, 0),
        (b".dynsym", 11, 2, 0x1120, 0x120, symbol * 2, 2, 1, 4, symbol),
        (b".rela.dyn", 4, 2, 0x1160, 0x160, rela, 3, 1, 4, rela),
        (b".shstrtab", 3, 0, 0, 0x180, len(names), 0, 0, 1, 0),
    ]
    for index, (name, *fields) in enumerate(rows, 1):
        struct.pack_into("<IIQQQQIIQQ" if wide else "<10I", data, 0x200 + index * section,
                         names.index(name), *fields)
    path = folder / ("wide.elf" if wide else "narrow.elf")
    path.write_bytes(data)
    return path


with tempfile.TemporaryDirectory(prefix="mint budget ") as folder:
    path = Path(folder)
    raw = path / "branches.bin"
    raw.write_bytes(bytes.fromhex("b8 01 00 00 00 85 ff 74 05 e8 01 00 00 00 c3 b8 2a 00 00 00 c3"))
    dex = bytearray(112)
    dex[:8] = b"dex\n035\0"
    struct.pack_into("<III", dex, 32, len(dex), len(dex), 0x12345678)
    struct.pack_into("<I", dex, 8, zlib.adler32(dex[12:]))
    apk = path / "empty.apk"
    with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("classes.dex", dex)
    process = subprocess.run([sys.argv[1], raw, apk, path / "limits.mint",
                              elf_fixture(path, False), elf_fixture(path, True)],
                             capture_output=True, text=True, timeout=60)
    if process.returncode:
        raise AssertionError(process.stderr[-2000:])
    decoder = json.JSONDecoder()
    text = process.stdout.strip()
    for expected in ("functions", "instruction", "fixedpoint", "SSA links", "liveness bytes",
                     "liveness iterations", "JSON output", "pseudo-C bytes",
                     "ELF symbols", "ELF relocations", "ELF symbols", "ELF relocations"):
        doc, end = decoder.raw_decode(text)
        text = text[end:].lstrip()
        verdict = doc.get("completeness", doc)
        reason = verdict["reason"] if "reason" in verdict else verdict["entries"][0]["reason"]
        if verdict["state"] != "budget-exhausted" or expected not in reason:
            raise AssertionError((expected, verdict))
        if expected == "JSON output" and ("functions" in doc or doc.get("error_code") != "too-large"):
            raise AssertionError("truncated JSON was exposed as a full export")
    if text:
        raise AssertionError("extra budget output")
