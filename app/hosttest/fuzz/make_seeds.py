#!/usr/bin/env python3
"""Regenerate the committed seed corpora for the SEC-02 fuzz targets.

The seeds are checked in so a campaign needs no toolchain beyond the fuzz build
itself, but they are generated here so a reviewer can read what each byte means
instead of diffing an opaque blob. Output is byte-for-byte deterministic; run

    python3 app/hosttest/fuzz/make_seeds.py

after changing a target's input encoding and commit the result.

Every seed is a *valid* document for its branch, which matters twice: a fuzzer
that starts from garbage spends its budget rediscovering the format, and the
seeds double as the smoke corpus that proves each branch is reachable.
"""

import hashlib
import os
import struct
import sys
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
CORPUS = os.path.join(HERE, "corpus")


EMITTED = {}


REGISTERED = {}


def regression(target, name, data):
    """An input kept under regression/<target>/ and replayed by the CTest gate."""
    directory = os.path.join(HERE, "regression", target)
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, name)
    with open(path, "wb") as handle:
        handle.write(data)
    REGISTERED.setdefault(target, set()).add(name)


def emit(target, name, data):
    if isinstance(data, str):
        data = data.encode()
    directory = os.path.join(CORPUS, target)
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, name)
    with open(path, "wb") as handle:
        handle.write(data)
    EMITTED.setdefault(target, set()).add(name)
    return path


def prune():
    """Drop anything a campaign grew into the seed directories.

    Campaign corpora are kept in the build directory (driver.py), so the
    committed seeds stay exactly what this script emits.
    """
    for base, kept in ((CORPUS, EMITTED), (os.path.join(HERE, "regression"), REGISTERED)):
        for target in sorted(os.listdir(base)):
            directory = os.path.join(base, target)
            if not os.path.isdir(directory):
                continue
            for name in sorted(os.listdir(directory)):
                if name not in kept.get(target, set()):
                    os.unlink(os.path.join(directory, name))


def elf64():
    header = bytearray(0x40)
    header[0:8] = b"\x7fELF\x02\x01\x01\x00"
    struct.pack_into("<HHIQQQIHHHHHH", header, 16, 3, 183, 1, 0x1000, 0x40, 0, 0, 0x40, 56, 1, 0, 0, 0)
    phdr = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x1000, 0x1000, 0x200, 0x200, 0x1000)
    return bytes(header) + phdr + b"\x1f\x20\x03\xd5" * 0x50


def elf32():
    header = bytearray(0x34)
    header[0:8] = b"\x7fELF\x01\x01\x01\x00"
    struct.pack_into("<HHIIIIIHHHHHH", header, 16, 2, 40, 1, 0x1000, 0x34, 0, 0, 0x34, 32, 1, 0, 0, 0)
    phdr = struct.pack("<IIIIIIII", 1, 0x100, 0x1000, 0x1000, 0x100, 0x100, 4, 0x1000)
    return bytes(header) + phdr + b"\x00\x00\xa0\xe1" * 0x40


def pe64():
    """PE32+ x86-64 image with one .text section and an RSDS debug record."""
    image = bytearray(0x600)
    struct.pack_into("<H", image, 0, 0x5a4d)
    struct.pack_into("<I", image, 0x3c, 0x80)
    struct.pack_into("<I", image, 0x80, 0x4550)
    struct.pack_into("<H", image, 0x84, 0x8664)
    struct.pack_into("<H", image, 0x86, 2)
    struct.pack_into("<H", image, 0x94, 240)
    struct.pack_into("<H", image, 0x96, 0x22)
    opt = 0x98
    struct.pack_into("<H", image, opt, 0x20b)
    struct.pack_into("<I", image, opt + 16, 0x1000)
    struct.pack_into("<Q", image, opt + 24, 0x140000000)
    struct.pack_into("<I", image, opt + 32, 0x1000)
    struct.pack_into("<I", image, opt + 36, 0x200)
    struct.pack_into("<I", image, opt + 56, 0x3000)
    struct.pack_into("<I", image, opt + 60, 0x200)
    struct.pack_into("<I", image, opt + 108, 16)
    struct.pack_into("<I", image, opt + 160, 0x2000)
    struct.pack_into("<I", image, opt + 164, 28)
    image[0x188:0x18e] = b".text\x00"
    struct.pack_into("<III", image, 0x190, 0x200, 0x1000, 0x200)
    struct.pack_into("<I", image, 0x19c, 0x200)
    struct.pack_into("<I", image, 0x1ac, 0x60000020)
    image[0x200:0x400] = b"\xc3" * 0x200
    struct.pack_into("<I", image, 0x40c, 2)
    struct.pack_into("<I", image, 0x410, 34)
    struct.pack_into("<I", image, 0x414, 0x2020)
    struct.pack_into("<I", image, 0x418, 0x420)
    image[0x420:0x424] = b"RSDS"
    image[0x424:0x434] = bytes(range(1, 17))
    struct.pack_into("<I", image, 0x434, 7)
    image[0x438:0x441] = b"seed.pdb\x00"
    return bytes(image)


def macho64():
    header = struct.pack("<IiiIIIII", 0xfeedfacf, 0x0100000c, 0, 6, 1, 72, 0, 0)
    segment = struct.pack("<II16sQQQQiiII", 0x19, 72, b"__TEXT\x00".ljust(16, b"\x00"),
                          0x100000000, 0x1000, 0, 0x200, 5, 5, 0, 0)
    return header + segment + b"\xc0\x03\x5f\xd6" * 0x40


def dex():
    header = bytearray(0x70)
    header[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", header, 32, 0x70)
    struct.pack_into("<I", header, 36, 0x70)
    struct.pack_into("<I", header, 40, 0x12345678)
    struct.pack_into("<I", header, 8, zlib.adler32(bytes(header[12:]), 1))
    return bytes(header)


def zip_bytes(entries):
    """Deterministic ZIP writer: fixed timestamps, no extra fields."""
    local = bytearray()
    central = bytearray()
    for name, payload, method in entries:
        packed = payload if method == 0 else zlib.compress(payload, 9)
        crc = zlib.crc32(payload)
        offset = len(local)
        local += struct.pack("<IHHHHHIIIHH", 0x04034b50, 20, 0, method, 0, 0x21, crc,
                             len(packed), len(payload), len(name), 0)
        local += name.encode() + packed
        central += struct.pack("<IHHHHHHIIIHHHHHII", 0x02014b50, 20, 20, 0, method, 0, 0x21, crc,
                               len(packed), len(payload), len(name), 0, 0, 0, 0, 0, offset)
        central += name.encode()
    end = struct.pack("<IHHHHIIH", 0x06054b50, 0, 0, len(entries), len(entries),
                      len(central), len(local), 0)
    return bytes(local + central + end)


def pdb():
    """Minimal MSF7 container: identity, symbols, sections, DBI and C13 lines."""
    block_size = 512
    streams = [bytearray() for _ in range(9)]
    identity = streams[1]
    identity += bytes(8) + struct.pack("<I", 7) + bytes(range(1, 17))
    symbols = streams[4]

    def symbol(kind, offset, name, size=0, type_index=0):
        proc, public = kind == 0x1110, kind == 0x110E
        record = bytearray(37 if proc else 12)
        struct.pack_into("<H", record, 0, kind)
        if proc:
            struct.pack_into("<I", record, 14, size)
            struct.pack_into("<I", record, 26, type_index)
            struct.pack_into("<I", record, 30, offset)
            struct.pack_into("<H", record, 34, 1)
        else:
            struct.pack_into("<H", record, 2, 1 if public else type_index)
            struct.pack_into("<I", record, 6, offset)
            struct.pack_into("<H", record, 10, 1)
        record += name.encode() + b"\x00"
        while (len(record) + 2) % 4:
            record += b"\x00"
        symbols.extend(struct.pack("<H", len(record)) + record)

    symbol(0x110E, 0, "seed_function")
    symbol(0x1110, 0, "seed_function", 0x40)
    streams[6] = bytearray(40)
    streams[6][0:6] = b".text\x00"
    struct.pack_into("<I", streams[6], 8, 0x200)
    struct.pack_into("<I", streams[6], 12, 0x1000)
    struct.pack_into("<I", streams[6], 36, 0x60000020)
    strings = bytes(1) + b"seed.c\x00"
    fragment = bytearray(24 + 2 * 8)
    struct.pack_into("<I", fragment, 0, 0)
    struct.pack_into("<H", fragment, 4, 1)
    struct.pack_into("<I", fragment, 8, 0x40)
    struct.pack_into("<I", fragment, 16, 2)
    struct.pack_into("<I", fragment, 20, 24 + 2 * 8)
    struct.pack_into("<I", fragment, 24, 0)
    struct.pack_into("<I", fragment, 28, 11)
    struct.pack_into("<I", fragment, 32, 8)
    struct.pack_into("<I", fragment, 36, 12)
    checksum = bytearray(8)
    struct.pack_into("<I", checksum, 0, 1)

    def subsection(kind, payload):
        return struct.pack("<II", kind, len(payload)) + payload + b"\x00" * (-len(payload) % 4)

    module = bytearray(struct.pack("<I", 4))
    module += subsection(0xF2, bytes(fragment)) + subsection(0xF4, bytes(checksum)) + subsection(0xF3, strings)
    streams[7] = module
    module_info = bytearray(64)
    struct.pack_into("<H", module_info, 34, 7)
    struct.pack_into("<I", module_info, 36, 4)
    struct.pack_into("<I", module_info, 44, len(module))
    module_info += b"seed\x00seed.obj\x00"
    while len(module_info) % 4:
        module_info += b"\x00"
    dbi = bytearray(64)
    struct.pack_into("<I", dbi, 0, 0xFFFFFFFF)
    struct.pack_into("<I", dbi, 8, 7)
    struct.pack_into("<H", dbi, 20, 4)
    struct.pack_into("<I", dbi, 24, len(module_info))
    struct.pack_into("<I", dbi, 48, 22)
    struct.pack_into("<H", dbi, 58, 0x8664)
    dbi += module_info
    optional = len(dbi)
    dbi += b"\xff" * 22
    struct.pack_into("<H", dbi, optional + 6, 8)
    struct.pack_into("<H", dbi, optional + 8, 5)
    struct.pack_into("<H", dbi, optional + 20, 6)
    streams[3] = dbi

    directory = bytearray(4 + len(streams) * 4)
    struct.pack_into("<I", directory, 0, len(streams))
    block = 3
    for index, stream in enumerate(streams):
        struct.pack_into("<I", directory, 4 + index * 4, len(stream))
        for _ in range(0, len(stream), block_size):
            directory += struct.pack("<I", block)
            block += 1
    assert len(directory) <= block_size
    image = bytearray(block * block_size)
    image[0:32] = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00"
    struct.pack_into("<I", image, 32, block_size)
    struct.pack_into("<I", image, 40, block)
    struct.pack_into("<I", image, 44, len(directory))
    struct.pack_into("<I", image, 52, 1)
    struct.pack_into("<I", image, 512, 2)
    image[1024:1024 + len(directory)] = directory
    cursor = 3
    for stream in streams:
        for offset in range(0, len(stream), block_size):
            chunk = stream[offset:offset + block_size]
            image[cursor * block_size:cursor * block_size + len(chunk)] = chunk
            cursor += 1
    return bytes(image)


def codeview_lines():
    strings = bytes(1) + b"seed.c\x00"
    checksum = struct.pack("<I", 1) + bytes(4)
    lines = bytearray(48)
    struct.pack_into("<I", lines, 0, 16)
    struct.pack_into("<HH", lines, 4, 1, 1)
    struct.pack_into("<I", lines, 8, 32)
    struct.pack_into("<I", lines, 16, 2)
    struct.pack_into("<I", lines, 20, 36)
    struct.pack_into("<I", lines, 28, 0x80000007)
    struct.pack_into("<I", lines, 32, 8)
    struct.pack_into("<HHHH", lines, 40, 2, 5, 1, 9)

    def subsection(kind, payload):
        return struct.pack("<II", kind, len(payload)) + payload + b"\x00" * (-len(payload) % 4)

    return subsection(0xF2, bytes(lines)) + subsection(0xF4, checksum) + subsection(0xF3, strings)


def container_zero_fill():
    """PT_LOAD with p_filesz 0: an extent that legitimately has no bytes."""
    image = bytearray(elf64())
    struct.pack_into("<Q", image, 0x40 + 32, 0)
    return bytes(image)


def archive_oversized_entry():
    """Central entry whose compressed size exceeds the file.

    open() accepts the directory; only extraction can prove the extent.
    """
    data = bytearray(zip_bytes([("classes.dex", dex(), 0)]))
    central = struct.unpack_from("<I", data, len(data) - 22 + 16)[0]
    struct.pack_into("<I", data, central + 20, 0xFFFF)
    return bytes(data)


def project():
    def record(address, kind, value):
        return struct.pack("<QII", address, len(kind), len(value)) + kind.encode() + value.encode()

    body = record(0, "source", hashlib.sha256(b"seed").hexdigest())
    body += record(0x1000, "name", "seed_function")
    body += record(0x1000, "prototype", "int f(long)")
    body += record(0x1004, "comment", "seed comment")
    return b"MINTPR04" + struct.pack("<I", 4) + body


def project_legacy():
    body = struct.pack("<QII", 0x1000, 4, 4) + b"name" + b"main"
    return b"MINTPR01" + struct.pack("<I", 1) + body


def rsp_modules():
    return ("<?xml version='1.0'?><!DOCTYPE library-list SYSTEM 'library-list.dtd'>"
            "<library-list version='1.0'><library name='/system/lib/libc.so'>"
            "<section address='0x1000'/></library></library-list>")


def rsp_target_xml():
    return ("<?xml version='1.0'?><target><architecture>aarch64</architecture>"
            "<feature name='org.gnu.gdb.aarch64.core'><reg name='x0' bitsize='64' regnum='0'/>"
            "<reg name='pc' bitsize='64' regnum='32'/></feature></target>")


def stateful():
    """Edit stream: op, kind index, address, value length and value bytes."""
    kinds = ["name", "comment", "bookmark", "data", "prototype", "patch", "function", "locals"]
    commands = [(0, "name", 0x1000, "first"), (0, "comment", 0x1004, "note"), (0, "function", 0x1000, "code"),
                (1, "", 0, ""), (0, "prototype", 0x1000, "int f(long)"), (2, "", 0, ""), (0, "bookmark", 0x1008, "loop")]
    out = bytearray()
    for op, kind, address, value in commands:
        out += bytes([op, kinds.index(kind) if kind else 0]) + struct.pack("<Q", address)
        out += struct.pack("<H", len(value)) + value.encode()
    return bytes(out)


def main():
    written = []
    crop = lambda data, size=1024: data[:size]

    written.append(emit("container", "elf64-min", crop(elf64())))
    written.append(emit("container", "elf32-min", crop(elf32())))
    written.append(emit("container", "pe64-min", crop(pe64())))
    written.append(emit("container", "macho64-min", crop(macho64())))
    written.append(emit("container", "dex-min", dex()))
    written.append(emit("container", "apk-min", zip_bytes([("classes.dex", dex(), 0)])))
    written.append(emit("container", "raw", b"\x00\x01\x02\x03" * 8))

    written.append(emit("archive", "stored", zip_bytes([("classes.dex", dex(), 0), ("res/a.txt", b"a", 0)])))
    written.append(emit("archive", "deflated", zip_bytes([("classes.dex", dex() * 4, 8)])))
    written.append(emit("archive", "nested", zip_bytes([("inner.zip", zip_bytes([("classes.dex", dex(), 0)]), 0)])))

    written.append(emit("debug", "dwarf", crop(elf64())))
    written.append(emit("pdb", "msf7", b"\x00" + pdb()))
    written.append(emit("pdb", "codeview-lines", b"\x01" + codeview_lines()))

    written.append(emit("project", "current", project()))
    written.append(emit("project", "legacy", project_legacy()))
    written.append(emit("project", "truncated", project()[:-6]))

    written.append(emit("protocol", "rsp-handshake", b"\x00" + b"+$PacketSize=4000#00+$vCont;c;s#00+$T05thread:2;#00"))
    written.append(emit("protocol", "dap-initialize", b"\x01" + (
        b"Content-Length: 129\r\n\r\n"
        b"{\"seq\":1,\"type\":\"response\",\"request_seq\":1,\"command\":\"initialize\","
        b"\"success\":true,\"body\":{\"supportsConfigurationDoneRequest\":true}}")))
    written.append(emit("protocol", "dap-body", b"\x02" + b"{\"supportsReadMemoryRequest\":true}"))

    written.append(emit("protocol", "rsp-modules", b"\x03" + rsp_modules().encode()))
    written.append(emit("protocol", "rsp-target-xml", b"\x03" + rsp_target_xml().encode()))

    written.append(emit("stateful", "edits", stateful()))

    # Inputs found by the first smoke campaign. They are not defect
    # reproducers: each one tripped a harness invariant that was too strong,
    # and they stay so the corrected invariant keeps being replayed.
    regression("container", "zero-fill-segment.bin", container_zero_fill())
    regression("archive", "oversized-compressed-size.bin", archive_oversized_entry())

    prune()
    for path in written:
        print(os.path.relpath(path, HERE))
    return 0


if __name__ == "__main__":
    sys.exit(main())
