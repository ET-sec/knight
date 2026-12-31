"""Programs of Knight's own for measuring the lane's tools: arm64 ELF files of any size, made from numbers alone and never run.

`build(size)` gives exactly `size` bytes, the same ones each time. Three quarters are code: functions of 1,024 bytes, each
calling four others, so all of them are reached from the entry point with no symbol to help. Every sixteenth holds a
jump table, which Ghidra gives to its decompiler, a program beside Java. The rest is text the functions point at, and
addresses of functions. At 64 MiB that is just under the 50,000 functions an export keeps, so none is cut.

`symbols(size)` is for re-identify, which reads no code: a library that is dynamic symbols and little else, 2.8 million at
64 MiB, since LIEF makes an object with a name of its own for each.
"""

from __future__ import annotations

import random
import struct

BASE, CODE, PAGE = 0x400000, 0x1000, 0x1000
FUNCTION = 1024
WORDS = FUNCTION // 4
PROLOGUE = (0xA9BF7BFD, 0x910003FD)  # stp x29, x30, [sp, #-16]!; mov x29, sp
EPILOGUE = (0xA8C17BFD, 0xD65F03C0)  # ldp x29, x30, [sp], #16; ret
CALLS, TABLE, TEXT = 4, 30, 32


def functions(size: int) -> int:
    """How many functions a file of `size` bytes holds."""
    return (size - CODE) * 3 // 4 // PAGE * PAGE // FUNCTION


def _switch() -> list[int]:
    """if (x0 <= 7) goto table[x0]: eight cases, each adding its number and leaving."""
    words = [0xF1001C1F, 0x54000008 | (TABLE - 1) << 5, 0x10000001 | 4 << 5, 0xB8A07822, 0x8B020021, 0xD61F0020]
    words += [(8 + 2 * case) * 4 for case in range(8)]  # From the table's own start, eight words on and two for each case.
    for case in range(8):
        words += [0x11000000 | (case + 1) << 10, 0x14000000 | (TABLE - (15 + 2 * case))]  # add w0, w0, #case + 1; b to the end
    return words


def _body(rng: random.Random, count: int) -> list[int]:
    """`count` plain instructions, one in eight a branch a few words forward."""
    words = []
    for n in range(count):
        a, b, d = rng.randrange(8), rng.randrange(8), rng.randrange(8)
        if n % 8 == 0 and n + 6 < count:
            words.append(0x34000000 | rng.randrange(2, 6) << 5 | a)  # cbz w<a>, forward
        else:
            words.append(rng.choice((0x0B000000, 0x4B000000, 0x4A000000, 0x1B007C00)) | b << 16 | a << 5 | d)  # add, sub, eor, mul
    return words


def build(size: int) -> bytes:
    count = functions(size)
    if count < 4 or size % 4:
        raise ValueError("a file of whole words that holds four functions or more")
    code_end = CODE + count * FUNCTION
    rng = random.Random(1)
    switch, room = _switch(), WORDS - len(PROLOGUE) - CALLS - 2 - len(EPILOGUE)
    bodies = [struct.pack(f"<{room}I", *_body(rng, room)) for _ in range(63)]
    tabled = struct.pack(f"<{room}I", *switch, *_body(rng, room - len(switch)))
    start, end = struct.pack("<2I", *PROLOGUE), struct.pack("<2I", *EPILOGUE)
    code = bytearray()
    for i in range(count):
        here = CODE + i * FUNCTION + len(start)
        text = code_end + i % ((size - code_end) // 2 // TEXT) * TEXT
        page = (BASE + text) // PAGE - (BASE + here) // PAGE
        words = [0x90000002 | (page & 3) << 29 | (page >> 2 & 0x7FFFF) << 5, 0x91000042 | text % PAGE << 10]  # adrp and add: x2, the text
        for call in range(CALLS):
            to = 4 * i + 1 + call
            words.append(0x94000000 | (to * FUNCTION + CODE - (here + 4 * len(words))) // 4 & 0x3FFFFFF if to < count else 0xD503201F)  # bl, or nop
        code += start + struct.pack(f"<{len(words)}I", *words) + (tabled if i % 16 == 0 else bodies[i % 63]) + end
    left = size - code_end
    texts = b"".join(b"knight measuring text %08d\0\0" % n for n in range(left // 2 // TEXT))
    places = left - len(texts)
    data = texts + b"".join(struct.pack("<Q", BASE + CODE + n % count * FUNCTION) for n in range(places // 8)) + bytes(places % 8)
    head = b"\x7fELF\x02\x01\x01".ljust(16, b"\0") + struct.pack("<HHIQQQIHHHHHH", 2, 183, 1, BASE + CODE, 64, 0, 0, 64, 56, 2, 0, 0, 0)
    for flags, at, length in ((5, 0, code_end), (4, code_end, left)):
        head += struct.pack("<IIQQQQQQ", 1, flags, at, BASE + at, BASE + at, length, length, PAGE)
    return head.ljust(CODE, b"\0") + bytes(code) + data


NAMES, NAME = 256, 32  # The symbols share this many names, each this long with its zero byte: too long to lie inside a C++ string.
SYMBOL = 24
SECTIONS = b"\0.dynsym\0.dynstr\0.dynamic\0.shstrtab\0"


def symbol_count(size: int) -> int:
    """How many dynamic symbols `symbols(size)` holds, the empty first one included."""
    return (size - 64 - 2 * 56 - 5 * 16 - 1 - 7 - NAMES * NAME - len(SECTIONS) - 8 - 5 * 64) // SYMBOL


def symbols(size: int) -> bytes:
    count = symbol_count(size)
    if count < 2:
        raise ValueError("a file that holds its names and two symbols or more")
    dynamic_at = 64 + 2 * 56
    strings_at = dynamic_at + 5 * 16
    strings = b"\0" + b"".join(b"knight_measuring_symbol_%07d\0" % n for n in range(NAMES))
    table_at = -(-(strings_at + len(strings)) // 8) * 8
    names_at = table_at + count * SYMBOL
    headers_at = -(-(names_at + len(SECTIONS)) // 8) * 8
    entries = ((6, BASE + table_at), (5, BASE + strings_at), (10, len(strings)), (11, SYMBOL), (0, 0))  # DT_SYMTAB, DT_STRTAB, DT_STRSZ, DT_SYMENT, DT_NULL
    each = b"".join(struct.pack("<IBBHQQ", 1 + n * NAME, 0x12, 0, 1, BASE + 4 * n, 4) for n in range(NAMES))  # a global function each
    table = bytes(SYMBOL) + (each * (count // NAMES + 1))[:(count - 1) * SYMBOL]
    head = b"\x7fELF\x02\x01\x01".ljust(16, b"\0") + struct.pack("<HHIQQQIHHHHHH", 3, 183, 1, 0, 64, headers_at, 0, 64, 56, 2, 64, 5, 4)
    head += struct.pack("<IIQQQQQQ", 1, 4, 0, BASE, BASE, size, size, PAGE)
    head += struct.pack("<IIQQQQQQ", 2, 4, dynamic_at, BASE + dynamic_at, BASE + dynamic_at, 80, 80, 8)
    rows = [(0,) * 10]
    for name, kind, at, length, link, info, width in ((b".dynsym", 11, table_at, len(table), 2, 1, SYMBOL), (b".dynstr", 3, strings_at, len(strings), 0, 0, 0),
                                                      (b".dynamic", 6, dynamic_at, 80, 2, 0, 16), (b".shstrtab", 3, names_at, len(SECTIONS), 0, 0, 0)):
        loaded = kind != 3 or name == b".dynstr"
        rows.append((SECTIONS.index(name + b"\0"), kind, 2 if loaded else 0, BASE + at if loaded else 0, at, length, link, info, 8 if width else 1, width))
    data = head + b"".join(struct.pack("<QQ", *entry) for entry in entries) + strings
    data = (data.ljust(table_at, b"\0") + table + SECTIONS).ljust(headers_at, b"\0") + b"".join(struct.pack("<IIQQQQIIQQ", *row) for row in rows)
    return data.ljust(size, b"\0")
