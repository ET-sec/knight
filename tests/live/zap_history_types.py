"""Reads the history types from ZAP's own jar, run inside the built zap image with no network.

tests/test_zap.py starts the image with this script as the entrypoint and the
jar's path as its one argument. It reads
org/parosproxy/paros/model/HistoryReference.class from the jar and prints one
JSON line: every static final int field that carries a ConstantValue, by name.
containers/zap/baseline.py judges ZAP's history by these numbers, so the test holds the
wrapper's copies to the jar the image ships.
"""
import json
import struct
import sys
import zipfile

CLASS = "org/parosproxy/paros/model/HistoryReference.class"
ACC_STATIC, ACC_FINAL = 0x0008, 0x0010


def constants(data: bytes) -> dict[str, int]:
    pos = 0

    def take(n: int) -> int:
        nonlocal pos
        pos += n
        return int.from_bytes(data[pos - n:pos], "big")

    if take(4) != 0xCAFEBABE:
        raise SystemExit(f"{CLASS} is not a class file")
    take(4)  # the minor and major version
    pool: list[object] = [None] * take(2)
    i = 1
    while i < len(pool):
        tag = take(1)
        if tag == 1:  # Utf8
            n = take(2)
            pool[i] = data[pos:pos + n].decode("utf-8", "replace")
            pos += n
        elif tag == 3:  # Integer
            pool[i] = struct.unpack(">i", data[pos:pos + 4])[0]
            pos += 4
        elif tag == 4:  # Float
            pos += 4
        elif tag in (5, 6):  # Long and Double take two entries of the pool
            pos += 8
            i += 1
        elif tag in (7, 8, 16, 19, 20):
            pos += 2
        elif tag in (9, 10, 11, 12, 17, 18):
            pos += 4
        elif tag == 15:
            pos += 3
        else:
            raise SystemExit(f"{CLASS}: unknown constant pool tag {tag} at entry {i}")
        i += 1
    take(6)  # access flags, this class, super class
    interfaces = take(2)  # read first: `pos += 2 * take(2)` would add to pos as it was before take moved it
    pos += 2 * interfaces
    found = {}
    for _ in range(take(2)):
        flags, name, descriptor, attributes = take(2), take(2), take(2), take(2)
        value = None
        for _ in range(attributes):
            attribute, length = take(2), take(4)
            if pool[attribute] == "ConstantValue":
                value = pool[int.from_bytes(data[pos:pos + 2], "big")]
            pos += length
        if flags & ACC_STATIC and flags & ACC_FINAL and pool[descriptor] == "I" and isinstance(value, int):
            found[str(pool[name])] = value
    return found


with zipfile.ZipFile(sys.argv[1]) as jar:
    print(json.dumps(constants(jar.read(CLASS)), sort_keys=True))
