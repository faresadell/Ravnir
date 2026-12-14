"""systemd journal files written per the published format (systemd.io/JOURNAL_FILE_FORMAT): SYNTHETIC test data, not from a Linux system.
Hashes are left zero (the reader does not verify them); DATA objects are not de-duplicated or hash-chained."""
import lzma
import struct

H = 272


def lz4_literals(b: bytes) -> bytes:
    """A valid LZ4 block holding only literals (one sequence)."""
    n = len(b)
    if n < 15:
        return bytes([n << 4]) + b
    rest, ext = n - 15, b""
    while rest >= 255:
        ext += b"\xff"
        rest -= 255
    return b"\xf0" + ext + bytes([rest]) + b


def lz4_with_match(b: bytes) -> bytes:
    """Literals 'b', then a 12-byte overlapping match copying the last byte (offset 1), then a 1-byte literal tail: b + last*12 + b'!'."""
    assert 0 < len(b) < 15
    return bytes([len(b) << 4 | (12 - 4)]) + b + b"\x01\x00" + bytes([1 << 4]) + b"!"


def _align(b: bytearray):
    while len(b) % 8:
        b.append(0)


def build(entries, compression=None, compact=False, state=1, break_array=False, machine=b"\x11" * 16) -> bytes:
    """entries: [(realtime_us, {field: value}, boot_id_bytes(optional))]. compression: None | 'xz' | 'lz4' | 'zstd' (flag only)."""
    out = bytearray(H)
    flag = {"xz": 1, "lz4": 2, "zstd": 4}.get(compression, 0)
    entry_offs = []
    for n, e in enumerate(entries):
        rt, fields = e[0], e[1]
        boot = e[2] if len(e) > 2 else b"\x22" * 16
        data_offs = []
        for k, v in fields.items():
            payload = f"{k}={v}".encode() if isinstance(v, str) else k.encode() + b"=" + v
            body, f = payload, 0
            if compression == "xz":
                body, f = lzma.compress(payload, format=lzma.FORMAT_XZ), 1
            elif compression == "lz4":
                body, f = struct.pack("<Q", len(payload)) + lz4_literals(payload), 2
            elif compression == "zstd":
                body, f = b"\x28\xb5\x2f\xfd" + payload, 4
            pre = 72 if compact else 64
            off = len(out)
            out += struct.pack("<BB6xQ", 1, f, pre + len(body)) + bytes(pre - 16) + body
            _align(out)
            data_offs.append(off)
        off = len(out)
        items = b"".join(struct.pack("<I", d) if compact else struct.pack("<QQ", d, 0) for d in data_offs)
        out += struct.pack("<BB6xQ", 3, 0, 64 + len(items)) + struct.pack("<QQQ", n + 1, rt, 1000 + n) + boot + bytes(8) + items
        _align(out)
        entry_offs.append(off)
    arr = len(out)
    items = b"".join(struct.pack("<I" if compact else "<Q", o) for o in entry_offs)
    out += struct.pack("<BB6xQ", 2 if break_array else 6, 0, 24 + len(items)) + bytes(8) + items
    _align(out)
    incompat = flag | (16 if compact else 0)
    struct.pack_into("<8sIIB", out, 0, b"LPKSHHRH", 0, incompat, state)
    out[40:56] = machine
    struct.pack_into("<QQ", out, 88, H, len(out) - H)
    rts = [e[0] for e in entries] or [0]
    struct.pack_into("<QQQQQQQQQ", out, 136, arr, len(entries) * 2 + 1, len(entries), len(entries), 1, arr, rts[0], rts[-1], 0)
    return bytes(out)


def us(y, mo, d, h=0, mi=0, s=0):
    import calendar
    import datetime
    return calendar.timegm(datetime.datetime(y, mo, d, h, mi, s).timetuple()) * 10**6


def sshd(msg, pid="900"):
    return {"MESSAGE": msg, "SYSLOG_IDENTIFIER": "sshd", "_PID": pid, "_COMM": "sshd", "_EXE": "/usr/sbin/sshd", "_SYSTEMD_UNIT": "ssh.service", "PRIORITY": "6"}
