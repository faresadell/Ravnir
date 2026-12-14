"""systemd journal files (/var/log/journal/<machine-id>/*.journal, *.journal~), read from BYTES per the published format
(systemd.io/JOURNAL_FILE_FORMAT): header "LPKSHHRH", 8-byte aligned objects (DATA 1, FIELD 2, ENTRY 3, DATA_HASH_TABLE 4,
FIELD_HASH_TABLE 5, ENTRY_ARRAY 6, TAG 7). Read-only; nothing is written, no hash or seal is verified.

Entries are taken in the order of the entry-array chain (as journalctl does). If the chain is unusable (an archived or damaged file)
the ENTRY objects are taken in file order instead, and that is reported. DATA payloads compressed with XZ (stdlib lzma) and LZ4
(block format, decoded here) are read; ZSTD-compressed payloads are NOT decoded: they are counted and reported, never guessed.
Compact-mode files (incompatible flag 16: 32-bit item offsets) are supported.

What it shows: the fields the journal stored for each entry (MESSAGE, _COMM, _EXE, _CMDLINE, _UID, _SYSTEMD_UNIT, ...) and its
realtime timestamp (microseconds since the epoch, UTC, as written by the logging host's clock). Trusted fields (leading "_") were
added by journald; the others were supplied by the logging process."""
from __future__ import annotations

import lzma
import struct
from datetime import datetime, timezone
from typing import Optional

SIG = b"LPKSHHRH"
OBJ_DATA, OBJ_FIELD, OBJ_ENTRY, OBJ_ENTRY_ARRAY = 1, 2, 3, 6
INCOMPAT = {1: "compressed_xz", 2: "compressed_lz4", 4: "keyed_hash", 8: "compressed_zstd", 16: "compact"}
COMPAT = {1: "sealed", 2: "tail_entry_boot_id", 4: "sealed_continuous"}
STATES = {0: "offline", 1: "online", 2: "archived"}
OBJ_XZ, OBJ_LZ4, OBJ_ZSTD = 1, 2, 4
MAX_ENTRIES = 200_000
MAX_PAYLOAD = 1 << 20            # one decompressed field value
MAX_FIELD_VALUE = 2000           # kept per field
KEEP = ("MESSAGE", "PRIORITY", "SYSLOG_IDENTIFIER", "SYSLOG_FACILITY", "_PID", "_UID", "_GID", "_COMM", "_EXE", "_CMDLINE", "_SYSTEMD_UNIT",
        "_SYSTEMD_USER_UNIT", "_HOSTNAME", "_TRANSPORT", "_AUDIT_LOGINUID", "_AUDIT_SESSION", "UNIT", "USER_UNIT", "CODE_FILE", "_BOOT_ID",
        "_SOURCE_REALTIME_TIMESTAMP", "OBJECT_EXE", "OBJECT_COMM", "COREDUMP_EXE", "COREDUMP_SIGNAL_NAME")
MIN_US, MAX_US = 631152000 * 10**6, 4102444800 * 10**6


def detect(head: bytes) -> bool:
    return len(head) > 16 and head[:8] == SIG and head[16] in STATES


def lz4_block(src: bytes, size: int) -> bytes:
    """LZ4 block format (no frame): sequences of token, literals, 2-byte offset, match length. Bounded by `size`."""
    out = bytearray()
    i, n = 0, len(src)
    while i < n:
        tok = src[i]
        i += 1
        lit = tok >> 4
        if lit == 15:
            while True:
                if i >= n:
                    raise ValueError("lz4: truncated literal length")
                b = src[i]
                i += 1
                lit += b
                if b != 255:
                    break
        if i + lit > n:
            raise ValueError("lz4: literals past the end")
        out += src[i:i + lit]
        i += lit
        if len(out) > size:
            raise ValueError("lz4: output larger than declared")
        if i >= n:
            break                                   # the last sequence has literals only
        if i + 2 > n:
            raise ValueError("lz4: truncated offset")
        off = src[i] | src[i + 1] << 8
        i += 2
        if off == 0 or off > len(out):
            raise ValueError("lz4: bad match offset")
        ml = tok & 15
        if ml == 15:
            while True:
                if i >= n:
                    raise ValueError("lz4: truncated match length")
                b = src[i]
                i += 1
                ml += b
                if b != 255:
                    break
        ml += 4
        if len(out) + ml > size:
            raise ValueError("lz4: output larger than declared")
        start = len(out) - off
        if ml <= off:
            out += out[start:start + ml]
        else:
            for k in range(ml):                     # overlapping copy
                out.append(out[start + k])
    if len(out) != size:
        raise ValueError("lz4: output size does not match the declared size")
    return bytes(out)


def _ts(us) -> Optional[str]:
    if not isinstance(us, int) or not MIN_US <= us <= MAX_US:
        return None
    return datetime.fromtimestamp(us // 10**6, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + f".{us % 10**6:06d}Z"


class Journal:
    def __init__(self, data: bytes):
        if len(data) < 208 or data[:8] != SIG:
            raise ValueError("not a systemd journal file (no LPKSHHRH header)")
        self.d = data
        (self.compat, self.incompat, self.state) = struct.unpack_from("<IIB", data, 8)
        self.header_size, self.arena_size = struct.unpack_from("<QQ", data, 88)
        if self.header_size < 208 or self.header_size > len(data):
            raise ValueError("journal header size out of range")
        (self.tail_object, self.n_objects, self.n_entries, self.tail_seqnum, self.head_seqnum, self.entry_array,
         self.head_realtime, self.tail_realtime, self.tail_monotonic) = struct.unpack_from("<QQQQQQQQQ", data, 136)
        self.machine_id = data[40:56].hex()
        self.compact = bool(self.incompat & 16)
        self.unknown_incompat = self.incompat & ~0x1F
        self.cache: dict = {}
        self.errors: list = []
        self.zstd_fields = 0

    def obj(self, off: int):
        if off < self.header_size or off % 8 or off + 16 > len(self.d):
            raise ValueError(f"object offset {off} out of range")
        t, flags, size = self.d[off], self.d[off + 1], struct.unpack_from("<Q", self.d, off + 8)[0]
        if size < 16 or off + size > len(self.d):
            raise ValueError(f"object at {off}: bad size {size}")
        return t, flags, size

    def payload(self, off: int) -> Optional[bytes]:
        if off in self.cache:
            return self.cache[off]
        t, flags, size = self.obj(off)
        if t != OBJ_DATA:
            raise ValueError(f"object at {off} is not DATA")
        start = off + (72 if self.compact else 64)
        raw = self.d[start:off + size]
        if flags & OBJ_XZ:
            dec = lzma.LZMADecompressor(format=lzma.FORMAT_XZ)
            p = dec.decompress(raw, MAX_PAYLOAD)
        elif flags & OBJ_LZ4:
            n = struct.unpack_from("<Q", raw, 0)[0]
            if n > MAX_PAYLOAD:
                raise ValueError(f"DATA at {off}: declared size {n} over the limit")
            p = lz4_block(raw[8:], n)
        elif flags & OBJ_ZSTD:
            self.zstd_fields += 1
            p = None
        else:
            p = raw
        if len(self.cache) < 200_000:
            self.cache[off] = p
        return p

    def entry_offsets(self) -> tuple:
        """(offsets, source): from the entry-array chain, else every ENTRY object in file order."""
        offs, seen, a = [], set(), self.entry_array
        isz = 4 if self.compact else 8
        try:
            while a and a not in seen and len(offs) < self.n_entries and len(offs) < MAX_ENTRIES:
                seen.add(a)
                t, _, size = self.obj(a)
                if t != OBJ_ENTRY_ARRAY:
                    raise ValueError(f"entry array at {a} has object type {t}")
                nxt = struct.unpack_from("<Q", self.d, a + 16)[0]
                for p in range(a + 24, a + size - isz + 1, isz):
                    v = struct.unpack_from("<I" if self.compact else "<Q", self.d, p)[0]
                    if v == 0 or len(offs) >= self.n_entries:
                        break
                    offs.append(v)
                a = nxt
            if offs:
                return offs, "entry_array"
        except ValueError as e:
            self.errors.append(f"entry-array chain unusable: {e}"[:200])
        return self.scan(), "object_scan"

    def scan(self) -> list:
        offs, p, end = [], self.header_size, min(len(self.d), self.header_size + self.arena_size)
        while p + 16 <= end and len(offs) < MAX_ENTRIES:
            t = self.d[p]
            size = struct.unpack_from("<Q", self.d, p + 8)[0]
            if t == 0 or size < 16 or p + size > len(self.d):
                break
            if t == OBJ_ENTRY:
                offs.append(p)
            p += (size + 7) & ~7
        return offs

    def entry(self, off: int) -> dict:
        t, _, size = self.obj(off)
        if t != OBJ_ENTRY:
            raise ValueError(f"object at {off} is not an ENTRY")
        seq, rt, mono = struct.unpack_from("<QQQ", self.d, off + 16)
        boot = self.d[off + 40:off + 56].hex()
        isz = 4 if self.compact else 16
        fields: dict = {}
        unread = 0
        for p in range(off + 64, off + size - isz + 1, isz):
            v = struct.unpack_from("<I" if self.compact else "<Q", self.d, p)[0]
            try:
                pl = self.payload(v)
            except (ValueError, lzma.LZMAError, struct.error) as e:
                if not unread and len(self.errors) < 50:      # one message per entry
                    self.errors.append(f"entry at {off}: {e}"[:200])
                unread += 1
                continue
            if pl is None or b"=" not in pl:
                unread += 1
                continue
            k, _, val = pl.partition(b"=")
            name = k.decode("ascii", "replace")
            if name in fields:                      # repeated field (multiple values): keep the first
                continue
            fields[name] = val[:MAX_FIELD_VALUE].decode("utf-8", "replace")
        return {"offset": off, "seqnum": seq, "realtime_us": rt, "time": _ts(rt), "monotonic_us": mono, "boot_id": boot, "fields": fields,
                "unread_fields": unread}


def parse(data: bytes, limit: int = MAX_ENTRIES) -> dict:
    j = Journal(data)
    out = {"kind": "systemd_journal", "state": STATES.get(j.state, str(j.state)), "machine_id": j.machine_id,
           "compatible_flags": [v for k, v in COMPAT.items() if j.compat & k], "incompatible_flags": [v for k, v in INCOMPAT.items() if j.incompat & k],
           "header_entries": j.n_entries, "head_time": _ts(j.head_realtime), "tail_time": _ts(j.tail_realtime), "entries": [], "source": None,
           "errors": j.errors, "zstd_fields": 0, "truncated": False}
    if j.unknown_incompat:
        raise ValueError(f"journal uses unknown incompatible flags 0x{j.unknown_incompat:x}; not read")
    offs, out["source"] = j.entry_offsets()
    if len(offs) > limit:
        offs, out["truncated"] = offs[:limit], True
    for off in offs:
        try:
            out["entries"].append(j.entry(off))
        except (ValueError, struct.error) as e:
            if len(j.errors) < 50:
                j.errors.append(str(e)[:200])
    out["zstd_fields"] = j.zstd_fields
    out["truncated"] = out["truncated"] or len(offs) >= MAX_ENTRIES
    return out
