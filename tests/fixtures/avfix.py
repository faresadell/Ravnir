"""SYNTHETIC antivirus product logs for tests: the line layouts of Sophos sav.txt (UTF-16), Symantec AV logs, McAfee AccessProtectionLog.txt and
Trend Micro pccnt35.log / OfcUrlf.log, filled with made-up hosts, users, paths and detection names."""


def sophos(*lines) -> bytes:
    return ("\r\n".join(lines) + "\r\n").encode("utf-16")


def sym_time(y, mo, d, h, mi, s) -> str:
    return "".join(f"{v:02X}" for v in (y - 1970, mo - 1, d, h, mi, s))


def symantec(*rows) -> bytes:
    """rows: (time_hex, event_code, virus, path, user, description)"""
    out = []
    for t, code, virus, path, user, desc in rows:
        f = [t, str(code), "1" if virus else "3", "2", "WS-TEST01", user, virus, path, "5" if virus else "", "3" if virus else "", "14" if virus else "", "",
             "", desc] + [""] * 46
        out.append(",".join(f))
    return ("\r\n".join(out) + "\r\n").encode("latin-1")


def mcafee(*rows) -> bytes:
    """rows: tuples of 8 (date, time, status, user, process, target, rule, action) or 6 (date, time, status, process, rule, remote) fields"""
    return b"\xef\xbb\xbf" + ("\r\n".join("\t".join(r) for r in rows) + "\r\n").encode("utf-8")


def trend_scan(*rows) -> bytes:
    """rows: (yyyymmdd, hhmm, threat, action, path, filename, posix or '')"""
    return ("\r\n".join(f"{d}<;>{t}<;>{th}<;>{a}<;>1<;>0<;>{p}<;>{fn}<;><;>{px}<;><;>" for d, t, th, a, p, fn, px in rows) + "\r\n").encode("latin-1")


def trend_web(*rows) -> bytes:
    """rows: (yyyymmdd, hhmm, url, group_code, group_name, process, posix or '')"""
    return ("\r\n".join(f"{d}<;>{t}<;>1<;>{u}<;>{gc}<;>{gn}<;>1<;>1<;>{p}<;>49<;><;>0<;>{px}<;>" for d, t, u, gc, gn, p, px in rows) + "\r\n").encode("latin-1")
