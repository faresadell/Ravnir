"""USB mass-storage history from a SYSTEM hive. Hives are SYNTHETIC (tests/fixtures/winfix.py build_hive); the USBSTOR, device-property and
MountedDevices layouts follow Microsoft's documented device property keys (DEVPKEY_Device_FirstInstallDate 0x64, InstallDate 0x65,
LastArrivalDate 0x66, LastRemovalDate 0x67 in property set {83da6326-97a6-4088-9453-a1923f573b29}). A real-hive check runs when
ARGUS_SYSTEM_SAMPLE names plaso's test_data/SYSTEM (Windows 7; downloaded in CI with a pinned sha256, never committed): it is compared with the
values plaso's own USBStor plugin test asserts for the same hive."""
import hashlib
import os
import struct
import sys
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[1] / "fixtures"), str(Path(__file__).resolve().parents[2] / "packages" / "core")]
import winfix as W  # noqa: E402
from argus_core.engine.parsers import regf as RG  # noqa: E402

PROPS = "{83da6326-97a6-4088-9453-a1923f573b29}"
DEV = "Disk&Ven_SanDisk&Prod_Cruzer_Blade&Rev_1.00"


def ftv(t):
    return (0xFFFF0010, struct.pack("<Q", t))           # DEVPROP_TYPE_FILETIME as stored in the hive


def prop(pid, t, win7=False):
    if win7:
        return {"name": f"{pid:08x}", "children": [{"name": "00000000", "values": [("Data", ftv(t))]}]}
    return {"name": f"{pid:04x}", "values": [("", ftv(t))]}


def usb_hive(current=1, win7=False, mounted=True, other_set=False):
    serial = {"name": "4C530001090528114341&0", "ts": W.ft(2026, 3, 5, 9, 0), "values": [("FriendlyName", W.reg_sz("SanDisk Cruzer Blade USB Device")),
                                                                                       ("ContainerID", W.reg_sz("{0a1b2c3d-0000-0000-0000-000000000001}"))],
              "children": [{"name": "Properties", "children": [{"name": PROPS, "children": [
                  prop(0x64, W.ft(2026, 3, 2, 10, 15, 22), win7), prop(0x65, W.ft(2026, 3, 2, 10, 15, 23), win7),
                  prop(0x66, W.ft(2026, 3, 5, 8, 59, 1), win7), prop(0x67, W.ft(2026, 3, 5, 11, 30), win7)]}]}]}
    noserial = {"name": "7&2a3b4c5d&0", "values": [("FriendlyName", W.reg_sz("Generic Flash Disk USB Device"))]}

    def cs(n, devs):
        return {"name": f"ControlSet{n:03d}", "children": [{"name": "Enum", "children": [{"name": "USBSTOR", "children": devs}]}]}
    kids = [{"name": "Select", "values": [("Current", W.reg_dword(current))]},
            cs(current, [{"name": DEV, "children": [serial]}, {"name": "Disk&Ven_Generic&Prod_Flash_Disk&Rev_8.07", "children": [noserial]}])]
    if other_set:
        kids.append(cs(current + 1, [{"name": "Disk&Ven_Old&Prod_Stick", "children": [{"name": "OLD123&0"}]}]))
    if mounted:
        kids.append({"name": "MountedDevices", "values": [
            ("\\DosDevices\\E:", W.reg_bin(f"\\??\\USBSTOR#{DEV}#4C530001090528114341&0#{{53f56307-b6bf-11d0-94f2-00a0c91efb8b}}".encode("utf-16-le"))),
            ("\\DosDevices\\C:", W.reg_bin(b"\x12\x34\x56\x78" + b"\x00" * 8))]})
    return W.build_hive({"name": "ROOT", "children": kids}, name="SYSTEM")


class USB(unittest.TestCase):
    def test_devices_times_and_letters(self):
        u = RG.parse(usb_hive())["usb"]
        self.assertEqual(u["control_set"], 1)
        a, b = sorted(u["devices"], key=lambda d: d["vendor"])[::-1]
        self.assertEqual((a["vendor"], a["product"], a["revision"], a["serial"], a["serial_os_generated"], a["friendly_name"], a["drive_letters"]),
                         ("SanDisk", "Cruzer Blade", "1.00", "4C530001090528114341&0", False, "SanDisk Cruzer Blade USB Device", ["E:"]))
        self.assertEqual((a["first_install"], a["install_date"], a["last_arrival"], a["last_removal"]),
                         ("2026-03-02T10:15:22.000Z", "2026-03-02T10:15:23.000Z", "2026-03-05T08:59:01.000Z", "2026-03-05T11:30:00.000Z"))
        self.assertEqual(a["key_path"], f"ControlSet001\\Enum\\USBSTOR\\{DEV}\\4C530001090528114341&0")
        self.assertEqual((b["vendor"], b["serial_os_generated"], b["first_install"], b["drive_letters"]), ("Generic", True, None, []))

    def test_windows7_property_layout(self):
        a = next(d for d in RG.parse(usb_hive(win7=True))["usb"]["devices"] if d["vendor"] == "SanDisk")
        self.assertEqual((a["first_install"], a["last_removal"]), ("2026-03-02T10:15:22.000Z", "2026-03-05T11:30:00.000Z"))

    def test_current_control_set_only(self):
        u = RG.parse(usb_hive(current=1, other_set=True))["usb"]
        self.assertNotIn("Old", [d["vendor"] for d in u["devices"]])

    def test_not_a_system_hive(self):
        h = W.build_hive({"name": "ROOT", "children": [{"name": "Software"}]}, name="NTUSER.DAT")
        self.assertIsNone(RG.parse(h)["usb"])


class Reference(unittest.TestCase):
    SHA256 = "96dc1f1cc3c0b44ef9af72d1c18a8e6a4338c67988f303d05693ca4be6bf7eb9"

    def test_plaso_system_hive(self):
        p = os.environ.get("ARGUS_SYSTEM_SAMPLE")
        if not p:
            self.skipTest("ARGUS_SYSTEM_SAMPLE not set")
        data = Path(p).read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), self.SHA256)
        u = RG.parse(data)["usb"]
        self.assertEqual(len(u["devices"]), 1)
        d = u["devices"][0]
        # plaso tests/parsers/winreg_plugins/usbstor.py, event_data 0: display name, Disk, Ven_HP / Prod_v100w / Rev_1024, key path,
        # driver first and last installation 2011-04-01T04:52:38.6860000, no last arrival or removal time
        self.assertEqual((d["friendly_name"], d["class"], d["vendor"], d["product"], d["revision"]), ("HP v100w USB Device", "Disk", "HP", "v100w", "1024"))
        self.assertEqual(d["key_path"], "ControlSet001\\Enum\\USBSTOR\\Disk&Ven_HP&Prod_v100w&Rev_1024\\AA951D0000007252&0")
        self.assertEqual((d["first_install"], d["install_date"], d["last_arrival"], d["last_removal"]),
                         ("2011-04-01T04:52:38.686Z", "2011-04-01T04:52:38.686Z", None, None))
        self.assertEqual(d["drive_letters"], ["E:"])


if __name__ == "__main__":
    unittest.main()
