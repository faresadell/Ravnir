"""Windows SetupAPI device-install logs. Logs here are SYNTHETIC (tests/fixtures/setupapifix.py). A real-sample check runs when ARGUS_SETUPAPI_SAMPLE
names plaso's test_data/setupapi.dev.log (downloaded in CI with a pinned sha256, never committed); it is compared with the counts and field values
that plaso's own SetupAPI parser test asserts for the same file."""
import hashlib
import os
import sys
import time
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[2] / "packages" / "core"), str(Path(__file__).resolve().parents[1])]
from argus_core.engine.classify import classify_head  # noqa: E402
from argus_core.engine.parsers import setupapi as S  # noqa: E402
from argus_core.engine.setupapi_rules import run_setupapi  # noqa: E402
from fixtures import setupapifix as F  # noqa: E402


def rules(r):
    return sorted(i.data.get("rule") for i in r.items if i.kind == "finding")


class Parse(unittest.TestCase):
    def test_sections_times_status_and_counts(self):
        d = F.log(F.section("Device Install (Hardware initiated)", F.USB, body=["dvi: {Build Driver List}", "!    dvi: Device not started", "!!!  dvi: failed"]),
                  F.section("Setup Import Driver Package", "C:\\Windows\\INF\\oem3.inf", status="SUCCESS (REBOOT_REQUIRED)"))
        self.assertEqual(classify_head(d[:2048], len(d))["evidence_type"], "windows_setupapi_log")
        p = S.parse(d)
        self.assertEqual((p["log_kind"], p["os_version"], p["boot_sessions_total"], p["unmatched_lines"]), ("dev", "10.0.19045", 1, 0))
        a, b = p["sections"]
        self.assertEqual((a["title"], a["start"], a["end"], a["exit_status"], a["warnings"], a["errors"]),
                         ("Device Install (Hardware initiated)", "2026-03-02 10:15:22.412", "2026-03-02 10:15:24.861", "SUCCESS", 1, 1))
        self.assertEqual((b["subject"], b["device"], b["exit_status"]), ("C:\\Windows\\INF\\oem3.inf", None, "SUCCESS (REBOOT_REQUIRED)"))

    def test_utf16_with_bom(self):
        d = F.log(F.section("Device Install (Hardware initiated)", F.USB)).decode().encode("utf-16")
        self.assertEqual(classify_head(d[:2048], len(d))["evidence_type"], "windows_setupapi_log")
        self.assertEqual(len(S.parse(d)["sections"]), 1)

    def test_device_ids(self):
        d = S.device(F.USB)
        self.assertEqual((d["kind"], d["vendor"], d["product"], d["revision"], d["serial"], d["serial_os_generated"]),
                         ("usb_storage", "SanDisk", "Cruzer Blade", "1.00", "4C530001090528114341&0", False))
        self.assertTrue(S.device(F.USB_NOSERIAL)["serial_os_generated"])
        w = S.device(F.WPD_USB)
        self.assertEqual((w["kind"], w["vendor"], w["product"], w["serial"], w["via_wpd"]), ("usb_storage", "Kingston", "DataTraveler", "0019E06B9C85F9A0F7550C20&0", True))
        self.assertEqual(S.device(F.PHONE)["kind"], "portable_device")
        m = S.device(F.MOUSE)
        self.assertEqual((m["kind"], m["vid"], m["pid"], m["serial_os_generated"]), ("hid", "046D", "C077", True))

    def test_not_setupapi(self):
        self.assertFalse(S.detect(b"[Unit]\nDescription=x\n"))
        with self.assertRaises(ValueError):
            S.parse(b"[Device Install Log]\n     OS Version = 10.0\n")


class Rules(unittest.TestCase):
    def test_devices_driver_path_and_signature(self):
        d = F.log(F.section("Device Install (Hardware initiated)", F.USB),
                  F.section("Device Install (Hardware initiated)", F.USB, start="2026/03/05 09:00:00.000"),
                  F.section("Device Install (Hardware initiated)", F.WPD_USB),
                  F.section("Device Install (Hardware initiated)", F.PHONE),
                  F.section("Device Install (Hardware initiated)", F.MOUSE),
                  F.section("Setup Import Driver Package", "C:\\Users\\bob\\AppData\\Local\\Temp\\drv\\gdrv.inf",
                            body=["!    sig: Verifying file against specific (valid) catalog failed! (0x800b0109)"]),
                  F.section("Setup Import Driver Package", "C:\\Windows\\System32\\DriverStore\\FileRepository\\usbstor.inf_amd64_1\\usbstor.inf"))
        r = run_setupapi("ev", "0" * 64, S.parse(d), False)
        self.assertEqual(rules(r), ["setupapi_driver_user_path", "setupapi_removable_device", "setupapi_removable_device", "setupapi_removable_device",
                                    "setupapi_signature_problem"])
        usb = next(i for i in r.items if i.data.get("rule") == "setupapi_removable_device" and i.data["vendor"] == "SanDisk")
        self.assertEqual((usb.data["installs"], usb.data["first_install"], usb.basis[0].locator), (2, "2026-03-02 10:15:22.412", "line 12"))
        drv = next(i for i in r.items if i.data.get("rule") == "setupapi_driver_user_path")
        self.assertTrue(drv.data["signature_problem"])
        self.assertEqual(r.timeline, [])
        self.assertTrue(any("local clock" in w for w in r.warnings))

    def test_ordinary_driver_activity_is_quiet(self):
        d = F.log(F.section("Device Install (Hardware initiated)", "PCI\\VEN_8086&DEV_100E&SUBSYS_001E8086&REV_02\\3&267a616a&1&18"),
                  F.section("Device Install (Hardware initiated)", F.MOUSE), F.section("Uninstall Driver Updates"))
        self.assertEqual(rules(run_setupapi("ev", "0" * 64, S.parse(d), False)), [])


class Adversarial(unittest.TestCase):
    def test_pathological_input_is_fast(self):
        evil = [b"[Device Install Log]\n[BeginLog]\n>>>  [" + b" - " * 5000 + b"]\n", b"[BeginLog]\n" + b">>>  [a]\n" * 50000,
                b"[BeginLog]\n>>>  [Device Install - USBSTOR\\" + b"&Ven_" * 3000 + b"]\n", b"[BeginLog]\n>>>  [Device Install - " + b"VID_0000&PID_0000\\" * 2000 + b"]\n"]
        t = time.monotonic()
        for e in evil:
            S.detect(e[:2048])
            try:
                S.parse(e)
            except ValueError:
                pass
        S.device("USBSTOR\\" + "Disk&Ven_" * 3000)
        self.assertLess(time.monotonic() - t, 5)


class Reference(unittest.TestCase):
    SHA256 = "77518a7e8f825ef19323e2ab5ab83ad74ee93ae4c91c4a7ffca05930065ea013"

    def test_plaso_sample(self):
        p = os.environ.get("ARGUS_SETUPAPI_SAMPLE")
        if not p:
            self.skipTest("ARGUS_SETUPAPI_SAMPLE not set")
        data = Path(p).read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), self.SHA256)
        x = S.parse(data)
        self.assertEqual(len(x["sections"]), 194)                               # plaso's test: number_of_event_data == 194
        s = x["sections"][28]                                                   # plaso's test: event_data index 28
        self.assertEqual((s["title"] + " - " + s["subject"], s["start"], s["end"], s["exit_status"]),
                         ("Device Install (DiInstallDriver) - C:\\Windows\\System32\\DriverStore\\FileRepository\\prnms003.inf_x86_8f17aac186c70ea6\\prnms003.inf",
                          "2016-10-12 03:36:30.936", "2016-10-12 03:36:30.998", "SUCCESS"))
        r = run_setupapi("ev", "0" * 64, x, False)
        usb = [i for i in r.items if i.data.get("rule") == "setupapi_removable_device"]
        self.assertEqual([(i.data["vendor"], i.data["product"], i.data["serial"]) for i in usb], [("Generic", "Flash Disk", "99E2116A&0")])


if __name__ == "__main__":
    unittest.main()
