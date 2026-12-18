"""SYNTHETIC SetupAPI device-install logs written to Microsoft's documented text-log layout (header, [BeginLog], boot sessions, sections)."""


def section(title, subject=None, start="2026/03/02 10:15:22.412", end="2026/03/02 10:15:24.861", status="SUCCESS", body=()):
    head = f">>>  [{title}" + (f" - {subject}" if subject else "") + "]"
    return [head, f">>>  Section start {start}", *[f"     {b}" if not b.startswith("!") else b for b in body], f"<<<  Section end {end}",
            f"<<<  [Exit status: {status}]", ""]


def log(*sections, boot="2026/03/02 08:00:01.000"):
    lines = ["[Device Install Log]", "     OS Version = 10.0.19045", "     Service Pack = 0.0", "     Suite = 0x0100", "     ProductType = 1",
             "     Architecture = amd64", "", "[BeginLog]", "", f"[Boot Session: {boot}]", ""]
    for s in sections:
        lines += s
    return ("\r\n".join(lines) + "\r\n").encode()


USB = "USBSTOR\\Disk&Ven_SanDisk&Prod_Cruzer_Blade&Rev_1.00\\4C530001090528114341&0"
USB_NOSERIAL = "USBSTOR\\Disk&Ven_Generic&Prod_Flash_Disk&Rev_8.07\\7&2a3b4c5d&0&000000&0"
WPD_USB = "SWD\\WPDBUSENUM\\_??_USBSTOR#Disk&Ven_Kingston&Prod_DataTraveler&Rev_PMAP#0019E06B9C85F9A0F7550C20&0#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}"
PHONE = "SWD\\WPDBUSENUM\\{1d2a3b4c-0000-0000-0000-000000000000}#0000000000100000"
MOUSE = "HID\\VID_046D&PID_C077\\7&1b2c3d4e&0&0000"
