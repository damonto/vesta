#!/usr/bin/env python3
"""Record native USB enumeration and a PC/SC GetEID on Windows or macOS."""
import argparse
import datetime
import json
import platform
import plistlib
import re
import subprocess
import sys


def windows_usb():
    # Vesta currently exports a single interface and an iSerialNumber string.
    # The VID/PID is shared, so match the full USB instance ID including serial.
    probe = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$result = @(Get-PnpDevice -PresentOnly | Where-Object {
    $_.InstanceId -eq 'USB\VID_1209&PID_0001\VESTA-1'
} | ForEach-Object {
    $ids = (Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName DEVPKEY_Device_CompatibleIds).Data
    [PSCustomObject]@{instance = $_.InstanceId; compatible_ids = @($ids)
                      status = $_.Status; class = $_.Class
                      service = (Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName DEVPKEY_Device_Service -ErrorAction SilentlyContinue).Data}
})
ConvertTo-Json -Compress -InputObject $result
"""
    output = subprocess.check_output(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", probe],
        timeout=45,
    )
    devices = json.loads(output.decode("utf-8-sig"))
    for device in devices:
        device["ccid"] = any(
            isinstance(value, str) and re.fullmatch(
                r"USB\\Class_0B(?:&SubClass_00(?:&Prot_00)?)?", value, re.I
            ) is not None
            for value in device["compatible_ids"]
        )
    return devices


def mac_usb():
    tree = subprocess.check_output(
        ["/usr/sbin/ioreg", "-a", "-r", "-l", "-c", "IOUSBHostDevice"],
        timeout=30,
    )
    matches = {}
    for node in plistlib.loads(tree):
        if (node.get("idVendor"), node.get("idProduct"), node.get("USB Serial Number")) != (
            0x1209, 0x0001, "VESTA-1",
        ):
            continue
        interfaces = [
            child["bInterfaceClass"] for child in node.get("IORegistryEntryChildren", [])
            if "bInterfaceClass" in child
        ]
        registry_id = node["IORegistryEntryID"]
        matches[registry_id] = {
            "registry_id": registry_id,
            "name": node.get("USB Product Name"),
            "serial": "VESTA-1",
            "interface_classes": interfaces,
            "ccid": 11 in interfaces,
        }
    return list(matches.values())


def read_eid(reader):
    from smartcard.scard import SCARD_SHARE_EXCLUSIVE

    conn = reader.createConnection()
    conn.connect(mode=SCARD_SHARE_EXCLUSIVE)
    try:
        def send(command):
            data, sw1, sw2 = conn.transmit(list(command))
            if sw1 == 0x61:
                tail, sw1, sw2 = conn.transmit([0, 0xC0, 0, 0, sw2])
                data.extend(tail)
            if (sw1, sw2) != (0x90, 0):
                raise RuntimeError(f"INS {command[1]:02X} returned {sw1:02X}{sw2:02X}")
            return bytes(data)

        send(bytes.fromhex("00 A4 04 0C 10 A0000005591010FFFFFFFF8900000100"))
        data = send(bytes.fromhex("80 E2 91 00 06 BF3E035C015A 00"))
        if len(data) != 21 or not data.startswith(bytes.fromhex("BF3E125A10")):
            raise ValueError("malformed ES10c GetEID response")
        eid = data[5:].hex()
        if not re.fullmatch(r"[0-9]{32}", eid):
            raise ValueError("GetEID response contains a non-decimal digit")
        return {"eid": eid, "atr": bytes(conn.getATR()).hex()}
    finally:
        conn.disconnect()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reader", help="exact PC/SC reader name from enumeration")
    parser.add_argument("--eid", help="32-digit EID expected for the test card")
    args = parser.parse_args()
    if (args.reader is None) != (args.eid is None):
        parser.error("supply both --reader and --eid for a card check")
    if args.eid is not None and not re.fullmatch(r"[0-9]{32}", args.eid):
        parser.error("--eid requires 32 decimal digits")

    system = platform.system()
    probes = {"Windows": windows_usb, "Darwin": mac_usb}
    if system not in probes:
        parser.error("run on the target Windows or macOS host")
    report = {
        "system": platform.platform(),
        "utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "mode": "card" if args.reader is not None else "enumeration",
    }
    try:
        usb = probes[system]()
        report["usb_devices"] = usb
        report["usb_ccid"] = len(usb) == 1 and usb[0]["ccid"]
        from smartcard.System import readers

        available = readers()
        report["pcsc_readers"] = [str(reader) for reader in available]
        if args.reader is not None:
            if not report["usb_ccid"]:
                raise ValueError("expected one VESTA-1 device with a USB CCID interface")
            selected = [reader for reader in available if str(reader) == args.reader]
            if len(selected) != 1:
                raise ValueError("expected exactly one reader matching --reader")
            report["card"] = read_eid(selected[0])
            report["eid_match"] = report["card"]["eid"] == args.eid
    except Exception as exc:
        report["error"] = str(exc)
    print(json.dumps(report, indent=2, ensure_ascii=True))
    if "error" in report or not report.get("usb_ccid"):
        return 1
    return 0 if args.reader is None or report["eid_match"] else 1


if __name__ == "__main__":
    sys.exit(main())
