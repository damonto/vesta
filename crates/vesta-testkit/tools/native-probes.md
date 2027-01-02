# Verify a native reader on Windows or macOS

Use [probe-native.py](probe-native.py) to record USB enumeration, PC/SC reader discovery and an ES10c GetEID on a target host. Start the [USB/IP exporter](../../../docs/running.md#start-or-reopen-the-card) and use a [USB/IP import client](../../../docs/reader.md#macos-and-windows) to attach and detach the reader between checks.

## Prepare the probe

Run from the repository root with Python 3.9 or later. Windows uses the PowerShell PnpDevice module. macOS reads IORegistry with `ioreg`. Install pyscard in the Python environment used for the probe. [pyscard guide](https://pyscard.sourceforge.io/user-guide.html)

| Stage | Windows (PowerShell) | macOS (in a virtual environment) |
| --- | --- | --- |
| Install client dependency | `py -3 -m pip install pyscard` | `python3 -m pip install pyscard` |
| Enumerate | `py -3 crates/vesta-testkit/tools/probe-native.py` | `python3 crates/vesta-testkit/tools/probe-native.py` |

## Record a run

1. **Before attachment**, enumerate and save the JSON output. The probe matches the shared VID/PID `1209:0001`, serial `VESTA-1` and CCID interface class `0x0B`. With the device absent, expect `usb_ccid: false` and exit status 1.
2. **After attachment**, enumerate again. Expect `usb_ccid: true` and identify the new name in `pcsc_readers`. Repeat the command with `--reader 'Full reader name' --eid 89049032123451234512345678901235`, substituting the exact reader name and provisioned EID. The probe opens the reader exclusively, selects ISD-R and reads the EID. A successful card check produces `eid_match: true` and exit status 0.
3. **After detachment**, enumerate once more. Check that the USB instance and its PC/SC reader have disappeared. Keep the outputs and the OS and controller backend versions with the test record.
