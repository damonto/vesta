# Native reader enumeration on Windows and macOS

Run probe-native.py on the target host with Python 3.9 or later and pyscard. Windows uses the PowerShell PnpDevice module, and macOS uses ioreg. Attach Vesta through the host's virtual controller backend. UDE/UdeCx on Windows and an IOUSBHost virtual controller on macOS are candidate backends awaiting native validation. [Architecture](../../../docs/design/architecture.md) · [pyscard guide](https://pyscard.sourceforge.io/user-guide.html)

1. Before attachment, run the enumeration command and save its JSON output. The probe checks VID/PID 1209:0001, serial VESTA-1 and interface class 0x0B. Windows reports device instances, compatible IDs and driver services. macOS reports IORegistry device and interface nodes. Both list local PC/SC readers.
2. Attach Vesta and repeat enumeration. Identify the new reader and run the card check with its full name and the EID provisioned on the test card. The probe opens the reader exclusively, selects ISD-R and calls GetEID. Exit status zero in enumeration mode confirms USB detection. For card access, check that the JSON field eid_match is true.
3. Detach the same device and repeat enumeration. Verify that both the USB instance and the reader disappear. Keep the JSON from all three stages together with the OS and controller backend versions. [Windows PnP device properties](https://learn.microsoft.com/en-us/powershell/module/pnpdevice/get-pnpdeviceproperty)

On Windows, run the following in PowerShell, substituting the reader name and EID.

~~~powershell
py -3 -m pip install pyscard
py -3 crates/vesta-testkit/tools/probe-native.py
py -3 crates/vesta-testkit/tools/probe-native.py --reader 'Full reader name' --eid 89049032123451234512345678901235
~~~

On macOS, activate a Python virtual environment first.

~~~sh
python3 -m pip install pyscard
python3 crates/vesta-testkit/tools/probe-native.py
python3 crates/vesta-testkit/tools/probe-native.py --reader 'Full reader name' --eid 89049032123451234512345678901235
~~~
