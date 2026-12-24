# Linux virtual CCID reader

`vesta-ccid` exposes the card as a full-speed USB CCID reader. A terminal can send short and extended APDUs over T=0 or T=1. Each exporter accepts one imported client at a time. It uses bus ID `1-1` and the shared private-test VID/PID `1209:0001`. A distributed reader needs its own USB identifier. [Test identifier](https://pid.codes/1209/0001/)

## Attach the reader

Build the Linux host and initialize a card database following the [project quick start](../../README.md). Start the exporter from the repository root, using the path to that database.

```sh
target/debug/vesta serve card.db --listen-address 127.0.0.1:3240
```

Leave the exporter running. In another terminal on the same host, load the virtual USB controller, check the export, then attach it. You need the `vhci_hcd` module for the running kernel, `usbip` and `lsusb`.

```sh
sudo modprobe vhci_hcd
usbip list -r 127.0.0.1
sudo usbip attach -r 127.0.0.1 -b 1-1
lsusb -d 1209:0001
```

## Read the card through PC/SC

Use the system PC/SC daemon if its libccid driver recognizes the device. Confirm reader discovery before querying the card.

```sh
pcsc_scan -r
lpac chip info
lpac profile list
```

A card initialized without factory profiles should return an empty profile list. For a full download with a test identity, follow the [Linux interoperability procedure](../../docs/design/interoperability.md).

### Use a private driver match

If `lsusb` sees the reader but libccid lacks a matching entry, the [PC/SC launcher](tools/pcsc-client.py) runs an unprivileged daemon with a temporary driver match for Vesta. Install Python 3.9 or later with Linux pidfd support, bubblewrap, pcsc-lite with libudev, and libccid. Release the device from any daemon that already owns it. Substitute the bus and device numbers from `lsusb` for `BBB/DDD` below, then run the clients as your ordinary user.

```sh
sudo setfacl -m u:"$(id -un)":rw /dev/bus/usb/BBB/DDD
python3 crates/vesta-ccid/tools/pcsc-client.py pcsc_scan -r
python3 crates/vesta-ccid/tools/pcsc-client.py lpac profile list
```

Pass `--bundle /path/to/ifd-ccid.bundle` before the client command if your distribution installs the bundle outside the default location.

### Check with an independent client

With [euicc-go](https://github.com/damonto/euicc-go) revision `fb7f863` checked out in `../euicc-go`, build the [Go reader](tools/euicc-go-reader.go) from the Vesta repository root. The client reads the EID, profiles and notifications over PC/SC.

```sh
go -C ../euicc-go build -o "$PWD/target/euicc-go-reader" "$PWD/crates/vesta-ccid/tools/euicc-go-reader.go"
python3 crates/vesta-ccid/tools/pcsc-client.py target/euicc-go-reader
```

## Detach

Identify the Vesta import in `usbip port`. Replace `PORT` with the displayed port number and detach it before stopping the exporter.

```sh
usbip port
sudo usbip detach -p PORT
```

## Annex J reader commands on Linux

The Escape payload `00` returns the ASCII reader version. To test direct PIN verification, pass `--reader-pin-file FILE` to `vesta serve`. Use an owner-only regular file containing 4–8 disposable PIN digits and an optional trailing newline. The reader fills the eight-byte PIN field of a UICC VERIFY APDU. The card reports the outcome in its status word.

Prepare the [public fixture lab](../../README.md#run-all-tests-with-public-fixtures) and set `VESTA_TEST_LAB` to its path. Run the descriptor and TS.48 USIM PIN2 retry checks from the workspace root with Python 3.11 or later and `cryptography` installed. Add `--pcsc` to exercise `FEATURE_VERIFY_PIN_DIRECT` through libccid and the system daemon. This option requires pyscard and permission to attach the virtual device.

```sh
python3 crates/vesta-testkit/tools/check-ccid-pin.py --vesta target/debug/vesta --lab "$VESTA_TEST_LAB"
```

## Reader implementation

| Layer | Entry point |
| --- | --- |
| Slot activation, warm reset, voltage, protocol and data rate | [ReaderCard and command dispatch](src/lib.rs) · [ATR parsing](src/atr.rs) |
| T=0 case handling, ENVELOPE fragmentation and GET RESPONSE | [T=0 transport](src/t0.rs) |
| Endpoint state, USB requests, transfers and response delivery | [USB/IP session](src/usbip/session.rs) |
| Activation failures, clock state, time extensions, aborts and APDU transport | [Reader tests](src/tests.rs) · [Cross-component CCID tests](../vesta-testkit/tests/ccid.rs) |
