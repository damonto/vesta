# Connect the Linux reader

Vesta connects your LPA to a virtual smart-card reader through USB/IP and PC/SC. Each reader accepts one client at a time. The examples use bus ID `1-1` and device ID `1209:0001`.

## Attach the reader

Install or build Vesta and initialize a card database following the [running guide](running.md). These examples use a source build; for a release archive, replace `target/debug/vesta` with `./vesta`. Start the exporter from the repository root, using the path to that database.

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

A card initialized without factory profiles should return an empty profile list. For a full download with a test identity, follow the [Linux interoperability procedure](design/interoperability.md).

### Use a private driver match

If `lsusb` sees the reader but libccid lacks a matching entry, the [PC/SC launcher](../crates/vesta-ccid/tools/pcsc-client.py) runs an unprivileged daemon with a temporary driver match for Vesta. Install Python 3.9 or later with Linux pidfd support, bubblewrap, pcsc-lite with libudev, and libccid. Release the device from any daemon that already owns it. Substitute the bus and device numbers from `lsusb` for `BBB/DDD` below, then run the clients as your ordinary user.

```sh
sudo setfacl -m u:"$(id -un)":rw /dev/bus/usb/BBB/DDD
python3 crates/vesta-ccid/tools/pcsc-client.py pcsc_scan -r
python3 crates/vesta-ccid/tools/pcsc-client.py lpac profile list
```

Pass `--bundle /path/to/ifd-ccid.bundle` before the client command if your distribution installs the bundle outside the default location.

### Check with an independent client

With [euicc-go](https://github.com/damonto/euicc-go) revision `fb7f863` checked out in `../euicc-go`, build the [Go reader](../crates/vesta-ccid/tools/euicc-go-reader.go) from the Vesta repository root. The client reads the EID, profiles and notifications over PC/SC.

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
