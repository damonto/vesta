# Connect the virtual reader

Vesta connects your LPA to a virtual smart-card reader through USB/IP or, on Linux, [vpcd](#connect-through-vpcd), both accessed through PC/SC. Each Vesta process uses one reader connection. The USB/IP examples use bus ID `1-1` and device ID `1209:0001`.

## Attach the reader

Install or build Vesta and initialize a card database following the [running guide](running.md). These examples use a source build; for a release archive, replace `target/debug/vesta` with `./vesta`. Start the exporter from the repository root, using the path to that database.

```sh
target/debug/vesta serve vesta.redb --listen-address 127.0.0.1:3240
```

Leave the exporter running. On Windows and macOS use a USB/IP **import** client for your system. List the devices at `127.0.0.1:3240`, attach bus ID `1-1`, then select the resulting smart-card reader in your PC/SC client. Use the import client to detach it when finished. The [interoperability record](design/interoperability.md#recorded-results) lists the platforms on which PC/SC and LPA operation have been exercised.

On macOS, add `127.0.0.1` in the [usbip-macos](https://github.com/karstx/usbip-macos) app and select `1-1`. Run `system_profiler SPSmartCardsDataType` and look for an ATR beside the Vesta reader. The reader advertises the eUICC's 3 V and 1.8 V supplies. After upgrading an exporter that advertised 5 V, detach and reattach the device so macOS reads the new descriptor.

On Windows, use a client with a Windows virtual host controller and its device-attach operation.

On Linux, in another terminal on the same host, load the virtual USB controller, check the export, then attach it. You need the `vhci_hcd` module for the running kernel, `usbip` and `lsusb`.

```sh
sudo modprobe vhci_hcd
usbip list -r 127.0.0.1
sudo usbip attach -r 127.0.0.1 -b 1-1
lsusb -d 1209:0001
```

For USB/IP PIN-pad simulation, pass `--reader-pin-file FILE` to `serve`. Store 4–8 ASCII digits in a private regular file, optionally followed by LF or CRLF. On Unix, remove group and other permissions. On Windows, use a private ACL allowing the service account, Local System and local administrators.

## Read the card through PC/SC

On Linux, use the system PC/SC daemon if its libccid driver recognizes the device. Confirm reader discovery before querying the card.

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

## Connect through vpcd

Install the [Virtual Smart Card reader driver](https://frankmorgner.github.io/vsmartcard/virtualsmartcard/README.html) on the PC/SC machine and start its PC/SC service. Configure vpcd to accept virtual-card connections; its usual first-slot port is `35963`. Vesta implements the virtual card itself, so no separate vpicc process is needed. This connection does not require USB/IP or `vhci_hcd`.

After [initializing a card database](running.md), connect Vesta to the configured slot:

```sh
target/debug/vesta serve vesta.redb --vpcd 127.0.0.1:35963
```

T=1 is the default and requires a client that requests T=1, such as `scriptor -u -p T=1`. The PC/SC driver in lpac 2.3.0 requests T=0 only. For that client, or another client that requires T=0, start Vesta with:

```sh
target/debug/vesta serve vesta.redb --vpcd 127.0.0.1:35963 --vpcd-protocol t0
```

On the PC/SC machine, check the virtual reader and query the card with `pcsc_scan -r` and `lpac profile list`. Select the virtual reader in clients when multiple readers are present. An empty database returns an empty Profile list. Downloads and eUICC information queries use the same [identity options](configuration.md#download-identities) as other reader connections. See the [vpcd interoperability procedure](design/interoperability.md#vpcd-through-pcsc) for a controlled download.

`--vpcd` accepts a DNS name, IPv4 address or bracketed IPv6 address followed by a port, for example `reader.example:35963` or `[::1]:35963`. It connects outward to vpcd; for remote operation, allow that connection on the reader machine. The vpcd protocol carries plaintext APDUs and has no peer authentication. Use a trusted network or an authenticated tunnel for remote connections.

The selected protocol is fixed for the connection and is the only contact protocol advertised in its ATR. T=0 handles GET RESPONSE and ENVELOPE conversion. The wire format limits each command or response to 65,535 bytes, including the two response status bytes. Larger responses disconnect the session; use smaller Le values or the application's command/response chaining. This path has no CCID PIN-pad emulation and does not accept `--reader-pin-file` or UIM Remote options.

Initial connection failure exits with an error. After a successful connection, interruptions power down the card and retry with delays of 1, 2, 4, 8, 16 and then 30 seconds. Each resolved address has a five-second connection timeout. Idle connections stay open; an incomplete incoming frame or outgoing response has a ten-second deadline. Commands already executed are never replayed after a reconnect. A completed socket write is the delivery boundary: vpcd provides no application-level acknowledgement. Ctrl-C and SIGTERM finish the current APDU and its bounded response write, then power down and exit. Storage failures stop the process.

## Offer the card to a Qualcomm modem

On Linux, Vesta can serve an existing card database directly over QMI UIM Remote (service 0x32). Use a modem with Remote UIM enabled in its firmware and a native QMI control port. Select the modem's active physical slot (1–3, default 1).

Use `--uim-remote-transport` to choose how Vesta opens the device.

- `proxy` connects only through the Linux abstract `qmi-proxy` socket. Use this when sharing a port with Sigmo. Start Sigmo first and wait for it to discover the modem. With a standalone proxy and ModemManager, start the proxy before either client.
- `direct` opens the device and synchronizes the QMI control point. It requires read/write permission and exclusive use of the port.
- `auto` (default) tries the proxy first and opens the device directly only if the socket has no listener. Proxy handshake and service errors propagate to the caller.

Once the modem accepts the initial offer, Vesta reconnects using the same transport even if the proxy starts or stops. If the initial connection, service allocation or offer fails, Vesta exits with an error.

```sh
target/debug/vesta serve vesta.redb --uim-remote /dev/cdc-wdm0 --uim-remote-transport proxy --slot 1
```

The message `Remote UIM available` means the modem accepted the offer. The same line identifies the selected transport (`qmi-proxy` or `direct`). When the modem connects, Vesta returns the card's current ATR and processes its T=0 commands. In Sigmo, check the active slot's card type, then open its eSIM profiles and compare the EID and ICCIDs with those of the served database. For a first test, use a card with an enabled test USIM profile. To query eUICCInfo2 or perform a download, supply the usual [download identity options](configuration.md#download-identities).

This mode uses one modem slot per process and one QMI control port. Encrypted command APDUs receive a failure response for that command and leave the session available for subsequent commands. On Ctrl-C or SIGTERM, Vesta waits for acknowledgement of the active APDU response, including its remaining segments, before withdrawing the offer. Target firmware must expose the remote ATR and route ordinary UIM logical-channel commands to the remote card for Sigmo to manage profiles. MBIM-only ports and firmware requiring a vendor-specific activation sequence are outside the tested path.

### Remote UIM startup and recovery

Vesta uses the standard `qmi-proxy` interface. The proxy needs no Remote UIM extensions. An accepted offer does not guarantee that the modem has finished initializing the card.

On the tested QDC507, the modem kernel reported `MBN restart` during initialization of an enabled Profile. The USB device number can stay unchanged while the modem stops acknowledging APDU responses. Vesta logs the missing transaction and reconnects without replaying the APDU. A separate DMS GetMsisdn request from a modem client can also trigger a card power cycle on this firmware.

After a restart, allow time for initialization and retry read-only queries. If USB re-enumerates, verify the control port first. Confirm the EID before managing profiles and check the card state before repeating an interrupted profile change.

When shutting down a shared setup, close the client's logical channels before stopping Vesta. Once Vesta withdraws the card, the modem may reject requests to close those channels.

### Long responses with Sigmo

Some modems truncate long responses during automatic GET RESPONSE. This can prevent Sigmo from listing profiles or retrieving a pending notification. With a version of Sigmo that supports Vesta's private APDU protocol, add `--uim-remote-compat` when starting the Remote UIM reader.

```sh
target/debug/vesta serve vesta.redb --uim-remote /dev/cdc-wdm0 --uim-remote-transport proxy --slot 1 --uim-remote-compat
```

Sigmo detects the additional application identifier (AID) and negotiates the protocol on that logical channel. Clients selecting the standard ISD-R AID keep the usual card behavior and can still encounter the modem's length limit. The option is off by default, requires `--uim-remote` and applies only to the current run. Restart without it to disable the private AID.
