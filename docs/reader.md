# Connect the virtual reader

Vesta connects your LPA to a virtual smart-card reader through USB/IP or, on Linux, [vpcd](#connect-through-vpcd), both accessed through PC/SC. On Linux, [Remote UIM](#offer-the-card-to-a-qualcomm-modem) can also serve a modem while a local LPA manages Profiles over a Unix socket. The USB/IP examples use bus ID `1-1` and device ID `1209:0001`.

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

On Linux, use a modem with QMI Remote UIM (service `0x32`) enabled in its
firmware. Each Vesta process serves one Remote UIM slot on one QMI control
port. Use the absolute path to the device and the slot number expected by
the modem (1–3, default 1). For a first test, use a card with an enabled
test USIM Profile.

```sh
target/debug/vesta serve vesta.redb --uim-remote /dev/cdc-wdm0 --uim-remote-transport proxy --slot 1
```

Choose `--uim-remote-transport` according to who owns the control port.

- `proxy` connects through the Linux abstract `qmi-proxy` socket. Start the
  proxy before Vesta when sharing the port. A standard libqmi proxy works
  without extensions.
- `direct` opens the device and synchronizes the QMI control point. It
  requires read/write permission and exclusive use of the port.
- `auto` (default) tries the proxy first. It opens the device directly only
  if the socket has no listener. A proxy handshake or service error stops
  startup.

`Remote UIM available` identifies the selected transport and confirms that
the modem accepted the offer. The modem then connects, obtains the ATR and
sends T=0 commands. Check the active ICCID against the served database.
Encrypted command APDUs fail individually and leave the session available.

Firmware can support Remote UIM yet fail to route Profile management
commands to the remote card. In that case, use the Unix socket below.

### Manage Profiles over a Unix socket

Add `--uim-remote-unix-socket` to let a local profile assistant (LPA)
manage the same card while the modem uses the USIM. The option reserves
ISD-R, the card's Profile management application, for the socket. Use a
single-port card and an LPA that implements the
[ES10 socket protocol](design/uim-remote-unix-socket.md#socket-protocol-v1).

```sh
target/debug/vesta serve vesta.redb --uim-remote /dev/cdc-wdm0 \
  --uim-remote-transport proxy --slot 1 --uim-remote-unix-socket
```

The flag takes no path argument. Vesta creates `/run/vesta` with mode
`0700` and the socket with mode `0600`. If the reader cannot create
directories under `/run`, have the service manager create `/run/vesta`
with mode `0700` and the reader's user as owner.

Run the reader and LPA under the same user and give them access to the
same device nodes. If either runs in a container, bind-mount the shared
directory at `/run/vesta` inside it. Leave the `.lock` file in place.
The kernel releases its lock when Vesta exits.

Wait for `first APDU acknowledged`, then use the LPA to read the EID and
active ICCID. Verify both before changing the card. The modem has priority
and a read can still return busy. Retry the read after the modem finishes.

| Operation | What to expect |
| --- | --- |
| List Profiles or read notifications | The modem stays connected. The reader borrows a logical channel for each command. |
| Discover or download Profiles | Supply a [download identity](configuration.md#download-identities). One connection can provision at a time. An installed Profile starts disabled. |
| Enable, disable, delete or rename a Profile | Service pauses while the reader withdraws the card, applies the change and offers it again. Reconnect and verify the EID and Profile state. |

A reset or disconnect can interrupt a download or leave a change committed
without a reply. Check the Profile list and pending notifications before
starting another operation. A fresh connection cannot resume a partial
download. See [why the reader separates modem and management traffic](design/uim-remote-unix-socket.md).

### Remote UIM startup and recovery

Vesta exits if the initial connection, service allocation or offer fails.
After the modem accepts an offer, Vesta keeps the selected transport across
reconnects. With the Unix socket enabled, the reader allows 20 seconds for
activation after an offer or interruption. If activation stalls, it withdraws
the card and retries. An active card can remain idle indefinitely.

A lost proxy connection can leave a modem rejecting new Remote UIM offers.
With `--uim-remote-unix-socket` and a proxy connection, Vesta can request a
**modem-wide reset** on any model that supports the required QMI operations.
The running reader must have served an acknowledged APDU on this device and
then received `AccessDenied` (`0x0052`) on three consecutive offers. An
initial startup failure never triggers a reset.

Vesta verifies the original control device node, queries WDS for a disconnected
packet service and checks that DMS reports online. If either query fails or
returns an unexpected value, Vesta continues the normal reconnect loop without
changing the operating mode. Otherwise, it requests `offline` followed by
`reset` through the proxy. An explicit rejection of `offline` ends the attempt.
If a reply is lost or the reset fails, Vesta requests `online` only if the
same device still reports offline. Another reset requires a new acknowledged
APDU.

The WDS check covers the queried connection. Other sessions may still be
active. A reset interrupts all modem services and can change the QMI device
path. After the modem accepts the reset, Vesta exits with status 1. Configure
your supervisor to locate the modem again by a stable identifier such as its
IMEI before restarting Vesta. If running manually, do the same before
starting the reader again.

On the tested QDC507, the modem kernel reported `MBN restart` during
initialization of an enabled Profile. The USB device number can stay the
same while the modem stops acknowledging responses. Vesta logs the missing
transaction and reconnects without replaying the APDU. A DMS GetMsisdn
request can also trigger a card power cycle on this firmware.

If USB re-enumerates, verify the control port and restart Vesta if the device
node changed. A storage failure stops the reader. Resolve the storage error
before reopening the committed database.

Close client channels before stopping Vesta. On Ctrl-C or SIGTERM, Vesta
waits for acknowledgement of the current APDU response, including any
remaining segments, before withdrawing the card.
