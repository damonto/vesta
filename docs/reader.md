# Connect the virtual reader

[Initialize a card](running.md#initialize-a-card) and choose one connection per `serve` process. Stop the previous reader before switching connections. The commands use the release binary. For a source build, replace `./vesta` with `target/debug/vesta` or the path to your build.

| Connect to | Vesta platform | Reader option |
| --- | --- | --- |
| [A local PC/SC client over USB/IP](#attach-the-reader) | Linux, macOS, Windows | `--listen-address` |
| [A local or remote PC/SC reader running vpcd](#connect-through-vpcd) | Linux | `--vpcd` |
| [A Qualcomm modem](#offer-the-card-to-a-qualcomm-modem) | Linux | `--uim-remote` |

## Attach the reader

Leave the [USB/IP exporter](running.md#start-or-reopen-the-card) running. Vesta accepts a numeric loopback address and one attachment at a time. These instructions use `127.0.0.1:3240` on the same machine.

### Linux

Install `usbip`, `lsusb` and the `vhci_hcd` module for the running kernel. In a second terminal, confirm that the export lists bus ID `1-1` before attaching.

```sh
sudo modprobe vhci_hcd
usbip list -r 127.0.0.1
sudo usbip attach -r 127.0.0.1 -b 1-1
lsusb -d 1209:0001
```

The last command should show the imported reader. Keep the bus and device numbers for [PC/SC troubleshooting](#use-a-private-driver-match).

### macOS and Windows

Use a USB/IP **import** client to attach bus ID `1-1` from `127.0.0.1:3240`.

- On macOS, add `127.0.0.1` in [usbip-macos](https://github.com/karstx/usbip-macos) and select `1-1`. Run `system_profiler SPSmartCardsDataType` and look for an ATR beside the Vesta reader.
- On Windows, choose an import client with a virtual USB host controller. Native Windows reader operation remains [unverified](design/interoperability.md).

## Read the card through PC/SC

Select the Vesta reader in your Local Profile Assistant (LPA). For USB/IP on Linux, start the PC/SC service with libccid installed. Use `pcsc_scan` to confirm reader discovery, then query the card with lpac.

```sh
pcsc_scan -r
lpac profile list
```

A new card without factory profiles returns an empty list. To run `lpac chip info` or download a profile, start Vesta with a [download identity](configuration.md#download-identities). Without one, eUICC information requests return `6985`. See [Download a test profile](download.md).

For USB/IP PIN-pad simulation, add `--reader-pin-file FILE` to `serve`. Store 4–8 ASCII digits in a private regular file, optionally followed by LF or CRLF. On Unix, remove group and other permissions. On Windows, restrict the ACL to the service account, Local System and local administrators.

### Use a private driver match

If Linux lists `1209:0001` but libccid has no matching entry, the [PC/SC launcher](../crates/vesta-ccid/tools/pcsc-client.py) starts an unprivileged daemon with a temporary match. Install Python 3.9 or later with pidfd support, bubblewrap, pcsc-lite with libudev, libccid and `setfacl`. Release the device from any other daemon.

Run from the Vesta repository root as your ordinary user. Replace `BBB/DDD` with the bus and device numbers from `lsusb`, including leading zeros.

```sh
export VESTA_TEST_USB_DEVICE=/dev/bus/usb/BBB/DDD
sudo setfacl -m u:"$(id -un)":rw "$VESTA_TEST_USB_DEVICE"
python3 crates/vesta-ccid/tools/pcsc-client.py pcsc_scan -r
python3 crates/vesta-ccid/tools/pcsc-client.py lpac profile list
```

Update the device path and ACL after reattaching. If libccid is installed outside the default location, pass `--bundle /path/to/ifd-ccid.bundle` before the client command.

### Check with an independent client

To build the [Go reader](../crates/vesta-ccid/tools/euicc-go-reader.go), check out [euicc-go](https://github.com/damonto/euicc-go) revision `fb7f863` in `../euicc-go`. Run this command from the Vesta repository root.

```sh
go -C ../euicc-go build -o "$PWD/target/euicc-go-reader" "$PWD/crates/vesta-ccid/tools/euicc-go-reader.go"
```

For a manual check, attach the reader and [set up the private driver match](#use-a-private-driver-match). The client prints the EID, profiles and notification count.

```sh
python3 crates/vesta-ccid/tools/pcsc-client.py target/euicc-go-reader
```

## Detach

Close PC/SC clients and detach the reader before stopping the USB/IP exporter. On macOS and Windows, use the import client. On Linux, replace `PORT` with the port number shown for Vesta.

```sh
usbip port
sudo usbip detach -p PORT
```

## Connect through vpcd

Install the [Virtual Smart Card reader driver](https://frankmorgner.github.io/vsmartcard/virtualsmartcard/README.html) on the PC/SC machine and start its PC/SC service. Configure vpcd to accept connections on the desired slot. The usual first-slot port is `35963`. Vesta supplies the virtual card, so leave vpicc stopped.

Vesta connects **outbound** to a DNS name, IPv4 address or bracketed IPv6 address and port, such as `[::1]:35963`. The connection carries plaintext APDUs without peer authentication. Use a trusted network or an authenticated tunnel for remote readers.

Choose the protocol your PC/SC client requests. Vesta advertises only that protocol for the lifetime of the connection.

- **T=0** is required by the native PC/SC driver in lpac 2.3.0.

  ```sh
  ./vesta serve vesta.redb --vpcd 127.0.0.1:35963 --vpcd-protocol t0
  ```

- **T=1** is the default. Use a T=1 client such as `scriptor -u -p T=1`.

  ```sh
  ./vesta serve vesta.redb --vpcd 127.0.0.1:35963
  ```

Wait for `Vesta vpcd connected`, then run `pcsc_scan -r` on the PC/SC machine. Select the virtual reader in your client. For lpac, [check the profile list](#read-the-card-through-pcsc).

Vesta exits if the initial connection fails. After a disconnect it powers down the card and retries with delays from 1 to 30 seconds. If a response is lost, check the card state before retrying a change. Vesta never replays completed commands.

Each frame can carry up to 65,535 bytes, including response status bytes. Oversized responses close the connection. Use a smaller Le or response chaining.

## Offer the card to a Qualcomm modem

On Linux, use a modem with QMI Remote UIM service `0x32` enabled in firmware. Vesta serves one modem slot per process. Specify the absolute path to its QMI control port and select slot 1–3 (default 1). For network service, use a card with an enabled USIM profile.

```sh
./vesta serve vesta.redb --uim-remote /dev/cdc-wdm0 --uim-remote-transport proxy --slot 1
```

| `--uim-remote-transport` | Port access |
| --- | --- |
| `proxy` | Start libqmi's `qmi-proxy` first. Use this mode when sharing the port. |
| `direct` | Give Vesta exclusive read/write access to the control port. |
| `auto` (default) | Tries the proxy first. Opens the port directly only when no proxy is listening. A proxy handshake or service error stops startup. |

`Remote UIM available` confirms the modem accepted the offer. The modem then obtains the ATR and sends T=0 commands. Verify that the modem reports the expected active ICCID. Vesta rejects encrypted APDUs individually and keeps the session open.

### Manage profiles over a Unix socket

If the firmware cannot route profile management commands to the remote card, add `--uim-remote-unix-socket`. This reserves ISD-R, the profile management application, for a local LPA that implements the [ES10 socket protocol](design/uim-remote-unix-socket.md#socket-protocol-v1). Use a single-port card.

**With the socket and proxy together, Vesta can reset the entire modem during recovery.** This interrupts all modem services. Review the [reset conditions](#remote-uim-startup-and-recovery) before enabling this mode.

```sh
./vesta serve vesta.redb --uim-remote /dev/cdc-wdm0 \
  --uim-remote-transport proxy --slot 1 --uim-remote-unix-socket
```

The flag takes no path. Vesta creates `/run/vesta` with mode `0700` and the socket with mode `0600`. If Vesta cannot create the directory, have the service manager create it with the reader's user as owner. Keep the `.lock` file in place even after shutdown.

Run Vesta and the LPA as the same user with access to the same device nodes. For containers, bind-mount the shared directory at `/run/vesta`. Wait for `first APDU acknowledged`, then verify the EID and active ICCID through the LPA.

| Operation | What to expect |
| --- | --- |
| List profiles or read notifications | The modem stays connected and has priority. Retry a busy read when the modem finishes. |
| Discover or download profiles | Supply a [download identity](configuration.md#download-identities). One connection can provision at a time. A newly installed profile starts disabled. |
| Enable, disable, delete or rename a profile | Service pauses while Vesta withdraws the card, applies the change and offers it again. Reconnect and verify the EID and profile state. |

A disconnect can leave a change committed without a reply. Check profiles and pending notifications before retrying. A fresh connection cannot resume a partial download.

### Remote UIM startup and recovery

Vesta exits on initial connection, service allocation or offer failure. Once the modem accepts the card, Vesta keeps the selected transport across reconnects. With the socket enabled, Vesta allows 20 seconds for activation after an offer or interruption. If activation stalls, Vesta withdraws the card and retries. An active card can stay idle indefinitely.

[Automatic modem reset](../crates/vesta-cli/src/uim_remote/recovery.rs) requires the Unix socket, a proxy connection and all of these conditions.

- The current process served an acknowledged APDU on this device, then received `AccessDenied` (`0x0052`) on three consecutive offers.
- The control device is unchanged, WDS reports the queried packet service disconnected and DMS reports the modem online. Other sessions may still be active.

Vesta requests `offline` followed by `reset`. If the modem accepts the reset, Vesta exits with status 1. The control port can change after USB re-enumeration. Rediscover the modem by a stable identifier such as its IMEI before restarting Vesta. Configure any supervisor to do the same.

An explicit refusal of `offline` ends the attempt. If a reply is lost or the reset fails, Vesta requests `online` only when the same device still reports offline. Another reset requires a new acknowledged APDU.

Resolve any storage failure before reopening the database. For a normal shutdown, close client channels and send Ctrl-C or SIGTERM. Vesta waits for acknowledgement of the current APDU response before withdrawing the card.
