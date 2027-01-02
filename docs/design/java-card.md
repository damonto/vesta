# Java Card Classic runtime

Vesta targets Java Card Classic 3.0.5 with `javacard.framework` 1.6. It also accepts compact CAP 2.3 components from the Java Card 3.1 format. The [prebuilt applets](../../crates/vesta-testkit/fixtures/javacard/) run without a JDK. Use the [opcode index](jcvm-3.0.5-opcodes.md) and [API inventory](jcvm-api-coverage.md) to check measured coverage. Formal Java Card TCK acceptance remains unverified.

## Load and execute an applet

1. The [CAP linker](../../crates/vesta-profile/src/cap/link.rs) validates the components, resolves imports and checks class, method and field references against available exports.
2. The [installer](../../crates/vesta-profile/src/application/installation/installer.rs) runs `Applet.install` with the new applet selected. The instance becomes active for `JCSystem.isAppletActive` after `register()`. The install buffer holds three length-prefixed fields, up to 127 bytes in total, and is cleared on exit.
3. The [interpreter](../../crates/vesta-profile/src/jcvm/execute.rs) handles selection, APDUs and exceptions. It delegates Java Card, UICC and GlobalPlatform services to [native implementations](../../crates/vesta-profile/src/jcvm/native.rs).
4. On reopening, [recovery](../../crates/vesta-profile/src/recovery.rs) restores committed GlobalPlatform changes, registered objects and shared references from saved state. It skips the installer to preserve secrets and objects created during installation.

`CLEAR_ON_RESET` arrays follow the card reset cycle. The runtime clears a package's `CLEAR_ON_DESELECT` objects when installation, uninstallation or deselection ends, or selection fails, provided no other channel still selects an instance from that package.

## CAP loading and runtime error handling

A compact CAP may omit its Descriptor component. The [linker](../../crates/vesta-profile/src/cap/stripped_interfaces.rs) must still resolve the target and argument types for each callable method. It returns `Unsupported` for ambiguous signatures. For stripped local Shareable interfaces, the recoverable exported signatures currently use `int` arguments and `int` or `void` results. See the [CAP tests](../../crates/vesta-profile/src/cap/tests.rs) and [bytecode verifier](../../crates/vesta-profile/src/jcvm/verify.rs).

| Failure | Effect on the applet |
| --- | --- |
| Interrupted T=0 output | After a missing GET RESPONSE or command reissue, further `sendBytes` or `sendBytesLong` calls raise `APDUException.ILLEGAL_USE`. Input transfer, output setup and `setOutgoingAndSend` raise `APDUException.IO_ERROR`. [APDU tests](../../crates/vesta-profile/src/jcvm/apdu_tests.rs) |
| Common Service Format after a T=0 interruption | `BasicService.isProcessed` returns true. Accessing the outgoing command raises `ServiceException.CANNOT_ACCESS_OUT_COMMAND`. [Service implementation](../../crates/vesta-profile/src/jcvm/basic_service.rs) |
| Insufficient commit space during a shareable AID copy | `AID.getBytes` and `getPartialBytes` raise `TransactionException.BUFFER_FULL` without modifying the destination or consuming capacity. [Shareable call tests](../../crates/vesta-profile/src/jcvm/shareable.rs) |

## Link libraries and applet callbacks

A library method runs in the calling applet's context while resolving bytecode and exception handlers through its own Class and Import components. A virtual call to `getShareableInterfaceObject` uses the receiver's override. A super call reaches the immediate superclass. Calling `Applet.install` from applet bytecode raises `ISOException` with reason `6A81`. See the [library and callback tests](../../crates/vesta-profile/tests/static_fields.rs).

## Release 17 UICC API

The [UICC API inventory](jcvm-api-coverage.md) covers the packages in SGP.22 Table 2. Vesta also implements `uicc.suspendresume` 1.0. High-update arrays and persistent-memory failure monitoring remain unsupported.

- `UICCPlatform.getTheVolatileByteArray()` returns the same command array before and after registration. Applets cannot retain a global array in a field or another array. Treat the contents as undefined across APDUs.
- For offline installation that needs directory PIN state, BER-TLV capacity or GSM file control information, pass `vesta_card::PersonalizationFileControl` in the session to `vesta_profile::interpret_with_session`. A [FileView](../../crates/vesta-profile/src/jcvm/file_view.rs) retains its original access scope even after selecting a linked file.
- Installers receive the latest terminal capability value (`A9`) from the download port. While awaiting resume, a port queues up to 255 subscribed capability changes. A further command returns `6A84`. Successful resume discards the queue. Failed resume delivers the saved changes in order. [Lifecycle tests](../../crates/vesta-card/tests/applet_lifecycle.rs) · [Resume tests](../../crates/vesta-host/src/restart_tests/suspension.rs)

### UICC suspension callbacks

On a single interface with suspension enabled in EF.UMPC, the [card](../../crates/vesta-card/src/suspension.rs) asks participating applets to evaluate the terminal's proposed time range. An exception, unknown unit or duration below the minimum ends negotiation with `9864`. Otherwise the card passes the shortest permitted duration to each `suspendOperation` before saving the session. Only a successful restore triggers `resumeIndication`.

For `uicc.suspendresume` use the corrected export from [TS 102 241 v17.5.1 Annex B](https://www.etsi.org/deliver/etsi_ts/102200_102299/102241/17.05.01_60/ts_102241v170501p0.zip). The package AID is `A0000000090005FFFFFFFF8917000000`. The v17.0.0 export uses the AID of `uicc.scws`.

## Toolkit subscriptions

An explicit Toolkit Application Reference (TAR) list takes precedence. Otherwise Vesta uses bytes 13–15 of the instance AID unless the AID is too short or the value is reserved (zero or `Bxxxxx`). Installation checks for conflicts with applets, RAM and RFM.

`ToolkitRegistry.registerFileEvent` accepts a File List or a selected FileView. A File List may name an absent optional file or the MF for updates to immediate children. Registration neither creates a file nor grants access. Both forms respect application boundaries and reject terminated targets. See the [file event tests](../../crates/vesta-card/tests/applet_lifecycle.rs).

## GlobalPlatform secure channels

An applet can use `SecureChannel.processSecurity` to submit an OCE certificate chain and start SCP11a or SCP11c with its Security Domain. Each logical channel has its own session and GET DATA continuation. For a certificate store larger than 256 bytes, the [example applet](../../crates/vesta-testkit/fixtures/javacard/AppletChannel.java) sends the first page and rethrows `61xx`. The terminal retrieves the remaining pages with GET RESPONSE.

## GlobalPlatform Global Services

An applet with privilege 15 can register a unique two-byte service name or a service family within its profile. The optional `CB` installation parameter restricts eligible registrations. Changing privileges or `CB` through INSTALL for registry update returns `6A80`.

Call `GPSystem.getService(null, name)` for a unique registration or specify a provider AID. The VM passes the caller AID and parameter `80` to the provider's shareable getter and checks for `GlobalService`. Registrations follow transaction rollback and survive reopening. [Provider and client tests](../../crates/vesta-profile/tests/gp_registry.rs)

## Resume a SHA-2 digest

`MessageDigest.getInitializedMessageDigestInstance(algorithm, false)` and `InitializedMessageDigest.OneShot.open(algorithm)` support SHA-224, SHA-256, SHA-384 and SHA-512. Other initialized algorithms and shared access raise `CryptoException.NO_SUCH_ALGORITHM`.

Pass all eight intermediate words and a positive, block-aligned byte count to `setInitialDigest` in big-endian order. A regular instance accepts `update` across APDUs. A OneShot instance takes the remaining input in `doFinal`. After `doFinal`, reset or cold reopen, a regular instance starts with an empty message. Suspension requires a quiescent digest. [Digest tests](../../crates/vesta-profile/tests/ts48.rs)

## Exercise the runtime

Follow the [Linux download guide](../download.md) with order `VESTA-JC` in place of `VESTA`. Enable the profile and select the [Echo applet](../../crates/vesta-testkit/fixtures/javacard/Echo.java) by AID `F0564553540101` on logical channel 1. The [controlled-order client](../../crates/vesta-testkit/tools/check-controlled.py) checks that command `81 46 00 00 03 01 02 03 03` returns `01 02 03 90 00`.

For offline verification, run the [installer tests](../../crates/vesta-profile/README.md#test-the-installer).
