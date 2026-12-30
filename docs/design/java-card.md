# Java Card Classic runtime

The Profile runtime links compact CAP packages and executes their applets. It targets Java Card Classic 3.0.5 and accepts compact 2.3 CAP components from the Java Card 3.1 format. Running the emulator with prebuilt fixtures requires no JDK.

For a reader-level example, install the controlled `VESTA-JC` order through lpac, enable the Profile and select instance AID `F0564553540101` over PC/SC. Its Echo applet was built with Oracle Converter 3.1 targeting Classic 3.0.5. [Echo source](../../crates/vesta-testkit/fixtures/javacard/Echo.java) · [Linux procedure](interoperability.md)

## Load and execute an applet

1. The installer validates CAP components, resolves package imports and checks class, method and field references against the available exports. [CAP components](../../crates/vesta-profile/src/cap/components.rs)
2. During installation, the VM executes the applet's installer. Selection and APDU processing subsequently use the registered instance. A Profile can contain multiple instances and linked libraries. Tests verify instance-local fields, package statics, interface dispatch and cross-channel callbacks. [Interpreter](../../crates/vesta-profile/src/jcvm/execute.rs)
3. Persistent VM state and committed GlobalPlatform operations survive a cold reopen. Restoration reconstructs the registered objects and aliases without invoking the installer again. Transient arrays follow their clear-on-reset or clear-on-deselect semantics. [Profile recovery](../../crates/vesta-profile/src/recovery.rs)

During `Applet.install()`, the new applet is the currently selected applet. Calls to `UICCPlatform.getTheVolatileByteArray()` before and after `register()` return the same command array. A shareable method in the same package can access it. Calling a method in another package does not grant that package access. The VM prevents applets from retaining a global array reference in a field or another array. [Java Card RE §§6.2.2 and 11.2](https://docs.oracle.com/cd/E59935_01/JCCRE.pdf#page=91) · [ETSI TS 102 241 Annex A, UICCPlatform](https://www.etsi.org/deliver/etsi_ts/102200_102299/102241/17.05.01_60/ts_102241v170501p0.zip) · [Context tests](../../crates/vesta-profile/tests/static_fields.rs)

The installer passes three length-prefixed fields in a buffer of at most 127 bytes and clears that buffer on exit. The new instance becomes active for `JCSystem.isAppletActive` only after registration. Standalone profile interpretation shares one volatile command array across installers unless the caller supplies one. Its contents have no guarantee across APDUs.

[Uninstall callbacks](https://docs.oracle.com/cd/E59935_01/api/javacard/framework/AppletEvent.html#uninstall--) run with the target selected. When installation, uninstallation or deselection ends, or selection fails, the runtime clears the package's `CLEAR_ON_DESELECT` objects if no other channel still selects an instance in that package.

A standalone UICC FileView can return the same file control parameters as terminal SELECT for transparent and record EFs. Directory PIN state, BER-TLV capacity and GSM file control information depend on the card. For offline installation with those services, pass `vesta_card::PersonalizationFileControl` in the session to `vesta_profile::interpret_with_session`. An explicit provider always decides the response. [Template comparison](../../crates/vesta-card/tests/applet_lifecycle.rs)

An ordinary UICC FileView rooted at an ADF can select an EF linked to MF storage and read its file control parameters when both domains grant full access. The selection leaves the original scope in place for reading or updating the underlying contents. Administrative views use the original scope even for selection. [FileView checks](../../crates/vesta-profile/src/jcvm/file_view.rs)

## Toolkit subscriptions

An explicit Toolkit Application Reference (TAR) list takes precedence. When the list is empty, Vesta reads bytes 13 through 15 of the Toolkit instance AID, leaving byte 16 for provider data. A shorter AID or a reserved value (zero or `Bxxxxx`) supplies no implicit TAR. The installer checks for conflicts with other applets, RAM and RFM before registering the instance. Recovery uses the same rule. [ETSI TS 102 226 §8.2.1.3.2.7](https://www.etsi.org/deliver/etsi_ts/102200_102299/102226/17.02.00_60/ts_102226v170200p.pdf#page=30) · [SIMalliance Stepping Stones R7, Annex A](https://trustedconnectivityalliance.org/wp-content/uploads/2020/01/SteppingStones_R7_v100.pdf#page=167)

The File List overload of `ToolkitRegistry.registerFileEvent` stores paths using the MF and ADF identifiers in [ETSI TS 102 223 §8.18](https://www.etsi.org/deliver/etsi_ts/102200_102299/102223/18.00.00_60/ts_102223v180000p.pdf#page=164). Vesta also accepts the MF alone for updates to its immediate children. A subscription can cover an optional file that is absent from the Profile. The VM checks the nearest existing directory and rejects missing components with identifiers reserved by CREATE FILE. Registering a path neither creates the file nor grants access to it. The FileView overload requires a selection. Both reject terminated targets and enforce application boundaries. [File update tests](../../crates/vesta-card/tests/applet_lifecycle.rs)

## Link libraries and applet callbacks

SGP.22 v3.1 §2.4.11.1 Table 2 specifies Classic 3.0.5 and version 1.6 of `javacard.framework`. A library method executes in the calling applet's context. Its bytecode and exception handlers still refer to the Class and Import components of the library that defines the method. [GSMA package requirements](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2023/12/SGP.22-v3.1.pdf) · [Java Card VM specification](https://docs.oracle.com/cd/E59935_01/JCVMS.pdf)

| Contract | Regression coverage |
| --- | --- |
| Static, special and virtual invocation, VM §§7.5.55–57 | Calling `Applet.install` throws a catchable ISOException with reason `6A81`. A virtual call to `getShareableInterfaceObject` uses the receiver's override. A super call reaches the immediate superclass implementation. The framework default returns null. The tests also check a non-null result, an uncaught exception and a null receiver. [Applet API](https://docs.oracle.com/cd/E59935_01/api/javacard/framework/Applet.html) · [Test applet](../../crates/vesta-profile/tests/fixtures/AppletCalls.java) |
| Constant pool and method descriptors, VM §§6.8 and 6.14 | The client and two libraries use different import tables. The tests pass an APDU through both libraries, check a framework reference array, call a peer applet's getter, and verify commit and abort on the client's byte array. A library load with an incompatible method kind or descriptor is rejected. [Library and client sources](../../crates/vesta-profile/tests/fixtures/framework-library/) |
| Exceptions, exports and object creation, VM §§3.8, 6.13 and 7.5.70 | A library constructs and catches its package-visible exception subclass. The client keeps the instance through its public base type and also keeps a covariant array of those instances. Virtual calls read the constructor value before and after restoring the Profile. [Installation, APDU and restore tests](../../crates/vesta-profile/tests/static_fields.rs) |

Oracle Converter 3.0.5 produced the four CAPs using the framework 1.6 export file. Oracle's off-card verifier accepted each CAP against its dependencies. The tests install these CAPs as SAIP Application elements. [Fixture packager](../../crates/vesta-testkit/fixtures/javacard/package.py)

Run the four APDU and restore cases with `cargo test --locked -p vesta-profile --test static_fields -- applet_base_methods library_frames_use library_transactions_and_private library_shareable_lookup`.

## GlobalPlatform secure channels

An installed applet can call `SecureChannel.processSecurity` to submit an OCE certificate chain and start an SCP11a or SCP11c session with its associated Security Domain. Each logical channel has its own session and GET DATA continuation. When a certificate store exceeds 256 bytes, the applet catches `61xx`, sends 256 bytes from the APDU buffer, and rethrows the status. GET RESPONSE retrieves subsequent pages. The regression installs a CAP and checks the bytes returned across three APDUs. [Amendment F §4.7](https://globalplatform.org/specs-library/secure-channel-protocol-11-amendment-f/) · [Applet source](../../crates/vesta-testkit/fixtures/javacard/AppletChannel.java) · [Card regression](../../crates/vesta-card/src/security_domain/registry_tests.rs)

## GlobalPlatform Global Services

The Linux simulator sets applet privileges and the `CB` service list at installation. Later `INSTALL [for registry update]` commands requesting changes to either field return `6A80`. GP Card v2.3 §6.6.2 leaves post-install privilege changes to the card configuration.

Within a Profile, an applet with the Global Service privilege (privilege 15) can register a unique two-byte service name or a whole service family. An optional CB install parameter lists the service names and families it may register. A client can call `GPSystem.getService(null, name)` for a unique registration or use a provider AID to look up a declared service. The VM calls the provider's shareable getter with the caller AID and parameter `80` and checks that the object implements `GlobalService`. Registrations follow applet transaction rollback and survive database reopening. [GlobalPlatform §§8.1.1–8.1.3](https://globalplatform.org/wp-content/uploads/2018/03/GPC_Specification_v2.3.pdf) · [Provider and cross-package client test](../../crates/vesta-profile/tests/gp_registry.rs)

## Resume a SHA-2 digest

`MessageDigest.getInitializedMessageDigestInstance(algorithm, false)` and `InitializedMessageDigest.OneShot.open(algorithm)` support SHA-224, SHA-256, SHA-384 and SHA-512. Shared access and other initialized algorithms raise `CryptoException.NO_SUCH_ALGORITHM`. Supply all eight intermediate words and a positive block-aligned byte count to `setInitialDigest`, both in big-endian order. A regular instance accepts multiple `update` calls across APDUs. A OneShot instance takes the remaining input in `doFinal`.

After `doFinal`, explicit reset or a cold reopen, a regular instance starts with an empty message. Persistent references retain their type and aliases. Suspension requires a quiescent digest. Run `cargo test --locked -p vesta-profile --test ts48 initialized_sha` to exercise the [test applet](../../crates/vesta-profile/tests/fixtures/InitializedDigest.java) and its [compiled Profile element](../../crates/vesta-profile/tests/fixtures/initialized-digest.der).

## CAP loading and runtime error handling

| Contract | Applet or loader behavior |
| --- | --- |
| CAP components, VM §§6.5, 6.9 and 6.15 | A library containing only remote interfaces can supply a Class signature pool. Its exported interface offset includes the pool. An omitted Debug component with directory size zero loads successfully. An explicitly empty Debug component fails loading. [CAP tests](../../crates/vesta-profile/src/cap/tests.rs) |
| Compact CAP without Descriptor, VM §§6.6, 6.8–6.10 and 6.13 | The installer resolves directly allocated applets and Object helpers from the relocation table. It derives argument and return categories from method bodies, tracks helper and byte-array references through fields, local variables and return values, and verifies the resulting calls. Package snapshots preserve shared helper objects and their primitive arrays. A local Shareable interface can export methods whose exact ABI is recoverable (currently int parameters and int or void returns). Callable methods with ambiguous signatures return `Unsupported`. For a method absent from the Applet entry points, virtual tables and constant pool targets, unused argument words reserve uninitialized locals. The verifier checks the entire body, rejects reads before assignment and still requires compatible argument types at every call. [CAP tests](../../crates/vesta-profile/src/cap/tests.rs) · [Verifier tests](../../crates/vesta-profile/src/jcvm/verify.rs) The counter fixture exercises a helper constructor, a static method, a virtual method and an independent client. [Counter source](../../crates/vesta-testkit/fixtures/javacard/CompactCounterApplet.java) · [APDU regression](../../crates/vesta-profile/tests/ts48.rs) · [Database reopen](../../crates/vesta-host/src/restart_tests/cap_linking.rs) |
| Byte-array initializers in compact CAPs, VM §§7.5.13, 7.5.17 and 7.5.71 | After `newarray` and `dup`, each `bastore` consumes the duplicate, index and value. The loader tracks the surviving reference and infers `byte[]` only when all non-null writes have that type. The verifier still checks every array access and assignment. [Reference inference tests](../../crates/vesta-profile/src/cap/stripped_applets/references.rs) |
| T=0 interruption, RE §9.4.1.3 and Classic APDU API | After a missing GET RESPONSE or command reissue, another `sendBytes` or `sendBytesLong` raises `APDUException.ILLEGAL_USE`. Input transfer, output setup and `setOutgoingAndSend` raise `APDUException.IO_ERROR`. [APDU API](https://docs.oracle.com/cd/E59935_01/api/javacard/framework/APDU.html) · [Method tests](../../crates/vesta-profile/src/jcvm/apdu_tests.rs) |
| Common Service Format | In either T=0 error state, `BasicService.isProcessed` returns true. Reading the output length or status, marking the command processed, or reporting success or failure raises `ServiceException.CANNOT_ACCESS_OUT_COMMAND`. [Service implementation and tests](../../crates/vesta-profile/src/jcvm/basic_service.rs) |
| AID output during a shareable call, RE §9.3 | A server method can call `AID.getBytes` and `AID.getPartialBytes` during the caller's transaction. If the commit buffer cannot cover the whole persistent destination range, the operation raises `TransactionException.BUFFER_FULL` and preserves the data and remaining capacity. [AID API](https://docs.oracle.com/cd/E59935_01/api/javacard/framework/AID.html) · [Shared-call regression](../../crates/vesta-profile/src/jcvm/shareable.rs) |

## Exercise the runtime

| Question | Where to look |
| --- | --- |
| Did the interpreter execute an opcode? | The [opcode index](jcvm-3.0.5-opcodes.md) records a test that reached each encoding. |
| Does a compiled fixture call a particular API? | The [method inventory](jcvm-api-coverage.md) maps declarations to direct calls in CAP load blocks. |
| What did an applet return, and which changes survived reopening? | Inspect the assertions in the named APDU and restore tests. The [fixtures](../../crates/vesta-testkit/fixtures/javacard/) include applet sources and compiled inputs. |

Formal Java Card TCK acceptance remains unverified.
