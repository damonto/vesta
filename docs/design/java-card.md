# Java Card Classic runtime

Vesta links and executes CAP packages in the Rust Profile runtime. The VM targets Classic 3.0.5 and the reader also accepts compact 2.3 CAP components in the Java Card 3.1 format. The controlled `VESTA-JC` order includes an applet built with Oracle Converter 3.1 targeting Classic 3.0.5. After installing and enabling the Profile through lpac, select the instance AID `F0564553540101` over PC/SC. The host needs a JDK only when rebuilding fixtures or running tools that inspect SDK artifacts. [Echo applet](../../crates/vesta-testkit/fixtures/javacard/Echo.java)

## Load and execute an applet

1. The installer validates CAP components, resolves package imports and checks class, method and field references against the available exports. [CAP components](../../crates/vesta-profile/src/cap/components.rs)
2. During installation, the VM executes the applet's installer. Selection and APDU processing subsequently use the registered instance. A Profile can contain multiple instances and linked libraries. Tests verify instance-local fields, package statics, interface dispatch and cross-channel callbacks. [Interpreter](../../crates/vesta-profile/src/jcvm/execute.rs)
3. Persistent VM state and committed GlobalPlatform operations survive a cold reopen. Restoration reconstructs the registered objects and aliases without invoking the installer again. Transient arrays follow their clear-on-reset or clear-on-deselect semantics. [Profile recovery](../../crates/vesta-profile/src/recovery.rs)

## Link libraries and applet callbacks

SGP.22 v3.1 §2.4.11.1 Table 2 specifies Classic 3.0.5 and version 1.6 of `javacard.framework`. A library method executes in the calling applet's context. Its bytecode and exception handlers still refer to the Class and Import components of the library that defines the method. [GSMA package requirements](../references/gsma/SGP.22-v3.1.md) · [Java Card VM specification](../references/supporting/sources/java-card-vm-v3.0.5.pdf)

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

Within a Profile, an applet with the Global Service privilege (privilege 15) can register a unique two-byte service name or a whole service family. An optional CB install parameter lists the service names and families it may register. A client can call `GPSystem.getService(null, name)` for a unique registration or use a provider AID to look up a declared service. The VM calls the provider's shareable getter with the caller AID and parameter `80` and checks that the object implements `GlobalService`. Registrations follow applet transaction rollback and survive database reopening. [GlobalPlatform §§8.1.1–8.1.3](../references/supporting/globalplatform/GPC-SPE-034-v2.3.md) · [Provider and cross-package client test](../../crates/vesta-profile/tests/gp_registry.rs)

## Resume a SHA-2 digest

`MessageDigest.getInitializedMessageDigestInstance(algorithm, false)` and `InitializedMessageDigest.OneShot.open(algorithm)` support SHA-224, SHA-256, SHA-384 and SHA-512. Shared access and other initialized algorithms raise `CryptoException.NO_SUCH_ALGORITHM`. Supply all eight intermediate words and a positive block-aligned byte count to `setInitialDigest`, both in big-endian order. A regular instance accepts multiple `update` calls across APDUs. A OneShot instance takes the remaining input in `doFinal`.

After `doFinal`, explicit reset or a cold reopen, a regular instance starts with an empty message. Persistent references retain their type and aliases. Suspension requires a quiescent digest. Run `cargo test --locked -p vesta-profile --test ts48 initialized_sha` to exercise the [test applet](../../crates/vesta-profile/tests/fixtures/InitializedDigest.java) and its [compiled Profile element](../../crates/vesta-profile/tests/fixtures/initialized-digest.der).

## CAP loading and runtime error handling

| Contract | Applet or loader behavior |
| --- | --- |
| CAP components, VM §§6.5, 6.9 and 6.15 | A library containing only remote interfaces can supply a Class signature pool. Its exported interface offset includes the pool. An omitted Debug component with directory size zero loads successfully. An explicitly empty Debug component fails loading. [CAP tests](../../crates/vesta-profile/src/cap/tests.rs) |
| Stripped multi-applet CAP, VM §§6.3 and 6.6 | Independent applet classes can omit the Descriptor when each installer directly allocates one identifiable applet class and invokes its constructor. For internal static helpers the linker can recover zero-argument primitive or void signatures. The regression removes the Descriptor from the same two-applet package, installs both instances, exchanges APDUs through each and restores their shared statics and instance fields. [Installation and restore test](../../crates/vesta-profile/tests/static_fields.rs) |
| T=0 interruption, RE §9.4.1.3 and Classic APDU API | After a missing GET RESPONSE or command reissue, another `sendBytes` or `sendBytesLong` raises `APDUException.ILLEGAL_USE`. Input transfer, output setup and `setOutgoingAndSend` raise `APDUException.IO_ERROR`. [APDU API](../references/supporting/sources/java-card-3.0.5-APDU.html) · [Method tests](../../crates/vesta-profile/src/jcvm/apdu_tests.rs) |
| Common Service Format | In either T=0 error state, `BasicService.isProcessed` returns true. Reading the output length or status, marking the command processed, or reporting success or failure raises `ServiceException.CANNOT_ACCESS_OUT_COMMAND`. [Service implementation and tests](../../crates/vesta-profile/src/jcvm/basic_service.rs) |
| AID output during a shareable call, RE §9.3 | A server method can call `AID.getBytes` and `AID.getPartialBytes` during the caller's transaction. If the commit buffer cannot cover the whole persistent destination range, the operation raises `TransactionException.BUFFER_FULL` and preserves the data and remaining capacity. [AID API](../references/supporting/sources/java-card-3.0.5-AID.html) · [Shared-call regression](../../crates/vesta-profile/src/jcvm/shareable.rs) |

## Exercise the runtime

Use the checked-in DER fixtures and APDU scripts to test an operation through the card. Tests cover applet lifecycle callbacks, APDU lengths, transactions, arrays, exceptions, file access, Toolkit events and security domain interactions. Run the same assertions after reopening the database for behavior that depends on persistent state. For a reader-level check, use a controlled order and independently read the Profile directory and applet response over PC/SC. [Fixtures](../../crates/vesta-testkit/fixtures/javacard/) · [Linux setup](interoperability.md)

The opcode index identifies at least one test that dispatched each listed encoding. The API inventory records which declarations have a fixture containing a direct call. Consult the corresponding test for return values, error behavior and preconditions. Formal Java Card TCK acceptance requires separate evidence. [Opcode index](jcvm-3.0.5-opcodes.md) · [API coverage](jcvm-api-coverage.md)
