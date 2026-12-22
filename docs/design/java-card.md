# Java Card Classic runtime

Vesta links and executes CAP packages in the Rust Profile runtime. The VM targets Classic 3.0.5 and the reader also accepts compact 2.3 CAP components in the Java Card 3.1 format. The controlled `VESTA-JC` order includes an applet built with Oracle Converter 3.1 targeting Classic 3.0.5. After installing and enabling the Profile through lpac, select the instance AID `F0564553540101` over PC/SC. The host needs a JDK only when rebuilding fixtures or running tools that inspect SDK artifacts. [Echo applet](../../crates/vesta-testkit/fixtures/javacard/Echo.java)

## Load and execute an applet

1. The installer validates CAP components, resolves package imports and checks class, method and field references against the available exports. [CAP components](../../crates/vesta-profile/src/cap/components.rs)
2. During installation, the VM executes the applet's installer. Selection and APDU processing subsequently use the registered instance. A Profile can contain multiple instances and linked libraries. Tests verify instance-local fields, package statics, interface dispatch and cross-channel callbacks. [Interpreter](../../crates/vesta-profile/src/jcvm/execute.rs)
3. Persistent VM state and committed GlobalPlatform operations survive a cold reopen. Restoration reconstructs the registered objects and aliases without invoking the installer again. Transient arrays follow their clear-on-reset or clear-on-deselect semantics. [Profile recovery](../../crates/vesta-profile/src/recovery.rs)

## Exercise the runtime

Use the checked-in DER fixtures and APDU scripts to test an operation through the card. Tests cover applet lifecycle callbacks, APDU lengths, transactions, arrays, exceptions, file access, Toolkit events and security domain interactions. Run the same assertions after reopening the database for behavior that depends on persistent state. For a reader-level check, use a controlled order and independently read the Profile directory and applet response over PC/SC. [Fixtures](../../crates/vesta-testkit/fixtures/javacard/) · [Linux setup](interoperability.md)

The opcode index identifies at least one test that dispatched each listed encoding. The API inventory records which declarations have a fixture containing a direct call. Consult the corresponding test for return values, error behavior and preconditions. Formal Java Card TCK acceptance requires separate evidence. [Opcode index](jcvm-3.0.5-opcodes.md) · [API coverage](jcvm-api-coverage.md)
