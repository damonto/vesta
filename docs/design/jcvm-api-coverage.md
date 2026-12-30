# Java Card API coverage

Of the 489 constructors and methods in scope, 360 have a direct call in at least one of the 403 DER fixtures scanned. Each linked fixture identifies a CAP load block containing the call. For runtime behavior and expected results, inspect the corresponding APDU or Rust test. [Applet fixtures](../../crates/vesta-testkit/fixtures/javacard) · [Profile runtime fixtures](../../crates/vesta-profile/tests/fixtures)

The inventory covers the eleven packages in SGP.22 v3.1 §2.4.11.1 Table 2. It counts each overload at its declaring class using the Oracle Classic 3.0.5 Javadoc, ETSI TS 102 241 v17.0.0 and TS 131 130 v9.4.0 annexes and public and protected GlobalPlatform 1.6 API. Constants, class initialization and the optional NFC packages in Table 3 fall outside its scope.

| Package | Classes and interfaces | Declared methods and constructors | Direct calls witnessed |
| --- | ---: | ---: | ---: |
| java.lang | 12 | 13 | 13 |
| java.io | 1 | 1 | 1 |
| javacard.framework | 23 | 121 | 117 |
| javacard.security | 34 | 165 | 73 |
| javacardx.crypto | 4 | 30 | 17 |
| uicc.access | 4 | 17 | 17 |
| uicc.system | 5 | 6 | 6 |
| uicc.toolkit | 18 | 81 | 80 |
| uicc.usim.access | 2 | 0 | 0 |
| uicc.usim.toolkit | 4 | 7 | 7 |
| org.globalplatform | 12 | 48 | 29 |
| **Total** | **119** | **489** | **360** |

## Export versions and reproduction

The checker compares the TS 102 241 v9.2.0 and v17.0.0 exports for `uicc.access`, `uicc.system` and `uicc.toolkit`. Each earlier method must retain its CAP call mapping. The [import tests](../../crates/vesta-profile/src/cap/tests.rs) check the supported major and minor versions independently.

The archived TS 31.130 V9.4.0 export declares `uicc.usim.toolkit` 1.7. SGP.22 Table 2 names version 1.8. The 1.7 and 1.11 exports share the package AID and the signatures and token assignments of all 26 exported methods. The linker regression exercises a 1.8 import. The exact 1.8 binary export still needs independent verification. The USIM access export in the Release 9 annex is 1.3, above the Table 2 minimum of 1.0.

From the repository root, supply the Oracle Classic SDK export directory. The checker also needs Python, the JDK's `javap`, the matching Javadoc archives, the ETSI annexes and the GP 1.6 API JAR.

```sh
python3 crates/vesta-testkit/tools/check-jcvm-api-coverage.py --oracle-exports /path/to/api_export_files_3.0.5
```

The checker verifies declarations, links and summary counts. “No direct call” allows for other execution paths, including inherited calls, runtime callbacks and tests that construct bytecode.

## java.lang

| Declaring class | Method or constructor | Fixture with direct call |
| --- | --- | --- |
| ArithmeticException | `ArithmeticException()` | [lang-exception-objects.der](../../crates/vesta-testkit/fixtures/javacard/lang-exception-objects.der) |
| ArrayIndexOutOfBoundsException | `ArrayIndexOutOfBoundsException()` | [lang-exception-objects.der](../../crates/vesta-testkit/fixtures/javacard/lang-exception-objects.der) |
| ArrayStoreException | `ArrayStoreException()` | [typed-array-covariance.der](../../crates/vesta-testkit/fixtures/javacard/typed-array-covariance.der) |
| ClassCastException | `ClassCastException()` | [lang-exception-objects.der](../../crates/vesta-testkit/fixtures/javacard/lang-exception-objects.der) |
| Exception | `Exception()` | [remote-exception-join.der](../../crates/vesta-testkit/fixtures/javacard/remote-exception-join.der) |
| IndexOutOfBoundsException | `IndexOutOfBoundsException()` | [lang-exception-objects.der](../../crates/vesta-testkit/fixtures/javacard/lang-exception-objects.der) |
| NegativeArraySizeException | `NegativeArraySizeException()` | [lang-exception-objects.der](../../crates/vesta-testkit/fixtures/javacard/lang-exception-objects.der) |
| NullPointerException | `NullPointerException()` | [lang-exception-objects.der](../../crates/vesta-testkit/fixtures/javacard/lang-exception-objects.der) |
| Object | `Object()` | [base.der](../../crates/vesta-testkit/fixtures/javacard/inheritance/base.der) |
| Object | `equals(java.lang.Object)` | [ber-tag.der](../../crates/vesta-testkit/fixtures/javacard/ber-tag.der) |
| RuntimeException | `RuntimeException()` | [base.der](../../crates/vesta-testkit/fixtures/javacard/library-exception-classes/base.der) |
| SecurityException | `SecurityException()` | [lang-exception-objects.der](../../crates/vesta-testkit/fixtures/javacard/lang-exception-objects.der) |
| Throwable | `Throwable()` | [throwable.der](../../crates/vesta-testkit/fixtures/javacard/throwable.der) |

## java.io

| Declaring class | Method or constructor | Fixture with direct call |
| --- | --- | --- |
| IOException | `IOException()` | [io-exception.der](../../crates/vesta-testkit/fixtures/javacard/io-exception.der) |

## javacard.framework

| Declaring class | Method or constructor | Fixture with direct call |
| --- | --- | --- |
| AID | `AID(byte[], short, byte)` | [adf-view.der](../../crates/vesta-testkit/fixtures/javacard/adf-view.der) |
| AID | `getBytes(byte[], short)` | [adf-view.der](../../crates/vesta-testkit/fixtures/javacard/adf-view.der) |
| AID | `equals(java.lang.Object)` | [extended.der](../../crates/vesta-testkit/fixtures/javacard/extended.der) |
| AID | `equals(byte[], short, byte)` | [extended.der](../../crates/vesta-testkit/fixtures/javacard/extended.der) |
| AID | `partialEquals(byte[], short, byte)` | [extended.der](../../crates/vesta-testkit/fixtures/javacard/extended.der) |
| AID | `RIDEquals(javacard.framework.AID)` | [bcd.der](../../crates/vesta-testkit/fixtures/javacard/bcd.der) |
| AID | `getPartialBytes(short, byte[], short, byte)` | [extended.der](../../crates/vesta-testkit/fixtures/javacard/extended.der) |
| APDU | `getBuffer()` | [bcd.der](../../crates/vesta-testkit/fixtures/javacard/bcd.der) |
| APDU | `getInBlockSize()` | [lifecycle.der](../../crates/vesta-testkit/fixtures/javacard/lifecycle.der) |
| APDU | `getOutBlockSize()` | [lifecycle.der](../../crates/vesta-testkit/fixtures/javacard/lifecycle.der) |
| APDU | `getProtocol()` | [lifecycle.der](../../crates/vesta-testkit/fixtures/javacard/lifecycle.der) |
| APDU | `getNAD()` | [lifecycle.der](../../crates/vesta-testkit/fixtures/javacard/lifecycle.der) |
| APDU | `setOutgoing()` | [echo.der](../../crates/vesta-testkit/fixtures/javacard/echo.der) |
| APDU | `setOutgoingNoChaining()` | [lifecycle.der](../../crates/vesta-testkit/fixtures/javacard/lifecycle.der) |
| APDU | `setOutgoingLength(short)` | [echo.der](../../crates/vesta-testkit/fixtures/javacard/echo.der) |
| APDU | `receiveBytes(short)` | [echo.der](../../crates/vesta-testkit/fixtures/javacard/echo.der) |
| APDU | `setIncomingAndReceive()` | [bcd.der](../../crates/vesta-testkit/fixtures/javacard/bcd.der) |
| APDU | `sendBytes(short, short)` | [echo.der](../../crates/vesta-testkit/fixtures/javacard/echo.der) |
| APDU | `sendBytesLong(byte[], short, short)` | [echo.der](../../crates/vesta-testkit/fixtures/javacard/echo.der) |
| APDU | `setOutgoingAndSend(short, short)` | [bcd.der](../../crates/vesta-testkit/fixtures/javacard/bcd.der) |
| APDU | `getCurrentState()` | [echo.der](../../crates/vesta-testkit/fixtures/javacard/echo.der) |
| APDU | `getCurrentAPDU()` | [echo.der](../../crates/vesta-testkit/fixtures/javacard/echo.der) |
| APDU | `getCurrentAPDUBuffer()` | [echo.der](../../crates/vesta-testkit/fixtures/javacard/echo.der) |
| APDU | `getCLAChannel()` | [cla.der](../../crates/vesta-testkit/fixtures/javacard/cla.der) |
| APDU | `waitExtension()` | [lifecycle.der](../../crates/vesta-testkit/fixtures/javacard/lifecycle.der) |
| APDU | `isCommandChainingCLA()` | [cla.der](../../crates/vesta-testkit/fixtures/javacard/cla.der) |
| APDU | `isSecureMessagingCLA()` | [cla.der](../../crates/vesta-testkit/fixtures/javacard/cla.der) |
| APDU | `isISOInterindustryCLA()` | [cla.der](../../crates/vesta-testkit/fixtures/javacard/cla.der) |
| APDU | `isValidCLA()` | [cla.der](../../crates/vesta-testkit/fixtures/javacard/cla.der) |
| APDU | `getIncomingLength()` | [echo.der](../../crates/vesta-testkit/fixtures/javacard/echo.der) |
| APDU | `getOffsetCdata()` | [cmac.der](../../crates/vesta-testkit/fixtures/javacard/cmac.der) |
| APDUException | `APDUException(short)` | [framework-reasons.der](../../crates/vesta-testkit/fixtures/javacard/framework-reasons.der) |
| APDUException | `throwIt(short)` | [framework-reasons.der](../../crates/vesta-testkit/fixtures/javacard/framework-reasons.der) |
| Applet | `Applet()` | [bcd.der](../../crates/vesta-testkit/fixtures/javacard/bcd.der) |
| Applet | `install(byte[], short, byte)` | [applet-calls.der](../../crates/vesta-profile/tests/fixtures/applet-calls.der) |
| Applet | `process(javacard.framework.APDU)` | [echo.der](../../crates/vesta-testkit/fixtures/javacard/echo.der) |
| Applet | `select()` | [echo.der](../../crates/vesta-testkit/fixtures/javacard/echo.der) |
| Applet | `deselect()` | No direct call |
| Applet | `getShareableInterfaceObject(javacard.framework.AID, byte)` | [applet-calls.der](../../crates/vesta-profile/tests/fixtures/applet-calls.der) |
| Applet | `register()` | [constructors.der](../../crates/vesta-testkit/fixtures/javacard/constructors.der) |
| Applet | `register(byte[], short, byte)` | [echo.der](../../crates/vesta-testkit/fixtures/javacard/echo.der) |
| Applet | `selectingApplet()` | [bcd.der](../../crates/vesta-testkit/fixtures/javacard/bcd.der) |
| Applet | `reSelectingApplet()` | [multi.der](../../crates/vesta-testkit/fixtures/javacard/multi.der) |
| AppletEvent | `uninstall()` | [uninstall.der](../../crates/vesta-testkit/fixtures/javacard/uninstall.der) |
| CardException | `CardException(short)` | [framework-reasons.der](../../crates/vesta-testkit/fixtures/javacard/framework-reasons.der) |
| CardException | `getReason()` | [extended.der](../../crates/vesta-testkit/fixtures/javacard/extended.der) |
| CardException | `setReason(short)` | [extended.der](../../crates/vesta-testkit/fixtures/javacard/extended.der) |
| CardException | `throwIt(short)` | [extended.der](../../crates/vesta-testkit/fixtures/javacard/extended.der) |
| CardRuntimeException | `CardRuntimeException(short)` | [framework-reasons.der](../../crates/vesta-testkit/fixtures/javacard/framework-reasons.der) |
| CardRuntimeException | `getReason()` | [echo.der](../../crates/vesta-testkit/fixtures/javacard/echo.der) |
| CardRuntimeException | `setReason(short)` | [framework-reasons.der](../../crates/vesta-testkit/fixtures/javacard/framework-reasons.der) |
| CardRuntimeException | `throwIt(short)` | [echo.der](../../crates/vesta-testkit/fixtures/javacard/echo.der) |
| ISO7816 | No declared methods or constructors | — |
| ISOException | `ISOException(short)` | [framework-reasons.der](../../crates/vesta-testkit/fixtures/javacard/framework-reasons.der) |
| ISOException | `throwIt(short)` | [bcd.der](../../crates/vesta-testkit/fixtures/javacard/bcd.der) |
| JCSystem | `isTransient(java.lang.Object)` | [int-array.der](../../crates/vesta-testkit/fixtures/javacard/int-array.der) |
| JCSystem | `makeTransientBooleanArray(short, byte)` | [boolean-array.der](../../crates/vesta-testkit/fixtures/javacard/boolean-array.der) |
| JCSystem | `makeTransientByteArray(short, byte)` | [multi.der](../../crates/vesta-testkit/fixtures/javacard/multi.der) |
| JCSystem | `makeTransientShortArray(short, byte)` | [persistent-array.der](../../crates/vesta-testkit/fixtures/javacard/persistent-array.der) |
| JCSystem | `makeTransientObjectArray(short, byte)` | [reference-graph.der](../../crates/vesta-testkit/fixtures/javacard/reference-graph.der) |
| JCSystem | `makeGlobalArray(byte, short)` | [int-array.der](../../crates/vesta-testkit/fixtures/javacard/int-array.der) |
| JCSystem | `getVersion()` | [lifecycle.der](../../crates/vesta-testkit/fixtures/javacard/lifecycle.der) |
| JCSystem | `getAID()` | [bcd.der](../../crates/vesta-testkit/fixtures/javacard/bcd.der) |
| JCSystem | `lookupAID(byte[], short, byte)` | [extended.der](../../crates/vesta-testkit/fixtures/javacard/extended.der) |
| JCSystem | `beginTransaction()` | [bcd.der](../../crates/vesta-testkit/fixtures/javacard/bcd.der) |
| JCSystem | `abortTransaction()` | [bcd.der](../../crates/vesta-testkit/fixtures/javacard/bcd.der) |
| JCSystem | `commitTransaction()` | [bcd.der](../../crates/vesta-testkit/fixtures/javacard/bcd.der) |
| JCSystem | `getTransactionDepth()` | [echo.der](../../crates/vesta-testkit/fixtures/javacard/echo.der) |
| JCSystem | `getUnusedCommitCapacity()` | [array-limits.der](../../crates/vesta-testkit/fixtures/javacard/array-limits.der) |
| JCSystem | `getMaxCommitCapacity()` | [persistent-array.der](../../crates/vesta-testkit/fixtures/javacard/persistent-array.der) |
| JCSystem | `getPreviousContextAID()` | [bcd.der](../../crates/vesta-testkit/fixtures/javacard/bcd.der) |
| JCSystem | `getAvailableMemory(byte)` | [persistent-array.der](../../crates/vesta-testkit/fixtures/javacard/persistent-array.der) |
| JCSystem | `getAvailableMemory(short[], short, byte)` | [persistent-array.der](../../crates/vesta-testkit/fixtures/javacard/persistent-array.der) |
| JCSystem | `getAppletShareableInterfaceObject(javacard.framework.AID, byte)` | [shareable.der](../../crates/vesta-testkit/fixtures/javacard/shareable.der) |
| JCSystem | `isObjectDeletionSupported()` | [identity-server.der](../../crates/vesta-testkit/fixtures/javacard/identity-server.der) |
| JCSystem | `requestObjectDeletion()` | [persistent-array.der](../../crates/vesta-testkit/fixtures/javacard/persistent-array.der) |
| JCSystem | `getAssignedChannel()` | [multi.der](../../crates/vesta-testkit/fixtures/javacard/multi.der) |
| JCSystem | `isAppletActive(javacard.framework.AID)` | [extended.der](../../crates/vesta-testkit/fixtures/javacard/extended.der) |
| MultiSelectable | `select(boolean)` | [multi.der](../../crates/vesta-testkit/fixtures/javacard/multi.der) |
| MultiSelectable | `deselect(boolean)` | [multi.der](../../crates/vesta-testkit/fixtures/javacard/multi.der) |
| OwnerPIN | `OwnerPIN(byte, byte)` | [pin-flags.der](../../crates/vesta-testkit/fixtures/javacard/pin-flags.der) |
| OwnerPIN | `getValidatedFlag()` | No direct call |
| OwnerPIN | `setValidatedFlag(boolean)` | No direct call |
| OwnerPIN | `getTriesRemaining()` | [ownerpin-client.der](../../crates/vesta-testkit/fixtures/javacard/virtual-token-mapping/ownerpin-client.der) |
| OwnerPIN | `check(byte[], short, byte)` | [owner-pin.der](../../crates/vesta-testkit/fixtures/javacard/owner-pin.der) |
| OwnerPIN | `isValidated()` | [pin-flags.der](../../crates/vesta-testkit/fixtures/javacard/pin-flags.der) |
| OwnerPIN | `reset()` | [result.der](../../crates/vesta-testkit/fixtures/javacard/sensitive-state/result.der) |
| OwnerPIN | `update(byte[], short, byte)` | [owner-pin.der](../../crates/vesta-testkit/fixtures/javacard/owner-pin.der) |
| OwnerPIN | `resetAndUnblock()` | [owner-pin.der](../../crates/vesta-testkit/fixtures/javacard/owner-pin.der) |
| OwnerPINBuilder | `buildOwnerPIN(byte, byte, byte)` | [owner-pin.der](../../crates/vesta-testkit/fixtures/javacard/owner-pin.der) |
| OwnerPINx | `update(byte[], short, byte)` | No direct call |
| OwnerPINx | `getTryLimit()` | [owner-pin.der](../../crates/vesta-testkit/fixtures/javacard/owner-pin.der) |
| OwnerPINx | `setTryLimit(byte)` | [owner-pin.der](../../crates/vesta-testkit/fixtures/javacard/owner-pin.der) |
| OwnerPINx | `setTriesRemaining(byte)` | [owner-pin.der](../../crates/vesta-testkit/fixtures/javacard/owner-pin.der) |
| OwnerPINxWithPredecrement | `decrementTriesRemaining()` | [owner-pin.der](../../crates/vesta-testkit/fixtures/javacard/owner-pin.der) |
| OwnerPINxWithPredecrement | `check(byte[], short, byte)` | [owner-pin.der](../../crates/vesta-testkit/fixtures/javacard/owner-pin.der) |
| PIN | `getTriesRemaining()` | [owner-pin.der](../../crates/vesta-testkit/fixtures/javacard/owner-pin.der) |
| PIN | `check(byte[], short, byte)` | [owner-pin.der](../../crates/vesta-testkit/fixtures/javacard/owner-pin.der) |
| PIN | `isValidated()` | [owner-pin.der](../../crates/vesta-testkit/fixtures/javacard/owner-pin.der) |
| PIN | `reset()` | [owner-pin.der](../../crates/vesta-testkit/fixtures/javacard/owner-pin.der) |
| PINException | `PINException(short)` | [framework-reasons.der](../../crates/vesta-testkit/fixtures/javacard/framework-reasons.der) |
| PINException | `throwIt(short)` | [extended.der](../../crates/vesta-testkit/fixtures/javacard/extended.der) |
| SensitiveArrays | `assertIntegrity(java.lang.Object)` | [global-arrays.der](../../crates/vesta-testkit/fixtures/javacard/global-arrays.der) |
| SensitiveArrays | `isIntegritySensitive(java.lang.Object)` | [bcd.der](../../crates/vesta-testkit/fixtures/javacard/bcd.der) |
| SensitiveArrays | `isIntegritySensitiveArraysSupported()` | [bcd.der](../../crates/vesta-testkit/fixtures/javacard/bcd.der) |
| SensitiveArrays | `makeIntegritySensitiveArray(byte, byte, short)` | [global-arrays.der](../../crates/vesta-testkit/fixtures/javacard/global-arrays.der) |
| SensitiveArrays | `clearArray(java.lang.Object)` | [global-arrays.der](../../crates/vesta-testkit/fixtures/javacard/global-arrays.der) |
| Shareable | No declared methods or constructors | — |
| SystemException | `SystemException(short)` | [framework-reasons.der](../../crates/vesta-testkit/fixtures/javacard/framework-reasons.der) |
| SystemException | `throwIt(short)` | [framework-reasons.der](../../crates/vesta-testkit/fixtures/javacard/framework-reasons.der) |
| TransactionException | `TransactionException(short)` | [framework-reasons.der](../../crates/vesta-testkit/fixtures/javacard/framework-reasons.der) |
| TransactionException | `throwIt(short)` | [framework-reasons.der](../../crates/vesta-testkit/fixtures/javacard/framework-reasons.der) |
| UserException | `UserException()` | [framework-reasons.der](../../crates/vesta-testkit/fixtures/javacard/framework-reasons.der) |
| UserException | `UserException(short)` | [framework-reasons.der](../../crates/vesta-testkit/fixtures/javacard/framework-reasons.der) |
| UserException | `throwIt(short)` | [extended.der](../../crates/vesta-testkit/fixtures/javacard/extended.der) |
| Util | `arrayCopy(byte[], short, byte[], short, short)` | [bcd.der](../../crates/vesta-testkit/fixtures/javacard/bcd.der) |
| Util | `arrayCopyNonAtomic(byte[], short, byte[], short, short)` | [echo.der](../../crates/vesta-testkit/fixtures/javacard/echo.der) |
| Util | `arrayFill(byte[], short, short, byte)` | [lifecycle.der](../../crates/vesta-testkit/fixtures/javacard/lifecycle.der) |
| Util | `arrayFillNonAtomic(byte[], short, short, byte)` | [echo.der](../../crates/vesta-testkit/fixtures/javacard/echo.der) |
| Util | `arrayCompare(byte[], short, byte[], short, short)` | [bcd.der](../../crates/vesta-testkit/fixtures/javacard/bcd.der) |
| Util | `makeShort(byte, byte)` | [echo.der](../../crates/vesta-testkit/fixtures/javacard/echo.der) |
| Util | `getShort(byte[], short)` | [echo.der](../../crates/vesta-testkit/fixtures/javacard/echo.der) |
| Util | `setShort(byte[], short, short)` | [bip.der](../../crates/vesta-testkit/fixtures/javacard/bip.der) |

## javacard.security

| Declaring class | Method or constructor | Fixture with direct call |
| --- | --- | --- |
| AESKey | `setKey(byte[], short)` | [cmac.der](../../crates/vesta-testkit/fixtures/javacard/cmac.der) |
| AESKey | `getKey(byte[], short)` | [aes-key.der](../../crates/vesta-testkit/fixtures/javacard/aes-key.der) |
| Checksum | `Checksum()` | [engine-imports.der](../../crates/vesta-profile/tests/fixtures/engine-imports.der) |
| Checksum | `getInstance(byte, boolean)` | [checksum.der](../../crates/vesta-testkit/fixtures/javacard/checksum.der) |
| Checksum | `init(byte[], short, short)` | [checksum.der](../../crates/vesta-testkit/fixtures/javacard/checksum.der) |
| Checksum | `getAlgorithm()` | [checksum.der](../../crates/vesta-testkit/fixtures/javacard/checksum.der) |
| Checksum | `doFinal(byte[], short, short, byte[], short)` | [checksum.der](../../crates/vesta-testkit/fixtures/javacard/checksum.der) |
| Checksum | `update(byte[], short, short)` | [checksum.der](../../crates/vesta-testkit/fixtures/javacard/checksum.der) |
| CryptoException | `CryptoException(short)` | [security-imports.der](../../crates/vesta-profile/tests/fixtures/security-imports.der) |
| CryptoException | `throwIt(short)` | [applet.der](../../crates/vesta-profile/tests/fixtures/rmi-exception-types/applet.der) |
| DESKey | `setKey(byte[], short)` | [cipher.der](../../crates/vesta-testkit/fixtures/javacard/cipher.der) |
| DESKey | `getKey(byte[], short)` | [aes-key.der](../../crates/vesta-testkit/fixtures/javacard/aes-key.der) |
| DHKey | `setP(byte[], short, short)` | No direct call |
| DHKey | `setQ(byte[], short, short)` | No direct call |
| DHKey | `setG(byte[], short, short)` | No direct call |
| DHKey | `getP(byte[], short)` | No direct call |
| DHKey | `getQ(byte[], short)` | No direct call |
| DHKey | `getG(byte[], short)` | No direct call |
| DHPrivateKey | `setX(byte[], short, short)` | No direct call |
| DHPrivateKey | `getX(byte[], short)` | No direct call |
| DHPublicKey | `setY(byte[], short, short)` | No direct call |
| DHPublicKey | `getY(byte[], short)` | No direct call |
| DSAKey | `setP(byte[], short, short)` | No direct call |
| DSAKey | `setQ(byte[], short, short)` | No direct call |
| DSAKey | `setG(byte[], short, short)` | No direct call |
| DSAKey | `getP(byte[], short)` | No direct call |
| DSAKey | `getQ(byte[], short)` | No direct call |
| DSAKey | `getG(byte[], short)` | No direct call |
| DSAPrivateKey | `setX(byte[], short, short)` | No direct call |
| DSAPrivateKey | `getX(byte[], short)` | No direct call |
| DSAPublicKey | `setY(byte[], short, short)` | No direct call |
| DSAPublicKey | `getY(byte[], short)` | No direct call |
| ECKey | `setFieldFP(byte[], short, short)` | No direct call |
| ECKey | `setFieldF2M(short)` | No direct call |
| ECKey | `setFieldF2M(short, short, short)` | No direct call |
| ECKey | `setA(byte[], short, short)` | No direct call |
| ECKey | `setB(byte[], short, short)` | No direct call |
| ECKey | `setG(byte[], short, short)` | No direct call |
| ECKey | `setR(byte[], short, short)` | No direct call |
| ECKey | `setK(short)` | No direct call |
| ECKey | `getField(byte[], short)` | No direct call |
| ECKey | `getA(byte[], short)` | No direct call |
| ECKey | `getB(byte[], short)` | No direct call |
| ECKey | `getG(byte[], short)` | No direct call |
| ECKey | `getR(byte[], short)` | No direct call |
| ECKey | `getK()` | No direct call |
| ECKey | `copyDomainParametersFrom(javacard.security.ECKey)` | No direct call |
| ECPrivateKey | `setS(byte[], short, short)` | No direct call |
| ECPrivateKey | `getS(byte[], short)` | No direct call |
| ECPublicKey | `setW(byte[], short, short)` | No direct call |
| ECPublicKey | `getW(byte[], short)` | No direct call |
| HMACKey | `setKey(byte[], short, short)` | [hmac-key.der](../../crates/vesta-testkit/fixtures/javacard/hmac-key.der) |
| HMACKey | `getKey(byte[], short)` | [hmac-key.der](../../crates/vesta-testkit/fixtures/javacard/hmac-key.der) |
| InitializedMessageDigest | `InitializedMessageDigest()` | [engine-imports.der](../../crates/vesta-profile/tests/fixtures/engine-imports.der) |
| InitializedMessageDigest | `setInitialDigest(byte[], short, short, byte[], short, short)` | [initialized-digest.der](../../crates/vesta-profile/tests/fixtures/initialized-digest.der) |
| InitializedMessageDigest.OneShot | `open(byte)` | [probe.der](../../crates/vesta-testkit/fixtures/javacard/initialized-digest/probe.der) |
| InitializedMessageDigest.OneShot | `close()` | [probe.der](../../crates/vesta-testkit/fixtures/javacard/initialized-digest/probe.der) |
| InitializedMessageDigest.OneShot | `setInitialDigest(byte[], short, short, byte[], short, short)` | [probe.der](../../crates/vesta-testkit/fixtures/javacard/initialized-digest/probe.der) |
| InitializedMessageDigest.OneShot | `getAlgorithm()` | No direct call |
| InitializedMessageDigest.OneShot | `getLength()` | No direct call |
| InitializedMessageDigest.OneShot | `doFinal(byte[], short, short, byte[], short)` | [probe.der](../../crates/vesta-testkit/fixtures/javacard/initialized-digest/probe.der) |
| InitializedMessageDigest.OneShot | `reset()` | No direct call |
| InitializedMessageDigest.OneShot | `update(byte[], short, short)` | No direct call |
| Key | `isInitialized()` | No direct call |
| Key | `clearKey()` | No direct call |
| Key | `getType()` | [aes-key.der](../../crates/vesta-testkit/fixtures/javacard/aes-key.der) |
| Key | `getSize()` | [security-imports.der](../../crates/vesta-profile/tests/fixtures/security-imports.der) |
| KeyAgreement | `KeyAgreement()` | [agreement-imports.der](../../crates/vesta-profile/tests/fixtures/agreement-imports.der) |
| KeyAgreement | `getInstance(byte, boolean)` | [factory.der](../../crates/vesta-testkit/fixtures/javacard/unavailable-factories/factory.der) |
| KeyAgreement | `init(javacard.security.PrivateKey)` | [agreement-imports.der](../../crates/vesta-profile/tests/fixtures/agreement-imports.der) |
| KeyAgreement | `getAlgorithm()` | [agreement-imports.der](../../crates/vesta-profile/tests/fixtures/agreement-imports.der) |
| KeyAgreement | `generateSecret(byte[], short, short, byte[], short)` | [agreement-imports.der](../../crates/vesta-profile/tests/fixtures/agreement-imports.der) |
| KeyBuilder | `buildKey(byte, short, boolean)` | [cmac.der](../../crates/vesta-testkit/fixtures/javacard/cmac.der) |
| KeyBuilder | `buildKey(byte, byte, short, boolean)` | [aes-key.der](../../crates/vesta-testkit/fixtures/javacard/aes-key.der) |
| KeyBuilder | `buildKeyWithSharedDomain(byte, byte, javacard.security.Key, boolean)` | [security-imports.der](../../crates/vesta-profile/tests/fixtures/security-imports.der) |
| KeyPair | `KeyPair(byte, short)` | [factory.der](../../crates/vesta-testkit/fixtures/javacard/unavailable-factories/factory.der) |
| KeyPair | `KeyPair(javacard.security.PublicKey, javacard.security.PrivateKey)` | No direct call |
| KeyPair | `genKeyPair()` | No direct call |
| KeyPair | `getPublic()` | No direct call |
| KeyPair | `getPrivate()` | No direct call |
| KoreanSEEDKey | `setKey(byte[], short)` | No direct call |
| KoreanSEEDKey | `getKey(byte[], short)` | No direct call |
| MessageDigest | `MessageDigest()` | [engine-imports.der](../../crates/vesta-profile/tests/fixtures/engine-imports.der) |
| MessageDigest | `getInstance(byte, boolean)` | [digest.der](../../crates/vesta-testkit/fixtures/javacard/digest.der) |
| MessageDigest | `getInitializedMessageDigestInstance(byte, boolean)` | [factory.der](../../crates/vesta-testkit/fixtures/javacard/unavailable-factories/factory.der) |
| MessageDigest | `getAlgorithm()` | [digest.der](../../crates/vesta-testkit/fixtures/javacard/digest.der) |
| MessageDigest | `getLength()` | [digest.der](../../crates/vesta-testkit/fixtures/javacard/digest.der) |
| MessageDigest | `doFinal(byte[], short, short, byte[], short)` | [digest.der](../../crates/vesta-testkit/fixtures/javacard/digest.der) |
| MessageDigest | `update(byte[], short, short)` | [digest.der](../../crates/vesta-testkit/fixtures/javacard/digest.der) |
| MessageDigest | `reset()` | [digest.der](../../crates/vesta-testkit/fixtures/javacard/digest.der) |
| MessageDigest.OneShot | `open(byte)` | [digest.der](../../crates/vesta-testkit/fixtures/javacard/digest.der) |
| MessageDigest.OneShot | `close()` | [digest.der](../../crates/vesta-testkit/fixtures/javacard/digest.der) |
| MessageDigest.OneShot | `getAlgorithm()` | No direct call |
| MessageDigest.OneShot | `getLength()` | [digest.der](../../crates/vesta-testkit/fixtures/javacard/digest.der) |
| MessageDigest.OneShot | `doFinal(byte[], short, short, byte[], short)` | [digest.der](../../crates/vesta-testkit/fixtures/javacard/digest.der) |
| MessageDigest.OneShot | `update(byte[], short, short)` | No direct call |
| MessageDigest.OneShot | `reset()` | [digest.der](../../crates/vesta-testkit/fixtures/javacard/digest.der) |
| PrivateKey | No declared methods or constructors | — |
| PublicKey | No declared methods or constructors | — |
| RSAPrivateCrtKey | `setP(byte[], short, short)` | No direct call |
| RSAPrivateCrtKey | `setQ(byte[], short, short)` | No direct call |
| RSAPrivateCrtKey | `setDP1(byte[], short, short)` | No direct call |
| RSAPrivateCrtKey | `setDQ1(byte[], short, short)` | No direct call |
| RSAPrivateCrtKey | `setPQ(byte[], short, short)` | No direct call |
| RSAPrivateCrtKey | `getP(byte[], short)` | No direct call |
| RSAPrivateCrtKey | `getQ(byte[], short)` | No direct call |
| RSAPrivateCrtKey | `getDP1(byte[], short)` | No direct call |
| RSAPrivateCrtKey | `getDQ1(byte[], short)` | No direct call |
| RSAPrivateCrtKey | `getPQ(byte[], short)` | No direct call |
| RSAPrivateKey | `setModulus(byte[], short, short)` | No direct call |
| RSAPrivateKey | `setExponent(byte[], short, short)` | No direct call |
| RSAPrivateKey | `getModulus(byte[], short)` | No direct call |
| RSAPrivateKey | `getExponent(byte[], short)` | No direct call |
| RSAPublicKey | `setModulus(byte[], short, short)` | No direct call |
| RSAPublicKey | `setExponent(byte[], short, short)` | No direct call |
| RSAPublicKey | `getModulus(byte[], short)` | [security-imports.der](../../crates/vesta-profile/tests/fixtures/security-imports.der) |
| RSAPublicKey | `getExponent(byte[], short)` | No direct call |
| RandomData | `RandomData()` | [engine-imports.der](../../crates/vesta-profile/tests/fixtures/engine-imports.der) |
| RandomData | `getInstance(byte)` | [random.der](../../crates/vesta-testkit/fixtures/javacard/random.der) |
| RandomData | `generateData(byte[], short, short)` | [random.der](../../crates/vesta-testkit/fixtures/javacard/random.der) |
| RandomData | `nextBytes(byte[], short, short)` | [random.der](../../crates/vesta-testkit/fixtures/javacard/random.der) |
| RandomData | `setSeed(byte[], short, short)` | [random.der](../../crates/vesta-testkit/fixtures/javacard/random.der) |
| RandomData | `getAlgorithm()` | [random.der](../../crates/vesta-testkit/fixtures/javacard/random.der) |
| RandomData.OneShot | `open(byte)` | [random.der](../../crates/vesta-testkit/fixtures/javacard/random.der) |
| RandomData.OneShot | `close()` | [random.der](../../crates/vesta-testkit/fixtures/javacard/random.der) |
| RandomData.OneShot | `getAlgorithm()` | [random.der](../../crates/vesta-testkit/fixtures/javacard/random.der) |
| RandomData.OneShot | `generateData(byte[], short, short)` | No direct call |
| RandomData.OneShot | `nextBytes(byte[], short, short)` | [random.der](../../crates/vesta-testkit/fixtures/javacard/random.der) |
| RandomData.OneShot | `setSeed(byte[], short, short)` | No direct call |
| SecretKey | No declared methods or constructors | — |
| Signature | `Signature()` | [engine-imports.der](../../crates/vesta-profile/tests/fixtures/engine-imports.der) |
| Signature | `getInstance(byte, boolean)` | [cmac.der](../../crates/vesta-testkit/fixtures/javacard/cmac.der) |
| Signature | `getInstance(byte, byte, byte, boolean)` | [cmac.der](../../crates/vesta-testkit/fixtures/javacard/cmac.der) |
| Signature | `init(javacard.security.Key, byte)` | [cmac.der](../../crates/vesta-testkit/fixtures/javacard/cmac.der) |
| Signature | `init(javacard.security.Key, byte, byte[], short, short)` | [cmac.der](../../crates/vesta-testkit/fixtures/javacard/cmac.der) |
| Signature | `setInitialDigest(byte[], short, short, byte[], short, short)` | No direct call |
| Signature | `getAlgorithm()` | [cmac.der](../../crates/vesta-testkit/fixtures/javacard/cmac.der) |
| Signature | `getMessageDigestAlgorithm()` | [cmac.der](../../crates/vesta-testkit/fixtures/javacard/cmac.der) |
| Signature | `getCipherAlgorithm()` | [cmac.der](../../crates/vesta-testkit/fixtures/javacard/cmac.der) |
| Signature | `getPaddingAlgorithm()` | [cmac.der](../../crates/vesta-testkit/fixtures/javacard/cmac.der) |
| Signature | `getLength()` | [cmac.der](../../crates/vesta-testkit/fixtures/javacard/cmac.der) |
| Signature | `update(byte[], short, short)` | [cmac.der](../../crates/vesta-testkit/fixtures/javacard/cmac.der) |
| Signature | `sign(byte[], short, short, byte[], short)` | [cmac.der](../../crates/vesta-testkit/fixtures/javacard/cmac.der) |
| Signature | `signPreComputedHash(byte[], short, short, byte[], short)` | [methods.der](../../crates/vesta-testkit/fixtures/javacard/sensitive-methods/methods.der) |
| Signature | `verify(byte[], short, short, byte[], short, short)` | [cmac.der](../../crates/vesta-testkit/fixtures/javacard/cmac.der) |
| Signature | `verifyPreComputedHash(byte[], short, short, byte[], short, short)` | [methods.der](../../crates/vesta-testkit/fixtures/javacard/sensitive-methods/methods.der) |
| Signature.OneShot | `open(byte, byte, byte)` | [probe.der](../../crates/vesta-testkit/fixtures/javacard/initialized-digest/probe.der) |
| Signature.OneShot | `close()` | [probe.der](../../crates/vesta-testkit/fixtures/javacard/initialized-digest/probe.der) |
| Signature.OneShot | `update(byte[], short, short)` | No direct call |
| Signature.OneShot | `init(javacard.security.Key, byte)` | No direct call |
| Signature.OneShot | `init(javacard.security.Key, byte, byte[], short, short)` | No direct call |
| Signature.OneShot | `setInitialDigest(byte[], short, short, byte[], short, short)` | No direct call |
| Signature.OneShot | `getAlgorithm()` | [probe.der](../../crates/vesta-testkit/fixtures/javacard/initialized-digest/probe.der) |
| Signature.OneShot | `getMessageDigestAlgorithm()` | No direct call |
| Signature.OneShot | `getCipherAlgorithm()` | No direct call |
| Signature.OneShot | `getPaddingAlgorithm()` | No direct call |
| Signature.OneShot | `getLength()` | No direct call |
| Signature.OneShot | `sign(byte[], short, short, byte[], short)` | No direct call |
| Signature.OneShot | `signPreComputedHash(byte[], short, short, byte[], short)` | No direct call |
| Signature.OneShot | `verify(byte[], short, short, byte[], short, short)` | No direct call |
| Signature.OneShot | `verifyPreComputedHash(byte[], short, short, byte[], short, short)` | No direct call |
| SignatureMessageRecovery | `init(javacard.security.Key, byte)` | No direct call |
| SignatureMessageRecovery | `beginVerify(byte[], short, short)` | No direct call |
| SignatureMessageRecovery | `sign(byte[], short, short, byte[], short, short[], short)` | No direct call |
| SignatureMessageRecovery | `verify(byte[], short, short)` | No direct call |
| SignatureMessageRecovery | `getAlgorithm()` | No direct call |
| SignatureMessageRecovery | `getLength()` | No direct call |
| SignatureMessageRecovery | `update(byte[], short, short)` | No direct call |

## javacardx.crypto

| Declaring class | Method or constructor | Fixture with direct call |
| --- | --- | --- |
| AEADCipher | `AEADCipher()` | [engine-imports.der](../../crates/vesta-profile/tests/fixtures/engine-imports.der) |
| AEADCipher | `init(javacard.security.Key, byte)` | No direct call |
| AEADCipher | `init(javacard.security.Key, byte, byte[], short, short)` | No direct call |
| AEADCipher | `init(javacard.security.Key, byte, byte[], short, short, short, short, short)` | No direct call |
| AEADCipher | `updateAAD(byte[], short, short)` | [probe.der](../../crates/vesta-testkit/fixtures/javacard/initialized-digest/probe.der) |
| AEADCipher | `update(byte[], short, short, byte[], short)` | No direct call |
| AEADCipher | `doFinal(byte[], short, short, byte[], short)` | No direct call |
| AEADCipher | `retrieveTag(byte[], short, short)` | No direct call |
| AEADCipher | `verifyTag(byte[], short, short, short)` | No direct call |
| Cipher | `Cipher()` | [engine-imports.der](../../crates/vesta-profile/tests/fixtures/engine-imports.der) |
| Cipher | `getInstance(byte, boolean)` | [cipher.der](../../crates/vesta-testkit/fixtures/javacard/cipher.der) |
| Cipher | `getInstance(byte, byte, boolean)` | [cipher.der](../../crates/vesta-testkit/fixtures/javacard/cipher.der) |
| Cipher | `init(javacard.security.Key, byte)` | [cipher.der](../../crates/vesta-testkit/fixtures/javacard/cipher.der) |
| Cipher | `init(javacard.security.Key, byte, byte[], short, short)` | [cipher.der](../../crates/vesta-testkit/fixtures/javacard/cipher.der) |
| Cipher | `getAlgorithm()` | [cipher.der](../../crates/vesta-testkit/fixtures/javacard/cipher.der) |
| Cipher | `getCipherAlgorithm()` | [cipher.der](../../crates/vesta-testkit/fixtures/javacard/cipher.der) |
| Cipher | `getPaddingAlgorithm()` | [cipher.der](../../crates/vesta-testkit/fixtures/javacard/cipher.der) |
| Cipher | `doFinal(byte[], short, short, byte[], short)` | [cipher.der](../../crates/vesta-testkit/fixtures/javacard/cipher.der) |
| Cipher | `update(byte[], short, short, byte[], short)` | [cipher.der](../../crates/vesta-testkit/fixtures/javacard/cipher.der) |
| Cipher.OneShot | `open(byte, byte)` | [probe.der](../../crates/vesta-testkit/fixtures/javacard/initialized-digest/probe.der) |
| Cipher.OneShot | `close()` | [probe.der](../../crates/vesta-testkit/fixtures/javacard/initialized-digest/probe.der) |
| Cipher.OneShot | `update(byte[], short, short, byte[], short)` | No direct call |
| Cipher.OneShot | `init(javacard.security.Key, byte)` | No direct call |
| Cipher.OneShot | `init(javacard.security.Key, byte, byte[], short, short)` | No direct call |
| Cipher.OneShot | `getAlgorithm()` | [probe.der](../../crates/vesta-testkit/fixtures/javacard/initialized-digest/probe.der) |
| Cipher.OneShot | `getCipherAlgorithm()` | No direct call |
| Cipher.OneShot | `getPaddingAlgorithm()` | No direct call |
| Cipher.OneShot | `doFinal(byte[], short, short, byte[], short)` | No direct call |
| KeyEncryption | `setKeyCipher(javacardx.crypto.Cipher)` | [agreement-imports.der](../../crates/vesta-profile/tests/fixtures/agreement-imports.der) |
| KeyEncryption | `getKeyCipher()` | [agreement-imports.der](../../crates/vesta-profile/tests/fixtures/agreement-imports.der) |

## uicc.access

| Declaring class | Method or constructor | Fixture with direct call |
| --- | --- | --- |
| FileView | `select(short, byte[], short, short)` | [adf-view.der](../../crates/vesta-testkit/fixtures/javacard/adf-view.der) |
| FileView | `select(short)` | [adf-view.der](../../crates/vesta-testkit/fixtures/javacard/adf-view.der) |
| FileView | `select(byte)` | [adf-view.der](../../crates/vesta-testkit/fixtures/javacard/adf-view.der) |
| FileView | `status(byte[], short, short)` | [adf-view.der](../../crates/vesta-testkit/fixtures/javacard/adf-view.der) |
| FileView | `readBinary(short, byte[], short, short)` | [adf-view.der](../../crates/vesta-testkit/fixtures/javacard/adf-view.der) |
| FileView | `updateBinary(short, byte[], short, short)` | [file-view.der](../../crates/vesta-testkit/fixtures/javacard/file-view.der) |
| FileView | `readRecord(short, byte, short, byte[], short, short)` | [file-view.der](../../crates/vesta-testkit/fixtures/javacard/file-view.der) |
| FileView | `updateRecord(short, byte, short, byte[], short, short)` | [file-view.der](../../crates/vesta-testkit/fixtures/javacard/file-view.der) |
| FileView | `searchRecord(byte, short, short, byte[], short, short, short[], short, short)` | [file-view.der](../../crates/vesta-testkit/fixtures/javacard/file-view.der) |
| FileView | `increase(byte[], short, short, byte[], short)` | [file-view.der](../../crates/vesta-testkit/fixtures/javacard/file-view.der) |
| FileView | `deactivateFile()` | [file-view.der](../../crates/vesta-testkit/fixtures/javacard/file-view.der) |
| FileView | `activateFile()` | [file-view.der](../../crates/vesta-testkit/fixtures/javacard/file-view.der) |
| UICCConstants | No declared methods or constructors | — |
| UICCException | `UICCException(short)` | [uicc-exception.der](../../crates/vesta-testkit/fixtures/javacard/uicc-exception.der) |
| UICCException | `throwIt(short)` | [uicc-system.der](../../crates/vesta-testkit/fixtures/javacard/uicc-system.der) |
| UICCSystem | `getTheUICCView(byte)` | [file-view.der](../../crates/vesta-testkit/fixtures/javacard/file-view.der) |
| UICCSystem | `getTheFileView(javacard.framework.AID, byte)` | [adf-view.der](../../crates/vesta-testkit/fixtures/javacard/adf-view.der) |
| UICCSystem | `getTheFileView(byte[], short, byte, byte)` | [adf-view.der](../../crates/vesta-testkit/fixtures/javacard/adf-view.der) |

## uicc.system

| Declaring class | Method or constructor | Fixture with direct call |
| --- | --- | --- |
| HandlerBuilder | `buildTLVHandler(byte, short)` | [handler.der](../../crates/vesta-testkit/fixtures/javacard/handler.der) |
| HandlerBuilder | `buildTLVHandler(byte, short, byte[], short, short)` | [handler.der](../../crates/vesta-testkit/fixtures/javacard/handler.der) |
| ServiceConstants | No declared methods or constructors | — |
| TerminalCapabilityHandler | `getTheHandler()` | [terminal-capability.der](../../crates/vesta-testkit/fixtures/javacard/terminal-capability.der) |
| UICCSystemException | `UICCSystemException(short)` | [terminal-capability.der](../../crates/vesta-testkit/fixtures/javacard/terminal-capability.der) |
| UICCSystemException | `throwIt(short)` | [terminal-capability.der](../../crates/vesta-testkit/fixtures/javacard/terminal-capability.der) |
| UICCPlatform | `getTheVolatileByteArray()` | [uicc-system.der](../../crates/vesta-testkit/fixtures/javacard/uicc-system.der) |

## uicc.toolkit

| Declaring class | Method or constructor | Fixture with direct call |
| --- | --- | --- |
| BERTLVEditHandler | `setTag(byte)` | [handler.der](../../crates/vesta-testkit/fixtures/javacard/handler.der) |
| BERTLVViewHandler | `getTag()` | [ber-view.der](../../crates/vesta-testkit/fixtures/javacard/ber-view.der) |
| BERTLVViewHandler | `getSize()` | [ber-view.der](../../crates/vesta-testkit/fixtures/javacard/ber-view.der) |
| EditHandler | `clear()` | [handler.der](../../crates/vesta-testkit/fixtures/javacard/handler.der) |
| EditHandler | `appendArray(byte[], short, short)` | [handler.der](../../crates/vesta-testkit/fixtures/javacard/handler.der) |
| EditHandler | `appendTLV(byte, byte[], short, short)` | [handler.der](../../crates/vesta-testkit/fixtures/javacard/handler.der) |
| EditHandler | `appendTLV(byte, byte)` | [handler.der](../../crates/vesta-testkit/fixtures/javacard/handler.der) |
| EditHandler | `appendTLV(byte, short)` | [handler.der](../../crates/vesta-testkit/fixtures/javacard/handler.der) |
| EditHandler | `appendTLV(byte, byte, byte)` | [handler.der](../../crates/vesta-testkit/fixtures/javacard/handler.der) |
| EditHandler | `appendTLV(byte, byte, short)` | [handler.der](../../crates/vesta-testkit/fixtures/javacard/handler.der) |
| EditHandler | `appendTLV(byte, short, short)` | [handler.der](../../crates/vesta-testkit/fixtures/javacard/handler.der) |
| EditHandler | `appendTLV(byte, byte, byte[], short, short)` | [handler.der](../../crates/vesta-testkit/fixtures/javacard/handler.der) |
| EditHandler | `appendTLV(byte, byte[], short, short, byte[], short, short)` | [handler.der](../../crates/vesta-testkit/fixtures/javacard/handler.der) |
| EnvelopeHandler | `getItemIdentifier()` | [menu.der](../../crates/vesta-testkit/fixtures/javacard/menu.der) |
| EnvelopeHandler | `getChannelIdentifier()` | [bip.der](../../crates/vesta-testkit/fixtures/javacard/bip.der) |
| EnvelopeHandler | `getChannelStatus(byte)` | [envelope.der](../../crates/vesta-testkit/fixtures/javacard/envelope.der) |
| EnvelopeHandlerSystem | `getTheHandler()` | [bip.der](../../crates/vesta-testkit/fixtures/javacard/bip.der) |
| EnvelopeResponseHandler | `post(boolean)` | [envelope.der](../../crates/vesta-testkit/fixtures/javacard/envelope.der) |
| EnvelopeResponseHandler | `postAsBERTLV(boolean, byte)` | [envelope.der](../../crates/vesta-testkit/fixtures/javacard/envelope.der) |
| EnvelopeResponseHandlerSystem | `getTheHandler()` | [envelope.der](../../crates/vesta-testkit/fixtures/javacard/envelope.der) |
| ProactiveHandler | `init(byte, byte, byte)` | [bip.der](../../crates/vesta-testkit/fixtures/javacard/bip.der) |
| ProactiveHandler | `send()` | [bip.der](../../crates/vesta-testkit/fixtures/javacard/bip.der) |
| ProactiveHandler | `initDisplayText(byte, byte, byte[], short, short)` | [proactive.der](../../crates/vesta-testkit/fixtures/javacard/proactive.der) |
| ProactiveHandler | `initGetInkey(byte, byte, byte[], short, short)` | [proactive-input.der](../../crates/vesta-testkit/fixtures/javacard/proactive-input.der) |
| ProactiveHandler | `initGetInput(byte, byte, byte[], short, short, short, short)` | [proactive-input.der](../../crates/vesta-testkit/fixtures/javacard/proactive-input.der) |
| ProactiveHandler | `initCloseChannel(byte)` | [bip.der](../../crates/vesta-testkit/fixtures/javacard/bip.der) |
| ProactiveHandler | `initMoreTime()` | [available.der](../../crates/vesta-testkit/fixtures/javacard/available.der) |
| ProactiveHandlerSystem | `getTheHandler()` | [bip.der](../../crates/vesta-testkit/fixtures/javacard/bip.der) |
| ProactiveResponseHandler | `getGeneralResult()` | [proactive.der](../../crates/vesta-testkit/fixtures/javacard/proactive.der) |
| ProactiveResponseHandler | `getAdditionalInformationLength()` | [proactive-input.der](../../crates/vesta-testkit/fixtures/javacard/proactive-input.der) |
| ProactiveResponseHandler | `copyAdditionalInformation(byte[], short, short)` | [proactive-input.der](../../crates/vesta-testkit/fixtures/javacard/proactive-input.der) |
| ProactiveResponseHandler | `getItemIdentifier()` | [select-item.der](../../crates/vesta-testkit/fixtures/javacard/select-item.der) |
| ProactiveResponseHandler | `getTextStringLength()` | [proactive-input.der](../../crates/vesta-testkit/fixtures/javacard/proactive-input.der) |
| ProactiveResponseHandler | `getTextStringCodingScheme()` | [proactive-input.der](../../crates/vesta-testkit/fixtures/javacard/proactive-input.der) |
| ProactiveResponseHandler | `copyTextString(byte[], short)` | [proactive-input.der](../../crates/vesta-testkit/fixtures/javacard/proactive-input.der) |
| ProactiveResponseHandler | `getChannelIdentifier()` | [bip.der](../../crates/vesta-testkit/fixtures/javacard/bip.der) |
| ProactiveResponseHandler | `getChannelStatus(byte)` | [bip.der](../../crates/vesta-testkit/fixtures/javacard/bip.der) |
| ProactiveResponseHandler | `copyChannelData(byte[], short, short)` | [bip.der](../../crates/vesta-testkit/fixtures/javacard/bip.der) |
| ProactiveResponseHandlerSystem | `getTheHandler()` | [bip.der](../../crates/vesta-testkit/fixtures/javacard/bip.der) |
| TerminalProfile | `check(byte)` | [terminal-profile.der](../../crates/vesta-testkit/fixtures/javacard/terminal-profile.der) |
| TerminalProfile | `check(byte[], short, short)` | [terminal-profile.der](../../crates/vesta-testkit/fixtures/javacard/terminal-profile.der) |
| TerminalProfile | `check(short)` | [terminal-profile.der](../../crates/vesta-testkit/fixtures/javacard/terminal-profile.der) |
| TerminalProfile | `getValue(short, short)` | [registry.der](../../crates/vesta-testkit/fixtures/javacard/registry.der) |
| TerminalProfile | `copy(short, byte[], short, short)` | [terminal-profile.der](../../crates/vesta-testkit/fixtures/javacard/terminal-profile.der) |
| ToolkitConstants | No declared methods or constructors | — |
| ToolkitException | `ToolkitException(short)` | [toolkit-exception.der](../../crates/vesta-testkit/fixtures/javacard/toolkit-exception.der) |
| ToolkitException | `throwIt(short)` | [toolkit-exception.der](../../crates/vesta-testkit/fixtures/javacard/toolkit-exception.der) |
| ToolkitInterface | `processToolkit(short)` | No direct call |
| ToolkitRegistry | `setEvent(short)` | [bip.der](../../crates/vesta-testkit/fixtures/javacard/bip.der) |
| ToolkitRegistry | `setEventList(short[], short, short)` | [registry.der](../../crates/vesta-testkit/fixtures/javacard/registry.der) |
| ToolkitRegistry | `clearEvent(short)` | [registry.der](../../crates/vesta-testkit/fixtures/javacard/registry.der) |
| ToolkitRegistry | `isEventSet(short)` | [timer.der](../../crates/vesta-testkit/fixtures/javacard/timer.der) |
| ToolkitRegistry | `disableMenuEntry(byte)` | [menu.der](../../crates/vesta-testkit/fixtures/javacard/menu.der) |
| ToolkitRegistry | `enableMenuEntry(byte)` | [menu.der](../../crates/vesta-testkit/fixtures/javacard/menu.der) |
| ToolkitRegistry | `initMenuEntry(byte[], short, short, byte, boolean, byte, short)` | [menu.der](../../crates/vesta-testkit/fixtures/javacard/menu.der) |
| ToolkitRegistry | `changeMenuEntry(byte, byte[], short, short, byte, boolean, byte, short)` | [menu.der](../../crates/vesta-testkit/fixtures/javacard/menu.der) |
| ToolkitRegistry | `allocateTimer()` | [timer.der](../../crates/vesta-testkit/fixtures/javacard/timer.der) |
| ToolkitRegistry | `releaseTimer(byte)` | [timer.der](../../crates/vesta-testkit/fixtures/javacard/timer.der) |
| ToolkitRegistry | `requestPollInterval(short)` | [polling.der](../../crates/vesta-testkit/fixtures/javacard/polling.der) |
| ToolkitRegistry | `getPollInterval()` | [polling.der](../../crates/vesta-testkit/fixtures/javacard/polling.der) |
| ToolkitRegistry | `allocateServiceIdentifier()` | [service.der](../../crates/vesta-testkit/fixtures/javacard/service.der) |
| ToolkitRegistry | `releaseServiceIdentifier(byte)` | [service.der](../../crates/vesta-testkit/fixtures/javacard/service.der) |
| ToolkitRegistry | `registerFileEvent(short, byte[], short, short, byte[], short, byte)` | [file-event.der](../../crates/vesta-testkit/fixtures/javacard/file-event.der) |
| ToolkitRegistry | `deregisterFileEvent(short, byte[], short, short, byte[], short, byte)` | [file-event.der](../../crates/vesta-testkit/fixtures/javacard/file-event.der) |
| ToolkitRegistry | `registerFileEvent(short, uicc.access.FileView)` | [file-event.der](../../crates/vesta-testkit/fixtures/javacard/file-event.der) |
| ToolkitRegistry | `deregisterFileEvent(short, uicc.access.FileView)` | [file-event.der](../../crates/vesta-testkit/fixtures/javacard/file-event.der) |
| ToolkitRegistry | `setMenuEntryTextAttribute(byte, byte[], short, short)` | [menu.der](../../crates/vesta-testkit/fixtures/javacard/menu.der) |
| ToolkitRegistrySystem | `getEntry()` | [bip.der](../../crates/vesta-testkit/fixtures/javacard/bip.der) |
| ToolkitRegistrySystem | `isPrioritizedProactiveHandlerAvailableEventSet()` | [available.der](../../crates/vesta-testkit/fixtures/javacard/available.der) |
| ViewHandler | `getLength()` | [ber-view.der](../../crates/vesta-testkit/fixtures/javacard/ber-view.der) |
| ViewHandler | `copy(byte[], short, short)` | [ber-view.der](../../crates/vesta-testkit/fixtures/javacard/ber-view.der) |
| ViewHandler | `findTLV(byte, byte)` | [ber-view.der](../../crates/vesta-testkit/fixtures/javacard/ber-view.der) |
| ViewHandler | `getValueLength()` | [ber-view.der](../../crates/vesta-testkit/fixtures/javacard/ber-view.der) |
| ViewHandler | `getValueByte(short)` | [ber-view.der](../../crates/vesta-testkit/fixtures/javacard/ber-view.der) |
| ViewHandler | `getValueShort(short)` | [ber-view.der](../../crates/vesta-testkit/fixtures/javacard/ber-view.der) |
| ViewHandler | `copyValue(short, byte[], short, short)` | [ber-view.der](../../crates/vesta-testkit/fixtures/javacard/ber-view.der) |
| ViewHandler | `compareValue(short, byte[], short, short)` | [ber-view.der](../../crates/vesta-testkit/fixtures/javacard/ber-view.der) |
| ViewHandler | `findAndCopyValue(byte, byte[], short)` | [ber-view.der](../../crates/vesta-testkit/fixtures/javacard/ber-view.der) |
| ViewHandler | `findAndCopyValue(byte, byte, short, byte[], short, short)` | [ber-view.der](../../crates/vesta-testkit/fixtures/javacard/ber-view.der) |
| ViewHandler | `findAndCompareValue(byte, byte[], short)` | [ber-view.der](../../crates/vesta-testkit/fixtures/javacard/ber-view.der) |
| ViewHandler | `findAndCompareValue(byte, byte, short, byte[], short, short)` | [ber-view.der](../../crates/vesta-testkit/fixtures/javacard/ber-view.der) |
| ViewHandler | `getCapacity()` | [ber-view.der](../../crates/vesta-testkit/fixtures/javacard/ber-view.der) |

## uicc.usim.access

| Declaring class | Method or constructor | Fixture with direct call |
| --- | --- | --- |
| SIMConstants | No declared methods or constructors | — |
| USIMConstants | No declared methods or constructors | — |

## uicc.usim.toolkit

| Declaring class | Method or constructor | Fixture with direct call |
| --- | --- | --- |
| ToolkitConstants | No declared methods or constructors | — |
| USATEnvelopeHandler | `getTPUDLOffset()` | [sms-event.der](../../crates/vesta-testkit/fixtures/javacard/sms-event.der) |
| USATEnvelopeHandler | `getSecuredDataOffset()` | [formatted-ussd.der](../../crates/vesta-testkit/fixtures/javacard/formatted-ussd.der) |
| USATEnvelopeHandler | `getSecuredDataLength()` | [formatted-ussd.der](../../crates/vesta-testkit/fixtures/javacard/formatted-ussd.der) |
| USATEnvelopeHandler | `getUserDataLength()` | [sms-event.der](../../crates/vesta-testkit/fixtures/javacard/sms-event.der) |
| USATEnvelopeHandler | `getShortMessageOffset()` | [sms-event.der](../../crates/vesta-testkit/fixtures/javacard/sms-event.der) |
| USATEnvelopeHandler | `getShortMessageLength()` | [sms-event.der](../../crates/vesta-testkit/fixtures/javacard/sms-event.der) |
| USATEnvelopeHandlerSystem | `getTheHandler()` | [sms-event.der](../../crates/vesta-testkit/fixtures/javacard/sms-event.der) |
| USATTerminalProfile | No declared methods or constructors | — |

## org.globalplatform

| Declaring class | Method or constructor | Fixture with direct call |
| --- | --- | --- |
| Application | `processData(byte[], short, short)` | No direct call |
| Authority | `init(byte)` | No direct call |
| Authority | `sign(byte[], short, short, byte[], short)` | No direct call |
| Authority | `update(byte[], short, short)` | No direct call |
| Authority | `recoverKey(byte[], short, short, byte[], short)` | No direct call |
| CVM | `isActive()` | [gp-imports.der](../../crates/vesta-profile/tests/fixtures/gp-imports.der) |
| CVM | `isSubmitted()` | No direct call |
| CVM | `isVerified()` | No direct call |
| CVM | `isBlocked()` | No direct call |
| CVM | `getTriesRemaining()` | No direct call |
| CVM | `update(byte[], short, byte, byte)` | No direct call |
| CVM | `resetState()` | No direct call |
| CVM | `blockState()` | No direct call |
| CVM | `resetAndUnblockState()` | No direct call |
| CVM | `setTryLimit(byte)` | No direct call |
| CVM | `verify(byte[], short, byte, byte)` | No direct call |
| GPRegistryEntry | `deregisterService(short)` | [gp-registry-entry.der](../../crates/vesta-testkit/fixtures/javacard/gp-registry-entry.der) |
| GPRegistryEntry | `getAID()` | [gp-registry-entry.der](../../crates/vesta-testkit/fixtures/javacard/gp-registry-entry.der) |
| GPRegistryEntry | `getPrivileges(byte[], short)` | [gp-registry-entry.der](../../crates/vesta-testkit/fixtures/javacard/gp-registry-entry.der) |
| GPRegistryEntry | `getState()` | [gp-registry-entry.der](../../crates/vesta-testkit/fixtures/javacard/gp-registry-entry.der) |
| GPRegistryEntry | `isAssociated(javacard.framework.AID)` | [gp-registry-entry.der](../../crates/vesta-testkit/fixtures/javacard/gp-registry-entry.der) |
| GPRegistryEntry | `isPrivileged(byte)` | [gp-registry-entry.der](../../crates/vesta-testkit/fixtures/javacard/gp-registry-entry.der) |
| GPRegistryEntry | `registerService(short)` | [gp-registry-entry.der](../../crates/vesta-testkit/fixtures/javacard/gp-registry-entry.der) |
| GPRegistryEntry | `setState(byte)` | [gp-registry-entry.der](../../crates/vesta-testkit/fixtures/javacard/gp-registry-entry.der) |
| GPSystem | `GPSystem()` | [gp-imports.der](../../crates/vesta-profile/tests/fixtures/gp-imports.der) |
| GPSystem | `getCardContentState()` | [gp-state.der](../../crates/vesta-testkit/fixtures/javacard/gp-state.der) |
| GPSystem | `getCardState()` | [gp-state.der](../../crates/vesta-testkit/fixtures/javacard/gp-state.der) |
| GPSystem | `getCVM(byte)` | [gp-imports.der](../../crates/vesta-profile/tests/fixtures/gp-imports.der) |
| GPSystem | `getSecureChannel()` | [gp-applet-channel.der](../../crates/vesta-testkit/fixtures/javacard/gp-applet-channel.der) |
| GPSystem | `lockCard()` | [gp-card-lifecycle.der](../../crates/vesta-testkit/fixtures/javacard/gp-card-lifecycle.der) |
| GPSystem | `terminateCard()` | [gp-card-lifecycle.der](../../crates/vesta-testkit/fixtures/javacard/gp-card-lifecycle.der) |
| GPSystem | `setATRHistBytes(byte[], short, byte)` | [cold-atr.der](../../crates/vesta-testkit/fixtures/javacard/cold-atr.der) |
| GPSystem | `setCardContentState(byte)` | [gp-state.der](../../crates/vesta-testkit/fixtures/javacard/gp-state.der) |
| GPSystem | `getRegistryEntry(javacard.framework.AID)` | [gp-registry-entry.der](../../crates/vesta-testkit/fixtures/javacard/gp-registry-entry.der) |
| GPSystem | `getService(javacard.framework.AID, short)` | [global-provider.der](../../crates/vesta-profile/tests/fixtures/global-provider.der) |
| GlobalService | `getServiceInterface(org.globalplatform.GPRegistryEntry, short, byte[], short, short)` | [global-provider.der](../../crates/vesta-profile/tests/fixtures/global-provider.der) |
| HTTPAdministration | `requestHTTPAdministrationSession(byte[], short, short)` | No direct call |
| HTTPReportListener | `httpAdministationSessionReport(short)` | [gp-imports.der](../../crates/vesta-profile/tests/fixtures/gp-imports.der) |
| Personalization | `processData(byte[], short, short, byte[], short)` | No direct call |
| SecureChannel | `processSecurity(javacard.framework.APDU)` | [gp-applet-channel.der](../../crates/vesta-testkit/fixtures/javacard/gp-applet-channel.der) |
| SecureChannel | `wrap(byte[], short, short)` | [gp-applet-channel.der](../../crates/vesta-testkit/fixtures/javacard/gp-applet-channel.der) |
| SecureChannel | `unwrap(byte[], short, short)` | [gp-applet-channel.der](../../crates/vesta-testkit/fixtures/javacard/gp-applet-channel.der) |
| SecureChannel | `decryptData(byte[], short, short)` | [gp-applet-channel.der](../../crates/vesta-testkit/fixtures/javacard/gp-applet-channel.der) |
| SecureChannel | `encryptData(byte[], short, short)` | [gp-applet-channel.der](../../crates/vesta-testkit/fixtures/javacard/gp-applet-channel.der) |
| SecureChannel | `resetSecurity()` | [gp-applet-channel.der](../../crates/vesta-testkit/fixtures/javacard/gp-applet-channel.der) |
| SecureChannel | `getSecurityLevel()` | [gp-applet-channel.der](../../crates/vesta-testkit/fixtures/javacard/gp-applet-channel.der) |
| SecureChannelx | `setSecurityLevel(byte)` | No direct call |
| SecureChannelx2 | `processSecurity(byte[], short, short, short)` | No direct call |
