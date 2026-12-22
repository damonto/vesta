# Download, installation and activation

The reference scenario starts with an empty single-port card, an external LPA, a released test order and known USIM files. The LPA owns the ES9+ connection to the SM-DP+. It carries protected ES8+ messages to the eUICC through ES10 and the system reader. Installation and activation are separate operations.

| Step | Exchange | Observable result |
| --- | --- | --- |
| Identify | Power on, select ISD-R, read the EID and card capabilities | The ATR and EID match the configured card. GetProfilesInfo reports an empty directory. |
| Authenticate | GetEUICCChallenge and GetEUICCInfo1, ES9+.InitiateAuthentication, ES10b.AuthenticateServer and ES9+.AuthenticateClient | Each peer validates the signed data for the session. The SM-DP+ returns order metadata and download parameters. |
| Prepare | The LPA obtains user consent and any required confirmation code, calls PrepareDownload and submits the result to GetBoundProfilePackage | The server returns a package bound to this eUICC. |
| Install | The LPA sends the BPP in order using LoadBoundProfilePackage and STORE DATA | The card processes InitialiseSecureChannel, ConfigureISDP, StoreMetadata, optional ReplaceSessionKeys and LoadProfileElements. The new Profile appears in the directory after successful installation. |
| Deliver the result | The LPA retrieves the signed installation result and calls HandleNotification | After successful delivery, the LPA removes the queued notification by sequence number. |
| Activate | GetProfilesInfo, EnableProfile and the applicable REFRESH exchange | The terminal can select the target application and read the expected files. After a cold reopen the ICCID, port and activation state agree. |

## Fault and recovery cases

Use a controlled SM-DP+ to correlate the order, transaction identifier and installation result. Distinguish an error in the reader transfer from a card status word or a signed RSP failure carried in a successful APDU response.

- Exercise invalid authentication data, an expired certificate, a mismatched transaction and an interrupted BPP. Record the error at the stage where the card detects it.
- On a Profile Element failure, verify the installation result and confirm that existing Profiles and files survive. A failed install must leave no partially installed directory entry.
- Reset the card at a transaction boundary. Check that committed Profiles and notifications survive and that stale APDU fragments and authentication sessions cannot resume.
- Retry delivery of an outstanding notification. Verify the sequence number and remove it only after successful acknowledgment.
- Exercise accepted and rejected REFRESH responses separately. Check both the reported directory state and the files that the terminal can actually read after the switch.

The Linux test procedures cover both a controlled server and a public test order. [Interoperability](interoperability.md) · [Restart tests](../../crates/vesta-host/src/restart_tests/)
