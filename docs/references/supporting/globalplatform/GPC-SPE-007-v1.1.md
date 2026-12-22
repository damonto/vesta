### GlobalPlatform Card

# Confidential Card Content Management

### Card Specification v2.3 – Amendment A

#### Version 1.1

#### Public Release

##### November 2015

##### Document Reference: GPC_SPE_007

Copyright  2007-2015, GlobalPlatform, Inc. All Rights Reserved. Recipients of this document are invited to submit, with their comments, notification of any relevant patents or other intellectual property rights (collectively, “IPR”) of which they may be aware which might be necessarily infringed by the implementation of the specification or other work product set forth in this document, and to provide supporting documentation. The technology provided or described herein is subject to updates, revisions, and extensions by GlobalPlatform. Use of this information is governed by the GlobalPlatform license agreement and any use inconsistent with that agreement is strictly prohibited.

<u>Confidential Card Content Management – Public Release v1.1</u>

THIS SPECIFICATION OR OTHER WORK PRODUCT IS BEING OFFERED WITHOUT ANY WARRANTY WHATSOEVER, AND IN PARTICULAR, ANY WARRANTY OF NON-INFRINGEMENT IS EXPRESSLY DISCLAIMED. ANY IMPLEMENTATION OF THIS SPECIFICATION OR OTHER WORK PRODUCT SHALL BE MADE ENTIRELY AT THE IMPLEMENTER’S OWN RISK, AND NEITHER THE COMPANY, NOR ANY OF ITS MEMBERS OR SUBMITTERS, SHALL HAVE ANY LIABILITY WHATSOEVER TO ANY IMPLEMENTER OR THIRD PARTY FOR ANY DAMAGES OF ANY NATURE WHATSOEVER DIRECTLY OR INDIRECTLY ARISING FROM THE IMPLEMENTATION OF THIS SPECIFICATION OR OTHER WORK PRODUCT.

Copyright  2007-2015 GlobalPlatform, Inc. All Rights Reserved. The technology provided or described herein is subject to updates, revisions, and extensions by GlobalPlatform. Use of this information is governed by the GlobalPlatform license agreement and any use inconsistent with that agreement is strictly prohibited.

||||Confidential Card Content Management – Public Release v1.1 3 /43|
|---|---|---|---|
||||Contents|
|1|||Introduction............................................................................................................................ 7|
|1.1|||Audience...............................................................................................................................................7|
|1.2|||IPR Disclaimer.......................................................................................................................................7|
|1.3|||References............................................................................................................................................8|
|1.4|||Terminology and Definitions..................................................................................................................9|
|1.5|||Abbreviations and Notations.................................................................................................................9|
|1.6|||Revision History..................................................................................................................................11|
|2|||Use Cases and Requirements............................................................................................. 12|
|3|||Confidential Personalization of Secure Channel Keys...................................................... 13|
|3.1|||Controlling Authority Security Domain................................................................................................13|
|3.2||3.2.1 3.2.2 3.2.3|Overview of Personalization Models...................................................................................................13 Pull Model.....................................................................................................................................13 Push Model..................................................................................................................................16 Key Agreement Model..................................................................................................................20|
|3.3||3.3.1 3.3.2 3.3.3 3.3.4|Preparation of Controlling Authority Security Domain.........................................................................22 CASD Data...................................................................................................................................22 CASD Certificates and Asymmetric Keys....................................................................................24 CASD Symmetric Keys................................................................................................................28 Forwarded CASD Data ................................................................................................................28 'BF 30' (length) '7F 21' (length) (value)...................................................................................... 28|
|3.4||3.4.1 3.4.2|Preparation of Application Provider Security Domain.........................................................................29 Application Provider Certificate....................................................................................................29 Loading Application Provider Symmetric Key..............................................................................31|
|3.5||3.5.1 3.5.2 3.5.3 3.5.4|Establishment of Application Provider Secure Channel Keys ............................................................33 Common Data and Data Structures.............................................................................................33 Scenario #1: Pull Model...............................................................................................................36 Scenario #2: Push Model.............................................................................................................37 Scenario #3: Key Agreement Model............................................................................................39|
|3.6|||Ciphered Load File Data Block Privilege ............................................................................................41|
|3.7|||DGI for Personalizing Security Domain Keys .....................................................................................42|
|3.8|||Introduction of a Token Using Symmetric Keys..................................................................................42|
|4|||API for Confidential Personalization................................................................................... 43|
|4.1|||Personalization Interface.............................................................................................................43|
|4.2|prohibited.||Authority Interface..........................................................................................................................43 Copyright  2007-2015 GlobalPlatform, Inc. All Rights Reserved. The technology provided or described herein is subject to updates, revisions, and extensions by GlobalPlatform. Use of this information is governed by the GlobalPlatform license agreement and any use inconsistent with that agreement is strictly|

<u>4 /43 Confidential Card Content Management – Public Release v1.1</u>

**Figures**

Figure 3-1: Scenario #1 (Pull Model), Using PK Scheme...............................................................................14

Figure 3-2: Scenario #1 (Pull Model), Using Non-PK Scheme........................................................................15

Figure 3-3: Scenario #2.A (Push Model with Application Provider Certificate)...............................................17

Figure 3-4: Scenario #2.B (Push Model without Application Provider Certificate)..........................................19

Figure 3-5: Scenario #3 (Using ECKA-EG Scheme).......................................................................................21

<u>Confidential Card Content Management – Public Release v1.1 5 /43</u>

**Tables**

Table 1-1: Normative References......................................................................................................................8

Table 1-2: Informative References....................................................................................................................9

Table 1-3: Abbreviations and Notations ............................................................................................................9

Table 1-4: Revision History .............................................................................................................................11

Table 3-1: CASD Data.....................................................................................................................................22

Table 3-2: CASD Capability Information – Byte 1...........................................................................................23

Table 3-3: CASD Capability Information – Byte 2...........................................................................................23

Table 3-4: CASD Certificate Structure (Certificate with Message Recovery) .................................................25

Table 3-5: Data Signed to Generate a CASD Certificate with Message Recovery.........................................25

Table 3-6: CASD Key Agreement Certificate Structure...................................................................................26

Table 3-7: Data Signed to Generate the Signature of CERT.CASD.ECKA....................................................27

Table 3-8: Public Key Data Object Data Field.................................................................................................27

Table 3-9: Data Grouping Identifiers for Application Provider Certificate........................................................29

Table 3-10: Data Signed to Generate the AP Public Key Certificate with Message Recovery.......................30

Table 3-11: Key Data Recovered from AP Public Key Certificate Verification................................................30

Table 3-12: Data Grouping Identifier for Application Provider Key CRT.........................................................31

Table 3-13: Data Content for DGI '00B8'.........................................................................................................31

Table 3-14: Data Grouping Identifier for Encrypted Application Provider Key................................................31

Table 3-15: Content of DGI '00AE' for AP Symmetric Key Integrity Signature...............................................32

Table 3-16: Data Grouping Identifier for Key Generation................................................................................33

Table 3-17: Content of DGI '00A6' to Generate Secure Channel Keys of Same Types and Lengths............34

Table 3-18: Content of DGI '00A6' to Generate Secure Channel Keys of Different Types or Lengths...........35

Table 3-19: Parameters for Scenario #3.........................................................................................................36

Table 3-20: Pull Model – Data to be Signed On-Card by the CASD...............................................................36

Table 3-21: Response Data in Case of PK Based Mode................................................................................37

Table 3-22: Data Grouping Identifier for Encrypted Secure Channel Keys.....................................................38

Table 3-23: Data Content for DGI '8010' – Encrypted Secure Channel Keys Values.....................................38

Table 3-24: Data Content for DGI '8010' – Secure Channel Base Key Value................................................38

Table 3-25: Push Model – Verification Template Content...............................................................................38

Table 3-26: Data Grouping Identifier for ECC AP Ephemeral Public Key.......................................................39

Table 3-27: Length of the Derivation Random ................................................................................................39

Table 3-28: SharedInfo....................................................................................................................................40

Table 3-29: KeyData Assignment in Case of One Base Key..........................................................................40

Table 3-30: KeyData Assignment in Case of a Full Keyset.............................................................................41

<u>6 /43 Confidential Card Content Management – Public Release v1.1</u>

Table 3-31: Assignment of KeyData for Keys of Different Types or Lengths..................................................41

Table 3-32: Input Data for Receipt Calculation ...............................................................................................41

Table 3-33: Response Data for Scenario #3...................................................................................................41

<u>Confidential Card Content Management – Public Release v1.1 7 /43</u>

# 1 Introduction

This document defines a mechanism for an Application Provider to confidentially manage its application i.e. to load, install and personalize using a third party communication network. This third party shall not be able to access the clear text of any confidential data and code belonging to the Application Provider. The network may provide or not its own additional security and confidentiality means. The entity representing this link could be a Link Platform Operator (LPO) such as an Over-The-Air platform operator compliant with ETSI specification TS 102 225 [102 225] and TS 102 226 [102 226], e.g. a Mobile Network Operator. This document describes:

- New Data Grouping Identifiers to authenticate the Application Provider through a secret key or its certificate
- New Data Grouping Identifiers and Store Data command parameters to generate on-card the necessary keys
- New Data Grouping Identifiers and Store Data command parameters to push the necessary keys on-card
- New Data Grouping Identifiers and Store Data command parameters to generate the necessary keys on-card and off-card based on an asymmetric key agreement scheme
- A mechanism to derive the necessary keys from the on-card generated key
- New tag for encrypted Load File Data Block
- New API for confidential personalization
- New APIs to secure on-card key generation
## 1.1 Audience

This specification is intended for card manufacturers and application developers developing GlobalPlatform card implementations.

## 1.2 IPR Disclaimer

Attention is drawn to the possibility that some of the elements of this GlobalPlatform specification or other work product may be the subject of intellectual property rights (IPR) held by GlobalPlatform members or others. For additional information regarding any such IPR that have been brought to the attention of GlobalPlatform, please visit <u>[https://www.globalplatform.org/specificationsipdisclaimers.asp](https://www.globalplatform.org/specificationsipdisclaimers.asp)</u>. GlobalPlatform shall not be held responsible for identifying any or all such IPR, and takes no position concerning the possible existence or the evidence, validity, or scope of any such IPR.

<u>8 /43 Confidential Card Content Management – Public Release v1.1</u>

## 1.3 References

**Table 1-1: Normative References**

|Standard / Specification|Description|Ref|
|---|---|---|
|GlobalPlatform Card Specification v2.3|Card Specification v2.3 from GlobalPlatform|[GPCS]|
|GlobalPlatform Systems Scripting Language Specification|GlobalPlatform Systems Scripting Language Specification, version 1.1.0|[Scripting]|
|BSI TR-03111, Version 1.11|BSI Technical Guideline TR-03111: Elliptic Curve Cryptography|[TR-03111]|
|EMV Book 2 Security and Key Management v4.2|EMV Integrated Circuit Card Specifications for Payment Systems – Book 2 Security and Key Management v4.2 June 2008|[EMV Book 2]|
|ETSI TS 102 225 (Release 6)|Smart cards; Secured packet structure for UICC based applications, European Telecommunications Standards Institute Project Smart Card Platform (EP SCP), 2004|[102 225]|
|ETSI TS 102 226 (Release 6)|Smart cards; Remote APDU structure for UICC based applications, European Telecommunications Standards Institute Project Smart Card Platform (EP SCP), 2004|[102 226]|
|ISO/IEC 7812|Identification cards — Identification of issuers|[ISO 7812]|
|ISO/IEC 7816-4:2005|Identification cards – Integrated circuit(s) cards – Part 4: Organization, security and commands for interchange|[ISO 7816-4]|
|ISO/IEC 9796-2:2010|Information technology – Security techniques – Digital signature schemes giving message recovery – Part 2: Integer factorization based mechanisms|[ISO 9796-2]|
|ISO/IEC 9797-1:2011|Information technology – Security techniques – Message Authentication Codes (MACs) – Part 1: Mechanisms using a block cipher|[ISO 9797-1]|
|NIST SP 800-38B|Recommendation for Block Cipher Modes of Operation: The CMAC Mode for Authentication, May 2005|[NIST 800-38B]|
|NIST SP 800-56A Revision 1|Recommendation for Pair-Wise Key Establishment Schemes Using Discrete Logarithm Cryptography, March 2007|[NIST 800-56A]|
|PKCS#1|PKCS #1 v2.1: RSA Cryptography Standard, RSA Laboratories, June 14, 2002|[PKCS#1]|

|Confidential Card Content Management – Public Release v1.1||9 /43|
|---|---|---|
||Table 1-2: Informative References||
|Standard / Specification|Description|Ref|
|Java Card API|Application Programming Interface, Java Card™ Platform, v3.0.1 Classic Edition, Sun Microsystems, Inc., May 2009|[JCAPI]|
|Java Card VM|Virtual Machine Specification, Java Card™ Platform, v3.0.1 Classic Edition, Sun Microsystems, Inc., May 2009|[JCVM]|
|Java Card JCRE|Runtime Environment Specification, Java Card™ Platform,|[JCRE]|

v3.0.1 Classic Edition, Sun Microsystems, Inc., May 2009

## 1.4 Terminology and Definitions

Terms used in this document are defined in [GPCS].

## 1.5 Abbreviations and Notations

**Table 1-3: Abbreviations and Notations**

|Abbreviation / Notation|Meaning|
|---|---|
|AP|Application Provider|
|APDU|Application Protocol Data Unit|
|API|Application Programming Interface|
|APSD|Application Provider Security Domain|
|AUT|AUThentication|
|CA|Controlling Authority|
|CASD|Controlling Authority Security Domain|
|CCT|Cryptographic Checksum Template|
|CERT.AP.AUT|Application Provider Certificate holding a Public Key suitable for Signature Verification|
|CERT.AP.CT|Application Provider Certificate holding a Public Key suitable for Encryption|
|CERT.CASD.AUT|CASD Certificate holding a Public Key suitable for Signature Verification|
|CERT.CASD.ECKA|CASD Certificate holding a Public Key suitable for ECKA|
|CERT.CAST.CT|CASD Certificate holding a Public Key suitable for Encryption|
|CRT|Control Reference Template|
|CT|Confidential Template|
|ECKA|Elliptic Curve based Key Agreement|
|ePK.AP.ECKA|Ephemeral AP Public Key used for ECKA|
|eSK.AP.ECKA|Ephemeral AP Private Key used for ECKA|
|ISD|Issuer Security Domain|
|KAT|Key Agreement Template|

10 / 43 Confidential Card Content Management – Public Release v1.1

|Abbreviation / Notation|Meaning|
|---|---|
|KIc|SCP80 Ciphering key|
|KS|Secret Key of a symmetric scheme|
|KS.AP.CT|Application Provider Symmetric Key used for Encryption/Decryption|
|KS.CASD.AUT|CASD Symmetric Key used for Signature/Verification|
|KS.CASD.CT|CASD Symmetric Key used for Encryption/Decryption|
|LPO|Link Platform Operator|
|MAC|Message Authentication Code|
|OTA|Over-The-Air|
|PK|Public Key of an asymmetric key pair.|
|PK.AP.AUT|Application Provider Public Key used for Signature Verification|
|PK.AP.CT|Application Provider Public Key used for Encryption|
|PK.CA.AUT|CA Public Key used to verify certificates|
|PK.CASD.AUT|CASD Public Key used for Signature Verification|
|PK.CASD.CT|CASD Public Key used for Encryption|
|PK.CASD.ECKA|CASD Public Key used for ECKA|
|PKI|Public Key Infrastructure|
|ShS|Shared Secret|
|SK|Private key of an asymmetric key pair|
|SK.AP.AUT|Application Provider Private Key used for Signature Creation|
|SK.CA.AUT|CA Private Key used to sign certificates (off-card)|
|SK.CASD.AUT|CASD Private Key used for Signature|
|SK.CASD.CT|CASD Private Key used for Decryption|
|SK.CASD.ECKA|CASD Private Key used ECKA|

Confidential Card Content Management – Public Release v1.1 11 / 43

## 1.6 Revision History

**Table 1-4: Revision History**

|Date|Version|Description|
|---|---|---|
|October 2007|v1.0|Initial release|
|January 2011|v1.0.1|Incorporates the contents of “Errata and Precisions for GlobalPlatform Card Specification Amendment A v1.0” as well as errata and precisions made during the development of the UICC Configuration v1.0 and v1.0.1. The contents of sections 4.8 and 4.9 are now integrated into GlobalPlatform Card Specification v2.2.1.|
|November 2015|v1.1|• The entire structure of the document has been reviewed and modified. • Added new introductory section “Overview Of Personalization Models” with flow charts from UICC Configuration v1.0.1 and Amendment E v1.0.1 • Separated confidential Security Domain Key personalization into sections: o 4.3 Preparation of Controlling Authority Security Domain o 4.5 Establishment of Application Provider Secure Channel Keys • Deprecated DGIs '80AE' and '80DE' • Integrated Key Agreement Model from Amendment E v1.0.1 • Clarified in section “4.5.3 Scenario #2: Push Model” that DGI '8010' may be sent in the same command APDU as DGI '00A6' or in the directly following command. • Added DGI '00A6' content description for Secure Channel Keys of different type and/or length • Renamed section “4.8 Ciphered Load File” to “4.6 Ciphered Load File with Optional ICV” and replaced by content of “4.3 Encrypted Load File with optional ICV” of Amendment E • Moved the following sections to [GPCS]: o DGI for Personalizing Security Domain Keys o Introduction of a Token Using Symmetric Keys • Clarified that the Pull Model only retrieves the Randomly Generated Key (RGK).The algorithm for derivation of Key Set keys from the RGK has been integrated into the section describing the Pull Model. • Clarified that the Push Model transmits all the keys of a Key Set. • Extended scenarios 1, 2.A, and 2.B to RSA keys longer than 1024 bits using digital signature Scheme 2 defined in [ISO 9796-2] and RSAES-OAEP encryption scheme defined in [PKCS#1]. • Integrated the definition of the Forwarded CASD Data mechanism, previously described in Amendment C.|

# 2 Use Cases and Requirements

This document proposes a specification addendum to support the following requirements:

- An Application Provider shall be able to load confidential applications using an untrusted transport link to protect its assets.
- A Link Platform Operator (LPO) shall be able to create on-card component to load and manage confidential application and transfer the ownership to an Application Provider.
- An Application Provider shall be able to instantiate its own applications and to personalize them.
Security Domains are responsible of the on-card application management and so are the candidates to realize those requirements. Thus the Application Provider uses a Security Domain (APSD) to manage confidential loading:

- The keys used by the APSD shall not be known by the LPO. To achieve this, an on-card controlling entity (extended role of a Controlling Authority) shall be able to secure the key creation of the APSD.
- This controlling entity shall be able to secure the APSD personalization.
- The APSD shall be personalized using the LPO network.
Additionally it is required that:

- It shall be possible to support confidential loading on non-PK card.
- The specification modifications will not require modifications to the current loading mechanism (format of commands remain unchanged) to avoid modifying existing OTA infrastructure
- It shall be possible to support AP Application personalization. The content of the data being personalized is beyond the scope of this specification

<u>Confidential Card Content Management – Public Release v1.1 13 / 43</u>

# 3 Confidential Personalization of Secure Channel Keys

This section defines the APDU commands and the Data Grouping Identifiers to be submitted to the card in order to personalize the Controlling Authority and the Application Provider Security Domains.

## 3.1 Controlling Authority Security Domain

To enable the confidential loading of an initial Secure Channel Key Set for newly created Security Domains, a Controlling Authority Security Domain (CASD) is introduced which provides the related basic cryptographic function. In addition this CASD may or may not provide control over Card Content management through the Mandated DAP Verification as defined in GlobalPlatform Card Specification [GPCS]. Only a single CASD instance providing services for the confidential establishment of (initial) Secure Channel Key Sets may be installed on the card. Personalization of the CASD certificates and related cryptographic keys shall be performed following procedures preserving the independence of the CASD with respect to the Card Issuer and any actor represented on the card. The AIDs for the CASD shall be as follows:

- Executable Load file (package) AID:'A0 00 00 01 51 53 50 43 41 53 44'
- Executable Module (applet) AID:'A0 00 00 01 51 53 50 43 41 53 44 00'
- Application AID:'A0 00 00 01 51 53 50 43 41 53 44 00'
The CASD Executable Load File is associated with the Issuer Security Domain. The installation of CASD instance shall fail if attempted when the card is in the SECURED life cycle state.

## 3.2 Overview of Personalization Models

Three main schemes are defined to personalize the Application Provider Security Domain:

1. Pull Model (Scenario #1): Security Domain keys are generated on-card and then returned to the Application Provider. An asymmetric and a symmetric cryptographic scheme are defined.
2. Push Model (Scenario #2): Security Domain keys are sent to the Application Provider Security Domain protected by asymmetric cryptography. Two variants are defined: with Application Provider Certificate (#2A) and without Application Provider Certificate (#2B).
3. Key Agreement Model (Scenario #3): Security Domain keys are generated on-card and off-card based on El Gamal Elliptic Curve Key Agreement (ECKA-EG) as specified in BSI TR-03111 [TR-03111].
The above scenarios (#1, #2A, #2B, and #3) may all be enabled concurrently on the same card, except for the symmetric and asymmetric variants of scenario #1 which are mutually exclusive.

### 3.2.1 Pull Model

In the Pull Model the APSD keys are generated on-card and retrieved by the AP. The model supports the use of asymmetric and symmetric keys.

#### 3.2.1.1 Asymmetric Key Mode

The CASD is personalized with a Certificate CERT.CA.AUT (containing a Public Key PK.CASD.AUT) and a Private Key SK.CASD.AUT. An Application Provider Certificate (CERT.AP.CT) signed with the CASD Private Key SK.CA.AUT is sent to and verified by the CASD using its related Public Key PK.CASD.AUT. In response to an on-card key generation request a Randomly Generated Key (RGK) is then provided by the card to the Application Provider encrypted with the APSD Public Key (PK.APSD.CT) and signed by the CASD Private Key (SK.CASD.AUT). The RGK is used on-card and off-card to derive the three APSD Secure Channel keys.

**Figure 3-1: Scenario #1 (Pull Model), Using PK Scheme**

##### Off-Card LPO UICC

*Optional step: (SELECT CASD)* *Not required when OTA link is used.* *(SELECT Response)*

GET DATA ['7F21'] Retrieve CA certificate store. CA certificate store is returned. [certificates]

- Forward response to Application Provider.
- Application Provider verifies CERT.CASD.AUT and recovers PK.CASD.AUT. *Optional step: (SELECT SD)* *Not required when OTA link is used.*
*(SELECT Response)* Secure Channel Setup Establish a secure channel. A secure channel is established. *(done)*

INSTALL [for install] APSD Create a new Supplementary Security Domain for A new Supplementary Security Domain is created. the Application Provider. INSTALL Response

INSTALL [for personalization] APSD Personalize the Supplementary Security A new personalization session is started. Domain on behalf of the Application Provider. INSTALL Response

STORE DATA [CERT.AP.CT] Application Provider sends CERT.AP.CT- CASD verifies CERT.AP.CT using PK.CA.AUT. (previously signed using SK.CA.AUT) to- APSD recovers and stores PK.AP.CT. APSD. STORE DATA Response

STORE DATA [On-board Key Generation] Request on-board key generation by APSD.- APSD triggers on-board key generation (RGK).

- APSD encrypts RGK using PK.AP.CT.
- CASD signs encrypted data using SK.CASD.AUT.
Signed/Encrypted RGK

- Forward response to Application Provider.
- Application Provider verifies signature using PK.CASD.AUT.
- Application Provider decrypts RGK using SK.AP.CT.
- Application Provider derives Secure Channel keys from RGK.

Confidential Card Content Management – Public Release v1.1 15 / 43

#### 3.2.1.2 Symmetric Key Mode

The CASD is personalized with two symmetric keys, an encryption key (KS.CASD.CT) and a signature key (KS.CASD.AUT). Before initiating the on-card key generation an Application Provider secret encryption key KS.AP.CT is sent to the card encrypted with the CASD symmetric encryption key KS.CASD.CT and signed by the CASD symmetric signature key KS.CASD.AUT. Then, in response to the on-card key generation request, the Randomly Generate Key (RGK) master key is returned to the Application Provider encrypted by KS.APSD.CT and signed with KS.CASD.AUT. The RGK is used on-card and off-card to derive the three APSD Secure Channel keys.

**Figure 3-2: Scenario #1 (Pull Model), Using Non-PK Scheme**

##### Off-Card LPO UICC

*Optional step: (SELECT SD)* *Not required when OTA link is used.* *(SELECT Response)* Secure Channel Setup Establish a secure channel. A secure channel is established. *(done)*

INSTALL [for install] APSD Create a new Supplementary Security Domain for A new Supplementary Security Domain is created. the Application Provider. INSTALL Response

INSTALL [for personalization] APSD Personalize the Supplementary Security A new personalization session is started. Domain on behalf of the Application Provider. INSTALL Response

STORE DATA [KS.AP.CT]

- CA encrypts KS.AP.CT using KS.CASD.CT, upon- CASD verifies KS.AP.CT using KS.CASD.AUT. demand from the Application Provider.- CASD decrypts KS.AP.CT using KS.CASD.CT
- CA signs encrypted data using KS.CASD.AUT.- APSD recovers and stores KS.AP.CT.
- Application Provider sends encrypted/signed data to APSD.
STORE DATA Response

STORE DATA [On-board Key Generation] Request on-board key generation by APSD.- APSD triggers on-board key generation (RGK).

- APSD encrypts RGK using KS.AP.CT.
- CASD signs encrypted data using KS.CASD.AUT.
Signed/Encrypted RGK

- Forward response to Application Provider.
- Application Provider requests signature verification from CA services.
- Application Provider decrypts RGK using KS.AP.CT.
- Application Provider derives Secure Channel keys from RGK.

### 3.2.2 Push Model

In the Push Model the APSD keys are generated off-card and ‘pushed’ to the card. Two different personalization scenarios are supported, Push Model with and without Application Provider Certificate.

#### 3.2.2.1 Push Model with Application Provider Certificate (Scenario #2.A)

The CASD is personalized with a Certificate CERT.CASD.CT (containing the Public Key PK.CASD.CT), the related Private Key SK.CASD.CT and the Public Key PK.CASD.AUT. An Application Provider Certificate (CERT.AP.AUT) signed with the CA Private Key (SK.CA.AUT) is sent to card and verified by the CASD using its Public Key PK.CASD.AUT. Subsequently the APSD keys are sent to the card encrypted with the CASD Public Key PK.CASD.CT and signed by the APSD Private Key SK.AP.AUT. The APSD verifies the signature using PK.APSD.AUT extracted from the certificate CERT.AP.AUT. On success and following the decryption of the keys using the CASD key recovery service the APSD accepts the new Secure Channel keys.

Confidential Card Content Management – Public Release v1.1 17 / 43

**Figure 3-3: Scenario #2.A (Push Model with Application Provider Certificate)**

##### Off-Card LPO UICC

*Optional step: (Select CASD)* *Not required when OTA link is used.* *(Select Response)*

GET DATA [PK.CASD.AUT] GET DATA ['7F21'] Retrieve CA certificate store. CA certificate store is returned. PK.CASD.AUT, PK.CASD.CERT certificates

- Forward response to Application Provider.
- Application Provider verifies CERT.CASD.CT and recovers PK.CASD.CT. *Optional step: (Select SD)* *Not required when OTA link is used.*
*(Select Response)* Secure Channel Setup Establish a secure channel. A secure channel is established. *(done)*

INSTALL [for install] APSD Create a new Supplementary Security A new Supplementary Security Domain is created. Domain for the Application Provider INSTALL Response

INSTALL [for Personalization] APSD Personalize the Supplementary Security A new personalization session is started. Domain on behalf of the Application Provider. INSTALL Response

STORE DATA [CERT.AP.AUT] Application Provider sends CERT.AP.AUT- CASD verifies CERT.AP.AUT using (previously signed using SK.CA.AUT) to APSD. PK.CA.AUT.

- APSD recovers and stores PK.AP.AUT.
STORE DATA Response

||STORE DATA [Encrypted APSD key(s)]||
|---|---|---|
|- Application Provider encrypts its keys using PK.CASD.CT.||- APSD verifies encrypted data using PK.AP.AUT.|
|- Application Provider signs encrypted data with SK.AP.AUT.||- CASD decrypts data using SK.CASD.CT.|
|- Application Provider sends encrypted/signed data to APSD.|STORE DATA Response|- APSD recovers its Secure Channel keys from decrypted data.|

#### 3.2.2.2 Push Model without Application Provider Certificate (Scenario #2.B)

The CASD is personalized with a certificate CERT.CASD.CT (containing Public Key PK.CASD.CT) and the related Private Key SK.CASD.CT. The APSD is loaded with temporary Secure Channel keys on behalf of the AP, e.g. by an LPO. The new APSD keys are sent to the card encrypted by the CASD Public Key (PK.CASD.CT) and additionally secured (encrypted and/or signed) using the temporary APSD Secure Channel keys. When the security checks succeed the temporary Secure Channel keys are replaced by the received keys.

Confidential Card Content Management – Public Release v1.1

**Figure 3-4: Scenario #2.B (Push Model without Application Provider Certificate)**

##### Off-Card LPO

*Optional step: (Select SD)* *Not required when OTA link is used.* *(Select Response)* Secure Channel Setup Establish a secure channel. *(done)*

INSTALL [for install] APSD Create a new Supplementary Security Domain for the Application Provider INSTALL Response

INSTALL [for Personalization] APSD Personalize the Supplementary Security Domain on behalf of the Application Provider. INSTALL Response

STORE DATA [Temporary APSD key(s)] Send Application Provider's Temporary Secure Channel keys. STORE DATA Response

##### Off-Card Application Provider Platform

*Optional step: (Select CASD)* *Not required when OTA link is used.* *(Select Response)*

##### 19 / 43

##### UICC

A secure channel is established.

A new Supplementary Security Domain is created.

A new personalization session is started.

Store Temporary Secure Channel keys.

##### UICC

|Retrieve CA certificate store.||GET DATA [PK.CASD.AUT]|GET DATA ['7F21']|CA certificate store is returned.|
|---|---|---|---|---|
|Application Provider verifies CERT.CASD.CT and recovers PK.CASD.CT. Establish a secure channel with APSD (with request for MAC protection at least).|Optional step: Not required when OTA link is used.|PK.CASD.AUT, PK.CASD.CERT Secure Channel Setup|certificates (Select APSD) (Select Response) (done)|A secure channel is established with the APSD.|

STORE DATA [Encrypted APSD key(s)]

|||- CASD decrypts data using SK.CASD.CT.|
|---|---|---|
|- Application Provider encrypts its keys using PK.CASD.CT.||- APSD recovers its Secure Channel keys from|
|- Application Provider sends encrypted data to APSD.|STORE DATA Response|decrypted data.|

- Application Provider encrypts its keys using PK.CASD.CT.
- CASD decrypts data using SK.CASD.CT.
- APSD recovers its Secure Channel keys from

### 3.2.3 Key Agreement Model

The CASD is personalized with a secret key SK.CASD.ECKA to be used with the El Gamal Key Agreement based on Elliptic Curve cryptography (ECKA-EG) as specified in [TR-03111] and with the corresponding certificate CERT.CASD.ECKA. Using a static key pair in the CASD allows the response from the card to be authenticated. The AP uses an ephemeral key pair (eSK.AP.ECKA / ePK.AP.ECKA). To setup the keyset the STORE DATA command can either be sent directly to the APSD or can be sent to the associated SD when preceded by an INSTALL [for personalization]. A secure channel with at least MAC protection is required to allow for an authentication of the commands origin. A random DR may be used by the CASD to enforce the randomness of the new Secure Channel keys.

Confidential Card Content Management – Public Release v1.1 21 / 43

**Figure 3-5: Scenario #3 (Using ECKA-EG Scheme)**

##### Off-Card LPO Card

*Optional step: (SELECT CASD)* *Not required when OTA link is used.* *(SELECT Response)*

GET DATA ['7F21'] Retrieve CA certificate store. CA certificate store is returned. [certificates]

- Forward response to Application Provider.
- Application Provider verifies CERT.CASD.ECKA and recovers PK.CASD.ECKA. *Optional step: (SELECT SD)* *Not required when OTA link is used.*
*(SELECT Response)* Secure Channel Setup Establish a secure channel. A secure channel is established. *(done)*

INSTALL [for install] APSD Create a new Supplementary Security Domain for A new Supplementary Security Domain is created. the Application Provider. INSTALL Response

INSTALL [for personalization] APSD Personalize the Supplementary Security A new personalization session is started. Domain on behalf of the Application Provider. INSTALL Response

- Send tmp keyset.
- Forward tmp key set to STORE DATA [tmp keyset] Application Provider Store a temporary keyset in the APSD.
*(SELECT APSD)* *Optional steps* *(SELECT Response)*

- Application Provider opens a Secure Channel Secure Channel Setup using tmp keyset with A secure channel is established. minimum secrutiy level *(done)* of C-MAC.
- Application Provider generates ephemeral key pair (eSK.AP.ECKA, ePK.AP.ECKA).
- Send ePK.AP.ECKA to APSD using the STORE DATA [ePK.AP.ECKA] previously opened Secure Channel.- APSD forwards ePK.AP.ECKA to CASD
- CASD calculates ShS from ePK.AP.ECKA and SK.CASD.ECKA.
- Optional: APSD generates DR
- APSD derives keyset from ShS (and DR)
- APSD calculates receipt.
STORE DATA Response receipt, DR (conditional)

- Application Provider receives response data.
- AP calculates ShS from eSK.AP.ECKA and PK.CASD.ECKA.
- AP derives keyset from ShS (and DR)
- AP verifies receipt.

## 3.3 Preparation of Controlling Authority Security Domain

This section defines the commands and data to be submitted to prepare the Controlling Authority Security Domain (CASD) for the support of the confidential key establishment of new Application Provider Security Domains.

### 3.3.1 CASD Data

The STORE DATA command shall be used in conjunction with DGI '0070' to personalize the Security Domain Data (tag '66') as described in [GPCS] section 11.11.2.3. The data elements to be supported and their content are defined in the relevant Configuration Specifications. For the definition of the SD Recognition Data elements, see [GPCS] sections H.2 and H.3.

The GET DATA command shall be used with tag '66' (as described in [GPCS] sections H.2 and H.3) to retrieve CASD Data that shall contain CASD Capability Information as follows:

**Table 3-1: CASD Data**

|Tag|Length|Data / Description|Presence|
|---|---|---|---|
|'66'|1|Security Domain Data|Mandatory|
|'73'|1|Security Domain Management Data|Mandatory|
|'06'|7|'2A 8648 86FC6B 01'|Mandatory|
|'60'|11|SD Management Type & Version|Mandatory|
|'06'|9|'2A 8648 86FC6B 02 02 02'|Mandatory|
|'63'|9|SD Identification Scheme|Mandatory|
|'06'|7|'2A 8648 86FC6B 03'|Mandatory|
|'64'|11|SD Secure Channel Protocol & Options|Mandatory|
|…|…|…|…|
|'65'|11|SD Configuration Details|Mandatory|
|'06'|9|'2A 8648 86FC6B 05' + CASD Capability Information|Mandatory|

The CASD shall be personalized so that CASD Capability Information and CASD credentials remain consistent and reflect the scenarios actually supported by the CASD. The CASD is not responsible for checking the consistency of its Capability Information. CASD Capability Information is encoded on 2 bytes as follows:

<u>Confidential Card Content Management – Public Release v1.1 23 / 43</u>

**Table 3-2: CASD Capability Information – Byte 1**

|b8|b7|b6|b5|b4|b3|b2|b1|Description|
|---|---|---|---|---|---|---|---|---|
|-|-|-|-|-|x|x|x|These bits may only be set to 1 if B2.b2, B2.b3, and B2.b4 are all set to 0.|
|-|-|-|-|-|-|-|1|Scenario #1|
|-|-|-|-|-|-|1|-|Scenario #2.A using RSA1024|
|-|-|-|-|-|1|-|-|Scenario #2.B using RSA1024|
|-|-|-|-|1|-|-|-|Scenario #3 using ECC-256|
|-|-|-|1|-|-|-|-|Scenario #3 using ECC-384|
|-|-|1|-|-|-|-|-|Scenario #3 using ECC-512|
|-|1|-|-|-|-|-|-|Scenario #3 using ECC-521|
|x|-|-|-|-|-|-|-|RFU (0)|

**Table 3-3: CASD Capability Information – Byte 2**

|b8|b7|b6|b5|b4|b3|b2|b1|
|---|---|---|---|---|---|---|---|
|-|-|-|-|-|-|-|x|
|-|-|-|-|-|-|-|0|
|-|-|-|-|-|-|-|1|
|-|-|-|-|x|x|x|-|
|-|-|-|-|-|-|1|-|
|-|-|-|-|-|1|-|-|
|-|-|-|-|1|-|-|-|
|x|x|x|x|-|-|-|-|

##### Description

This bit is only relevant if B1.b1 is set to 1; else it shall be set to 0 Scenario #1 using Triple DES with 16 byte key length Scenario #1 using RSA1024 These bits may only be set to 1 if B1.b1, B1.b2, and B1.b3 are all set to 0. Scenario #1 using RSA keys longer than 1024 bits Scenario #2.A using RSA keys longer than 1024 bits Scenario #2.B using RSA keys longer than 1024 bits RFU (0)

Additional bytes may be appended in the future.

### 3.3.2 CASD Certificates and Asymmetric Keys

The following types of certificates are used by the CASD with the different personalization models:

- **Pull Model, asymmetric (Scenario #1):** <u>Certificate CERT.CASD.AUT</u> containing the public key PK.CASD.AUT used by the CASD to verify the Application Provider public key (PK.AP.CT) certificate (CERT.AP.CT) and used by the AP to verify the CASD signature over the on-board generated key material
- **Push Model (Scenario #2.A):** <u>Certificate CERT.CASD.AUT</u> containing the public key PK.CASD.AUT used by the CASD to verify the Application Provider public key (PK.AP.AUT) certificate CERT.AP.AUT (which is used by the CASD to verify the signature over the key material pushed to the APSD) <u>Certificate CERT.CASD.CT</u> containing the public key PK.CASD.CT used by the Application Provider to encrypt the key material pushed to the APSD
- **Push Model (Scenario #2.B):** <u>Certificate CERT.CASD.CT</u> containing the public key PK.CASD.CT used by the Application Provider to encrypt the key material pushed to the APSD
- **Key Agreement Model EG-ECKA (Scenario #3):** <u>Certificate CERT.CASD.ECKA</u> containing the public key PK.CASD.ECKA used by the Application Provider to calculate the Shared Secret (ShS)
The Data Group Identifier '7F21' shall be used with the STORE DATA command for storing a set of certificates. The content of DGI '7F21' is one (or more) certificate(s) coded in TLV format with a tag value of '7F21', e.g. if several scenarios are supported or if chains of certificates are supported. This set of certificates is known as the CASD certificate store. It is only possible to update all CASD certificates at once, i.e. it is not possible to update or delete a single certificate within the CASD certificate store. It shall be possible to retrieve the entire content of the CASD certificate store using the GET DATA command (P1P2 = '7F21').

Table 3-4 describes the certificate format based on digital signature with message recovery that shall be used

for use with the Push and Pull Model.

<u>Confidential Card Content Management – Public Release v1.1 25 / 43</u>

**Table 3-4: CASD Certificate Structure (Certificate with Message Recovery)**

|Tag|Length|Description|Presence|
|---|---|---|---|
|'7F21'|Variable|Certificate|Mandatory|
|'93'|1-16|Certificate Serial Number|Mandatory|
|'42'|Variable|CA Identifier|Mandatory|
|'5F20' '95'|1-16 1|Subject Identifier Key Usage ('82' digital signature verification, or '88' encipherment for confidentiality; see [GPCS] Table 11-17)|Mandatory Mandatory|
|'5F25'|4|Effective Date (YYYYMMDD, BCD format)|Optional|
|'5F24'|4|Expiration Date (YYYYMMDD, BCD format)|Mandatory|
|'45'|Variable|CA Security Domain Image Number|Mandatory|
|'53'|1-127|Discretionary Data|Optional|
|'5F37'|Variable|Signature|Mandatory|
|'5F38'|Variable|Public Key Modulus Remainder|Mandatory|

The CA Identifier (tag '42') identifies the owner of the CASD and shall be allocated according to the scheme described in [ISO 7812]. The Subject Identifier (tag '5F20') uniquely identifies the owner of the public key that is certified. The owner might be the Secure Element itself.

Table 3-5 describes the (TLV-encoded) data to be signed using the CA Private Key (SK.CA.AUT, private

counterpart of PK.CA.AUT) to generate a Certificate with message recovery:

**Table 3-5: Data Signed to Generate a CASD Certificate with Message Recovery**

|Tag|Length|Description|Presence|
|---|---|---|---|
|'7F49'|Variable|Public Key|Mandatory|
|'82'|1 or 3|Public Key Exponent|Mandatory|
|'81'|Variable|Public Key Modulus|Mandatory|
|'93'|1-16|Certificate Serial Number|Mandatory|
|'42'|Variable|CA Identifier|Mandatory|
|'5F20'|1-16|Subject Identifier|Mandatory|
|'5F25'|4|Effective Date (YYYYMMDD, BCD format)|Conditional|
|'5F24' '95'|4 1|Expiration Date (YYYYMMDD, BCD format) Key Usage ('82' digital signature verification, or '88' encipherment for confidentiality see [GPCS] Table 11-17)|Mandatory Mandatory|
|'45'|Variable|CA Security Domain Image Number|Mandatory|
|'53'|1-127|Discretionary Data|Conditional|

Above data shall be signed using the signature algorithm described in [ISO 9796-2]. Scheme 1 (with trailer option 1 and SHA-1 digest) shall be used for 1024-bit RSA keys. Scheme 2 (with trailer option 1 and SHA-256 digest) shall be used for RSA keys longer than 1024 bits, using the alternative signature production function defined in [ISO 9796-2] Annex B.6. The data recovered by decrypting the signature (tag '5F37'), as described in ISO/IEC 9796 [ISO 9796-2], includes part of tag '7F49', including tag '82' (Public Key Exponent) and part of tag '81' (Public Key Modulus leftmost bytes). Public Key Modulus rightmost bytes (Remainder) are retrieved from tag '5F38'. In order to verify the signature, the implementation shall rebuild the data described in Table 3-5 using the data recovered from the signature, the value part of tag '5F38' and the clear-text data provided in the certificate.

When the Key Agreement Model (ECKA-EG) is used, the CASD certificate shall use the following format:

**Table 3-6: CASD Key Agreement Certificate Structure**

|Tag|Length|Description|Presence|
|---|---|---|---|
|'7F21'|Variable|Certificate|Mandatory|
|'93'|1-16|Certificate Serial Number|Mandatory|
|'42'|Variable|CA Identifier|Mandatory|
|'5F20'|1-16|Subject Identifier|Mandatory|
|'95'|2|Key Usage ('00 80' key agreement) see [GPCS] section 11.1.9|Mandatory|
|'5F25'|4|Effective Date (YYYYMMDD, BCD format)|Optional|
|'5F24'|4|Expiration Date (YYYYMMDD, BCD format)|Mandatory|
|'45'|Variable|CA Security Domain Image Number|Mandatory|
|'53'|1-127|Discretionary Data (unspecified format)|Optional|
|'73'|1-127|Discretionary Data (BER-TLV encoded)|Optional|
|'7F49'|Variable|Public Key data object (see Table 3-8)|Mandatory|
|'5F37'|Variable|Signature|Mandatory|

Optional tags '53' and '73' are mutually exclusive. Tag '73' is intended for BER-TLV encoded discretionary data. The following data shall be signed using the ECDSA algorithm (see [GPCS] section B.4.3) to generate the signature of the CASD certificate (tag '5F37'):

1 A simplified description of this scheme can be found in [EMV Book 2].

<u>Confidential Card Content Management – Public Release v1.1 27 / 43</u>

**Table 3-7: Data Signed to Generate the Signature of CERT.CASD.ECKA**

|Tag|Length|Description|Presence|
|---|---|---|---|
|'93'|1-16|Certificate Serial Number|Mandatory|
|'42'|Variable|CA Identifier|Mandatory|
|'5F20'|Variable|Subject Identifier|Mandatory|
|'95'|2|Key Usage|Mandatory|
|'5F25'|4|Effective Date (YYYYMMDD, BCD format)|Conditional|
|'5F24'|4|Expiration Date (YYYYMMDD, BCD format)|Mandatory|
|'45'|Variable|CA Security Domain Image Number|Mandatory|
|'53'|1-127|Discretionary Data (unspecified format)|Conditional|
|'73'|1-127|Discretionary Data (BER-TLV encoded)|Conditional|
|'7F49'|Variable|Public Key data object (see Table 3-8)|Mandatory|

The format of the ECC Public Key data object (tag '7F49') is described in the following table:

**Table 3-8: Public Key Data Object Data Field**

|Tag|Length|Description|Presence|
|---|---|---|---|
|'7F49'|Variable|Public Key data object|Mandatory|
|'B0'|Variable|Public Key Point Q|Mandatory|
|'F0'|1 or 2|Key Parameter Reference|Mandatory|

The Data Group Identifier to be used with the STORE DATA command for storing CASD Public and Private Keys are defined in [GPCS] section 11.11.4.2. The following identities are assigned to the keys associated to the CASD certificates CERT.CASD.AUT and CERT.CASD.CT. They shall be used when providing the keys to the CASD with the STORE DATA command:

- CA Public Key PK.CA.AUT: KVN='74', KID='01', Key Usage='82'
- CASD Private Key for Signature SK.CASD.AUT: KVN='74', KID='02', Key Usage='42'
- CASD Private Key for Decryption SK.CASD.CT: KVN='74', KID='03', Key Usage='48'
- CASD Private Key for EG-ECKA Key Agreement SK.CASD.ECKA: KVN='74', KID='04', Key Usage='00 80'
The Key Access Conditions, if provided, shall be set to '01' (SD only).

### 3.3.3 CASD Symmetric Keys

When the Pull Model (scenario #1) is used with symmetric keys the CASD has to be provided with symmetric encryption and signature keys KS.CASD.CT and KS.CASD.AUT. These keys secure the transmission of the Application Provider encryption key (KS.AP.CT) to the APSD (used to encrypt the on-board generated key material). The following key identities shall be used when provisioning the CASD symmetric keys with the PUT KEY or STORE DATA command:

- CASD Signature Key: KS.CASD.AUT (KVN='74', KID='02'), Key Usage='42'
- CASD Encryption Key: KS.CASD.CT (KVN='74', KID='03'), Key Usage='48'
The Key Access Conditions, if provided, shall be set to '01' (SD only).

### 3.3.4 Forwarded CASD Data

A mechanism is defined to enable retrieval of data forwarded from the CASD. This feature allows an Application Provider to select (or target through an OTA RAM script) its own Security Domain to retrieve data actually owned by the CASD. The Application Provider shall send to its own Security Domain a GET DATA command complying with the following requirements:

- The P1-P2 parameters shall be set to 'BF30'
- The command shall have a command data field encoding a request for one (and only one) of the following data: o CA Security Domain Recognition Data: '5C 01 66' o CA Certificate Store (containing a sequence of one or more CASD Public Key Certificates): '5C 02 7F21'
If the command data field is coded differently, a status word of '6A80' shall be returned. If the CASD is not present or not yet able to provide such data, a status word of '6A88' shall be returned. Otherwise, the response shall contain the requested data object retrieved from the CASD, encapsulated in a data object with tag 'BF30'. For example,

- The following GlobalPlatform GET DATA command: '80 CA BF 30 04 5C 02 7F 21' would receive an answer of the following form:
# 'BF 30' (length) '7F 21' (length) (value)

- The following ISO GET DATA command: '00 CA BF 30 04 5C 02 7F 21' would receive an answer of the following form: '7F 21' (length) (value)

<u>Confidential Card Content Management – Public Release v1.1 29 / 43</u>

## 3.4 Preparation of Application Provider Security Domain

As a prerequisite for establishing Secure Channel Keys of an APSD the APSD has to be provisioned with the following content:

- All Models: Recognition and configuration Data
- Pull Model with asymmetric keys: Certificate CERT.AP.CT containing the AP public key PK.AP.CT
- Pull Model with symmetric keys: Application Provider Symmetric Encryption Key KS.AP.CT
- Push Model with Application Provider Certificate (scenario #2.A): Certificate CERT.AP.AUT containing the AP public key PK.AP.AUT
- Push Model without Application Provider Certificate (scenario #2.B): Temporary Secure Channel Keys (loaded as defined in [GPCS] and not described here)
For provisioning an APSD with Recognition Data the same rules as for the CASD apply, see section 3.3.1.

### 3.4.1 Application Provider Certificate

The Controlling Authority generates the Application Provider Public Key Certificates. When the APSD receives the certificate, it requests the CASD to verify the Application Provider Public Key Certificate. The DGI value of '00AE' is an input template for verification of a certificate. The DGI value of '00DE' is introduced to distinguish between certificates with and without message recovery. The Data Group Identifiers for Application Provider Certificate is defined in Table 3-9.

**Table 3-9: Data Grouping Identifiers for Application Provider Certificate**

|DGI|DGI Length|Data Content|Function|Encrypt|
|---|---|---|---|---|
|'00AE'|Variable|Certificate without message recovery|Application Provider Public Key Certificate|No|
|'00DE'|Variable|Certificate with message recovery|Application Provider Public Key Certificate|No|

DGIs '80AE' or '80DE', used to identify encrypted certificates in earlier versions of this specification, are deprecated. The DGIs for the Application Provider Public Key Certificate are formatted as described in Table 3-6 with the exception of the “CA Security Domain Image Number” TLV ('45'), which is not present. A CERT.AP.AUT is differentiated from a CERT.AP.CT by the content of the “Key Usage” field. The following TLV-encoded data are signed off-card with SK.CA.AUT to generate the content of tag '5F37', the certificate signature, as described in [ISO 9796-2]:

**Table 3-10: Data Signed to Generate the AP Public Key Certificate with Message Recovery**

|Tag|Length|Description|Presence|
|---|---|---|---|
|'7F49'|Variable|Public Key|Mandatory|
|- '82'|1 or 3|Public Key Exponent|Mandatory|
|- '81'|Variable|Public Key Modulus|Mandatory|
|'93'|1-16|Certificate Serial Number|Mandatory|
|'42'|Variable|CA Identifier|Mandatory|
|'5F20'|1-16|Subject Identifier|Mandatory|
|'95'|1|Key Usage ('82' digital signature verification, or '88' encipherment for confidentiality see [GPCS] Table 11-17)|Mandatory|
|'5F25'|4|Effective Date (YYYYMMDD, BCD format)|Conditional|
|'5F24'|4|Expiration Date (YYYYMMDD, BCD format)|Mandatory|
|'53'|1-127|Discretionary Data|Conditional|

The CASD is responsible for verifying the certificate using PK.CA.AUT. Upon successful verification, the CASD recovers the following data from the verification of the certificate:

**Table 3-11: Key Data Recovered from AP Public Key Certificate Verification**

|Length|Description|
|---|---|
|1|Public Key Exponent Length ('01' or '03')|
|1 or 3|Public Key Exponent Value|
|1|Public Key Modulus Length ('80')|
|Variable|Public Key Modulus Value|

The Public Key Modulus leftmost bytes are recovered from the verification of the signature ('5F37'). The Public Key Modulus rightmost bytes are recovered from the Public Key Modulus Remainder ('5F38').

<u>Confidential Card Content Management – Public Release v1.1 31 / 43</u>

### 3.4.2 Loading Application Provider Symmetric Key

When the Pull Model with symmetric keys is used, the Application Provider symmetric encryption key KS.APSD.CT is used to encrypt the on-card generated Security Domain key when retrieved by the Application Provider. The key is loaded to the APSD using the STORE DATA as a case 3 command with the following DGIs in the given sequence:

- DGI '00B8': Key KS.APSD.CT meta-data
- DGI '80B8': encrypted value of key KS.APSD.CT
- DGI '00AE': integrity signature over key KS.APSD.CT
The Data Group Identifier of the Application Provider Key Control Reference Template (CRT) is defined in

Table 3-12 – the STORE DATA command shall be coded as a case 3 command.

**Table 3-12: Data Grouping Identifier for Application Provider Key CRT**

|DGI|DGI Length|Data Content|Function|Encrypt|
|---|---|---|---|---|
|'00B8'|Variable|Control Reference Template for confidentiality (CT)|Application Provider Key information data|No|

The data content for the Application Provider Key CRT DGI '00B8' is defined in Table 3-13.

**Table 3-13: Data Content for DGI '00B8'**

|Tag|Length|Data Element|Presence|
|---|---|---|---|
|'B8'|Variable|CRT tag (CT)|Mandatory|
|'95'|1|Key Usage Qualifier = '40' (encipherment of sensitive data in responses)|Mandatory|
|'80'|1|Key Type according to [GPCS] Table 11-16|Mandatory|
|'81'|1 or 2|Key Length|Mandatory|
|'82'|1|Key Identifier = '00' - '7F'|Optional|
|'83'|1|Key Version Number = '01' - '6F'|Optional|
|'B8'|Variable|CRT tag (CT)|Conditional|
|…|…|…|…|

The Data Grouping Identifier '80B8' is used for transferring the Application Provider Key KS.AP.CT encrypted with the Controlling Authority symmetric encryption key KS.CASD.CT as defined in Table 3-14.

**Table 3-14: Data Grouping Identifier for Encrypted Application Provider Key**

##### DGI DGI Length Data Content Function Encrypt

'80B8' Variable Encrypted key Encrypted Application Provider Key Yes

|DGI '00AE'|symmetric signature key KS.CASD.AUT and structured as follows:|contains integrity signature over the KS.APSD.CT calculated with the Controlling Authority Table 3-15: Content of DGI '00AE' for AP Symmetric Key Integrity Signature|
|---|---|---|
|Tag|Length|Description|
|'8E'|8|Signature of (DGI '00B8' || DGI '80B8')|

To recover the Application Provider key the APSD provides the CASD with the concatenation of DGIs '00B8', '80B8', and '00AE'. After a successful verification of the signature provided within tag '8E' (using KS.CASD.AUT) the CASD decrypts DGI '80B8'.

<u>Confidential Card Content Management – Public Release v1.1 33 / 43</u>

|3.5 3.5.1 • • •||Establishment of Application Provider Secure Channel Keys Common Data and Data Structures The DGI '00A6' defined in Table 3-16 is used with the STORE DATA command in all personalization models: to trigger the on-card Security Domain key generation in the Pull Model to initiate the transmission of the new Secure Channel Keys to the APSD in the Push Model to trigger the key agreement in the Key Agreement Model Table 3-16: Data Grouping Identifier for Key Generation|||
|---|---|---|---|---|
|DGI|DGI Length|Data Content|Function|Encrypt|
|'00A6'|Variable|Control Reference Template (KAT)|Key agreement/generation CRT|No|

The STORE DATA command shall contain DGI '00A6' with a value encoded as described in Table 3-17 if all generated keys shall have the same type and length, or Table 3-18 if generated keys shall have different types and/or different lengths. The use of Table 3-18 is limited to the Key Agreement Model.

**Table 3-17: Content of DGI '00A6' to Generate Secure Channel Keys of Same Types and Lengths**

|Tag|Length|Data Element|Presence|
|---|---|---|---|
|'A6'|Variable|CRT tag (KAT)|Mandatory|
|'90'|1 or 2|Byte 1: Scenario identifier: '01': Pull Model '02': Push Model with AP Certificate '03': Key Agreement Model (ECKA-EG) '04': Push Model without AP Certificate '05' – '2F': Reserved for GlobalPlatform use '30' – '9F': RFU 'A0' – 'BF': Reserved for Proprietary Use 'C0' – 'FF': RFU Byte 2: Scenario parameters (see Table 3-19), only present if byte 1 = '03'|Mandatory|
|'95'|1|Key Usage Qualifier '5C' (1 secure channel base key) or '10' (3 secure channel keys) (see [GPCS] Table 11-17)|Mandatory|
|'96'|1|Key Access according to [GPCS] Table 11-18|Optional|
|'80'|1|Key Type according to [GPCS] Table 11-16|Mandatory|
|'81'|1 or 2|Key Length (in bytes)|Mandatory|
|'82'|1|Key Identifier = '00' - '7F'|Optional|
|'83'|1|Key Version Number = '01' - '6F'|Optional|
|'91'|Variable|Initial value of sequence counter|Optional|
|'45'|1-n|Security Domain Image Number (SDIN)|Optional|
|'84'|1-n|HostID (shall only be present if scenario '03' parameter b3 is set)|Conditional|

<u>Confidential Card Content Management – Public Release v1.1 35 / 43</u>

**Table 3-18: Content of DGI '00A6' to Generate Secure Channel Keys of Different Types or Lengths**

|Tag|Length|Data Element|Presence|
|---|---|---|---|
|'A6'|Variable|CRT tag (KAT)|Mandatory|
|'90'|2|Byte 1: Scenario identifier – value '03' only Byte 2: Scenario parameters (see Table 3-19)|Mandatory|
|'82'|1|Key Identifier = '00' - '7F'|Optional|
|'83'|1|Key Version Number = '01' - '7F'|Mandatory|
|'B9'|Variable|Description of 1st key|Conditional|
|'95'|1|Key Usage Qualifier '3C' (Pre Shared Key for Secure Messaging) '34' (C-MAC + R-MAC) '38' (C-ENC + R-ENC) 'C8' (C-DEK + R-DEK) (see [GPCS] Table 11-17)|Mandatory|
|'96'|1|Key Access according to [GPCS] Table 11-18|Optional|
|'80'|1|Key Type according to [GPCS] Table 11-16|Mandatory|
|'81'|1|Key Length (in bytes)|Mandatory|
|'B9'|Variable|nd Description of 2 key|Conditional|
|…|…|…|…|
|'91'|Variable|Initial value of sequence counter|Optional|
|'45'|1-n|Security Domain Image Number (SDIN)|Optional|
|'84'|1-n|HostID (shall only be present if scenario parameter b3 is set)|Conditional|

The value of tag '90' (Scenario Identifier) allows the Security Domain to decide a course of action, when receiving tag 'A6' (e.g. triggering on-card key generation or waiting for other DGI containing keys). The specific actions to be performed by the different personalization models are described in dedicated subsections below. The card shall verify the values provided for scheme identifier, scheme parameters, key identifier and key type and apply the following rules: Tag '82' indicates the Key Identifier assigned to the first key. The assigned Key Identifier shall be incremented by 1 for each subsequent key. If tag '82' (Key Identifier) is not present, a Key Identifier of '01' shall be assigned to the first key. Implementations may use proprietary rules to handle the case where tag '83' is not present; however such rules remain out of scope of this document. The Secure Channel Protocol for which the Secure Channel keys are generated is implicitly known from the specified Key Version Number (tag '83') and the list of Secure Channel Protocols supported by the Security Domain processing the STORE DATA command. Such rules remain out of the scope of this document and shall be defined in configuration documents. The length of tag '91' depends on the Secure Channel Protocol that is expected to be used with the newly generated key set. If not present, the sequence counter (if any) shall be initialized to a value of 0.

When the Key Access field (tag '96') is not present, the default key access value is '00'. If the specified key information (e.g. key type, key length, key identifier, etc.) or the number of keys is not consistent with the intended Secure Channel Protocol, an error should be returned.

The Key Agreement Model scenario parameters (byte 2 of tag '90') are defined as follows:

**Table 3-19: Parameters for Scenario #3**

|b8|b7|b6|b5|b4|b3|b2|b1|
|---|---|---|---|---|---|---|---|
|-|-|-|-|-|-|-|1|
|-|-|-|-|-|-|1|-|
|-|-|-|-|-|1|-|-|
|x|x|x|x|x|-|-|-|

##### Description

Do not delete existing keys Include DR in key derivation process Include Host and Card ID in key derivation process RFU (0)

If the indicated keyset already exists, it shall be replaced; else a new keyset shall be created. If the bit for “Do not delete existing keys” is set, all other keys in the SD shall remain unchanged. Else all keys in the SD except the newly generated keyset shall be deleted. Using bit b1 set to 1, it is for example possible to run scenario #3 more than once to generate additional key sets for the same Security Domain. If bit 3 is set (“Include Host and Card ID in key derivation process”) and tag '84' (Host ID) is not present within tag 'A6' (see Table 3-17 and Table 3-18), then an error shall be returned. Similarly, if bit 3 is not set and tag '84' (Host ID) is present within tag 'A6', then an error shall be returned.

### 3.5.2 Scenario #1: Pull Model

The STORE DATA command is used as a case 4 command with DGI '00A6' to trigger the on-card generation as described in section 3.5.1. When the STORE DATA command is received the following steps shall occur:

- A base key of the type and length provided in the CRT shall be randomly generated (RGK).
- If requested in the Key Usage Qualifier (see Table 3-17) a secure channel key set with 3 keys known as KENC, KMAC, and KDEK of the same type and length and other key attributes as provided in the CRT shall be derived from the RGK as described below.
- According to the request, the RGK is encrypted with the Application Provider public key or the Application Provider symmetric key (PK.AP.CT or KS.AP.CT).
- The APSD shall then provide the CASD with the following data:
**Table 3-20: Pull Model – Data to be Signed On-Card by the CASD**

|Length|Description|
|---|---|
|1|Length of AP Security Domain AID|
|5-16|AP Security Domain AID|
|1|Length of Control Reference Information|
|Variable|Control Reference Information (Content of 'A6')|
|1|Length of Encrypted RGK or Secure Channel Base Key|
|Variable|Encrypted RGK|

Confidential Card Content Management – Public Release v1.1 37 / 43

- Depending on the Pull Mode the CASD signs the data with its asymmetric or symmetric key (SK.CASD.AUT / KS.CASD.AUT).
In the case where three static DES Secure Channel Keys need to be derived from the RGK, the following algorithm shall be used: The KENC is a 16-byte (112 bits plus parity) DES key. The KENC will be derived in the following way: KENC := DES3(RGK)[ 'FF FF FF FF FF FF' || 'F0' || '01'] || DES3(RGK)[ 'FF FF FF FF FF FF' || '0F' || '01']

The KMAC is a 16-byte (112 bits plus parity) DES key. The KMAC will be derived in the following way: KMAC := DES3(RGK)[ 'FF FF FF FF FF FF' || 'F0' || '02'] || DES3(RGK)[ 'FF FF FF FF FF FF' || '0F' || '02']

The KDEK is a 16-byte (112 bits plus parity) DES key. The KDEK will be derived in the following way: KDEK := DES3(RGK)[ 'FF FF FF FF FF FF' || 'F0' || '03'] || DES3(RGK)[ 'FF FF FF FF FF FF' || '0F' || '03']

A response is returned to the Application Provider depending on the cryptographic scheme used:

- If a symmetric key signature was generated by the CASD, then the signed data (as described in
Table 3-20) shall be returned, followed by the generated signature wrapped in LV format.

- If a RSA signature with message recovery was generated by the CASD, then the following data shall be returned:
**Table 3-21: Response Data in Case of PK Based Mode**

|Length|Description|
|---|---|
|1|Length of CASD Signature|
|Variable|CASD Signature|
|1|Length of Remainder Data|
|Variable|Remainder Data|

### 3.5.3 Scenario #2: Push Model

The STORE DATA command is used with DGI '00A6' to initiate the personalization of the Secure Channel Keys as described in section 3.5. When the STORE DATA command is received the following steps shall occur:

- The key attributes provided with CRT 'A6' are kept and assigned to the new Secure Channel Keys if the procedure succeeds.
- The APSD requests the CASD to extract and decrypt the encrypted Secure Channel Keys provided with DGI '8010' (see Table 3-22) in the same or the next STORE DATA command.
- If the Push Model with Application Provider certificate was indicated (scenario #2.A) the APSD extracts and verifies the signature over the DGIs '00A6' and '8010' provided with DGI '00AE'.

- If the Push Model without Application Provider certificate was indicated (scenario #2.B) there is no DGI '00AE' and the command origin is verified by ensuring the required Secure Channel session.
- If the command authentication succeeds the new APSD Secure Channel Keys are established with the received attributes.
DGI '8010' contains the encrypted symmetric keys:

**Table 3-22: Data Grouping Identifier for Encrypted Secure Channel Keys**

|DGI|DGI Length|Data Content|Function|Encrypt|
|---|---|---|---|---|
|'8010'|Variable|Encrypted Secure channel symmetric keys|Application provider symmetric secure|Yes|

channel keys

The underlying plain text structure is provided in Table 3-23 and Table 3-24. If the asymmetric scheme is used, the data content is ciphered using the PK.CASD.CT public key. If PK.CASD.CT is a 1024-bit RSA public key, then the RSAES-PKCS-V1.5 encryption algorithm as specified in [GPCS] shall be used. If PK.CASD.CT is an RSA public key longer than 1024 bits, then the RSAES-OAP encryption algorithm as defined in [GPCS] section B.3.2.2 shall be used. The length of each key is provided by the value of the CRT tag '81' within the DGI '00A6'. If the symmetric scheme is used, the data content is ciphered in CBC mode and the ICV is set to zero using KS.CASD.CT. If the plain text data is not a multiple of the encryption block length the last block shall be filled with arbitrary padding bytes. If the DGI '00A6' indicates three Keys, the Data content is as in Table 3-23.

**Table 3-23: Data Content for DGI '8010' – Encrypted Secure Channel Keys Values**

|Data Element|Presence|
|---|---|
|ENC key|Mandatory|
|MAC key|Mandatory|
|DEK key|Mandatory|

If the DGI '00A6' indicates one Master Key, then the data content is as defined in Table 3-24.

**Table 3-24: Data Content for DGI '8010' – Secure Channel Base Key Value**

##### Data Element Presence

Secure Channel Base Key Mandatory DGI '00AE' provides integrity data for the Secure Channel Keys. The content of DGI '00AE' is as follows:

**Table 3-25: Push Model – Verification Template Content**

##### Tag Length Description

'9E' Variable Signature of (DGI '00A6' || DGI '8010')

<u>Confidential Card Content Management – Public Release v1.1 39 / 43</u>

The content of tag '9E' is signature generated by the Application Provider over the concatenation of DGI '00A6' and DGI '8010', using the SK.AP.AUT private key. If SK.AP.AUT is a 1024-bit RSA private key, then the RSASSA-PKCS-v1_5 signature algorithm as defined in [GPCS] section B.3.1.1 shall be used. If SK.AP.AUT is an RSA private key longer than 1024 bits, then the RSASSA-PSS signature algorithm as defined in [GPCS] section B.3.2.1 shall be used. This signature shall be verified by the APSD, using the Application Provider Public Key (PK.AP.AUT).

### 3.5.4 Scenario #3: Key Agreement Model

The STORE DATA command is used with DGI '00A6' to initiate the personalization of the Secure Channel Keys as described in section 3.5.1. When the STORE DATA command is received, the following steps shall occur:

- The APSD ensures that the STORE DATA command(s) involved in the procedure are processed within a Secure Channel with at least MAC protection.
- The key attributes and the Scenario Parameters provided with CRT 'A6' are kept and applied to the new Secure Channel Keys if the procedure succeeds.
- The APSD extracts the Application Provider ephemeral Public Key ePK.AP.ECKA provided with DGI '7F49' (see Table 3-26) following DGI '00A6' and requests the CASD to generate the shared secret ShS using this key and the static CASD Private Key SK.CASD.ECKA according to [TR-03111].
- If the parameter “Include DR in key derivation process” in the Parameters for Scenario #3 is set (see
Table 3-19) the APSD generates a derivation random (DR) of a length depending on the ECC key
 length as defined in Table 3-27.
- The APSD derives key material KeyData as defined in [TR-03111] for the “X9.63 Key Derivation Function” from the SharedInfo parameters defined in Table 3-28 using SHA-256 for one or more keys as described in Table 3-29 and Table 3-30.
- Depending on the Parameters for Scenario #3 (see Table 3-19) the APSD creates a new keyset or updates an existing one and deletes all other existing keys.
- A response is returned by the APSD including a receipt and, optionally, the requested derived random (DR) as defined below.
DGI '7F49' is used to send the ephemeral public key of the AP to the card. It shall follow DGI '00A6'.

**Table 3-26: Data Grouping Identifier for ECC AP Ephemeral Public Key**

##### DGI Length Description

'7F49' Variable ePK.AP.ECKA

The ephemeral public key shall be coded using uncompressed encoding as specified in [TR-03111] section

3.2.1. If a derivation random (DR) is requested its length shall relate to length the ECC key as follows:
**Table 3-27: Length of the Derivation Random**

|ECC key length in bits|Length of DR in bytes|
|---|---|
|256-383|16|
|384-511|24|
|512+|32|

The concatenation of the following values shall be used as SharedInfo in the key derivation process to generate the required KeyData:

**Table 3-28: SharedInfo**

|Parameter||Length|Presence||
|---|---|---|---|---|
|Key usage qualifier||1|Mandatory||
|Key type||1|Mandatory||
|Key length||1|Mandatory||
|Derivation random (DR)||16, 24, or 32|Conditional|(see Note 1)|
|HostID-LV||Variable|Conditional|(see Note 2)|
|IIN-LV||Variable|Conditional|(see Note 2)|
|CIN-LV Note 1: Table 3-19). Note 2:|The derivation random (DR) shall be present when indicated in the Parameters for Scenario #3 (see This parameter shall be included if the parameter “Include Host and Card ID in key derivation process”|Variable|Conditional|(see Note 2)|

in the Parameters for Scenario #3 is set (see Table 3-19). (The presence of unique host, i.e. off card entity, and card identifiers is required in NIST SP 800-56A [NIST 800-56A].) HostID-LV is the length and the value field of the HostID given in the command data. IINLV is the length and the value field of the Issuer Identification Number (see [GPCS]). CIN-LV is the length and the value field of the Card Image Number (see [GPCS]).

In addition to the key(s) required for secure channel usage, a receipt key is used to calculate the receipt to be included in the response to the STORE DATA command. The type and length of the receipt key, as well as the signature algorithm used to generate the receipt, depend on the type and length of the generated secure channel key(s). If the generated Secure Channel keys all share the same type and length (see Table 3-17), then:

- The receipt key shall be of the same type and length (L) as the generated Secure Channel keys.
- The receipt generation algorithm shall be the signature algorithm described in: o ISO 9797-1 [ISO 9797-1] with details given in [GPCS] section B.1.2.2, if the receipt key is a DES key. o NIST SP 800-38B [NIST 800-38B] if the receipt key is an AES key.
KeyData shall be assigned to the keys as follows (with L being the key length).

**Table 3-29: KeyData Assignment in Case of One Base Key**

|KeyData|Key|
|---|---|
|1 to L|receipt key|
|L+1 to 2L|secure channel base key|

##### <u>41 / 43</u>

|Confidential Card Content Management – Public Release v1.1||
|---|---|
|KeyData|Key|
|1 to L|receipt key|
|L+1 to 2L|S-ENC / KIc|
|2L+1 to 3L|S-MAC / KID|
|3L+1 to 4L|DEK|

**Table 3-30: KeyData Assignment in Case of a Full Keyset**

If the generated Secure Channel keys are of different types and/or lengths (see Table 3-18), then:

- The receipt key shall be a 16-byte AES key
- The receipt generation algorithm shall be the signature algorithm described in [NIST 800-38B].
- *KeyData* shall be assigned sequentially to the receipt key and to each of the secure channel key(s) as described in Table 3-31.
**Table 3-31: Assignment of KeyData for Keys of Different Types or Lengths**

|KeyData|Key|
|---|---|
|1 to 16|receipt key|
|17 to 17+L1|1 secure channel key (length L1)|
|18+L1 to 18+L1+L2|2 secure channel key (length L2)|
|…|…|

st nd

The APSD shall generate a receipt by calculating a signature across the data described in Table 3-32, using the receipt key and the algorithm defined above. The receipt key shall be deleted after calculating the receipt.

**Table 3-32: Input Data for Receipt Calculation**

|Tag|Length|Data Element|Presence|
|---|---|---|---|
|'A6'|Variable|CRT TLV with all sub TLVs as provided in the STORE DATA command|Mandatory|
|'85'|Variable|DR|Conditional|

The STORE DATA response shall contain the following data:

**Table 3-33: Response Data for Scenario #3**

|Tag|Length|Data Element|Presence|
|---|---|---|---|
|'85'|Variable|DR|Conditional|
|'86'|Variable|Receipt|Mandatory|

## 3.6 Ciphered Load File Data Block Privilege

The description of this feature has been moved to [GPCS]. See [GPCS] Table 6-1, section 9.1.3.7, section 9.3.5, Table 11-9, and section C.6.

## 3.7 DGI for Personalizing Security Domain Keys

The description of this feature has been moved to [GPCS]. See [GPCS] section 11.11.4.

## 3.8 Introduction of a Token Using Symmetric Keys

The description of this feature has been moved to [GPCS]. See [GPCS] section C.4.

<u>Confidential Card Content Management – Public Release v1.1 43 / 43</u>

# 4 API for Confidential Personalization

Two interfaces are defined to support the confidential application personalization. These interfaces are the Personalization and Authority interfaces and are added into the org.globalplatform package. See GlobalPlatform Java Card™ API v1.2.

## 4.1 Personalization Interface

Application personalization is defined in [GPCS] section 7.3.3, Personalization. In certain situations the Applet needs to send response data during personalization. For this purpose, the new interface org.globalplatform.Personalization is introduced. The Associated Security Domain shall call the method processData() of the Personalization interface if it is implemented by the Applet which is being personalized, otherwise it shall call the method processData() of the Application interface. The Associated Security Domain is responsible to send this response data out. The APDU command forwarded by the Security Domain shall be unwrapped according to the Security Level of the current Secure Channel Session. The buffer parameter is the APDU buffer, the offset parameter is set to zero, and the length parameter is set to the length of the unwrapped APDU command message. The STORE DATA command forwarded to the Applet may be a case 3 or 4 (ISO/IEC 7816-4 [ISO 7816-4]) command, as described in [GPCS] section 11.11. The bit 1 (rightmost bit) of the reference control parameter P1 is used to indicate to the card that it is an [ISO 7816-4], case 4 command, and therefore, response data is expected. For a Case 4 command, the Application may or may not return data. For a case 3 command, response data are not expected and the error code '6A86' is returned if the Applet indicates that response data are available. The Applet may check the case of the command by looking at the P1 parameter in the APDU buffer.

## 4.2 Authority Interface

This interface provides services to verify a key and to sign data. The CASD may register an instance of this interface to the OPEN as a Global Service with the service family identifier = '83' (see [GPCS] section 8.1.3), to make this service available to other Security Domains. However, the usage of this interface is optional (i.e. internal interactions between Security Domains and the CASD may be based on proprietary internal interfaces). The registration shall fail if the card has already reached the SECURED life cycle state. Only Security Domains shall be able to use this Global Service. The use of the Authority Interface is not defined for the Key Agreement Model.
